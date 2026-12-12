// SPDX-License-Identifier: Apache-2.0

///|
test "poll_out gives each backlogged peer a turn before a second packet" {
  let endpoint : Endpoint[Bytes] = Endpoint::new(Config::default())
  let peers = [b"client-a", b"client-b", b"client-c"]
  for cid in peers {
    endpoint.recv(qs_initial(cid, b"client", 0L, [Ping]), cid, 1L)
    // The Initial ACK and the queued PING use less than the amplification limit.
    qs_conn(endpoint, cid).send(Initial, [Ping])
  }
  for _ in 0..<2 {
    for cid in peers {
      assert_eq(endpoint.poll_out(2L).unwrap().1, cid)
    }
  }
  assert_eq(endpoint.poll_out(2L), None)
}

///|
test "poll_out skips retired sessions and finds replacements at unchanged count" {
  let endpoint : Endpoint[String] = Endpoint::new(Config::default())
  let a = qs_initial(b"client-a", b"client", 0L, [Ping])
  let b = qs_initial(b"client-b", b"client", 0L, [Ping])
  let c = qs_initial(b"client-c", b"client", 0L, [Ping])
  endpoint.recv(a, "a", 1L)
  endpoint.recv(b, "b", 1L)
  assert_eq(endpoint.poll_out(2L).unwrap().1, "a")
  endpoint.conns.remove(b"client-b")
  endpoint.recv(c, "c", 3L)
  assert_eq(endpoint.poll_out(4L).unwrap().1, "c")
  endpoint.conns.clear()
  assert_eq(endpoint.poll_out(5L), None)
  endpoint.recv(a, "new-a", 6L)
  assert_eq(endpoint.poll_out(7L).unwrap().1, "new-a")
  endpoint.tick(6L + endpoint.cfg.idle_timeout)
  assert_eq(endpoint.poll_out(6L + endpoint.cfg.idle_timeout), None)
  assert_eq(endpoint.count(), 0)
}

///|
test "stateless packets keep priority and blocked peers do not stop a round" {
  let endpoint : Endpoint[String] = Endpoint::new(Config::default())
  let blocked = Session::new("blocked", b"blocked", b"client", endpoint.cfg, 0L)
  blocked.send(Initial, [Ping])
  endpoint.conns[blocked.cid] = blocked
  for cid in [b"client-a", b"client-b"] {
    endpoint.recv(qs_initial(cid, b"client", 0L, [Ping]), "peer", 1L)
  }
  assert_eq(endpoint.poll_out(2L).unwrap().1, "peer")
  endpoint.stateless.push((b"reply", "unknown"))
  assert_eq(endpoint.poll_out(2L), Some((b"reply", "unknown")))
  assert_eq(endpoint.poll_out(2L).unwrap().1, "peer")
  assert_eq(endpoint.poll_out(2L), None)
  assert_eq(blocked.pending(), 1)
  blocked.rx = 1200L
  assert_eq(endpoint.poll_out(3L).unwrap().1, "blocked")
  assert_eq(endpoint.poll_out(3L), None)
}

///|
test "batch polling pairs established streams without bypassing pacing or other peers" {
  let endpoint : Endpoint[Bytes] = Endpoint::new(
    Config::default(),
    congestion=Bbr,
  )
  let peers = [b"client-a", b"client-b", b"client-c"]
  for cid in peers {
    let s = Session::new(
      cid,
      cid,
      b"receiver",
      endpoint.cfg,
      0L,
      congestion=Bbr,
    )
    s.install_app_keys(Bytes::make(32, 1), Bytes::make(32, 2))
    s.confirmed = true
    s.validated = true
    s.queue_stream(0UL, Bytes::make(6000, 1))
    endpoint.conns[cid] = s
  }
  for cid in peers {
    for _ in 0..<2 {
      assert_eq(endpoint.poll_out(1L, pair=true).unwrap().1, cid)
    }
  }
  assert_eq(endpoint.poll_out(2L, pair=true).unwrap().1, peers[0])
  let blocked = endpoint.conns.get(peers[0]).unwrap()
  blocked.sender.recovery.control.on_sent(1000000L)
  assert_eq(endpoint.poll_out(2L, pair=true).unwrap().1, peers[1])
  endpoint.conns.remove(peers[1])
  assert_eq(endpoint.poll_out(3L, pair=true).unwrap().1, peers[2])
  let paced = endpoint.conns.get(peers[2]).unwrap()
  paced.sender.pacer.set_rate(1.0)
  paced.sender.pacer.spend(3L, 1000000L)
  assert_true(paced.sender.paced_at(3L) is Some(_))
  assert_eq(endpoint.poll_out(3L, pair=true), None)
  assert_eq(endpoint.poll_out(2000000L, pair=true).unwrap().1, peers[2])
}
