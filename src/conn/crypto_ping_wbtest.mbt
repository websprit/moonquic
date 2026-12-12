// SPDX-License-Identifier: Apache-2.0

///|
/// A genuine hybrid ClientHello loses one fragment. The client receives
/// an ACK for the other fragment, then repairs the hole with a fresh PN.
fn fragmented_hello(
  first : Int32,
  at : Int64,
) -> (Endpoint[String], Client, Array[Bytes], Bytes, Bytes) raise {
  let server = new_server(cfg={
    ..Config::default(),
    max_datagram: 1280L,
    max_ack_delay: 10_000L,
  })
  let client = make_client()
  let hello = client.poll_out(0L)
  assert_eq(hello.length(), 2)
  server.recv(hello[first], from, 32_000L)
  client.recv(assert_only(drain(server, 32_000L)), 64_000L)
  server.recv(repeat_hello(client, hello[1 - first]), from, at)
  let (hs, initial) = split_flight(drain(server, at))
  (server, client, hello, assert_only(initial), assert_only(hs))
}

///|
fn ping_level(client : Client, level : Level) -> Bytes {
  let pn = client.core.next_packet_number(level)
  client.seal_level(level, pn, [Ping])
}

///|
test "Initial PINGs repair a lost ServerHello across repeated PTO losses" {
  let (server, client, hello, _, hs) = fragmented_hello(1, 110_000L)
  let conn = only_conn(server)
  let due = conn.initial_out.deadline
  assert_eq(due, 776_000L)
  // Handshake arrived before ServerHello. Hold it until its keys exist.
  server.recv(repeat_hello(client, hello[0]), from, 180_000L)
  let early = assert_only(drain(server, 180_000L))
  assert_true(
    recv_long(early, client.initial_rx).unwrap().0.any(f => f is Crypto(..)),
  )
  for at in [368_000L, 527_000L, 734_000L] {
    server.recv(ping_level(client, Initial), from, at)
    let probe = assert_only(drain(server, at))
    let (frames, _) = recv_long(probe, client.initial_rx).unwrap()
    assert_true(frames.any(f => f is Ack(..)))
    assert_true(frames.any(f => f is Crypto(offset=0UL, ..)))
    assert_true(probe.length() >= 1200 && probe.length() <= 1280)
    assert_eq(conn.initial_out.deadline, due)
    assert_true(conn.tx <= 3L * conn.rx)
  }
  // The whole first PTO flight is also lost.
  server.tick(due)
  assert_eq(drain(server, due).length(), 2)
  assert_eq(conn.initial_out.deadline, 2_108_000L)
  server.recv(ping_level(client, Initial), from, 904_000L)
  let probe = assert_only(drain(server, 904_000L))
  assert_eq(conn.initial_out.deadline, 2_108_000L)
  client.recv(probe, 948_000L)
  client.recv(hs, 948_000L)
  assert_true(client.is_connected())
  for d in client.poll_out(948_000L) {
    server.recv(d, from, 978_000L)
  }
  assert_eq(conn.take_events(), [Connected])
}

///|
/// The client received ServerHello, but the entire Handshake packet was lost.
fn missing_server_handshake(ack~ : Bool) -> (Endpoint[String], Client) raise {
  let (server, client, _, initial, _) = fragmented_hello(0, 157_000L)
  client.recv(initial, 187_000L)
  assert_true(client.hs_rx is Some(_))
  assert_false(client.is_connected())
  for d in client.poll_out(188_000L) {
    if ack {
      server.recv(d, from, 219_000L)
    }
  }
  (server, client)
}

///|
test "a Handshake PING can restore a missing flight before the idle timeout" {
  for ack in [true, false] {
    let (server, client) = missing_server_handshake(ack~)
    let conn = only_conn(server)
    let due = conn.handshake_out.deadline
    assert_eq(due, if ack { 343_000L } else { 823_000L })
    server.recv(ping_level(client, Handshake), from, 334_000L)
    let response = assert_only(drain(server, 334_000L))
    let (frames, _) = recv_long(response, client.hs_rx.unwrap()).unwrap()
    assert_true(frames.any(f => f is Ack(..)))
    assert_true(frames.any(f => f is Crypto(offset=0UL, ..)))
    assert_true(response.length() <= 1280)
    assert_eq(conn.handshake_out.deadline, due)
    assert_eq(conn.handshake_out.flight.length(), 1)
    client.recv(response, 374_000L)
    assert_true(client.is_connected())
    for packet in client.poll_out(374_000L) {
      server.recv(packet, from, 404_000L)
    }
    assert_eq(conn.take_events(), [Connected])
    assert_eq(conn.sender.recovery.rtt().smoothed(), 70_000L)
  }
}

///|
test "a lost Handshake PING response does not postpone or multiply the scheduled PTO" {
  let (server, client) = missing_server_handshake(ack=true)
  let conn = only_conn(server)
  let ping = ping_level(client, Handshake)
  server.recv(ping, from, 334_000L)
  let response = assert_only(drain(server, 334_000L))
  assert_true(
    recv_long(response, client.hs_rx.unwrap()).unwrap().0.any(f => {
      f is Crypto(..)
    }),
  )
  server.recv(ping, from, 335_000L)
  assert_eq(drain(server, 335_000L), [])
  server.recv(ping_level(client, Handshake), from, 336_000L)
  let ack = assert_only(drain(server, 336_000L))
  assert_false(
    recv_long(ack, client.hs_rx.unwrap()).unwrap().0.any(f => f is Crypto(..)),
  )
  server.tick(342_999L)
  assert_eq(drain(server, 342_999L), [])
  server.tick(343_000L)
  let _ = assert_only(drain(server, 343_000L))
  assert_eq(conn.handshake_out.deadline, 715_000L)
  server.tick(715_000L)
  client.recv(assert_only(drain(server, 715_000L)), 745_000L)
  for packet in client.poll_out(745_000L) {
    server.recv(packet, from, 775_000L)
  }
  assert_eq(conn.take_events(), [Connected])
}

///|
test "late ACKs of either Initial copy cancel a queued or transmitted PTO just once" {
  for ack_original in [true, false] {
    for poll_first in [true, false] {
      let (server, client, _, initial, _) = fragmented_hello(1, 110_000L)
      let conn = only_conn(server)
      server.recv(ping_level(client, Initial), from, 734_000L)
      let probe = assert_only(drain(server, 734_000L))
      server.tick(776_000L)
      if poll_first {
        assert_eq(drain(server, 776_000L).length(), 2)
      }
      let response = if ack_original { initial } else { probe }
      let (_, pn) = recv_long(response, client.initial_rx).unwrap()
      let ack : @frame.Frame = Ack(
        largest=pn.reinterpret_as_uint64(),
        delay=0UL,
        first_range=0UL,
        ranges=[],
      )
      for at in [794_000L, 800_000L] {
        let n = client.core.next_packet_number(Initial)
        server.recv(client.seal_level(Initial, n, [ack]), from, at)
        assert_true(conn.initial_out.flight.is_empty())
        assert_true(conn.initial_out.lost.is_empty())
        assert_true(conn.initial_out.copies.is_empty())
        assert_eq(
          conn.crypto_rtt.smoothed(),
          if ack_original {
            684_000L
          } else {
            60_000L
          },
        )
        let (_, other) = split_flight(drain(server, at))
        assert_true(other.is_empty())
      }
    }
  }
}

///|
test "only new PINGs on the original path can spend a bounded number of probes" {
  let (server, client, _, _, _) = fragmented_hello(1, 110_000L)
  let conn = only_conn(server)
  let previous = ping_level(client, Initial)
  server.recv(ping_level(client, Initial), "other", 200_000L)
  server.recv(previous, from, 200_001L)
  let ack = assert_only(drain(server, 200_001L))
  assert_false(
    recv_long(ack, client.initial_rx).unwrap().0.any(f => f is Crypto(..)),
  )
  let ping = ping_level(client, Initial)
  // Corrupt the tag, without changing the long header's Length.
  let broken = join(
    ping[:ping.length() - 1].to_owned(),
    Bytes::make(1, (ping[ping.length() - 1].to_int() ^ 1).to_byte()),
  )
  server.recv(broken, from, 209_000L)
  assert_eq(drain(server, 209_000L), [])
  for i in 0..<7 {
    let now = 210_000L + i.to_int64() * 90_000L
    let packet = if i == 0 { ping } else { ping_level(client, Initial) }
    server.recv(packet, from, now)
    server.recv(packet, from, now)
    let probe = assert_only(drain(server, now))
    let (frames, _) = recv_long(probe, client.initial_rx).unwrap()
    assert_eq(frames.any(f => f is Crypto(..)), i < 6)
    assert_true(conn.tx <= amplification * conn.rx)
    assert_true(conn.initial_out.copies.length() <= 6)
  }
  assert_eq(conn.initial_out.probes, 6)
  server.tick(776_000L)
  assert_eq(drain(server, 776_000L).length(), 2)
}

///|
test "a Handshake PING acknowledging the flight gets an ACK without duplicate CRYPTO" {
  let (server, client) = missing_server_handshake(ack=true)
  let conn = only_conn(server)
  let ack : @frame.Frame = Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[])
  let n = client.core.next_packet_number(Handshake)
  server.recv(client.seal_level(Handshake, n, [ack, Ping]), from, 334_000L)
  let reply = assert_only(drain(server, 334_000L))
  let (frames, _) = recv_long(reply, client.hs_rx.unwrap()).unwrap()
  assert_true(frames.any(f => f is Ack(..)))
  assert_false(frames.any(f => f is Crypto(..)))
  assert_eq(conn.handshake_out.probes, 0)
  server.tick(1_000_000L)
  assert_eq(drain(server, 1_000_000L), [])
}

///|
test "a queued PING response cannot send discarded keys after Finished" {
  let (server, client, _, initial, hs) = fragmented_hello(1, 110_000L)
  server.recv(ping_level(client, Initial), from, 368_000L)
  client.recv(initial, 369_000L)
  client.recv(hs, 369_000L)
  for packet in client.poll_out(369_000L) {
    server.recv(packet, from, 399_000L)
  }
  let conn = only_conn(server)
  assert_eq(conn.take_events(), [Connected])
  for d in drain(server, 400_000L) {
    assert_true((d[0].to_int() & 0x80) == 0)
  }
}

///|
test "an Initial ACK before polling cancels the copy but preserves the ACK owed" {
  let (server, client, _, initial, _) = fragmented_hello(1, 110_000L)
  server.recv(ping_level(client, Initial), from, 368_000L)
  client.recv(initial, 369_000L)
  for packet in client.poll_out(369_000L) {
    server.recv(packet, from, 399_000L)
  }
  let reply = assert_only(drain(server, 400_000L))
  let (frames, _) = recv_long(reply, client.initial_rx).unwrap()
  assert_true(frames.any(f => f is Ack(..)))
  assert_false(frames.any(f => f is Crypto(..)))
  assert_eq(only_conn(server).initial_out.probes, 0)
}

///|
test "a PING queued across a PTO does not emit two Handshake copies" {
  let (server, client) = missing_server_handshake(ack=true)
  server.recv(ping_level(client, Handshake), from, 334_000L)
  server.tick(343_000L)
  let reply = drain(server, 343_000L)
  assert_eq(reply.length(), 1)
  let (frames, _) = recv_long(reply[0], client.hs_rx.unwrap()).unwrap()
  assert_true(frames.any(f => f is Ack(..)))
  assert_true(frames.any(f => f is Crypto(..)))
  assert_eq(only_conn(server).handshake_out.probes, 0)
}

///|
test "a Handshake PING from a different path cannot validate the original path" {
  let (server, client) = missing_server_handshake(ack=true)
  server.recv(ping_level(client, Handshake), "elsewhere", 334_000L)
  let conn = only_conn(server)
  assert_false(conn.validated)
  assert_eq(conn.handshake_out.probes, 0)
  let reply = assert_only(drain(server, 334_000L))
  let (frames, _) = recv_long(reply, client.hs_rx.unwrap()).unwrap()
  assert_false(frames.any(f => f is Crypto(..)))
  assert_true(conn.tx <= amplification * conn.rx)
}

///|
test "fully settled split replacements do not supply another RTT sample" {
  let out = Outbox::new()
  out.flight[0L] = ((0, 500), 1L)
  out.flight[1L] = ((500, 100), 1L)
  out.tick(1000L, 1000L, remember=true)
  out.lost.clear()
  out.flight[2L] = ((0, 400), 1000L)
  out.flight[3L] = ((400, 100), 1000L)
  out.flight[4L] = ((500, 100), 1000L)
  for n in [2UL, 3UL, 0UL] {
    let ack : @frame.Frame = Ack(largest=n, delay=0UL, first_range=0UL, ranges=[])
    assert_eq(out.on_ack(ack, n), if n == 0UL { None } else { Some(1000L) })
  }
  assert_eq(out.flight.length(), 1)
  assert_true(out.flight.contains(4L))
}

///|
test "an ACK alone cannot request Initial CRYPTO and a partial ACK leaves only the tail" {
  let server = new_server(cfg={ ..Config::default(), max_datagram: 1200L, })
  let client = make_client()
  for d in client.poll_out(1000L) {
    server.recv(d, from, 1000L)
  }
  let (_, initial) = split_flight(drain(server, 1000L))
  assert_eq(initial.length(), 2)
  let conn = only_conn(server)
  client.recv(initial[0], 31_000L)
  for d in client.poll_out(31_000L) {
    server.recv(d, from, 61_000L)
  }
  assert_eq(drain(server, 61_000L), [])
  assert_eq(conn.initial_out.probes, 0)
  assert_eq(conn.initial_out.flight.length(), 1)
  server.recv(ping_level(client, Initial), from, 121_000L)
  let tail = assert_only(drain(server, 121_000L))
  let (frames, _) = recv_long(tail, client.initial_rx).unwrap()
  assert_true(frames.any(f => f is Crypto(offset~, ..) && offset > 0UL))
  assert_eq(conn.initial_out.deadline, 181_000L)
  assert_eq(tail.length(), 1200)
}

///|
test "an unvalidated path without amplification credit cannot issue a probe" {
  let (server, client, _, _, _) = fragmented_hello(1, 110_000L)
  let conn = only_conn(server)
  // An established session may see a short, nonconforming Initial.
  // Only the actual bytes received can restore its credit.
  let pn = client.core.next_packet_number(Initial)
  let ping = send_long(
    Initial,
    client.version,
    client.dcid,
    client.scid,
    pn,
    4,
    [Ping],
    client.initial_tx,
  )
  conn.tx = amplification * (conn.rx + ping.length().to_int64()) - 1199L
  assert_true(conn.tx <= amplification * conn.rx)
  server.recv(ping, from, 368_000L)
  assert_eq(drain(server, 368_000L), [])
  assert_eq(conn.initial_out.probes, 0)
  assert_true(conn.tx < amplification * conn.rx)
}
