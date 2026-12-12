// SPDX-License-Identifier: Apache-2.0

///|
test "partial ClientHello ACK and ServerHello use the same fresh server CID" {
  let server = new_server()
  let client = make_client()
  let hello = client.poll_out(1000L)
  assert_eq(hello.length(), 2)
  server.recv(hello[1], from, 1000L)
  let conn = only_conn(server)
  let early = assert_only(drain(server, 1000L))
  let (h, _) = @packet.read_header(early).unwrap()
  assert_eq(h.scid, conn.cid())
  assert_true(h.scid != client.original_dcid)
  client.recv(early, 31_000L)
  assert_eq(client.server_cid(), h.scid)
  // Carry the missing prefix under the new CID, using the original Initial keys.
  let (frames, _) = recv_long(hello[0], client.initial_tx).unwrap()
  let pn = client.core.next_packet_number(Level::Initial)
  server.recv(client.seal_level(Level::Initial, pn, frames), from, 61_000L)
  for d in drain(server, 61_000L) {
    assert_eq(@packet.read_header(d).unwrap().0.scid, h.scid)
    client.recv(d, 91_000L)
  }
  for d in client.poll_out(91_000L) {
    server.recv(d, from, 121_000L)
  }
  assert_eq(server.count(), 1)
  assert_true(client.is_connected())
  assert_true(conn.take_events().contains(Connected))
}

///|
test "an acknowledged Initial shortens a lost Handshake flight's probe timer" {
  let server = new_server()
  let client = make_client()
  for datagram in client.poll_out(1000L) {
    server.recv(datagram, from, 1000L)
  }
  let (lost, initial) = split_flight(drain(server, 1000L))
  assert_true(lost.length() > 0)
  for d in initial {
    client.recv(d, 31_000L)
  }
  assert_true(client.hs_rx is Some(_))
  assert_false(client.is_connected())
  for d in client.poll_out(31_000L) {
    server.recv(d, from, 61_000L)
  }
  assert_eq(drain(server, 61_000L), [])
  server.tick(180_999L)
  assert_eq(drain(server, 180_999L), [])
  server.tick(181_000L)
  let (again, other) = split_flight(drain(server, 181_000L))
  assert_eq(other.length(), 0)
  assert_eq(again.length(), lost.length())
  for d in again {
    client.recv(d, 211_000L)
  }
  for d in client.poll_out(211_000L) {
    server.recv(d, from, 241_000L)
  }
  assert_true(client.is_connected())
  assert_true(only_conn(server).take_events().contains(Connected))
}

///|
test "partial Initial acknowledgement re-arms only missing server CRYPTO and keeps backoff" {
  let server = new_server()
  let client = make_client()
  for d in client.poll_out(1000L) {
    server.recv(d, from, 1000L)
  }
  let (_, initial) = split_flight(drain(server, 1000L))
  assert_true(initial.length() >= 2)
  // The peer receives only the final part of the post-quantum ServerHello.
  client.recv(initial[initial.length() - 1], 31_000L)
  assert_true(client.hs_rx is None)
  let acks = client.poll_out(31_000L)
  for d in acks {
    server.recv(d, from, 61_000L)
  }
  let conn = only_conn(server)
  assert_eq(conn.crypto_rtt.smoothed(), 60_000L)
  assert_eq(conn.initial_out.flight.length(), initial.length() - 1)
  assert_eq(conn.initial_out.deadline, 181_000L)
  // A fresh packet number carrying the same ACK is not fresh feedback.
  let (frames, _) = recv_long(acks[0], client.initial_tx).unwrap()
  let pn = client.core.next_packet_number(Level::Initial)
  server.recv(client.seal_level(Level::Initial, pn, frames), from, 81_000L)
  assert_eq(conn.crypto_rtt.smoothed(), 60_000L)
  assert_eq(conn.initial_out.deadline, 181_000L)
  server.tick(181_000L)
  let (_, probes) = split_flight(drain(server, 181_000L))
  assert_eq(probes.length(), initial.length() - 1)
  assert_eq(conn.initial_out.deadline, 541_000L)
  server.tick(540_999L)
  assert_eq(drain(server, 540_999L), [])
  server.tick(541_000L)
  let (handshake, retried) = split_flight(drain(server, 541_000L))
  assert_eq(retried.length(), probes.length())
  for d in retried {
    client.recv(d, 571_000L)
  }
  for d in handshake {
    client.recv(d, 571_000L)
  }
  assert_true(client.is_connected())
  for d in client.poll_out(571_000L) {
    server.recv(d, from, 601_000L)
  }
  assert_true(conn.take_events().contains(Connected))
}

///|
test "a Handshake ACK coalesced with Finished primes lost first 1-RTT settings" {
  let server = new_server()
  let client = make_client()
  for d in client.poll_out(1000L) {
    server.recv(d, from, 1000L)
  }
  for d in drain(server, 1000L) {
    client.recv(d, 31_000L)
  }
  let (handshake, _) = split_flight(client.poll_out(31_000L))
  // Deliberately lose all Initial ACKs. Only the Handshake ACK is usable.
  for d in handshake {
    server.recv(d, from, 61_000L)
  }
  let conn = only_conn(server)
  assert_true(conn.take_events().contains(Connected))
  assert_true(conn.handshake_out.flight.is_empty())
  assert_eq(conn.sender.recovery.rtt().smoothed(), 60_000L)
  let id = conn.open_uni()
  conn.write(id, b"settings", fin=true)
  drain(server, 61_000L) |> ignore
  let due = 61_000L + 180_000L + conn.cfg.max_ack_delay
  server.tick(due - 1L)
  assert_eq(drain(server, due - 1L), [])
  server.tick(due)
  for d in drain(server, due) {
    client.recv(d, due + 30_000L)
  }
  assert_eq(client.read(id), b"settings")
}

///|
fn repeat_hello(client : Client, packet : Bytes) -> Bytes raise {
  let (frames, _) = recv_long(packet, client.initial_tx).unwrap()
  let pn = client.core.next_packet_number(Level::Initial)
  client.seal_level(Level::Initial, pn, frames)
}

///|
test "a fresh ClientHello retransmission probes one unacknowledged Initial at most once" {
  let server = new_server()
  let client = make_client()
  let hello = client.poll_out(1000L)
  for d in hello {
    server.recv(d, from, 1000L)
  }
  let (handshake, initial) = split_flight(drain(server, 1000L))
  let conn = only_conn(server)
  let original_due = conn.initial_out.deadline
  // A network duplicate and an early follow-up cannot resend CRYPTO.
  server.recv(hello[0], from, 2000L)
  assert_eq(drain(server, 2000L), [])
  server.recv(repeat_hello(client, hello[0]), from, 3000L)
  let ack_only = assert_only(drain(server, 3000L))
  let (early, _) = recv_long(ack_only, client.initial_rx).unwrap()
  assert_false(early.any(f => f is Crypto(..)))
  // The first ServerHello packet and subsequent Initial feedback were lost.
  server.recv(repeat_hello(client, hello[0]), from, 201_000L)
  let probe = assert_only(drain(server, 201_000L))
  assert_true(probe.length().to_int64() <= conn.cfg.max_datagram)
  assert_true(conn.tx <= conn.rx * amplification)
  let (frames, pn) = recv_long(probe, client.initial_rx).unwrap()
  assert_true(frames.any(f => f is Crypto(offset=0UL, ..)))
  assert_true(frames.any(f => f is Ack(largest=3UL, ..)))
  assert_eq(conn.initial_out.deadline, original_due)
  server.recv(repeat_hello(client, hello[0]), from, 401_000L)
  let second = assert_only(drain(server, 401_000L))
  let (later, _) = recv_long(second, client.initial_rx).unwrap()
  assert_false(later.any(f => f is Crypto(..)))
  // The probe's own ACK retires the original range, including its PTO.
  client.recv(probe, 431_000L)
  for i in 1..<initial.length() {
    client.recv(initial[i], 431_000L)
  }
  assert_true(pn >= initial.length().to_int64())
  for d in client.poll_out(431_000L) {
    server.recv(d, from, 461_000L)
  }
  assert_true(conn.initial_out.flight.is_empty())
  for d in handshake {
    client.recv(d, 471_000L)
  }
  for d in client.poll_out(471_000L) {
    server.recv(d, from, 501_000L)
  }
  assert_true(conn.take_events().contains(Connected))
}

///|
test "an ACK of the original Initial settles its early probe without a second sample" {
  let server = new_server()
  let client = make_client()
  let hello = client.poll_out(1000L)
  for d in hello {
    server.recv(d, from, 1000L)
  }
  let (_, initial) = split_flight(drain(server, 1000L))
  let conn = only_conn(server)
  server.recv(repeat_hello(client, hello[0]), from, 201_000L)
  let probe = assert_only(drain(server, 201_000L))
  let (_, copy) = recv_long(probe, client.initial_rx).unwrap()
  for pn in [0L, copy] {
    let ack : @frame.Frame = Ack(
      largest=pn.reinterpret_as_uint64(),
      delay=0UL,
      first_range=0UL,
      ranges=[],
    )
    let n = client.core.next_packet_number(Level::Initial)
    server.recv(
      client.seal_level(Level::Initial, n, [ack]),
      from,
      if pn == 0L {
        211_000L
      } else {
        261_000L
      },
    )
    assert_eq(conn.initial_out.flight.length(), initial.length() - 1)
    assert_eq(conn.crypto_rtt.smoothed(), 210_000L)
    assert_false(conn.sender.recovery.rtt().sampled())
  }
}

///|
test "the probe declines wrong-address duplicates, off-path PINGs and concurrent Initial progress" {
  let server = new_server()
  let client = make_client()
  let hello = client.poll_out(1000L)
  for d in hello {
    server.recv(d, from, 1000L)
  }
  drain(server, 1000L) |> ignore
  let conn = only_conn(server)
  let other = repeat_hello(client, hello[0])
  server.recv(other, "other", 201_000L)
  drain(server, 201_000L) |> ignore
  assert_eq(conn.initial_out.probes, 0)
  server.recv(assert_only(client.probe(211_000L)), "other", 211_000L)
  drain(server, 211_000L) |> ignore
  assert_eq(conn.initial_out.probes, 0)
  let (frames, _) = recv_long(hello[0], client.initial_tx).unwrap()
  let ack : @frame.Frame = Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[])
  let pn = client.core.next_packet_number(Level::Initial)
  server.recv(
    client.seal_level(Level::Initial, pn, [ack, ..frames]),
    from,
    221_000L,
  )
  assert_true(conn.crypto_rtt.sampled())
  assert_eq(conn.initial_out.probes, 0)
  let response = assert_only(drain(server, 221_000L))
  let (response_frames, _) = recv_long(response, client.initial_rx).unwrap()
  assert_false(response_frames.any(f => f is Crypto(..)))
}

///|
test "a repeated ClientHello can repair the next lost Initial flight once per PTO" {
  let server = new_server()
  let client = make_client()
  let hello = client.poll_out(1_000L)
  for d in hello {
    server.recv(d, from, 1_000L)
  }
  let _ = drain(server, 1_000L)
  let conn = only_conn(server)
  for backoff in 0..<4 {
    let sent = conn.initial_out.last_sent
    let due = conn.initial_out.deadline
    for gap in [100_000L, 250_000L] {
      let now = sent + gap
      server.recv(repeat_hello(client, hello[0]), from, now)
      let reply = assert_only(drain(server, now))
      let (frames, _) = recv_long(reply, client.initial_rx).unwrap()
      assert_true(frames.any(f => f is Ack(..)))
      assert_eq(
        frames.any(f => f is Crypto(..)),
        gap == 100_000L && backoff < 3,
      )
      assert_eq(conn.initial_out.deadline, due)
      assert_true(conn.tx <= conn.rx * amplification)
    }
    server.tick(due)
    let (_, retry) = split_flight(drain(server, due))
    assert_false(retry.is_empty())
  }
  assert_eq(conn.initial_out.probes, 3)
}

///|
test "a Handshake waiting for ServerHello keys cannot inflate the first SETTINGS PTO" {
  for delayed in [true, false] {
    let server = new_server()
    let client = make_client()
    for d in client.poll_out(1_000L) {
      server.recv(d, from, 1_000L)
    }
    let (original, _) = split_flight(drain(server, 1_000L))
    let conn = only_conn(server)
    let due = conn.initial_out.deadline
    let initial_pto = conn.sender.recovery.pto()
    server.tick(due)
    let (retry, initial) = split_flight(drain(server, due))
    for d in initial {
      client.recv(d, due + 30_000L)
    }
    let chosen = if delayed { original } else { retry }
    for d in chosen {
      client.recv(d, due + 30_000L)
    }
    let (responses, _) = split_flight(client.poll_out(due + 30_000L))
    let now = due + 60_000L
    for d in responses {
      server.recv(d, from, now)
    }
    assert_true(conn.take_events().contains(Connected))
    assert_true(conn.crypto_rtt.sampled())
    let expected_pto = if delayed {
      initial_pto
    } else {
      180_000L + conn.cfg.max_ack_delay
    }
    let id = conn.open_uni()
    conn.write(id, b"settings", fin=true)
    let _ = drain(server, now)
    assert_eq(conn.sender.recovery.pto_deadline(), Some(now + expected_pto))
    server.tick(now + expected_pto)
    for d in drain(server, now + expected_pto) {
      client.recv(d, now + expected_pto + 30_000L)
    }
    assert_eq(client.read(id), b"settings")
  }
}
