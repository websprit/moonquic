// SPDX-License-Identifier: Apache-2.0

///|
/// Two separately padded Initials, as in Chromium's split ClientHello:
/// one carries the beginning and end, the other carries only the middle.
fn split_hello_packet(client : Client, outer : Bool) -> Bytes {
  let hello = client.initial_out.bytes
  let frames : Array[@frame.Frame] = if outer {
    [
      Crypto(offset=0UL, data=hello[:58].to_owned()),
      Crypto(offset=801UL, data=hello[801:].to_owned()),
    ]
  } else {
    [Crypto(offset=58UL, data=hello[58:801].to_owned())]
  }
  let n = client.core.next_packet_number(Initial)
  pad(
    @packet.payload(frames),
    body => {
      seal_long(
        Initial,
        client.version,
        client.dcid,
        client.scid,
        n,
        4,
        body,
        client.initial_tx,
      )
    },
    1250,
  )
}

///|
fn lost_fragment_ack(
  outer~ : Bool = true,
) -> (Endpoint[String], Client, Bytes) raise {
  let server = new_server(cfg={ ..Config::default(), max_datagram: 1280L, })
  let client = make_client()
  client.poll_out(0L) |> ignore
  let packet = split_hello_packet(client, outer)
  assert_eq(packet.length(), 1250)
  server.recv(packet, from, 30_000L)
  let ack = assert_only(drain(server, 30_000L))
  let (frames, _) = recv_long(ack, client.initial_rx).unwrap()
  assert_true(frames.any(f => f is Ack(..)))
  assert_false(frames.any(f => f is (Ping | Crypto(..))))
  assert_true(only_conn(server).pending is Some(_))
  (server, client, packet)
}

///|
test "one delayed Initial PING with fresh ACK ranges can recover either ClientHello gap" {
  for outer in [true, false] {
    let (server, client, packet) = lost_fragment_ack(outer~)
    let conn = only_conn(server)
    let (_, received) = recv_long(packet, client.initial_tx).unwrap()
    // A full PTO can become the first measured RTT at the peer when
    // the original ACK was lost. Send before its first retransmission.
    let due = 30_000L + 166_500L
    server.tick(due - 1L)
    assert_eq(drain(server, due - 1L), [])
    server.tick(due)
    let probe = assert_only(drain(server, due))
    assert_true(probe.length() >= 1200 && probe.length() <= 1280)
    let (header, _) = @packet.read_header(probe).unwrap()
    assert_eq(header.scid, conn.cid())
    let (frames, pn) = recv_long(probe, client.initial_rx).unwrap()
    assert_eq(pn, 1L)
    assert_true(
      frames.any(f => {
        f is Ack(largest~, delay~, ..) &&
        largest == received.reinterpret_as_uint64() &&
        delay == 20_812UL
      }),
    )
    assert_true(frames.contains(Ping))
    assert_false(frames.any(f => f is Crypto(..)))
    assert_true(conn.tx <= amplification * conn.rx)
    assert_true(conn.initial_out.flight.is_empty())
    assert_eq(conn.initial_out.backoff, 0)
    client.recv(probe, due + 30_000L)
    assert_eq(client.server_cid(), conn.cid())
    // Supply exactly the missing range, then complete a real TLS handshake.
    server.recv(split_hello_packet(client, !outer), from, due + 60_000L)
    for d in drain(server, due + 60_000L) {
      client.recv(d, due + 90_000L)
    }
    for d in client.poll_out(due + 90_000L) {
      server.recv(d, from, due + 120_000L)
    }
    assert_true(client.is_connected())
    assert_eq(conn.take_events(), [Connected])
  }
}

///|
test "only one gap probe even after another copy of the same CRYPTO" {
  let (server, client, _) = lost_fragment_ack()
  server.recv(split_hello_packet(client, true), from, 134_000L)
  let _ = assert_only(drain(server, 134_000L))
  server.tick(196_500L)
  assert_eq(drain(server, 196_500L), [])
  server.tick(300_500L)
  let response = assert_only(drain(server, 300_500L))
  let (frames, _) = recv_long(response, client.initial_rx).unwrap()
  assert_true(frames.contains(Ping))
  assert_true(frames.any(f => f is Ack(largest=3UL, first_range=1UL, ..)))
  server.recv(split_hello_packet(client, true), from, 2_141_000L)
  let final_ack = assert_only(drain(server, 2_141_000L))
  assert_false(
    recv_long(final_ack, client.initial_rx).unwrap().0.contains(Ping),
  )
  for now in [2_807_000L, 3_500_000L, 8_000_000L] {
    server.tick(now)
    assert_eq(drain(server, now), [])
  }
}

///|
test "a contiguous prefix, an ACK, a PING or a different path cannot arm a gap probe" {
  let server = new_server()
  let client = make_client()
  let hello = client.poll_out(0L)
  server.recv(hello[0], from, 30_000L)
  let _ = assert_only(drain(server, 30_000L))
  server.tick(696_000L)
  assert_eq(drain(server, 696_000L), [])
  for mode in 0..<3 {
    let (server, client, _) = lost_fragment_ack()
    let packet = match mode {
      0 => {
        let pn = client.core.next_packet_number(Initial)
        client.seal_level(Initial, pn, [
          Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[]),
        ])
      }
      1 => ping_level(client, Initial)
      _ => split_hello_packet(client, true)
    }
    server.recv(packet, if mode == 2 { "elsewhere" } else { from }, 230_000L)
    for d in drain(server, 230_000L) {
      assert_false(recv_long(d, client.initial_rx).unwrap().0.contains(Ping))
    }
    server.tick(1_000_000L)
    assert_eq(drain(server, 1_000_000L), [])
  }
}

///|
test "the gap deadline is set by sending an ACK and canceled by the missing bytes" {
  let server = new_server()
  let client = make_client()
  client.poll_out(0L) |> ignore
  server.recv(split_hello_packet(client, false), from, 30_000L)
  server.tick(696_000L)
  let ack = assert_only(drain(server, 696_000L))
  assert_false(recv_long(ack, client.initial_rx).unwrap().0.contains(Ping))
  server.tick(862_500L)
  server.recv(split_hello_packet(client, true), from, 862_500L)
  let (_, initial) = split_flight(drain(server, 862_500L))
  assert_true(!initial.is_empty())
  for d in initial {
    let (frames, _) = recv_long(d, client.initial_rx).unwrap()
    assert_false(frames.contains(Ping))
    assert_true(frames.any(f => f is Crypto(..)))
  }
}

///|
test "an Initial gap probe cannot spend unavailable amplification credit" {
  let (server, _, _) = lost_fragment_ack()
  let conn = only_conn(server)
  conn.tx = amplification * conn.rx - 1199L
  server.tick(696_000L)
  assert_eq(drain(server, 696_000L), [])
  assert_eq(conn.pending(), 0)
  // Even restoring credit later cannot revive the unused probe.
  conn.rx += 1250L
  server.tick(1_200_000L)
  assert_eq(drain(server, 1_200_000L), [])
}
