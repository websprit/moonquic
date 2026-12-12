// SPDX-License-Identifier: Apache-2.0

///|
test "server streams wait for MAX_STREAMS_UNI before opening on the wire" {
  let server = new_server()
  let client = make_client(streams_uni=2UL)
  exchange(client, server, WALL, 1000L)
  let conn = only_conn(server)
  client.take_events() |> ignore
  let first = conn.open_uni()
  let second = conn.open_uni()
  let third = conn.open_uni()
  conn.write(first, b"one", fin=true)
  conn.write(second, b"two", fin=true)
  conn.write(third, b"thr")
  conn.write(third, b"ee", fin=true)
  for datagram in drain(server, 2000L) {
    client.recv(datagram, 2000L)
  }
  assert_eq(client.take_events(), [Readable(first), Readable(second)])
  assert_eq(client.read(first), b"one")
  assert_eq(client.read(second), b"two")
  assert_eq(conn.buffered(third), 5UL)
  // An ACK settles bytes but does not increase the peer's stream count.
  exchange(client, server, WALL, 2500L)
  assert_eq(conn.buffered(first), 0UL)
  assert_eq(conn.buffered(third), 5UL)
  assert_eq(client.take_events(), [])
  client.streams.release(first)
  let max = client.streams.max_streams(bidi=false).unwrap()
  assert_eq(max, 3UL)
  client.sender.queue_control(MaxStreams(bidi=false, max~))
  exchange(client, server, WALL, 3000L)
  assert_eq(client.take_events(), [Readable(third)])
  assert_eq(client.read(third), b"three")
  assert_true(client.finished(third))
  assert_eq(conn.buffered(third), 0UL)
}

///|
test "only increasing MAX_STREAMS_UNI opens a server stream, including empty FIN" {
  let server = new_server()
  let client = make_client(streams_uni=0UL)
  exchange(client, server, WALL, 1000L)
  let conn = only_conn(server)
  client.take_events() |> ignore
  client.write(0UL, b"request", fin=true)
  client.sender.queue_control(MaxStreams(bidi=true, max=200UL))
  exchange(client, server, WALL, 2000L)
  assert_eq(conn.read(0UL), b"request")
  let first = conn.open_uni()
  let second = conn.open_uni()
  conn.write(first, b"", fin=true)
  conn.write(second, b"later", fin=true)
  conn.write(0UL, b"reply", fin=true)
  exchange(client, server, WALL, 3000L)
  assert_eq(client.take_events(), [Readable(0UL)])
  assert_eq(client.read(0UL), b"reply")
  client.streams.uni.grant(1UL)
  for max in [1UL, 1UL, 0UL] {
    client.sender.queue_control(MaxStreams(bidi=false, max~))
  }
  exchange(client, server, WALL, 4000L)
  assert_eq(client.take_events(), [Readable(first)])
  assert_true(client.finished(first))
  assert_eq(conn.buffered(second), 5UL)
  client.streams.uni.grant(2UL)
  client.sender.queue_control(MaxStreams(bidi=false, max=2UL))
  exchange(client, server, WALL, 5000L)
  assert_eq(client.take_events(), [Readable(second)])
  assert_eq(client.read(second), b"later")
  // A stale update also cannot revoke permission for a future write.
  client.streams.uni.grant(3UL)
  client.sender.queue_control(MaxStreams(bidi=false, max=3UL))
  client.sender.queue_control(MaxStreams(bidi=false, max=1UL))
  exchange(client, server, WALL, 6000L)
  let third = conn.open_uni()
  conn.write(third, b"next", fin=true)
  exchange(client, server, WALL, 7000L)
  assert_eq(client.take_events(), [Readable(third)])
  assert_eq(client.read(third), b"next")
}

///|
test "blocked streams spend no byte credit and do not obstruct controls or PTO" {
  let conn = Session::new(
    from,
    b"server",
    b"client",
    { ..Config::default(), initial_max_data: 4UL, },
    0L,
  )
  conn.apply_peer_params(Limits::new(streams_uni=1UL).params())
  let first = conn.open_uni()
  let second = conn.open_uni()
  conn.write(second, b"blocked", fin=true)
  let sender = conn.sender
  assert_eq(sender.poll_send(0L), None)
  sender.queue_control(MaxData(100UL))
  conn.write(first, b"live", fin=true)
  let (_, frames) = sender.poll_send(1L).unwrap()
  assert_eq(frames, [
    MaxData(100UL),
    Stream(id=first, offset=0UL, data=b"live", fin=true),
  ])
  let due = sender.recovery.pto_deadline().unwrap()
  assert_true(sender.on_pto_timeout(due))
  assert_eq(sender.poll_send(due).unwrap().1, frames)
  assert_eq(sender.buffered(second), 7UL)
}

///|
test "a reset before stream credit discards payload and waits to signal zero final size" {
  let conn = Session::new(from, b"server", b"client", Config::default(), 0L)
  let id = conn.open_uni()
  conn.write(id, b"drop", fin=true)
  conn.reset(id, 42UL)
  assert_eq(conn.buffered(id), 0UL)
  assert_eq(conn.sender.poll_send(0L), None)
  conn.apply_peer_params(Limits::new(streams_uni=1UL).params())
  assert_eq(conn.sender.poll_send(1L).unwrap().1, [
    ResetStream(id~, error_code=42UL, final_size=0UL),
  ])
  assert_eq(conn.sender.poll_send(2L), None)
}
