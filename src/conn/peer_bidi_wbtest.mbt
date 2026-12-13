// SPDX-License-Identifier: Apache-2.0

///|
test "peer bidirectional controls can arrive before or alongside STREAM (§3.2)" {
  let state = standing_of(streams=fresh_streams())
  let data = @frame.Stream(id=8UL, offset=0UL, fin=true, data=b"request")
  for
    control in [
      @frame.StopSending(id=8UL, error_code=7UL),
      @frame.MaxStreamData(id=8UL, max=100UL),
    ] {
    assert_eq(code_of(Application, [control], state), 0UL)
    assert_eq(code_of(Application, [control, data], state), 0UL)
    assert_eq(code_of(Application, [data, control], state), 0UL)
  }
  // Frame validation must not mutate state if the packet later fails.
  assert_eq(state.streams.count(), 0)
}

///|
test "peer control respects MAX_STREAMS and cannot open a local or receive-only stream" {
  let state = standing_of(streams=fresh_streams())
  for id in [12UL, 1UL, 2UL] {
    let want = if id == 12UL { stream_limit_error } else { stream_state_error }
    for
      frame in [
        @frame.StopSending(id~, error_code=7UL),
        @frame.MaxStreamData(id~, max=100UL),
      ] {
      assert_eq(code_of(Application, [frame], state), want)
    }
  }
}

///|
test "a reordered STOP_SENDING cancels only the reply and leaves the late request readable" {
  let server = new_server()
  let client = make_client()
  exchange(client, server, WALL, 1000L)
  let conn = only_conn(server)
  ignore(conn.take_events())
  ignore(client.take_events())
  client.write(0UL, b"request", fin=true)
  let delayed = client.poll_out(2000L)
  assert_false(delayed.is_empty())
  client.sender.queue_control(StopSending(id=0UL, error_code=7UL))
  // One round only. Further ACKs could trigger retransmission of the
  // delayed request before we observe the receiving half in isolation.
  for packet in client.poll_out(3000L) {
    server.recv(packet, from, 3000L, wall=WALL)
  }
  for packet in drain(server, 3000L) {
    client.recv(packet, 3000L)
  }
  assert_eq(closed_with(conn), 0UL)
  assert_eq(conn.take_events(), [Stopped(0UL, 7UL)])
  assert_eq(client.take_events(), [Reset(0UL, 7UL)])
  assert_false(conn.finished(0UL))
  for packet in delayed {
    server.recv(packet, from, 4000L, wall=WALL)
  }
  assert_eq(conn.take_events(), [Readable(0UL)])
  assert_eq(conn.read(0UL), b"request")
  assert_true(conn.finished(0UL))
  conn.write(0UL, b"cancelled", fin=true)
  assert_eq(conn.buffered(0UL), 0UL)
  conn.release(0UL)
  client.sender.queue_control(StopSending(id=0UL, error_code=7UL))
  client.write(4UL, b"next", fin=true)
  exchange(client, server, WALL, 5000L)
  assert_eq(conn.take_events(), [Readable(4UL)])
  assert_eq(conn.read(4UL), b"next")
  assert_eq(client.take_events(), [])
  assert_eq(conn.streams.count(), 1)
}

///|
test "STOP_SENDING and the first request bytes share a server-initiated bidi packet" {
  let server = new_server()
  let client = make_client()
  exchange(client, server, WALL, 1000L)
  let conn = only_conn(server)
  ignore(conn.take_events())
  ignore(client.take_events())
  conn.write(1UL, b"request", fin=true)
  conn.stop(1UL, 23UL)
  let packets = drain(server, 2000L)
  assert_eq(packets.length(), 1)
  client.recv(packets[0], 2000L)
  assert_eq(client.take_events(), [Stopped(1UL, 23UL), Readable(1UL)])
  assert_eq(client.read(1UL), b"request")
  assert_true(client.finished(1UL))
  client.write(1UL, b"late", fin=true)
  assert_eq(client.buffered(1UL), 0UL)
  exchange(client, server, WALL, 3000L)
  assert_eq(conn.take_events(), [Reset(1UL, 23UL)])
  assert_eq(closed_with(conn), 0UL)
}

///|
test "MAX_STREAM_DATA opens the peer bidi receive half without charging bytes or fabricating data" {
  let server = new_server()
  let client = make_client()
  exchange(client, server, WALL, 1000L)
  let conn = only_conn(server)
  ignore(conn.take_events())
  ignore(client.take_events())
  let grant = 8_000_000UL
  client.sender.queue_control(MaxStreamData(id=0UL, max=grant))
  conn.sender.queue_control(MaxStreamData(id=1UL, max=grant))
  exchange(client, server, WALL, 2000L)
  assert_eq(closed_with(conn), 0UL)
  assert_eq(conn.take_events(), [])
  assert_eq(client.take_events(), [])
  assert_false(conn.finished(0UL))
  assert_false(client.finished(1UL))
  assert_eq(conn.streams.charged, 0UL)
  assert_eq(client.streams.charged, 0UL)
  assert_eq(conn.sender.sched.budget.stream(0UL).limit, grant)
  assert_eq(client.sender.sched.budget.stream(1UL).limit, grant)
  client.write(0UL, b"a", fin=true)
  conn.write(1UL, b"b", fin=true)
  exchange(client, server, WALL, 3000L)
  assert_eq(conn.read(0UL), b"a")
  assert_eq(client.read(1UL), b"b")
}

///|
test "reserving a bidi with open_stream still allows initial data and a standalone FIN" {
  let server = new_server()
  let client = make_client()
  exchange(client, server, WALL, 1000L)
  let conn = only_conn(server)
  ignore(conn.take_events())
  ignore(client.take_events())
  assert_true(client.open_stream(0UL))
  assert_true(client.open_stream(4UL))
  client.write(0UL, b"SUBSCRIBE", fin=true)
  client.write(4UL, b"", fin=true)
  exchange(client, server, WALL, 2000L)
  assert_eq(conn.read(0UL), b"SUBSCRIBE")
  assert_true(conn.finished(0UL))
  assert_true(conn.take_events().contains(Readable(4UL)))
  assert_true(conn.finished(4UL))
  assert_eq(closed_with(conn), 0UL)
}
