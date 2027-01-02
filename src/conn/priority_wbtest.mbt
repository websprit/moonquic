// SPDX-License-Identifier: Apache-2.0

///|
test "fresh audio overtakes a lost delta while QUIC controls still go first" {
  let s = late_loss_sender()
  s.set_stream_priority(2UL, -3)
  s.queue_stream(6UL, b"now")
  s.queue_fin(6UL)
  s.set_stream_priority(6UL, -1)
  let (_, urgent) = s.poll_send(61_000L).unwrap()
  assert_eq(urgent, [
    MaxData(100UL),
    Stream(id=6UL, offset=0UL, data=b"now", fin=true),
  ])
  let (_, old) = s.poll_send(62_000L).unwrap()
  assert_eq(old, [Stream(id=2UL, offset=0UL, data=b"abcd", fin=false)])
  assert_true(
    s.poll_send(63_000L).unwrap().1[0] is Stream(id=2UL, offset=16UL, ..),
  )
  s.on_ack(Ack(largest=6UL, delay=0UL, first_range=2UL, ranges=[]), 124_000L)
  assert_eq(s.buffered(2UL), 0UL)
  assert_eq(s.buffered(6UL), 0UL)
  assert_true(s.priorities is None)
}

///|
test "a higher priority retry beats FIFO, then ties stay in loss order" {
  let s = Sender::new(64UL, 64UL, 1200L, 25000L, 1000L, 8UL)
  for id in [2UL, 6UL, 10UL] {
    s.queue_stream(id, b"lost")
    s.queue_fin(id)
    s.poll_send(0L) |> ignore
  }
  for pn in [0L, 1L, 2L] {
    s.requeue(pn)
  }
  s.set_stream_priority(10UL, 1)
  s.queue_stream(14UL, b"new")
  s.queue_fin(14UL)
  for id in [10UL, 2UL, 6UL, 14UL] {
    let (_, frames) = s.poll_send(100L).unwrap()
    assert_true(frames[0] is Stream(id=actual, ..) && actual == id)
  }
}

///|
test "both the oldest loss and fresh low priority streams advance under load" {
  let s = Sender::new(256UL, 128UL, 1200L, 25000L, 1000L, 1UL)
  s.queue_stream(2UL, b"r")
  s.queue_fin(2UL)
  s.poll_send(0L) |> ignore
  s.requeue(0L)
  s.set_stream_priority(2UL, -1)
  for id in [6UL, 10UL] {
    s.queue_stream(id, b"low")
    s.set_stream_priority(id, -3)
  }
  s.queue_stream(14UL, b"abcdefghijklmnopqrstuvwx")
  let served : Array[UInt64] = []
  for i in 1..<=12 {
    guard s.poll_send(0L).unwrap().1[0] is Stream(id~, ..) else {
      fail("expected stream data")
    }
    if id != 14UL {
      served.push(id)
    }
    if i == 8 {
      // Keep both queues busy on the next ordinary turn too.
      s.requeue(8L)
    }
  }
  assert_eq(served, [6UL, 2UL, 10UL])
}

///|
test "priority does not displace a probe or duplicate a late-ACKed range" {
  let s = Sender::new(64UL, 64UL, 1200L, 25000L, 1000L, 4UL)
  s.queue_stream(2UL, b"old")
  s.queue_fin(2UL)
  s.set_stream_priority(2UL, -1)
  s.poll_send(0L) |> ignore
  let due = s.recovery.pto_deadline().unwrap()
  assert_true(s.on_pto_timeout(due))
  s.queue_stream(6UL, b"new")
  assert_true(s.poll_send(due).unwrap().1[0] is Stream(id=2UL, ..))
  s.on_ack(Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[]), due + 1L)
  assert_true(s.priorities is None)
  assert_true(s.poll_send(due + 1L).unwrap().1[0] is Stream(id=6UL, ..))
  let late = late_loss_sender()
  late.set_stream_priority(2UL, 1)
  late.on_ack(Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[]), 61_000L)
  assert_true(late.poll_send(62_000L).unwrap().1[0] is Stream(offset=16UL, ..))
  assert_eq(late.poll_send(63_000L), None)
}

///|
test "unknown, cleared, abandoned and credit-blocked priorities do not leak" {
  let s = Session::new(from, b"server", b"client", Config::default(), 0L)
  let a = s.open_uni()
  let b = s.open_uni()
  s.set_stream_priority(a, -1)
  assert_true(s.sender.priorities is None)
  s.write(a, b"first", fin=true)
  s.write(b, b"later", fin=true)
  s.set_stream_priority(a, -1)
  s.set_stream_priority(b, 10)
  s.set_stream_priority(a, 0)
  assert_eq(s.sender.priorities.unwrap().length(), 1)
  s.apply_peer_params(Limits::new(streams_uni=1UL).params())
  assert_true(s.sender.poll_send(0L).unwrap().1[0] is Stream(id=3UL, ..))
  assert_eq(s.sender.poll_send(0L), None)
  s.reset(b, 17UL)
  assert_true(s.sender.priorities is None)
  s.sender.on_max_server_uni(2UL)
  assert_eq(s.sender.poll_send(0L).unwrap().1, [
    ResetStream(id=b, error_code=17UL, final_size=0UL),
  ])
  s.set_stream_priority(a, 3)
  s.sender.requeue(0L)
  s.reset(a, 18UL)
  assert_true(s.sender.priorities is None)
  assert_eq(s.sender.poll_send(0L).unwrap().1, [
    ResetStream(id=a, error_code=18UL, final_size=5UL),
  ])
  assert_eq(s.sender.poll_send(0L), None)
}

///|
test "both endpoints honor priority with a real handshake and restore credit" {
  let server = new_server()
  let client = make_client()
  exchange(client, server, WALL, 1000L)
  let conn = only_conn(server)
  client.take_events() |> ignore
  conn.take_events() |> ignore
  let a = client.open_uni()
  let b = client.open_uni()
  client.write(a, b"slow", fin=true)
  client.set_stream_priority(a, -1)
  client.write(b, b"fast", fin=true)
  exchange(client, server, WALL, 2000L)
  assert_eq(conn.take_events(), [Readable(b), Readable(a)])
  assert_eq(conn.read(b), b"fast")
  assert_eq(conn.read(a), b"slow")
  let x = conn.open_uni()
  let y = conn.open_uni()
  conn.write(x, b"slow", fin=true)
  conn.write(y, b"fast", fin=true)
  conn.set_stream_priority(y, 1)
  exchange(client, server, WALL, 3000L)
  assert_eq(client.take_events(), [Readable(y), Readable(x)])
  assert_eq(client.read(y), b"fast")
  assert_eq(client.read(x), b"slow")
  exchange(client, server, WALL, 4000L)
  assert_true(client.sender.priorities is None)
  assert_true(conn.sender.priorities is None)
}

///|
test "short-lived high-priority streams cannot repeatedly restart the fair interval" {
  let s = Sender::new(256UL, 128UL, 1200L, 25000L, 1000L, 8UL)
  s.queue_stream(2UL, b"pending")
  s.queue_fin(2UL)
  let mut sent = false
  for i in 0..<8 {
    let id = 6UL + 4UL * i.to_uint64()
    s.queue_stream(id, b"new")
    s.queue_fin(id)
    s.set_stream_priority(id, 3)
    let (pn, frames) = s.poll_send(i.to_int64() * 20_000L).unwrap()
    if frames[0] is Stream(id=2UL, ..) {
      sent = true
      break
    }
    s.on_ack(
      Ack(largest=pn.reinterpret_as_uint64(), delay=0UL, first_range=0UL, ranges=[]),
      i.to_int64() * 20_000L + 10_000L,
    )
  }
  assert_true(sent)
}

///|
test "a separated FIN keeps its priority after data are acknowledged" {
  let s = Sender::new(128UL, 128UL, 1200L, 25000L, 1000L, 4UL)
  s.queue_stream(2UL, b"x")
  s.set_stream_priority(2UL, 9)
  let _ = s.poll_send(0L)
  s.queue_fin(2UL)
  let _ = s.poll_send(1L)
  s.on_ack(Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[]), 50_000L)
  s.requeue(1L)
  s.queue_stream(6UL, b"peer")
  s.set_stream_priority(6UL, 3)
  assert_true(
    s.poll_send(50_001L).unwrap().1[0]
    is Stream(id=2UL, offset=1UL, fin=true, data=b""),
  )
  s.on_ack(Ack(largest=2UL, delay=0UL, first_range=0UL, ranges=[]), 80_000L)
  assert_false(s.held.contains(2UL))
  assert_false(s.priorities.unwrap().contains(2UL))
}

///|
test "reset cancels a lost FIN even if its data went out separately" {
  let s = Sender::new(128UL, 128UL, 1200L, 25000L, 1000L, 4UL)
  s.queue_stream(2UL, b"x")
  s.set_stream_priority(2UL, 2)
  let _ = s.poll_send(0L)
  s.queue_fin(2UL)
  let _ = s.poll_send(1L)
  s.requeue(1L)
  s.abandon(2UL, 9UL)
  assert_eq(s.poll_send(2L).unwrap().1, [
    ResetStream(id=2UL, error_code=9UL, final_size=1UL),
  ])
  assert_eq(s.poll_send(3L), None)
}

///|
test "ACK of the FIN first still protects unacknowledged payload" {
  let s = Sender::new(128UL, 128UL, 1200L, 25000L, 1000L, 4UL)
  s.queue_stream(2UL, b"start")
  s.queue_fin(2UL)
  s.set_stream_priority(2UL, 5)
  let _ = s.poll_send(0L)
  let _ = s.poll_send(1L)
  s.on_ack(Ack(largest=1UL, delay=0UL, first_range=0UL, ranges=[]), 50_000L)
  assert_eq(s.buffered(2UL), 4UL)
  assert_eq(s.priorities.unwrap()[2UL], 5)
  s.on_ack(Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[]), 51_000L)
  assert_false(s.held.contains(2UL))
  assert_true(s.priorities is None)
}

///|
test "a standalone empty FIN can be retried or cancelled without leaving state" {
  let s = Sender::new(128UL, 128UL, 1200L, 25000L, 1000L, 4UL)
  s.queue_fin(2UL)
  let _ = s.poll_send(0L)
  s.requeue(0L)
  assert_true(
    s.poll_send(1L).unwrap().1[0]
    is Stream(id=2UL, offset=0UL, fin=true, data=b""),
  )
  s.on_ack(Ack(largest=1UL, delay=0UL, first_range=0UL, ranges=[]), 50_000L)
  assert_false(s.held.contains(2UL))
  s.queue_fin(6UL)
  s.abandon(6UL, 12UL)
  assert_eq(s.poll_send(52_000L).unwrap().1, [
    ResetStream(id=6UL, error_code=12UL, final_size=0UL),
  ])
  assert_true(s.held.is_empty())
}
