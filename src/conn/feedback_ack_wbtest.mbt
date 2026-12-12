// SPDX-License-Identifier: Apache-2.0

///|
/// Finish a real handshake. The peer's first application packet was PN 0.
/// Drop PN 1 on demand, then let the server see only the peer's ACK.
fn feedback_pair(
  gap~ : Bool = true,
) -> (Peer, Endpoint[String], Session[String]) raise {
  let server = new_server()
  let peer = Peer::new()
  connect(peer, server)
  for d in drain(server, 2000L) {
    peer.receive(d)
  }
  if gap {
    peer.packet(Application, [Ping]) |> ignore
  }
  server.recv(peer.ack(Application).unwrap(), from, 3000L)
  assert_eq(drain(server, 3000L), [])
  peer.frames.clear()
  (peer, server, only_conn(server))
}

///|
test "a fresh ACK-only high after a gap piggybacks once and consumes no flight credit" {
  let (peer, server, conn) = feedback_pair()
  let id = conn.open_uni()
  conn.write(id, b"abc")
  let flight = conn.sender.recovery.in_flight()
  peer.receive(assert_only(drain(server, 3800L)))
  assert_true(
    peer.frames
    is [Ack(largest=2UL, delay=100UL, first_range=0UL, ranges~), Stream(..)] &&
    ranges == [(0UL, 0UL)],
  )
  assert_eq(conn.sender.recovery.in_flight(), flight + 3L)
  peer.frames.clear()
  conn.write(id, b"rest", fin=true)
  peer.receive(assert_only(drain(server, 4000L)))
  assert_true(peer.frames is [Stream(..)])
  assert_eq(peer.stream_data[id].to_bytes(), b"abcrest")
}

///|
test "clean paths and expired ACK-only feedback add no bytes" {
  for gap in [false, true] {
    let (peer, server, conn) = feedback_pair(gap~)
    conn.write(conn.open_uni(), b"hello", fin=true)
    let t = if gap { 3001L + conn.cfg.max_ack_delay } else { 3001L }
    peer.receive(assert_only(drain(server, t)))
    assert_true(peer.frames is [Stream(..)])
  }
}

///|
test "an ordinary ACK supersedes opportunistic feedback and stays immediate" {
  let (peer, server, conn) = feedback_pair()
  server.recv(peer.packet(Application, [Ping]), from, 4000L)
  peer.receive(assert_only(drain(server, 4000L)))
  assert_true(peer.frames is [Ack(largest=3UL, delay=0UL, ..)])
  peer.frames.clear()
  conn.write(conn.open_uni(), b"hello", fin=true)
  peer.receive(assert_only(drain(server, 4001L)))
  assert_true(peer.frames is [Stream(..)])
}

///|
test "optional feedback respects actual packet space and never attaches to probes" {
  let (_, _, conn) = feedback_pair()
  let space = conn.core.conn.space(Level::Application)
  assert_eq(conn.feedback_ack(space, [Ping], 3200L), None)
  let room = conn.cfg.max_datagram.to_int() - conn.overhead(Application)
  // Type byte and length varint leave a single byte free in the datagram.
  let payload = Bytes::make(room - 4, b'x')
  assert_eq(conn.feedback_ack(space, [Datagram(data=payload)], 3200L), None)
  assert_eq(conn.feedback_ack(space, [Datagram(data=b"fresh")], 3201L), None)
}

///|
test "a duplicate or late ACK-only packet cannot refresh feedback" {
  let (peer, server, conn) = feedback_pair(gap=false)
  let ack : @frame.Frame = Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[])
  // Leave two holes. Filling only the latter must not repeat the new high.
  peer.packet(Application, [Ping]) |> ignore
  let late = peer.packet(Application, [ack])
  let high = peer.packet(Application, [ack])
  server.recv(high, from, 4000L)
  conn.write(conn.open_uni(), b"first", fin=true)
  peer.receive(assert_only(drain(server, 4001L)))
  assert_true(peer.frames is [Ack(largest=4UL, ..), Stream(..)])
  peer.frames.clear()
  server.recv(late, from, 4100L)
  server.recv(high, from, 4200L)
  conn.write(conn.open_uni(), b"next", fin=true)
  peer.receive(assert_only(drain(server, 4300L)))
  assert_true(peer.frames is [Stream(..)])
}

///|
test "a gap outside the recent packet window does not tax clean traffic" {
  let (peer, server, conn) = feedback_pair()
  let ack : @frame.Frame = Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[])
  for n = 0; n < 32; n = n + 1 {
    server.recv(peer.packet(Application, [ack]), from, 4000L + n.to_int64())
  }
  conn.write(conn.open_uni(), b"fresh", fin=true)
  peer.receive(assert_only(drain(server, 4050L)))
  assert_true(peer.frames is [Stream(..)])
}

///|
test "datagram piggyback fits a tight packet by dropping older ranges" {
  let (_, _, conn) = feedback_pair()
  let space = conn.core.conn.space(Level::Application)
  let room = conn.cfg.max_datagram.to_int() - conn.overhead(Application)
  let payload = Bytes::make(room - 3 - 5, b'x')
  let frames : Array[@frame.Frame] = [Datagram(data=payload)]
  let ack = conn.feedback_ack(space, frames, 3000L).unwrap()
  assert_true(ack is Ack(largest=2UL, ranges~, ..) && ranges.is_empty())
  assert_eq(@packet.payload([ack, ..frames]).length(), room)
}
