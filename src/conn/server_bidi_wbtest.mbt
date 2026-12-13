// SPDX-License-Identifier: Apache-2.0

///|
test "a peer must explicitly grant credit for server initiated bidi streams" {
  let s = Session::new(from, b"server", b"client", Config::default(), 0L)
  assert_eq(s.max_server_bidi(), 0UL)
  s.apply_peer_params(Limits::new(streams_uni=20UL).params())
  assert_eq(s.max_server_bidi(), 0UL)
  s.on_frames(Application, [MaxStreams(bidi=false, max=50UL)], 1000L)
  assert_eq(s.max_server_bidi(), 0UL)
  s.on_frames(Application, [MaxStreams(bidi=true, max=1UL)], 2000L)
  assert_eq(s.max_server_bidi(), 1UL)
}

///|
test "server reads the initial bidi count and monotonic MAX_STREAMS_BIDI over QUIC" {
  let server = new_server()
  let client = make_client()
  exchange(client, server, WALL, 1000L)
  let conn = only_conn(server)
  assert_eq(conn.max_server_bidi(), 100UL)
  for max in [150UL, 150UL, 110UL] {
    client.sender.queue_control(MaxStreams(bidi=true, max~))
  }
  exchange(client, server, WALL, 2000L)
  assert_eq(conn.max_server_bidi(), 150UL)
  conn.apply_peer_params(Limits::new(streams_bidi=100UL).params())
  assert_eq(conn.max_server_bidi(), 150UL)
}

///|
test "replies on local bidi streams do not use the peer-initiated stream limit" {
  let server = new_server(cfg={ ..Config::default(), streams_bidi: 1UL, })
  let client = make_client()
  exchange(client, server, WALL, 1000L)
  let conn = only_conn(server)
  for i, id in [1UL, 5UL] {
    let now = 2000L + i.to_int64() * 2000L
    conn.write(id, b"question", fin=true)
    exchange(client, server, WALL, now)
    assert_eq(client.read(id), b"question")
    client.write(id, b"reply", fin=true)
    exchange(client, server, WALL, now + 1000L)
    assert_eq(conn.read(id), b"reply")
    assert_true(conn.finished(id))
  }
}
