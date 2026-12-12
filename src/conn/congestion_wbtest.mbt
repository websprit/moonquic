// SPDX-License-Identifier: Apache-2.0

///|
test "the sender defaults to NewReno and can select BBR with the same path policy" {
  let reno = Sender::new(1000UL, 1000UL, 1400L, 20_000L, 500L, 4UL)
  let bbr = Sender::new(
    1000UL,
    1000UL,
    1400L,
    20_000L,
    500L,
    4UL,
    congestion=Bbr,
  )
  assert_eq(reno.congestion, NewReno)
  assert_eq(bbr.congestion, Bbr)
  for sender in [reno, bbr] {
    assert_eq(sender.window(), 14_000L)
    assert_eq(sender.recovery.policy.ack_delay, 20_000L)
    assert_eq(sender.recovery.policy.granularity, 500L)
    sender.queue_stream(0UL, b"abcdefghijklmnop")
    for _ in 0..<4 {
      assert_true(sender.poll_send(0L) is Some(_))
    }
    // Acknowledge packet 3, declaring packet 0 lost by the packet threshold.
    sender.on_ack(
      Ack(largest=3UL, delay=0UL, first_range=0UL, ranges=[]),
      1000L,
    )
  }
  // NewReno halves the window after crediting four ACKed bytes. BBR holds
  // the initial window until it has measured a delivery interval.
  assert_eq(reno.window(), 7002L)
  assert_eq(bbr.window(), 14_000L)
}

///|
test "each connection opened by an endpoint gets a separate BBR controller" {
  let server : Endpoint[String] = Endpoint::new(
    Config::default(),
    congestion=Bbr,
  )
  let a = b"12345678"
  let b = b"abcdefgh"
  for cid in [a, b] {
    let hello = @msg.frame(ClientHello, b"hello"[:])
    server.recv(
      qs_initial(cid, b"peer", 0L, [@frame.Crypto(offset=0, data=hello)]),
      "peer",
      0L,
    )
  }
  let first = server.conn(a).unwrap().sender
  let second = server.conn(b).unwrap().sender
  assert_eq(first.congestion, Bbr)
  assert_eq(second.congestion, Bbr)
  first.queue_stream(0UL, b"abc")
  assert_true(first.poll_send(1000L) is Some(_))
  assert_eq(first.recovery.in_flight(), 3L)
  assert_eq(second.recovery.in_flight(), 0L)
}

///|
test "TLS endpoints propagate BBR to independent controllers on additional paths" {
  let cfg = { ..Config::default(), max_path_id: 1UL, max_datagram: 1350L, }
  let clients = ClientEndpoint::new(cfg, rand=fake_rand(11))
  let params = decode(endpoint_params()[:])
  params.push(Param::int(InitialMaxPathId, 1UL))
  let id = clients.connect(
    endpoint_client(),
    "a.example",
    encode(params[:]),
    WALL,
    congestion=Bbr,
  )
  let client = clients.client(id).unwrap()
  let server : Endpoint[String] = Endpoint::server(
    cfg,
    @tls.Server::new([@x509.pem(leaf_pem)], leaf_key(), alpn=["h3"]),
    rand=fake_rand(99),
    congestion=Bbr,
  )
  exchange(client, server, WALL, 1000L)
  assert_true(client.is_connected())
  let session = only_conn(server)
  assert_eq(client.sender.congestion, Bbr)
  assert_eq(server.congestion, Bbr)
  assert_eq(session.sender.congestion, Bbr)
  let client_flight = client.sender.recovery.in_flight()
  let server_flight = session.sender.recovery.in_flight()
  let nonce = b"12345678"
  let token = Bytes::make(16, 2)
  assert_true(client.add_path(1UL, b"server", b"client", 2000L, nonce~, token~))
  assert_true(
    session.add_path(1UL, "second", b"client", b"server", 2000L, nonce~, token~),
  )
  assert_eq(client.sender.recovery.in_flight(), client_flight)
  assert_eq(session.sender.recovery.in_flight(), server_flight)
  for
    state in [
      client.path_lane(1UL).unwrap().recovery,
      session.path_lane(1UL).unwrap().recovery,
    ] {
    assert_true(state.in_flight() > 0L)
    let _ = state.on_ack(
      Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[]),
      3000L,
      ack_delay=0L,
    )
    assert_eq(state.in_flight(), 0L)
    // BBR keeps ten path-sized datagrams after the first ACK.
    assert_eq(state.window(), 13_500L)
  }
}
