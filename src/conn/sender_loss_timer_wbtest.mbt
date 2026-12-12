// SPDX-License-Identifier: Apache-2.0

///|
test "a quiet ACK gap retransmits on the time threshold before PTO" {
  for congestion in [Bbr, NewReno] {
    let s = Sender::new(
      10000UL,
      10000UL,
      1200L,
      25000L,
      1000L,
      4UL,
      congestion~,
    )
    s.queue_control(MaxData(100UL))
    s.queue_stream(2UL, b"abcdefgh")
    s.queue_fin(2UL)
    let (_, first) = s.poll_send(0L).unwrap()
    let _ = s.poll_send(0L).unwrap()
    s.on_ack(Ack(largest=1UL, delay=0UL, first_range=0UL, ranges=[]), 60_000L)
    assert_true(s.recovery.pto_deadline().unwrap() > 67_500L)
    assert_false(s.on_pto_timeout(67_499L))
    assert_eq(s.outstanding(), [0L])
    assert_eq(s.poll_send(67_499L), None)
    assert_false(s.on_pto_timeout(67_500L))
    assert_eq(s.outstanding(), [])
    assert_eq(s.recovery.in_flight(), 0L)
    assert_eq(s.recovery.pto_count(), 0)
    assert_eq(s.recovery.rtt().latest(), 60_000L)
    assert_eq(s.poll_send(67_500L).unwrap().1, first)
    assert_false(s.on_pto_timeout(67_501L))
    assert_eq(s.poll_send(67_501L), None)
  }
}

///|
test "a late ACK cancels a timed retransmission without double charging flight" {
  let s = Sender::new(10000UL, 10000UL, 1200L, 25000L, 1000L, 4UL)
  s.queue_control(MaxData(100UL))
  s.queue_stream(2UL, b"abcdefghijkl")
  s.queue_fin(2UL)
  for _ in 0..<3 {
    let _ = s.poll_send(0L).unwrap()
  }
  s.on_ack(Ack(largest=1UL, delay=0UL, first_range=0UL, ranges=[]), 60_000L)
  let due = s.recovery.pto_deadline().unwrap()
  assert_false(s.on_pto_timeout(67_500L))
  assert_eq(s.outstanding(), [2L])
  s.on_ack(Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[]), 68_000L)
  assert_eq(s.buffered(2UL), 4UL)
  assert_eq(s.recovery.in_flight(), 4L)
  assert_eq(s.poll_send(68_001L), None)
  assert_true(s.on_pto_timeout(due))
  assert_true(s.poll_send(due).unwrap().1[0] is Stream(offset=8UL, ..))
}

///|
test "the timer honors the BBR reordering allowance learned from a late ACK" {
  let s = reordered_bursts(Bbr, 3, 0L)
  // Packet 4 was sent at 62 ms. The learned delay is 75 ms.
  assert_false(s.on_pto_timeout(136_999L))
  assert_eq(s.outstanding(), [4L])
  assert_false(s.on_pto_timeout(137_000L))
  assert_eq(s.outstanding(), [])
  assert_true(s.poll_send(137_000L).unwrap().1[0] is Stream(offset=16UL, ..))
}
