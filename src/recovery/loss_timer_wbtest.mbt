// SPDX-License-Identifier: Apache-2.0

///|
test "time loss follows send order and leaves newer packets to the probe timer" {
  let state = State::new()
  for pn in 0..<4 {
    state.on_sent(pn.to_int64(), at=pn.to_int64() * 1_000L, size=1200L)
  }
  let ack : @frame.Frame = Ack(largest=2UL, delay=0UL, first_range=0UL, ranges=[])
  assert_eq(state.on_ack(ack, 62_000L, ack_delay=0L), [])
  let deadline = state.pto_deadline()
  assert_eq(state.on_loss_timeout(67_499L), None)
  assert_eq(state.on_loss_timeout(67_500L), Some([0L]))
  assert_eq(state.on_loss_timeout(68_500L), Some([1L]))
  assert_eq(state.on_loss_timeout(100_000L), None)
  assert_eq(state.outstanding(), [3L])
  assert_eq(state.in_flight(), 1200L)
  assert_eq(state.pto_deadline(), deadline)
  // One NewReno congestion event for the flight, despite the two ticks.
  assert_eq(state.window(), 6600L)
}

///|
test "a path reset discards the old RTT for timed loss but preserves flight" {
  let state = State::new()
  state.on_sent(0L, at=0L, size=1200L)
  state.on_sent(1L, at=0L, size=1200L)
  let ack : @frame.Frame = Ack(largest=1UL, delay=0UL, first_range=0UL, ranges=[])
  assert_eq(state.on_ack(ack, 60_000L, ack_delay=0L), [])
  state.on_new_path()
  assert_eq(state.on_loss_timeout(100_000L), None)
  assert_eq(state.outstanding(), [0L])
  assert_eq(state.in_flight(), 1200L)
}

///|
test "an ACK between two isolated losses breaks the persistent congestion interval" {
  let cc = Bbr::new()
  let s = State::new(control=cc)
  for pn in 0..<6 {
    s.on_sent(pn.to_int64(), at=pn.to_int64() * 1_000_000L, size=1200L)
  }
  // 1 and 3..5 arrived. The two holes were discovered together, but
  // there was positive delivery in the middle of the two-second span.
  let lost = s.on_ack(
    Ack(largest=5UL, delay=0UL, first_range=2UL, ranges=[(0UL, 0UL)]),
    5_060_000L,
    ack_delay=0L,
  )
  assert_eq(lost, [0L, 2L])
  assert_eq(cc.mode(), Startup)
  assert_eq(cc.in_flight(), 0L)
}

///|
test "a newer retry can expire before an older reordered first transmission" {
  let s = State::new()
  s.on_sent(1L, at=0L, size=100L)
  s.on_ack(
    Ack(largest=1UL, delay=0UL, first_range=0UL, ranges=[]),
    60000L,
    ack_delay=0L,
  )
  |> ignore
  s.reorder_until = 500000L
  s.reorder_packets = 12L
  s.on_sent(2L, at=61000L, size=100L)
  s.on_stream_retry(3L, at=62000L, size=100L)
  s.on_sent(4L, at=62000L, size=100L)
  let ack : @frame.Frame = Ack(largest=4UL, delay=0UL, first_range=0UL, ranges=[])
  assert_eq(s.on_ack(ack, 122000L, ack_delay=0L), [])
  assert_eq(s.on_loss_timeout(129499L), None)
  assert_eq(s.on_loss_timeout(129500L), Some([3L]))
  assert_true(s.flight.retry.is_empty())
  assert_eq(s.on_loss_timeout(135999L), None)
  assert_eq(s.on_loss_timeout(136000L), Some([2L]))
  assert_eq(s.in_flight(), 0L)
}

///|
test "retry marking requires a later ACK and clears on ACK and path change" {
  let s = State::new()
  s.reorder_until = 1000000L
  s.on_stream_retry(1L, at=0L, size=50L)
  assert_eq(s.on_loss_timeout(999999L), None)
  assert_true(s.flight.retry.contains(1L))
  s.on_ack(
    Ack(largest=1UL, delay=0UL, first_range=0UL, ranges=[]),
    60000L,
    ack_delay=0L,
  )
  |> ignore
  assert_true(s.flight.retry.is_empty())
  for i in 2..<140 {
    s.on_stream_retry(i.to_int64(), at=62000L, size=50L)
  }
  assert_eq(s.flight.retry.length(), 128)
  s.on_new_path()
  assert_true(s.flight.retry.is_empty())
  assert_eq(s.in_flight(), 6900L)
}
