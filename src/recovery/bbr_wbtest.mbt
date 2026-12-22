// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0
// Modified by websprit for LunaCast. See NOTICE.

// BBR's model: the window is the bandwidth-delay product times a gain, and loss is not the
// signal. These check the model is what sizes the window, that a loss leaves it alone, and
// that the floor holds.

///|
test "bbr starts at newreno's initial window" {
  assert_eq(Bbr::new().window(), NewReno::new().window())
  assert_eq(Bbr::new().in_flight(), 0L)
}

///|
test "an acknowledgement takes its bytes out of flight" {
  let cc = Bbr::new()
  cc.on_sent(1200L)
  assert_eq(cc.in_flight(), 1200L)
  cc.on_ack(1200L)
  assert_eq(cc.in_flight(), 0L)
  cc.on_sent(1200L)
  cc.on_lost(1200L)
  assert_eq(cc.in_flight(), 0L)
}

///|
test "the smallest round trip is kept and never raised by a later sample" {
  let cc = Bbr::new()
  cc.on_rtt(sample=80_000L, now=0L)
  assert_eq(cc.min_rtt(), 80_000L)
  cc.on_rtt(sample=120_000L, now=1L)
  assert_eq(cc.min_rtt(), 80_000L)
  cc.on_rtt(sample=60_000L, now=2L)
  assert_eq(cc.min_rtt(), 60_000L)
}

///|
test "a rising delivery rate grows the window above its start" {
  let cc = Bbr::new()
  cc.on_rtt(sample=1000L, now=0L)
  // A rising rate: each one-millisecond sample acknowledges more than the last.
  for k in 1..<=5 {
    cc.on_ack_at(1200L * k.to_int64(), now=k.to_int64() * 1000L)
  }
  assert_eq(cc.bandwidth() > 0.0, true)
  // The estimate is six bytes a microsecond over a one-millisecond path: a six-kilobyte
  // bandwidth-delay product, scaled by startup's gain.
  assert_eq(cc.window() > 12000L, true)
}

///|
test "loss before the first delivery sample keeps the initial window across ACKs" {
  let cc = Bbr::new()
  let state = State::new(control=cc)
  for pn in 0..<10 {
    state.on_sent(pn.to_int64(), at=0L, size=1200L)
  }
  // Packets 1 through 3 arrived. The packet threshold declares only packet 0 lost.
  let lost = state.on_ack(
    Ack(largest=3UL, delay=0UL, first_range=2UL, ranges=[]),
    60_000L,
    ack_delay=0L,
  )
  assert_eq(lost, [0L])
  // Only a millisecond has passed since the first ACK on a 60 ms path.
  let more = state.on_ack(
    Ack(largest=4UL, delay=0UL, first_range=0UL, ranges=[]),
    61_000L,
    ack_delay=0L,
  )
  assert_eq(more, [])
  assert_eq(cc.bandwidth(), 0.0)
  assert_eq(state.in_flight(), 6000L)
  assert_eq(state.window(), 12_000L)
  assert_eq(cc.mode(), Startup)
  assert_true(state.can_send(1200L))
}

///|
test "loss while delivery is rising does not end startup" {
  let cc = Bbr::new()
  cc.on_rtt(sample=1000L, now=0L)
  for k in 1..<=3 {
    cc.on_ack_at(1200L * k.to_int64(), now=k.to_int64() * 1000L)
  }
  let before = cc.window()
  cc.on_congestion(at=3000L, now=3000L)
  assert_eq(cc.window(), before)
  assert_eq(cc.mode(), Startup)
  cc.on_ack_at(7200L, now=4000L)
  assert_true(cc.window() > before)
  assert_true(cc.window() <= before + 7200L)
}

///|
test "the window is the model's target or the floor, never less (§7.2)" {
  let cc = Bbr::new()
  cc.on_rtt(sample=1000L, now=0L)
  for k in 1..<=4 {
    cc.on_ack_at(1200L * k.to_int64(), now=k.to_int64() * 1000L)
  }
  assert_eq(cc.window() >= cc.minimum(), true)
  assert_eq(cc.window(), cc.target())
}

///|
test "persistent congestion returns the window to the minimum" {
  let cc = Bbr::new()
  cc.on_rtt(sample=1000L, now=0L)
  for k in 1..<=3 {
    cc.on_ack_at(1200L * k.to_int64(), now=k.to_int64() * 1000L)
  }
  cc.on_persistent()
  assert_eq(cc.window(), cc.minimum())
  assert_eq(cc.bandwidth(), 0.0)
}

///|
test "persistent congestion starts a full probe interval on an absolute clock" {
  let cc = Bbr::new()
  let start = 86_400_000_000L
  cc.on_rtt(sample=1000L, now=start)
  cc.on_ack_at(1200L, now=start + 1000L)
  cc.on_persistent()
  // The congestion callback has no clock. Start timing on the next ACK.
  let at = start + 500_000L
  cc.on_ack_at(1200L, now=at)
  assert_eq(cc.pacing_rate(), None)
  cc.on_rtt(sample=1500L, now=at)
  cc.on_ack_at(1200L, now=at + 199_999L)
  assert_eq(cc.mode(), ProbeRtt)
  cc.on_ack_at(1200L, now=at + 200_000L)
  // A collapsed path has no bandwidth model to resume.
  assert_eq(cc.mode(), Startup)
  assert_eq(cc.bandwidth(), 0.0)
  assert_eq(cc.min_rtt(), 1500L)
}

///|
test "the state machine drives bbr through the timed acknowledgement" {
  let cc = Bbr::new()
  let s = State::new(control=cc)
  s.on_sent(0L, at=0L, size=1200L)
  let ack : @frame.Frame = Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[])
  let _ = s.on_ack(ack, 50000L, ack_delay=0L)
  // The first ACK establishes the sampling interval. Keep the initial window until
  // the next round provides a delivery rate.
  assert_eq(cc.min_rtt(), 50_000L)
  assert_eq(cc.pacing_rate(), None)
  assert_eq(s.window(), NewReno::new().window())
}

///|
test "startup samples a full round from the first ACK on an absolute clock" {
  let cc = Bbr::new()
  let s = State::new(control=cc)
  let start = 86_400_000_000L
  // The first real RTT can exceed the configured initial estimate.
  let rtt = 400_000L
  for pn in 0..<=1 {
    let at = start + pn.to_int64() * rtt
    s.on_sent(pn.to_int64(), at~, size=1200L)
    let ack : @frame.Frame = Ack(
      largest=pn.to_uint64(),
      delay=0UL,
      first_range=0UL,
      ranges=[],
    )
    let _ = s.on_ack(ack, at + rtt, ack_delay=0L)
    assert_eq(cc.mode(), Startup)
    assert_eq(cc.min_rtt(), rtt)
    if pn == 0 {
      assert_eq(cc.pacing_rate(), None)
      assert_eq(s.window(), NewReno::new().window())
    }
  }
  assert_eq(cc.bandwidth(), 0.003)
}

///|
test "duplicate ACKs without newly delivered bytes do not end startup" {
  let cc = Bbr::new()
  cc.on_rtt(sample=1000L, now=0L)
  cc.on_sent(50_000L)
  cc.on_ack_at(1200L, now=1000L)
  for k in 2..<=4 {
    cc.on_ack_at(0L, now=k.to_int64() * 1000L)
  }
  assert_eq(cc.mode(), Startup)
}

///|
test "startup ends after three rounds without a quarter more bandwidth" {
  let cc = Bbr::new()
  cc.on_rtt(sample=1000L, now=0L)
  // Enough in flight that drain does not finish on the same call.
  cc.on_sent(50_000L)
  cc.on_ack_at(1200L, now=1000L)
  cc.on_ack_at(1200L, now=2000L)
  cc.on_ack_at(1200L, now=3000L)
  assert_eq(cc.mode(), Startup)
  cc.on_ack_at(1200L, now=4000L)
  assert_eq(cc.mode(), Drain)
}

///|
test "drain gives way to probe-bandwidth once what is in flight fits the model" {
  let cc = Bbr::new()
  cc.on_rtt(sample=1000L, now=0L)
  cc.on_sent(50_000L)
  for k in 1..<=4 {
    cc.on_ack_at(1200L, now=k.to_int64() * 1000L)
  }
  assert_eq(cc.mode(), Drain)
  // Everything acknowledged: nothing is in flight, which is below the model.
  cc.on_ack_at(40_000L, now=5000L)
  assert_eq(cc.mode(), ProbeBw)
  // It enters at a gain of 1: the bandwidth was just measured.
  assert_eq(cc.cycle, 2)
}

///|
test "the probe-bandwidth cycle walks a round per position" {
  assert_eq(probe_gain(0), 1.25)
  assert_eq(probe_gain(1), 0.75)
  assert_eq(probe_gain(2), 1.0)
  let cc = Bbr::new()
  cc.on_rtt(sample=1000L, now=0L)
  cc.on_sent(50_000L)
  for k in 1..<=4 {
    cc.on_ack_at(1200L, now=k.to_int64() * 1000L)
  }
  cc.on_ack_at(40_000L, now=5000L)
  assert_eq(cc.mode(), ProbeBw)
  let at = cc.cycle
  // One round later the position has moved; the cycle is what selects the gain.
  cc.on_ack_at(1200L, now=5000L + cc.min_rtt())
  assert_eq(cc.cycle, at + 1)
}

///|
test "probe-rtt waits for a quiet path, holds four datagrams, and leaves on a sample" {
  let cc = Bbr::new()
  // Model a steady path. An interrupted Startup resumes its own search.
  cc.mode = ProbeBw
  cc.on_rtt(sample=1000L, now=0L)
  cc.on_ack_at(1200L, now=1000L)
  assert_eq(cc.mode() is ProbeRtt, false)
  // Ten seconds without a fresher round-trip minimum.
  cc.on_ack_at(1200L, now=12_000_000L)
  assert_eq(cc.mode(), ProbeRtt)
  assert_eq(cc.window(), 4L * 1200L)
  // The stay is 200 ms, and it needs a sample before it can end.
  cc.on_rtt(sample=900L, now=12_050_000L)
  cc.on_ack_at(1200L, now=12_100_000L)
  // Still inside the 200 milliseconds.
  assert_eq(cc.mode(), ProbeRtt)
  cc.on_ack_at(1200L, now=12_200_001L)
  assert_eq(cc.mode(), ProbeBw)
}

///|
test "probe-rtt refreshes the minimum even on an unchanged or slower path" {
  for sample in [1000L, 1500L] {
    let cc = Bbr::new()
    cc.mode = ProbeBw
    cc.on_rtt(sample=1000L, now=0L)
    cc.on_ack_at(1200L, now=1000L)
    cc.on_ack_at(1200L, now=12_000_000L)
    assert_eq(cc.mode(), ProbeRtt)
    cc.on_rtt(sample=sample + 200L, now=12_010_000L)
    cc.on_rtt(sample~, now=12_050_000L)
    cc.on_rtt(sample=sample + 100L, now=12_100_000L)
    cc.on_ack_at(1200L, now=12_200_000L)
    assert_eq(cc.mode(), ProbeBw)
    assert_eq(cc.min_rtt(), sample)
    // A new ten-second interval starts when the probe finishes.
    cc.on_ack_at(1200L, now=22_150_000L)
    assert_eq(cc.mode(), ProbeBw)
    cc.on_ack_at(1200L, now=22_200_001L)
    assert_eq(cc.mode(), ProbeRtt)
  }
}

///|
test "pacing is the bandwidth times the pacing gain, which is not the window gain" {
  let cc = Bbr::new()
  cc.on_rtt(sample=1000L, now=0L)
  assert_true(cc.pacing_rate() is None)
  cc.on_ack_at(1200L, now=1000L)
  guard cc.pacing_rate() is Some(rate) else { fail("no pacing rate") }
  // Startup paces at 2.885 times the measured rate, while the window holds 2.885 times the
  // bandwidth-delay product plus headroom.
  assert_true(rate > cc.bandwidth())
  assert_true(cc.window() > cc.bdp())
}

///|
test "startup keeps its window and can pace an initial flight after sparse control traffic" {
  let cc = Bbr::new()
  let start = cc.window()
  cc.on_rtt(sample=60_000L, now=0L)
  cc.on_sent(100L)
  cc.on_ack_at(100L, now=60_000L)
  assert_eq(cc.window(), start)
  guard cc.pacing_rate() is Some(rate) else { fail("no pacing rate") }
  assert_true(rate >= start.to_double() / 60_000.0)
}

///|
test "idle control exchanges cannot exhaust the startup growth rounds" {
  let cc = Bbr::new()
  cc.on_rtt(sample=60_000L, now=0L)
  for i in 1..<=6 {
    cc.on_sent(120L)
    cc.on_ack_at(120L, now=i.to_int64() * 60_000L)
  }
  assert_eq(cc.mode(), Startup)
  assert_eq(cc.window(), 12_000L)
}

///|
test "probe bandwidth yields after loss or two rounds and stops draining an empty pipe" {
  for loss in [false, true] {
    let cc = Bbr::new()
    cc.on_rtt(sample=60_000L, now=0L)
    cc.mode = ProbeBw
    cc.btl_bw = 1.0
    cc.on_sent(10_000L)
    if loss {
      cc.on_congestion(at=0L, now=40_000L)
    }
    cc.on_ack_at(1200L, now=60_000L)
    if !loss {
      assert_eq(cc.gain(), 1.25)
      cc.on_ack_at(1200L, now=120_000L)
    }
    assert_eq(cc.gain(), 0.75)
    cc.on_ack_at(1200L, now=cc.cycle_at + 1000L)
    assert_eq(cc.gain(), 1.0)
  }
}

///|
test "a full probe needs no extension and persistent congestion clears probe loss" {
  let cc = Bbr::new()
  cc.on_rtt(sample=60_000L, now=0L)
  cc.mode = ProbeBw
  cc.btl_bw = 1.0
  cc.on_sent(75_000L)
  cc.on_ack_at(1200L, now=60_000L)
  assert_eq(cc.gain(), 0.75)
  cc.cycle = 0
  cc.on_congestion(at=60_000L, now=80_000L)
  assert_true(cc.probe_loss)
  cc.on_persistent()
  assert_false(cc.probe_loss)
  assert_eq(cc.window(), cc.minimum())
}

///|
test "a spurious loss cannot shorten a custom threshold or follow a path change" {
  let custom = Policy::new(time=1.5)
  let s = State::new(policy=custom, control=Bbr::new(policy=custom))
  s.on_sent(9L, at=0L, size=1200L)
  let _ = s.on_ack(
    Ack(largest=9UL, delay=0UL, first_range=0UL, ranges=[]),
    60_000L,
    ack_delay=0L,
  )
  s.on_spurious_loss(0L, 61_000L)
  assert_true(s.reorder_until > 61_000L)
  assert_eq(s.loss_delay(61_000L), 90_000L)
  s.on_new_path()
  assert_eq(s.reorder_until, -1L)
}

///|
test "the first burst after a quiet setup refreshes an expired minimum without probing" {
  let cc = Bbr::new()
  let s = State::new(control=cc)
  for i in 0..<=1 {
    let t = i.to_int64() * 60_000L
    s.on_sent(i.to_int64(), at=t, size=100L)
    let _ = s.on_ack(
      Ack(largest=i.to_uint64(), delay=0UL, first_range=0UL, ranges=[]),
      t + 60_000L,
      ack_delay=0L,
    )
  }
  // The publisher waited for subscribers, leaving nothing in flight.
  let rate = cc.bandwidth()
  for pn in 2..<=11 {
    s.on_sent(pn.to_int64(), at=12_000_000L, size=1200L)
  }
  let _ = s.on_ack(
    Ack(largest=6UL, delay=0UL, first_range=4UL, ranges=[]),
    12_070_000L,
    ack_delay=0L,
  )
  assert_eq(cc.mode(), Startup)
  assert_eq(cc.window(), 12_000L)
  assert_eq(cc.min_rtt(), 70_000L)
  assert_eq(cc.bandwidth(), rate)
  assert_eq(cc.full_bw_count, 0)
  assert_eq(cc.in_flight(), 6000L)
}

///|
test "an expired minimum with continuous flight still triggers ProbeRTT" {
  let cc = Bbr::new()
  cc.on_rtt(sample=60_000L, now=0L)
  cc.on_sent(12_000L)
  cc.on_ack_at(1200L, now=60_000L)
  cc.on_sent(1200L)
  cc.on_ack_at(1200L, now=12_000_000L)
  assert_eq(cc.mode(), ProbeRtt)
}
