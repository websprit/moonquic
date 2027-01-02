// SPDX-License-Identifier: Apache-2.0

///|
test "a control-limited sample does not pace a busy startup below its high gain" {
  let cc = Bbr::new()
  let initial = cc.window()
  cc.on_rtt(sample=60_000L, now=0L)
  cc.on_sent(120L)
  cc.on_ack_at(120L, now=60_000L)
  assert_eq(cc.window(), initial)
  cc.on_sent(initial)
  cc.on_lost(1200L)
  cc.on_congestion(at=60_000L, now=116_000L)
  cc.on_ack_at(2400L, now=118_000L)
  // This busy first flight is still paced off the 120-byte control sample.
  assert_eq(cc.window(), initial + 2400L)
  guard cc.pacing_rate() is Some(rate) else { fail("missing rate") }
  assert_true(rate >= 2.8 * initial.to_double() / 60_000.0)
  assert_eq(cc.in_flight(), 8400L)
}

///|
test "control loss and a long pause cannot pin media to a four-packet bandwidth estimate" {
  let cc = Bbr::new()
  cc.on_rtt(sample=60_000L, now=0L)
  cc.on_persistent()
  assert_eq(cc.window(), cc.minimum())
  cc.on_sent(72L)
  cc.on_ack_at(72L, now=1_600_000L)
  cc.on_rtt(sample=52_000L, now=1_600_000L)
  assert_eq(cc.window(), 4800L)
  cc.on_sent(4800L)
  cc.on_ack_at(1200L, now=3_950_000L)
  assert_eq(cc.mode(), Startup)
  assert_eq(cc.bandwidth(), 0.0)
  assert_eq(cc.in_flight(), 3600L)
  // Restart gradually, even if the path was previously much faster.
  assert_true(cc.window() <= 6000L)
  cc.on_sent(2400L)
  cc.on_ack_at(3600L, now=4_003_000L)
  assert_true(cc.window() > 6000L)
  assert_true(cc.pacing_rate().unwrap() > 0.5)
}

///|
test "overlapping control packets do not exhaust startup while subscribers connect" {
  let cc = Bbr::new()
  cc.on_rtt(sample=60_000L, now=0L)
  cc.on_sent(120L)
  for i in 1..<=8 {
    cc.on_sent(120L)
    cc.on_ack_at(120L, now=i.to_int64() * 60_000L)
  }
  assert_eq(cc.mode(), Startup)
  assert_eq(cc.window(), 12_000L)
}

///|
test "steady recovery replaces lost pacing capacity for one delivered round only" {
  let cc = Bbr::new()
  cc.on_rtt(sample=60_000L, now=0L)
  cc.mode = ProbeBw
  cc.cycle = 2
  cc.btl_bw = 1.0
  cc.on_sent(115_000L)
  cc.on_lost(12_000L)
  cc.on_ack_at(60_000L, now=60_000L)
  assert_eq(cc.bandwidth(), 1.0)
  assert_eq(cc.pacing_rate(), Some(1.125))
  assert_eq(cc.window(), 123_600L)
  cc.on_rtt(sample=100_000L, now=61_000L)
  assert_eq(cc.pacing_rate(), Some(1.0))
  cc.on_rtt(sample=60_000L, now=62_000L)
  cc.on_sent(60_000L)
  cc.on_ack_at(60_000L, now=120_000L)
  assert_eq(cc.pacing_rate(), Some(1.0))
}

///|
test "recovery pacing stops on clean delivery, a stale sample or a path reset" {
  for scenario in 0..<5 {
    let cc = Bbr::new()
    cc.on_rtt(sample=60_000L, now=0L)
    cc.mode = ProbeBw
    cc.cycle = 2
    cc.btl_bw = 1.0
    cc.on_sent(110_000L)
    cc.on_lost(3000L)
    cc.on_ack_at(60_000L, now=60_000L)
    assert_eq(cc.pacing_rate(), Some(1.05))
    match scenario {
      0 => {
        cc.on_sent(60_000L)
        cc.on_ack_at(60_000L, now=120_000L)
        assert_eq(cc.pacing_rate(), Some(1.0))
      }
      1 => {
        cc.on_sent(60_000L)
        cc.on_lost(3000L)
        cc.on_ack_at(60_000L, now=300_000L)
        assert_eq(cc.pacing_rate(), Some(1.0))
      }
      2 => {
        cc.on_new_path()
        assert_eq(cc.pacing_rate(), None)
      }
      3 => {
        cc.on_persistent()
        assert_eq(cc.pacing_rate(), None)
      }
      _ => {
        cc.on_sent(60_000L)
        cc.on_lost(35_000L)
        cc.on_ack_at(60_000L, now=120_000L)
        assert_eq(cc.pacing_rate(), Some(1.0))
      }
    }
  }
}

///|
test "an idle subscriber just below the min-RTT expiry does not probe into its first media flight" {
  let cc = Bbr::new()
  cc.on_rtt(sample=60_000L, now=0L)
  cc.on_sent(120L)
  cc.on_ack_at(120L, now=60_000L)
  cc.on_sent(12_000L)
  cc.on_ack_at(1200L, now=9_990_000L)
  cc.on_rtt(sample=65_000L, now=9_990_000L)
  cc.on_ack_at(3600L, now=10_010_000L)
  assert_eq(cc.mode(), Startup)
  assert_true(cc.window() >= 12_000L)
  assert_eq(cc.min_rtt(), 60_000L)
}

///|
test "ProbeRTT interrupted an active first flight before full bandwidth was found" {
  let cc = Bbr::new()
  cc.on_rtt(sample=60_000L, now=0L)
  cc.on_sent(12_000L)
  cc.on_ack_at(1200L, now=60_000L)
  cc.on_ack_at(1200L, now=10_000_001L)
  assert_eq(cc.mode(), ProbeRtt)
  assert_eq(cc.window(), 4800L)
  cc.on_rtt(sample=62_000L, now=10_010_000L)
  cc.on_ack_at(1200L, now=10_199_999L)
  assert_eq(cc.mode(), ProbeRtt)
  cc.on_ack_at(1200L, now=10_200_001L)
  assert_eq(cc.mode(), Startup)
  assert_true(cc.window() <= 6000L)
  assert_true(cc.pacing_rate().unwrap() > 0.5)
}

///|
test "reordered ACKs from the same flight cannot exhaust Startup" {
  let cc = Bbr::new()
  cc.on_rtt(sample=50_000L, now=0L)
  cc.on_sent(12_000L)
  for k in 1..<=4 {
    let now = k.to_int64() * 50_000L
    cc.on_ack_at(1200L, now~)
    cc.on_rtt(sample=now - k.to_int64(), now~)
  }
  assert_eq(cc.mode(), Startup)
  assert_eq(cc.full_bw_count, 0)
  // Acknowledgements of later flights still close three steady rounds.
  for k in 5..<=12 {
    let now = k.to_int64() * 50_000L
    cc.on_sent(1200L)
    cc.on_ack_at(1200L, now~)
    cc.on_rtt(sample=50_000L, now~)
  }
  assert_eq(cc.mode(), Drain)
}

///|
test "steady deliveries clock Startup when the largest ACK is for an untracked packet" {
  let cc = Bbr::new()
  let s = State::new(control=cc)
  s.on_sent(0L, at=0L, size=1200L)
  let first : @frame.Frame = Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[])
  ignore(s.on_ack(first, 50_000L, ack_delay=0L))
  for k in 0..<6 {
    let base = k.to_int64() * 11L + 1L
    let at = k.to_int64() * 60_000L + 50_000L
    for j in 0..<10 {
      s.on_sent(base + j.to_int64(), at~, size=1200L)
    }
    // ACK-only packet numbers advance the sender but never enter Flight.
    let ack : @frame.Frame = Ack(
      largest=(base + 10L).reinterpret_as_uint64(),
      delay=0UL,
      first_range=10UL,
      ranges=[],
    )
    ignore(s.on_ack(ack, at + 60_000L, ack_delay=0L))
    assert_eq(s.in_flight(), 0L)
  }
  assert_eq(s.rtt().smoothed(), 50_000L)
  assert_eq(cc.mode(), ProbeBw)
}

///|
test "periodic ProbeRTT drains a busy flight without stalling large BDP streams" {
  for
    (busy, expected) in [
      (180_000L, 60_000L),
      (48_000L, 24_000L),
      (6000L, 4800L),
    ] {
    let cc = Bbr::new()
    cc.on_rtt(sample=60_000L, now=0L)
    cc.mode = ProbeBw
    cc.btl_bw = 2.0
    cc.on_sent(busy + 1200L)
    cc.on_ack_at(1200L, now=9_999_001L)
    cc.on_ack_at(1200L, now=10_000_001L)
    assert_eq(cc.mode(), ProbeRtt)
    assert_eq(cc.window(), expected)
    // A queued RTT sample must not expand the probing allowance.
    cc.on_rtt(sample=130_000L, now=10_001_000L)
    cc.on_ack_at(1200L, now=10_199_999L)
    assert_eq(cc.window(), expected)
    cc.on_ack_at(1200L, now=10_200_001L)
    assert_eq(cc.mode(), ProbeBw)
    cc.on_persistent()
    assert_eq(cc.target(), 4800L)
  }
}

///|
test "a second busy recovery round can replace at most one fifth without growing the model" {
  let cc = Bbr::new()
  cc.on_rtt(sample=60_000L, now=0L)
  cc.mode = ProbeBw
  cc.cycle = 2
  cc.btl_bw = 1.0
  cc.on_sent(40_000L)
  for i in 1..<=3 {
    cc.on_sent(75_000L)
    cc.on_lost(15_000L)
    cc.on_ack_at(60_000L, now=60_000L * i.to_int64())
    assert_eq(cc.bandwidth(), 1.0)
    assert_eq(cc.pacing_rate(), Some(if i == 2 { 1.2 } else { 1.125 }))
    if i == 2 {
      cc.on_rtt(sample=96_000L, now=121_000L)
      assert_eq(cc.pacing_rate(), Some(1.0))
    }
  }
  cc.on_sent(60_000L)
  cc.on_ack_at(60_000L, now=240_000L)
  assert_eq(cc.pacing_rate(), Some(1.0))
}

///|
test "large flights learn the observed reorder distance without weakening the loss timer" {
  for
    (n, gap, packets) in [
      (10, 24L, 16L),
      (90, 24L, 25L),
      (90, 36L, 30L),
      (120, 39L, 32L),
    ] {
    let state = State::new(control=Bbr::new())
    state.on_sent(40L, at=0L, size=1200L)
    ignore(
      state.on_ack(
        Ack(largest=40UL, delay=0UL, first_range=0UL, ranges=[]),
        60_000L,
        ack_delay=0L,
      ),
    )
    for i in 0..<n {
      state.on_sent(41L + i.to_int64(), at=60_000L, size=state.policy.datagram)
    }
    state.on_spurious_loss(40L - gap, 61_000L)
    assert_eq(state.reorder_packets, packets)
    assert_eq(state.loss_delay(61_000L), 75_000L)
    state.on_new_path()
    assert_eq(state.reorder_until, -1L)
  }
}

///|
fn recovery_sample(
  cc : Bbr,
  delivered~ : Int64 = 42_000L,
  lost~ : Int64 = 8400L,
  elapsed~ : Int64 = 60_000L,
) -> Unit {
  cc.on_sent(delivered + lost)
  cc.on_lost(lost)
  cc.on_ack_at(delivered, now=cc.sample_at + elapsed)
}

///|
fn busy_recovery() -> Bbr {
  let cc = Bbr::new()
  cc.on_rtt(sample=60_000L, now=0L)
  cc.mode = ProbeBw
  cc.cycle = 2
  cc.btl_bw = 1.0
  cc.on_sent(36_000L)
  cc
}

///|
test "ten busy recovery samples can retire a stale peak and re-enable bounded pacing credit" {
  let cc = busy_recovery()
  for _ in 0..<9 {
    recovery_sample(cc)
    assert_eq(cc.bandwidth(), 1.0)
    assert_eq(cc.recovery_rate, 0.0)
  }
  recovery_sample(cc)
  assert_eq(cc.bandwidth(), 0.875)
  assert_eq(cc.pacing_rate(), Some(0.875 + 0.7 / 8.0))
  assert_eq(cc.window(), cc.target())
  // Further loss grants a bounded allowance, without growing the model.
  recovery_sample(cc)
  assert_eq(cc.pacing_rate(), Some(0.875 + 0.7 / 5.0))
  assert_eq(cc.bandwidth(), 0.875)
  cc.on_rtt(sample=100_000L, now=cc.sample_at)
  assert_eq(cc.pacing_rate(), Some(0.875))
  recovery_sample(cc, delivered=66_000L, lost=0L)
  assert_eq(cc.bandwidth(), 1.1)
}

///|
test "a busy recovery window keeps headroom above its best sample, not just the last" {
  let cc = busy_recovery()
  for i in 0..<10 {
    recovery_sample(cc, delivered=if i == 2 { 43_200L } else { 24_000L })
  }
  assert_eq(cc.bandwidth(), 0.72 * 1.25)
  // Another nine intervals cannot take a second step down.
  for _ in 0..<9 {
    recovery_sample(cc, delivered=24_000L)
  }
  assert_eq(cc.bandwidth(), 0.72 * 1.25)
}

///|
test "only consecutive loaded, timely recovery samples can lower the ProbeBw peak" {
  for scenario in 0..<9 {
    let cc = busy_recovery()
    for _ in 0..<9 {
      recovery_sample(cc)
    }
    match scenario {
      0 => recovery_sample(cc, delivered=1200L, lost=200L)
      1 => recovery_sample(cc, elapsed=120_001L)
      2 => recovery_sample(cc, lost=0L)
      3 => recovery_sample(cc, lost=22_000L)
      4 => recovery_sample(cc, delivered=48_000L)
      5 => cc.on_rtt(sample=95_000L, now=cc.sample_at)
      6 => {
        cc.on_ack(36_000L)
        cc.on_sent(36_000L)
      }
      7 => {
        cc.on_ack(35_000L)
        recovery_sample(cc)
        cc.on_sent(35_000L)
      }
      _ => {
        cc.mode = ProbeRtt
        recovery_sample(cc)
        cc.mode = ProbeBw
      }
    }
    recovery_sample(cc)
    assert_eq(cc.bandwidth(), 1.0)
  }
}
