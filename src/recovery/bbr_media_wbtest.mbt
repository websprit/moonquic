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
