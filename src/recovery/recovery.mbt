// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0
// Modified by websprit for LunaCast. See NOTICE.

///|
/// The constants RFC 9002 leaves as tunables, and the two connection parameters the
/// timers are computed from. Every duration is microseconds and every size is bytes.
///
/// The presets are the values the RFC itself recommends (§6.1.1, §6.1.2, §6.2.2, §7.2,
/// §7.3, §7.6) together with RFC 9000 §18.2's default `max_ack_delay` and RFC 9000 §14's
/// minimum datagram size, which is the one every path is required to carry.
pub(all) struct Policy {
  packets : Int64
  time : Double
  granularity : Int64
  initial_rtt : Int64
  persistent : Int64
  reduction : Double
  datagram : Int64
  ack_delay : Int64
}

///|
/// RFC 9002's recommended constants.
pub let policy : Policy = {
  packets: 3,
  time: 9.0 / 8.0,
  granularity: 1_000,
  initial_rtt: 333_000,
  persistent: 3,
  reduction: 0.5,
  datagram: 1_200,
  ack_delay: 25_000,
}

///|
/// A policy by name, each part defaulting to RFC 9002's recommendation.
///
/// `packets` is kPacketThreshold, `time` kTimeThreshold, `granularity` kGranularity,
/// `initial_rtt` kInitialRtt, `persistent` kPersistentCongestionThreshold, `reduction`
/// kLossReductionFactor. `datagram` is the sender's maximum datagram size and
/// `ack_delay` the peer's advertised `max_ack_delay`, both of which a real connection
/// learns from its transport parameters rather than keeps at the default.
pub fn Policy::new(
  packets~ : Int64 = 3,
  time~ : Double = 9.0 / 8.0,
  granularity~ : Int64 = 1_000,
  initial_rtt~ : Int64 = 333_000,
  persistent~ : Int64 = 3,
  reduction~ : Double = 0.5,
  datagram~ : Int64 = 1_200,
  ack_delay~ : Int64 = 25_000,
) -> Policy {
  {
    packets,
    time,
    granularity,
    initial_rtt,
    persistent,
    reduction,
    datagram,
    ack_delay,
  }
}

///|
/// An endpoint's round-trip estimate for one packet-number space (RFC 9002 §5).
pub struct Rtt {
  mut latest : Int64
  mut min : Int64
  mut smoothed : Int64
  mut variation : Int64
  mut sampled : Bool
}

///|
/// A fresh estimate, with no sample yet.
pub fn Rtt::new() -> Rtt {
  { latest: 0, min: 0, smoothed: 0, variation: 0, sampled: false, }
}

///|
/// Back to no sample, for a path nothing is known about.
pub fn Rtt::reset(self : Rtt) -> Unit {
  self.latest = 0
  self.min = 0
  self.smoothed = 0
  self.variation = 0
  self.sampled = false
}

///|
/// Fold in a round-trip sample (RFC 9002 §5.3).
///
/// `ack_delay` is what the peer said it waited before acknowledging; it is capped at the
/// policy's `ack_delay` and subtracted only while doing so keeps the sample at or above
/// the minimum seen, so a peer cannot talk the estimate below the path's real latency.
/// The first sample seeds the estimate outright; later ones move the weighted average.
pub fn Rtt::sample(
  self : Rtt,
  latest : Int64,
  ack_delay~ : Int64,
  policy~ : Policy = policy,
) -> Unit {
  self.latest = latest
  if self.sampled {
    if latest < self.min {
      self.min = latest
    }
    let capped = if ack_delay < policy.ack_delay {
      ack_delay
    } else {
      policy.ack_delay
    }
    let adjusted = if latest >= self.min + capped {
      latest - capped
    } else {
      latest
    }
    let diff = self.smoothed - adjusted
    let spread = if diff < 0L { -diff } else { diff }
    self.variation = (3L * self.variation + spread) / 4L
    self.smoothed = (7L * self.smoothed + adjusted) / 8L
  } else {
    self.min = latest
    self.smoothed = latest
    self.variation = latest / 2L
    self.sampled = true
  }
}

///|
/// The most recent sample.
pub fn Rtt::latest(self : Rtt) -> Int64 {
  self.latest
}

///|
/// The smallest sample seen, which is the closest this endpoint has come to measuring the
/// path itself rather than the path plus the peer's delays.
pub fn Rtt::min(self : Rtt) -> Int64 {
  self.min
}

///|
/// The smoothed estimate the timers are built on.
pub fn Rtt::smoothed(self : Rtt) -> Int64 {
  self.smoothed
}

///|
/// The mean deviation of the samples.
pub fn Rtt::variation(self : Rtt) -> Int64 {
  self.variation
}

///|
/// Whether any sample has arrived. Before the first one the timers fall back to the
/// policy's initial RTT, which is the whole of what an endpoint knows at that point.
pub fn Rtt::sampled(self : Rtt) -> Bool {
  self.sampled
}

///|
/// The Probe Timeout: `smoothed + max(4·variation, granularity) + ack_delay`
/// (RFC 9002 §6.2.1), or twice the policy's initial RTT before the first sample
/// (§6.2.2).
pub fn Rtt::pto(self : Rtt, policy~ : Policy = policy) -> Int64 {
  if !self.sampled {
    return 2L * policy.initial_rtt
  }
  let four = 4L * self.variation
  let spread = if four > policy.granularity { four } else { policy.granularity }
  self.smoothed + spread + policy.ack_delay
}

///|
/// The loss time threshold: `max(time · max(smoothed, latest), granularity)`
/// (RFC 9002 §6.1.2).
pub fn Rtt::threshold(self : Rtt, policy~ : Policy = policy) -> Int64 {
  let m = if self.smoothed > self.latest { self.smoothed } else { self.latest }
  let scaled = (m.to_double() * policy.time).to_int64()
  if scaled > policy.granularity {
    scaled
  } else {
    policy.granularity
  }
}

///|
/// A sent, not yet acknowledged ack-eliciting packet (RFC 9002 §A.1): its number, when it
/// went out, and how many bytes it put in flight.
#derive(Eq, Debug)
pub(all) struct Sent {
  pn : Int64
  at : Int64
  size : Int64
}

///|
/// What is outstanding in one packet-number space, and the largest number acknowledged so
/// far — `-1` before any ACK has arrived.
pub struct Flight {
  mut packets : Array[Sent]
  mut largest_acked : Int64
  priv mut ordered : Bool
  // Only populated during a learned reordering interval. Keep the extra
  // state off the per-packet allocation path for ordinary traffic.
  priv retry : Map[Int64, Bool]
}

///|
/// A fresh flight, with nothing outstanding.
pub fn Flight::new() -> Flight {
  { packets: [], largest_acked: -1L, ordered: true, retry: {}, }
}

///|
/// Record that an ack-eliciting packet went out.
pub fn Flight::on_sent(
  self : Flight,
  pn : Int64,
  at~ : Int64,
  size~ : Int64,
) -> Unit {
  let n = self.packets.length()
  if n == 0 {
    self.ordered = true
  } else if pn < self.packets[n - 1].pn {
    self.ordered = false
  }
  self.packets.push({ pn, at, size, })
}

///|
/// Packet numbers increase in send order. Test only the eligible prefix,
/// compact holes in place, then move the untouched suffix once. Preserve
/// the general Flight API for callers supplying out-of-order numbers.
#locals(remove)
fn Flight::remove_through(
  self : Flight,
  largest : Int64,
  remove : (Sent) -> Bool,
) -> Unit {
  let a = self.packets
  let mut read = 0
  let mut write = 0
  while read < a.length() {
    let p = a[read]
    if self.ordered && p.pn > largest {
      break
    }
    if !remove(p) {
      if write != read {
        a[write] = p
      }
      write += 1
    } else if !self.retry.is_empty() {
      self.retry.remove(p.pn)
    }
    read += 1
  }
  if write == 0 && read > 0 && read == a.length() {
    self.packets = []
  } else if write < read {
    a[read:].blit_to(a, dst_offset=write)
    a.truncate(a.length() - (read - write))
  }
}

///|
/// Process an ACK's acknowledged ranges: drop every outstanding packet that falls in one,
/// advance the largest acknowledged, and answer with the bytes taken out of flight.
pub fn Flight::on_ack(self : Flight, ranges : Array[(Int64, Int64)]) -> Int64 {
  guard !ranges.is_empty() else { return 0L }
  // Callers can supply unordered ranges. Bound this ACK independently
  // of the high-water mark, since an older ACK can still close a gap.
  let mut largest = ranges[0].1
  for r in ranges {
    if r.1 > largest {
      largest = r.1
    }
  }
  if largest > self.largest_acked {
    self.largest_acked = largest
  }
  let mut freed = 0L
  self.remove_through(largest, p => {
    for r in ranges {
      if p.pn >= r.0 && p.pn <= r.1 {
        freed += p.size
        return true
      }
    }
    false
  })
  freed
}

///|
/// Declare lost every outstanding packet that either sits at least `packets` behind the
/// largest acknowledged (RFC 9002 §6.1.1) or was sent longer than `time` ago while a later
/// packet has been acknowledged (§6.1.2), and stop tracking them.
///
/// The records come back whole, sizes included, because the congestion controller has to
/// take those bytes out of flight and only the caller knows which controller that is.
pub fn Flight::lost(
  self : Flight,
  now : Int64,
  packets~ : Int64,
  time~ : Int64,
) -> Array[Sent] {
  self.lost_after(now, packets, time, time)
}

///|
fn Flight::lost_after(
  self : Flight,
  now : Int64,
  packets : Int64,
  time : Int64,
  retry_delay : Int64,
) -> Array[Sent] {
  let lost : Array[Sent] = []
  let limit = if packets < 0L {
    0x7FFF_FFFF_FFFF_FFFFL
  } else {
    self.largest_acked
  }
  self.remove_through(limit, p => {
    let by_order = self.largest_acked >= 0L &&
      self.largest_acked - p.pn >= packets
    let by_time = self.largest_acked > p.pn &&
      (
        now - p.at >= time ||
        (
          retry_delay < time &&
          now - p.at >= retry_delay &&
          self.retry.contains(p.pn)
        )
      )
    if by_order || by_time {
      lost.push(p)
      true
    } else {
      false
    }
  })
  lost
}

///|
/// When the outstanding packet numbered `pn` was sent, or `None` if it is not outstanding.
pub fn Flight::time_of(self : Flight, pn : Int64) -> Int64? {
  for p in self.packets {
    if p.pn == pn {
      return Some(p.at)
    }
    if self.ordered && p.pn > pn {
      break
    }
  }
  None
}

///|
/// The packet numbers still outstanding.
pub fn Flight::outstanding(self : Flight) -> Array[Int64] {
  self.packets.map(p => p.pn)
}

///|
/// The largest packet number acknowledged, or `-1` before any ACK.
pub fn Flight::largest_acked(self : Flight) -> Int64 {
  self.largest_acked
}

///|
/// A congestion controller (RFC 9002 §7): how much may be in flight, and what to make of
/// each packet sent, acknowledged or lost.
///
/// NewReno is the one RFC 9002 specifies, and the reason this is a trait rather than that
/// struct is §7's own opening — an endpoint may use any controller, and Cubic and BBR
/// answer the same questions. Implementing this is all it takes; nothing here changes.
pub(open) trait Control {
  /// The congestion window in bytes.
  fn window(Self) -> Int64
  /// The bytes currently in flight.
  fn in_flight(Self) -> Int64
  /// A packet of `size` bytes went out.
  fn on_sent(Self, Int64) -> Unit
  /// `size` bytes were acknowledged and are out of flight.
  fn on_ack(Self, Int64) -> Unit
  /// `size` bytes of a lost packet are out of flight. The window reduction is a separate
  /// call, because many lost packets are one congestion signal.
  fn on_lost(Self, Int64) -> Unit
  /// A congestion signal from a packet sent at `at`, seen at `now`. A signal from a packet
  /// sent before the current recovery period began is a second report of a loss already
  /// paid for, so a controller ignores it.
  fn on_congestion(Self, at~ : Int64, now~ : Int64) -> Unit
  /// Persistent congestion (§7.6): the path stopped delivering for longer than a
  /// congestion period, and the window collapses to the minimum.
  fn on_persistent(Self) -> Unit
  /// An acknowledgement at a known time. A controller whose window is a function of
  /// elapsed time since the last reduction (CUBIC, RFC 9438) needs the clock, which the
  /// byte-counting `on_ack` does not carry. NewReno does not, so the default forwards
  /// to `on_ack` and an existing controller keeps working unchanged.
  fn on_ack_at(Self, Int64, now~ : Int64) -> Unit = _
  /// A round-trip sample. A controller whose window is a function of the path's
  /// bandwidth-delay product (BBR) needs the smallest round trip seen; the default
  /// ignores it.
  fn on_rtt(Self, sample~ : Int64, now~ : Int64) -> Unit = _
  /// The connection moved to a path nothing is known about (RFC 9000 §9.4): what the controller
  /// learned is about the old one, and only what is in flight carries over. The default keeps
  /// everything, so a controller outside this library is no worse than it was.
  fn on_new_path(Self) -> Unit = _
  /// The rate this controller would pace at, in bytes per microsecond, or `None` to let the
  /// caller derive one from the window and the round trip. BBR models the bottleneck directly,
  /// so its own rate is the better answer (RFC 9002 §7.7).
  fn pacing_rate(Self) -> Double? = _
}

///|
/// The default acknowledgement-at-a-time: forward to the byte-counting `on_ack`, so a
/// controller that never asked for the clock keeps working.
impl Control with fn on_ack_at(self, size, now~) {
  ignore(now)
  self.on_ack(size)
}

///|
/// The default round-trip sample: ignored, because a controller that does not model the
/// path has no use for it.
impl Control with fn on_rtt(_, sample~, now~) {
  ignore(sample)
  ignore(now)
}

///|
impl Control with fn on_new_path(_) {
  ()
}

///|
/// The default pacing rate: none, so the caller derives one from the window and the round trip,
/// and a controller that does not model the path is paced like any other.
impl Control with fn pacing_rate(_) {
  None
}

///|
/// Whether `bytes` more fit in the window.
pub fn can_send(control : &Control, bytes : Int64) -> Bool {
  control.in_flight() + bytes <= control.window()
}

///|
/// NewReno, the controller RFC 9002 §7 specifies.
pub struct NewReno {
  mut window : Int64
  mut ssthresh : Int64
  mut in_flight : Int64
  mut recovery : Int64
  policy : Policy
}

///|
/// A fresh controller (RFC 9002 §7.2): the initial window is
/// `min(10·datagram, max(2·datagram, 14720))`, the slow-start threshold is unbounded, and
/// nothing is in flight or in recovery.
pub fn NewReno::new(policy~ : Policy = policy) -> NewReno {
  let two = 2L * policy.datagram
  let ten = 10L * policy.datagram
  let floor = if two > 14_720L { two } else { 14_720L }
  let initial = if ten < floor { ten } else { floor }
  { window: initial, ssthresh: 1L << 60, in_flight: 0, recovery: -1L, policy, }
}

///|
/// The smallest window the controller will reduce to (RFC 9002 §7.2).
pub fn NewReno::minimum(self : NewReno) -> Int64 {
  2L * self.policy.datagram
}

///|
/// The slow-start threshold in bytes.
pub fn NewReno::ssthresh(self : NewReno) -> Int64 {
  self.ssthresh
}

///|
/// Whether a packet sent at `at` falls inside the recovery period already under way.
pub fn NewReno::recovering(self : NewReno, at : Int64) -> Bool {
  self.recovery >= 0L && at <= self.recovery
}

///|
/// The defaulted methods of `Control` this controller inherits, named so the promotion to
/// methods on `NewReno` is explicit rather than implied by the impl.
pub extend NewReno with Control::{on_ack_at, on_new_path, on_rtt}

///|
pub impl Control for NewReno with fn window(self) {
  self.window
}

///|
pub impl Control for NewReno with fn in_flight(self) {
  self.in_flight
}

///|
pub impl Control for NewReno with fn on_sent(self, size) {
  self.in_flight = self.in_flight + size
}

///|
/// Acknowledgement (RFC 9002 §7.3.1–§7.3.2): out of flight, then grow — by every
/// acknowledged byte below the threshold, and by one datagram per window above it.
pub impl Control for NewReno with fn on_ack(self, size) {
  self.in_flight = if self.in_flight > size {
    self.in_flight - size
  } else {
    0L
  }
  if self.window < self.ssthresh {
    self.window = self.window + size
  } else {
    self.window = self.window + self.policy.datagram * size / self.window
  }
}

///|
pub impl Control for NewReno with fn on_lost(self, size) {
  self.in_flight = if self.in_flight > size {
    self.in_flight - size
  } else {
    0L
  }
}

///|
/// A congestion signal (RFC 9002 §7.3.2): the window falls to the reduction factor of
/// itself, floored at the minimum, and a recovery period begins. A signal from a packet
/// sent inside the period already under way is ignored, so one round of loss costs one
/// halving rather than one per packet.
pub impl Control for NewReno with fn on_congestion(self, at~, now~) {
  if self.recovering(at) {
    return
  }
  self.recovery = now
  self.ssthresh = (self.window.to_double() * self.policy.reduction).to_int64()
  let floor = self.minimum()
  self.window = if self.ssthresh > floor { self.ssthresh } else { floor }
}

///|
/// Persistent congestion (RFC 9002 §7.6): the window collapses to the minimum and slow
/// start begins again, because nothing got through for longer than a congestion period.
pub impl Control for NewReno with fn on_persistent(self) {
  self.window = self.minimum()
  self.recovery = -1L
}

///|
pub extend NewReno with Control::{
  window,
  in_flight,
  on_sent,
  on_ack,
  on_lost,
  on_congestion,
  on_persistent,
  pacing_rate,
}

///|
/// A sender's recovery state for one packet-number space: the round-trip estimate, what is
/// outstanding, and the congestion controller, driven by the two events a sender has —
/// a packet went out, an ACK came back.
pub struct State {
  rtt : Rtt
  flight : Flight
  control : &Control
  policy : Policy
  mut pto_count : Int32
  mut last_sent : Int64
  priv mut reorder_packets : Int64
  priv mut reorder_until : Int64
}

///|
/// A fresh state. Leave `control` out for NewReno under the same policy; give one to use
/// another controller.
pub fn State::new(policy~ : Policy = policy, control? : &Control) -> State {
  {
    rtt: Rtt::new(),
    flight: Flight::new(),
    control: match control {
      Some(c) => c
      None => NewReno::new(policy~)
    },
    policy,
    pto_count: 0,
    last_sent: -1L,
    reorder_packets: policy.packets,
    reorder_until: -1L,
  }
}

///|
/// The connection moved to a new path (RFC 9000 §9.4): the round trip and the window start over.
/// What is in flight stays tracked, since those packets can still be acknowledged.
pub fn State::on_new_path(self : State) -> Unit {
  self.rtt.reset()
  self.control.on_new_path()
  self.flight.retry.clear()
  self.reorder_until = -1L
  self.pto_count = 0
}

///|
/// A late ACK proved a packet declared lost was reordered (RFC 9002 §6.1.1).
/// For 16 smoothed RTTs tolerate a similar gap. Large flights can span more
/// than 16 packets within a single jitter interval. Only a proven gap can
/// raise that cap, up to one third of the flight or 32 packets. The
/// separate time threshold still bounds the wait for a true loss. This
/// feedback never removes bytes from flight or updates the RTT a second time.
pub fn State::on_spurious_loss(self : State, pn : Int64, now : Int64) -> Unit {
  let largest = self.flight.largest_acked()
  guard pn >= 0L && pn < largest && self.rtt.sampled else { return }
  let gap = largest - pn
  let flight = self.control.in_flight() / self.policy.datagram.max(1L)
  let cap = (flight / 3L).max(16L).min(32L)
  let packets = if gap >= cap { cap } else { gap + 1L }
  if packets > self.policy.packets &&
    (now >= self.reorder_until || packets >= self.reorder_packets) {
    self.reorder_packets = packets
    self.reorder_until = now + 16L * self.rtt.smoothed()
  }
}

///|
/// Keep the policy threshold as a floor. Only after observed reordering
/// allow for RTT variation, capped at a quarter of the smoothed RTT.
fn State::loss_delay(self : State, now : Int64) -> Int64 {
  let base = self.rtt.threshold(policy=self.policy)
  guard now < self.reorder_until else { return base }
  let srtt = self.rtt.smoothed()
  let margin = 4L * self.rtt.variation()
  let delay = srtt + (if margin < srtt / 4L { margin } else { srtt / 4L })
  if delay > base {
    delay
  } else {
    base
  }
}

///|
/// An ack-eliciting packet went out: track it for acknowledgement and charge the window.
pub fn State::on_sent(
  self : State,
  pn : Int64,
  at~ : Int64,
  size~ : Int64,
) -> Unit {
  self.flight.on_sent(pn, at~, size~)
  self.control.on_sent(size)
  self.last_sent = at
}

///|
/// Record a retransmitted STREAM packet instead of calling `on_sent`.
/// A prior loss already delayed this byte range. Apply the configured
/// time threshold to this copy without adding the optional reordering
/// margin again. Still require a later ACK and retain the learned packet
/// threshold. Do not use this for new data or probe copies.
///
/// ```mbt check
/// test {
///   let s = @recovery.State::new()
///   s.on_stream_retry(10L, at=1000L, size=200L)
///   assert_eq(s.in_flight(), 200L)
///   assert_true(s.on_loss_timeout(1000000L) is None)
/// }
/// ```
pub fn State::on_stream_retry(
  self : State,
  pn : Int64,
  at~ : Int64,
  size~ : Int64,
) -> Unit {
  self.on_sent(pn, at~, size~)
  if at < self.reorder_until && self.flight.retry.length() < 128 {
    self.flight.retry[pn] = true
  }
}

///|
/// An ACK arrived (RFC 9002 §5–§7): sample the round trip off the largest newly
/// acknowledged packet, free the acknowledged bytes, then run loss detection over both
/// thresholds. Answers with the packet numbers declared lost — the frames to send again.
///
/// `ack_delay` is what the ACK frame said, in microseconds; the frame's own field is in
/// the peer's exponent and decoding it is the connection's job, not this one's.
///
/// One round of loss is one congestion signal however many packets it covers, and a round
/// spanning more than `persistent` probe timeouts is persistent congestion (§7.6).
pub fn State::on_ack(
  self : State,
  frame : @frame.Frame,
  now : Int64,
  ack_delay~ : Int64,
) -> Array[Int64] raise @frame.Refused {
  let ranges = frame.acked()
  if ranges.length() == 0 {
    return []
  }
  let mut largest = -1L
  for r in ranges {
    if r.1.reinterpret_as_int64() > largest {
      largest = r.1.reinterpret_as_int64()
    }
  }
  let signed = ranges.map(r => {
    (r.0.reinterpret_as_int64(), r.1.reinterpret_as_int64())
  })
  let was = self.flight.largest_acked()
  let sample_at = self.flight.time_of(largest)
  let freed = self.flight.on_ack(signed)
  self.control.on_ack_at(freed, now~)
  if freed > 0L {
    self.pto_count = 0
  }
  // Only the largest newly acknowledged packet gives a usable round-trip sample: an
  // older one's ACK may have been sitting in the peer's queue for an unknown while.
  match sample_at {
    Some(at) =>
      if largest > was {
        self.rtt.sample(now - at, ack_delay~, policy=self.policy)
        self.control.on_rtt(sample=now - at, now~)
      }
    None => ()
  }
  self.detect_loss(now, self.loss_delay(now))
}

///|
/// Detect time-threshold loss between ACKs (RFC 9002 §6.1.2, §6.2).
/// Only packets below the largest ACK are eligible. The flight preserves
/// send order, so the common idle tick only checks the oldest packet.
/// Returns the packets to retransmit, or None when no loss timer expired.
/// A timeout here neither acknowledges bytes nor advances the PTO backoff.
pub fn State::on_loss_timeout(self : State, now : Int64) -> Array[Int64]? {
  guard self.rtt.sampled && !self.flight.packets.is_empty() else { return None }
  let first = self.flight.packets[0]
  guard first.pn < self.flight.largest_acked else { return None }
  let delay = self.loss_delay(now)
  // A retry can expire just before a slightly older first transmission.
  // Keep the O(1) check outside that narrow interval.
  if now - first.at < delay &&
    (
      self.flight.retry.is_empty() ||
      now - first.at < self.rtt.threshold(policy=self.policy)
    ) {
    return None
  }
  let lost = self.detect_loss(now, delay)
  if lost.is_empty() {
    None
  } else {
    Some(lost)
  }
}

///|
fn State::detect_loss(self : State, now : Int64, delay : Int64) -> Array[Int64] {
  let lost = self.flight.lost_after(
    now,
    if now < self.reorder_until {
      self.reorder_packets
    } else {
      self.policy.packets
    },
    delay,
    if self.flight.retry.is_empty() {
      delay
    } else {
      self.rtt.threshold(policy=self.policy)
    },
  )
  if lost.length() > 0 {
    let mut earliest = lost[0].at
    // Only a consecutive run of losses proves there was no delivery
    // between its endpoints. A gap may have been ACKed on a prior tick.
    let mut start = earliest
    let mut previous = lost[0].pn
    let mut longest = 0L
    for p in lost {
      self.control.on_lost(p.size)
      if p.at < earliest {
        earliest = p.at
      }
      if p.pn - previous > 1L {
        start = p.at
      }
      if p.at - start > longest {
        longest = p.at - start
      }
      previous = p.pn
    }
    self.control.on_congestion(at=earliest, now~)
    // §7.6.2: nothing got through across a span longer than a congestion period, and
    // two lost packets are the least that can bound such a span.
    if longest > self.rtt.pto(policy=self.policy) * self.policy.persistent {
      self.reorder_until = -1L
      self.flight.retry.clear()
      self.control.on_persistent()
    }
  }
  lost.map(p => p.pn)
}

///|
/// Whether `bytes` more may go out without exceeding the congestion window.
pub fn State::can_send(self : State, bytes : Int64) -> Bool {
  can_send(self.control, bytes)
}

///|
/// The congestion window in bytes.
pub fn State::window(self : State) -> Int64 {
  self.control.window()
}

///|
/// The bytes currently in flight.
pub fn State::in_flight(self : State) -> Int64 {
  self.control.in_flight()
}

///|
/// The round-trip estimate this space has built.
pub fn State::rtt(self : State) -> Rtt {
  self.rtt
}

///|
/// The rate to pace at, in bytes per microsecond (RFC 9002 §7.7): what the controller says when
/// it models the path, else the window over one and a quarter round trips, which is what keeps
/// a window from arriving as a burst.
pub fn State::pacing_rate(self : State) -> Double {
  if self.control.pacing_rate() is Some(rate) && rate > 0.0 {
    return rate
  }
  let smoothed = if self.rtt.smoothed() > 0L {
    self.rtt.smoothed()
  } else {
    self.policy.initial_rtt
  }
  self.control.window().to_double() / (smoothed.to_double() * 1.25)
}

///|
/// The probe timeout in microseconds, before backoff.
pub fn State::pto(self : State) -> Int64 {
  self.rtt.pto(policy=self.policy)
}

///|
/// How many probe timeouts have fired without an acknowledgement since the last one that
/// did — the backoff exponent.
pub fn State::pto_count(self : State) -> Int32 {
  self.pto_count
}

///|
/// When the probe timer fires: the last ack-eliciting packet's send time plus the timeout
/// backed off by `2^pto_count` (RFC 9002 §6.2.1). `None` when nothing is outstanding,
/// which is the timer disarmed.
pub fn State::pto_deadline(self : State) -> Int64? {
  if self.flight.packets.is_empty() {
    None
  } else {
    Some(self.last_sent + self.pto() * exp2(self.pto_count))
  }
}

///|
/// The probe timer fired (RFC 9002 §6.2.4): back off for the next arming. Sending the
/// probes is the caller's, because what to put in them is the connection's business.
pub fn State::on_pto(self : State) -> Unit {
  self.pto_count = self.pto_count + 1
}

///|
/// The packet numbers still outstanding.
pub fn State::outstanding(self : State) -> Array[Int64] {
  self.flight.outstanding()
}

///|
/// Two to the `n`, by doubling: the backoff multiplier is small and a shift on `Int64`
/// would need `n` bounded anyway.
fn exp2(n : Int32) -> Int64 {
  let mut r = 1L
  for _i = 0; _i < n; _i = _i + 1 {
    r = r * 2L
  }
  r
}

///|
pub extend Sent with Debug::{to_repr}

///|
pub extend Sent with Eq::{not_equal, equal}

///|
pub impl Control for NewReno with fn on_new_path(self) {
  let fresh = NewReno::new(policy=self.policy)
  self.window = fresh.window
  self.ssthresh = fresh.ssthresh
  self.recovery = fresh.recovery
}
