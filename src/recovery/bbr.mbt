// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0
// Modified by websprit for LunaCast. See NOTICE.

// BBR (Bottleneck Bandwidth and Round-trip propagation time): the window is the path's
// bandwidth-delay product times a gain that walks through startup, drain, probe-bandwidth
// and probe-RTT. It models the pipe rather than counting acknowledgements, so a loss is not
// its congestion signal — a loss does not halve the window the way NewReno's does, and a
// connection whose bottleneck buffer is shallow keeps its rate. It implements the same
// `Control` contract as NewReno and CUBIC.

///|
/// Where a BBR sender is in its bandwidth-probing cycle.
#derive(Eq, Debug)
pub(all) enum Mode {
  /// Grow the window 2.885× per round until the delivered rate stops rising.
  Startup
  /// Drain the queue startup built, down to the bandwidth-delay product.
  Drain
  /// Walk the gain around 1 to probe for more bandwidth, then yield it.
  ProbeBw
  /// Use a reduced window for a fresh round-trip sample. Without a stable model,
  /// use the four-datagram floor.
  ProbeRtt
}

///|
/// The startup gain, `2/ln(2)` (BBR's high gain), rounded.
let startup_gain : Double = 2.885

///|
/// The probe-bandwidth gain for a cycle position: 1.25 to probe, 0.75 to yield, then 1 while
/// the estimate is held. BBR's cycle is eight rounds long, one per position, and the two ends
/// are where the bandwidth estimate is tested (draft-cardwell-iccrg-bbr §4.3).
fn probe_gain(index : Int32) -> Double {
  match index % 8 {
    0 => 1.25
    1 => 0.75
    _ => 1.0
  }
}

///|
/// How much of the bandwidth-delay product the window holds: BBR gives the window twice the
/// model while probing and once while draining, so a queue it built can empty. The pacing gain
/// and the window gain are different numbers on purpose — pacing says how fast to send, the
/// window says how much may be outstanding.
fn cwnd_gain(mode : Mode) -> Double {
  match mode {
    Startup => startup_gain
    Drain => 1.0
    ProbeBw => 2.0
    ProbeRtt => 1.0
  }
}

///|
/// How long BBR holds a reduced window so the path can drain and a fresh round-trip
/// minimum can be sampled (draft-cardwell-iccrg-bbr §4.4). 200 milliseconds, as BBR uses.
let probe_rtt_period : Int64 = 200_000L

///|
/// The minimum number of datagrams while sampling the round trip. Four packets is BBR's
/// floor for the stay: enough for the peer's acknowledgement to come back, small enough that
/// the queue empties.
let probe_rtt_datagrams : Int64 = 4L

///|
/// A BBR congestion controller, an implementation of `Control`.
pub struct Bbr {
  mut window : Int64
  mut in_flight : Int64
  /// The estimated peak delivery rate, in bytes per microsecond.
  mut btl_bw : Double
  /// The smallest round trip seen, in microseconds; the initial RTT until one arrives.
  mut min_rtt : Int64
  /// When `min_rtt` last improved or was refreshed by a completed probe, -1 until sampled.
  mut min_rtt_at : Int64
  mut mode : Mode
  /// Bytes acknowledged in total, the numerator of a delivery-rate sample.
  mut delivered : Int64
  /// The start of the delivery interval, -1 before the first timed ACK or RTT sample.
  mut sample_at : Int64
  mut sample_delivered : Int64
  /// The bandwidth at the last startup round that still rose, and how many rounds since.
  mut full_bw : Double
  mut full_bw_count : Int32
  // Send time of the newest RTT-producing packet and the last Startup
  // decision, in the same monotonic clock as the delivery samples.
  priv mut latest_ack_sent_at : Int64
  priv mut startup_round_at : Int64
  priv mut startup_round_end : Int64
  mut cycle : Int32
  mut cycle_at : Int64
  priv mut probe_loss : Bool
  priv mut lost_bytes : Int64
  priv mut recovery_rate : Double
  priv mut recovery_samples : Int32
  priv mut recovery_peak : Double
  priv mut resumed : Bool
  priv mut resume_startup : Bool
  priv mut probe_rtt_window : Int64
  mut probe_rtt_at : Int64
  /// Whether a round-trip sample arrived during the probe-RTT stay, which is what lets it end.
  mut probe_rtt_done : Bool
  policy : Policy
}

///|
fn bbr_initial_window(policy : Policy) -> Int64 {
  let two = 2L * policy.datagram
  let ten = 10L * policy.datagram
  let floor = if two > 14_720L { two } else { 14_720L }
  if ten < floor {
    ten
  } else {
    floor
  }
}

///|
/// A fresh BBR controller at RFC 9002 §7.2's initial window, in startup.
pub fn Bbr::new(policy~ : Policy = policy) -> Bbr {
  {
    window: bbr_initial_window(policy),
    in_flight: 0,
    btl_bw: 0.0,
    min_rtt: policy.initial_rtt,
    min_rtt_at: -1,
    mode: Startup,
    delivered: 0,
    sample_at: -1,
    sample_delivered: 0,
    full_bw: 0.0,
    full_bw_count: 0,
    latest_ack_sent_at: -1,
    startup_round_at: -1,
    startup_round_end: 0,
    cycle: 0,
    cycle_at: 0,
    probe_loss: false,
    lost_bytes: 0L,
    recovery_rate: 0.0,
    recovery_samples: 0,
    recovery_peak: 0.0,
    resumed: false,
    resume_startup: false,
    probe_rtt_window: 0,
    probe_rtt_at: 0,
    probe_rtt_done: false,
    policy,
  }
}

///|
/// The smallest window the controller will set (RFC 9002 §7.2).
pub fn Bbr::minimum(self : Bbr) -> Int64 {
  2L * self.policy.datagram
}

///|
/// Where the controller is in its probing cycle.
pub fn Bbr::mode(self : Bbr) -> Mode {
  self.mode
}

///|
/// The estimated peak delivery rate, in bytes per microsecond.
pub fn Bbr::bandwidth(self : Bbr) -> Double {
  self.btl_bw
}

///|
/// The smallest round trip seen, in microseconds.
pub fn Bbr::min_rtt(self : Bbr) -> Int64 {
  self.min_rtt
}

///|
/// The gain the current mode applies to the bandwidth-delay product when pacing.
fn Bbr::gain(self : Bbr) -> Double {
  match self.mode {
    Startup => startup_gain
    Drain => 1.0 / startup_gain
    ProbeBw => probe_gain(self.cycle)
    ProbeRtt => 1.0
  }
}

///|
/// The bandwidth-delay product in bytes: how much the path can hold in flight at once at the
/// best rate and the smallest round trip seen.
pub fn Bbr::bdp(self : Bbr) -> Int64 {
  (self.btl_bw * self.min_rtt.to_double()).to_int64()
}

///|
/// The window the model asks for: the bandwidth-delay product times the mode's window gain,
/// three datagrams of headroom, floored at the minimum. A loss leaves it unchanged, which is
/// what tells BBR from NewReno. A periodic RTT probe uses a reduced window
/// fixed at entry, with four datagrams as the floor.
pub fn Bbr::target(self : Bbr) -> Int64 {
  // The initial window stands until a complete delivery interval gives a usable rate.
  if self.mode == Startup && self.btl_bw == 0.0 {
    return self.window
  }
  if self.mode == ProbeRtt {
    let floor = self.minimum()
    let window = probe_rtt_datagrams * self.policy.datagram
    return self.probe_rtt_window.max(window).max(floor)
  }
  let scaled = (self.bdp().to_double() * cwnd_gain(self.mode)).to_int64()
  let want = scaled + 3L * self.policy.datagram
  let floor = self.minimum()
  if want > floor {
    want
  } else {
    floor
  }
}

///|
/// The defaulted methods of `Control` this controller inherits, named so the promotion to
/// methods on `Bbr` is explicit rather than implied by the impl.
pub extend Bbr with Control::{on_new_path}

///|
pub impl Control for Bbr with fn window(self) {
  self.window
}

///|
pub impl Control for Bbr with fn in_flight(self) {
  self.in_flight
}

///|
pub impl Control for Bbr with fn on_sent(self, size) {
  if self.in_flight == 0L && size > 0L {
    self.resumed = true
    self.recovery_samples = 0
  }
  self.in_flight = self.in_flight + size
}

///|
pub impl Control for Bbr with fn on_ack(self, size) {
  if size > 0L {
    self.resumed = false
  }
  self.in_flight = if self.in_flight > size {
    self.in_flight - size
  } else {
    0L
  }
}

///|
pub impl Control for Bbr with fn on_lost(self, size) {
  if self.mode == ProbeBw && size > 0L {
    self.lost_bytes += size
  }
  self.in_flight = if self.in_flight > size {
    self.in_flight - size
  } else {
    0L
  }
}

///|
/// A single lost or reordered packet says little about available bandwidth.
/// on_lost accounts for its bytes. Startup ends on a delivery plateau.
pub impl Control for Bbr with fn on_congestion(self, at~, now~) {
  ignore(at)
  ignore(now)
  if self.mode == ProbeBw && self.gain() > 1.0 {
    self.probe_loss = true
  }
}

///|
/// Persistent congestion is the one loss that resets the model: the path is not delivering,
/// so the window drops to the minimum and a fresh round-trip minimum is taken.
pub impl Control for Bbr with fn on_persistent(self) {
  self.window = self.minimum()
  self.btl_bw = 0.0
  self.full_bw = 0.0
  self.full_bw_count = 0
  self.latest_ack_sent_at = -1L
  self.startup_round_at = -1L
  self.startup_round_end = 0L
  self.mode = ProbeRtt
  self.probe_loss = false
  self.lost_bytes = 0L
  self.recovery_rate = 0.0
  self.recovery_samples = 0
  self.resumed = false
  self.resume_startup = true
  self.probe_rtt_window = 0L
  self.sample_at = -1L
  self.probe_rtt_done = false
}

///|
/// The first timed ACK or RTT starts a delivery interval. Persistent congestion also
/// starts a probe, but its callback has no clock, so time that probe from here too.
fn Bbr::start_sampling(self : Bbr, now : Int64) -> Unit {
  self.sample_at = now
  self.sample_delivered = self.delivered
  if self.mode == ProbeRtt {
    self.probe_rtt_at = now
  }
}

///|
/// An ACK-only packet can be the largest acknowledged packet, in which
/// case State cannot take a new RTT sample. Once delivery passes all bytes
/// outstanding here, some data from a later flight must have arrived.
/// Losses cannot advance this fallback because only ACKs add to delivered.
fn Bbr::begin_startup_round(self : Bbr, now : Int64) -> Unit {
  self.startup_round_at = now
  self.startup_round_end = self.delivered + self.in_flight
}

///|
/// A compressed ACK train can leave a peak too high for steady delivery
/// to qualify for any recovery allowance. Borrow MsQuic's ten-round
/// horizon, but require consecutive loaded intervals: this sender has no
/// per-packet app-limited marker. Only the maximum and count are needed.
fn Bbr::observe_recovery_peak(
  self : Bbr,
  rate : Double,
  bytes : Int64,
  recovering : Bool,
) -> Unit {
  guard recovering &&
    rate < 0.75 * self.btl_bw &&
    bytes >= 4L * self.policy.datagram &&
    self.in_flight >= self.minimum().max(self.bdp() / 2L) else {
    self.recovery_samples = 0
    return
  }
  if self.recovery_samples == 0 || rate > self.recovery_peak {
    self.recovery_peak = rate
  }
  self.recovery_samples += 1
  if self.recovery_samples == 10 {
    // Keep one high-gain probe of headroom above the best delivery and
    // never take more than one eighth off the model in a single step.
    self.btl_bw = (self.btl_bw * 0.875).max(self.recovery_peak * probe_gain(0))
    self.recovery_samples = 0
  }
}

///|
/// An acknowledgement at a known time: out of flight, into the delivery-rate sample, and the
/// window recomputed from the model.
pub impl Control for Bbr with fn on_ack_at(self, size, now~) {
  // A duplicate ACK cannot complete a delivery round.
  if size == 0L {
    return
  }
  self.in_flight = if self.in_flight > size {
    self.in_flight - size
  } else {
    0L
  }
  self.delivered = self.delivered + size
  // A drained path already provided the quiet period ProbeRTT seeks.
  // Restart the delivery interval and let the next RTT sample refresh the
  // minimum. Counting idle time as delivery can stall the first media burst.
  if self.resumed &&
    self.mode != ProbeRtt &&
    self.min_rtt_at >= 0L &&
    now - self.sample_at > 2L * self.min_rtt {
    if now - self.min_rtt_at > 10_000_000L {
      self.min_rtt_at = -1L
      self.sample_at = -1L
    } else if self.mode == Startup &&
      now - self.sample_at >= probe_rtt_period &&
      self.delivered - size < bbr_initial_window(self.policy) {
      // A subscriber can finish its control exchange just under ten
      // seconds before media arrives. The empty pipe was already quiet
      // for a full probe period. Keep the still-valid minimum and give
      // the first flight a fresh sampling interval. Otherwise ProbeRTT
      // can interrupt Startup and then pace at the control exchange rate.
      self.min_rtt_at = now
      self.full_bw_count = 0
      self.sample_at = -1L
    }
  }
  self.resumed = false
  if self.sample_at < 0L {
    self.start_sampling(now)
  }
  let elapsed = now - self.sample_at
  // A four-packet probe cannot establish capacity for an unfinished
  // Startup or after persistent congestion reset the bandwidth model.
  let restarting = self.mode == ProbeRtt && self.resume_startup
  if !restarting && elapsed >= self.min_rtt && elapsed > 0L {
    let bytes = self.delivered - self.sample_delivered
    let rate = bytes.to_double() / elapsed.to_double()
    // Retransmissions consume pacing tokens. Only consecutive busy
    // delivery rounds with measured loss and no RTT inflation qualify
    // for a larger allowance. Never add it to the bandwidth model.
    let continuing = self.recovery_rate > 0.0
    self.recovery_rate = 0.0
    let recovering = self.mode == ProbeBw &&
      elapsed <= 2L * self.min_rtt &&
      self.lost_bytes > 0L &&
      self.lost_bytes <= bytes / 2L
    self.observe_recovery_peak(rate, bytes, recovering)
    if recovering && rate >= 0.75 * self.btl_bw {
      let lost_rate = self.lost_bytes.to_double() / elapsed.to_double()
      let limit = if continuing { rate / 5.0 } else { rate / 8.0 }
      self.recovery_rate = if lost_rate < limit { lost_rate } else { limit }
    }
    self.lost_bytes = 0L
    if rate > self.btl_bw {
      self.btl_bw = rate
    }
    self.sample_delivered = self.delivered
    self.sample_at = now
    // A small control exchange can overlap another one while subscribers
    // join. Neither this nor a small, drained flight establishes capacity.
    let sparse = (
        self.in_flight == 0L && bytes < bbr_initial_window(self.policy)
      ) ||
      bytes + self.in_flight < self.policy.datagram
    if self.mode == Startup && !sparse {
      if self.btl_bw >= self.full_bw * 1.25 {
        self.full_bw = self.btl_bw
        self.full_bw_count = 0
        self.begin_startup_round(now)
      } else if self.latest_ack_sent_at < 0L ||
        self.latest_ack_sent_at > self.startup_round_at ||
        self.delivered > self.startup_round_end {
        // As in MsQuic, only a new flight can prove a plateau. A train
        // of delayed ACKs can span several minimum RTTs. Controls driven
        // without packet RTT feedback retain the timed fallback.
        self.begin_startup_round(now)
        self.full_bw_count = self.full_bw_count + 1
        if self.full_bw_count >= 3 {
          self.mode = Drain
        }
      }
    }
  }
  // ProbeRTT: ten seconds without a fresher round-trip minimum means the path's queue has
  // grown into every sample, so the window drops and waits for a clean one (§4.4).
  if self.btl_bw > 0.0 &&
    self.min_rtt_at >= 0L &&
    self.mode != ProbeRtt &&
    now - self.min_rtt_at > 10_000_000L {
    // Four packets alone can starve active streams for the whole probe.
    // Drain to at most half of both the modeled pipe and the observed
    // pre-ACK flight, subject to the floor. Freeze that cap before RTT
    // sampling starts. Startup and persistent resets lack a stable model.
    self.probe_rtt_window = if self.mode == ProbeBw {
      self.bdp().min(self.in_flight + size) / 2L
    } else {
      0L
    }
    self.resume_startup = self.mode == Startup
    self.mode = ProbeRtt
    self.probe_loss = false
    self.recovery_samples = 0
    self.probe_rtt_at = now
    self.probe_rtt_done = false
  }
  match self.mode {
    Startup => ()
    Drain =>
      // The queue startup built is gone once what is in flight fits the model.
      if self.in_flight <= self.bdp() {
        self.mode = ProbeBw
        // Enter at a gain of 1: the bandwidth was just measured, so probe from there.
        self.cycle = 2
        self.cycle_at = now
      }
    ProbeBw => {
      // Give an underfilled high-gain probe one extra RTT, unless it
      // encountered loss. Stop yielding as soon as the pipe has drained.
      let age = now - self.cycle_at
      let gain = self.gain()
      let bdp = self.bdp()
      let hold = gain > 1.0 &&
        !self.probe_loss &&
        self.in_flight + size < bdp + bdp / 4L &&
        age < 2L * self.min_rtt
      if (age >= self.min_rtt && !hold) || (gain < 1.0 && self.in_flight <= bdp) {
        self.cycle = (self.cycle + 1) % 8
        self.cycle_at = now
        self.probe_loss = false
      }
    }
    ProbeRtt =>
      // It ends when the stay is over and a sample has arrived; a path that says nothing keeps
      // the window small, which is the safe direction.
      if now - self.probe_rtt_at >= probe_rtt_period && self.probe_rtt_done {
        self.min_rtt_at = now
        if restarting {
          self.mode = Startup
          self.resume_startup = false
          self.full_bw_count = 0
          self.begin_startup_round(now)
          self.start_sampling(now)
        } else {
          self.mode = ProbeBw
          self.cycle = 2
          self.cycle_at = now
        }
      }
  }
  let target = self.target()
  if self.mode == Startup {
    // Sparse control ACKs must not shrink the initial flight. A compressed
    // ACK train can grow the window by at most the bytes it delivered.
    // A small setup exchange can leave the model below the initial
    // window. Credit a busy first flight byte for byte until a window
    // has been delivered. Losses and drained control ACKs earn nothing.
    let initial = bbr_initial_window(self.policy)
    if self.window < initial {
      let grown = self.window + size
      self.window = if grown < initial { grown } else { initial }
    } else if self.btl_bw > 0.0 &&
      self.min_rtt_at >= 0L &&
      self.in_flight > 0L &&
      self.in_flight + size >= self.policy.datagram &&
      self.delivered < initial {
      self.window += size
    } else if target > self.window {
      let grown = self.window + size
      self.window = if target < grown { target } else { grown }
    }
  } else {
    self.window = target
  }
}

///|
/// A round-trip sample: keep the smallest, and note when it was taken so probe-RTT knows how
/// long the path has gone without a fresher one.
pub impl Control for Bbr with fn on_rtt(self, sample~, now~) {
  if sample <= 0L {
    return
  }
  // State supplies the raw (unadjusted) RTT of the largest newly
  // acknowledged packet immediately after on_ack_at.
  if self.mode == Startup &&
    self.delivered > 0L &&
    now - sample > self.latest_ack_sent_at {
    self.latest_ack_sent_at = now - sample
  }
  if sample > self.min_rtt + self.min_rtt / 2L {
    self.recovery_rate = 0.0
    self.recovery_samples = 0
  }
  if self.sample_at < 0L {
    self.start_sampling(now)
  }
  // The old minimum may no longer be reachable after the path changes. Start a fresh
  // minimum with the first sample of this probe and keep the smallest during the stay.
  let first_probe_sample = self.mode == ProbeRtt && !self.probe_rtt_done
  if self.min_rtt_at < 0L || first_probe_sample || sample < self.min_rtt {
    self.min_rtt = sample
    self.min_rtt_at = now
    if self.mode == ProbeRtt {
      // A clean sample during the stay is what it was waiting for; the stay still runs its
      // 200 milliseconds, so the queue has time to empty.
      self.probe_rtt_done = true
    }
  }
}

///|
/// Pace at the bottleneck rate times the mode's gain. During startup allow
/// the initial flight per minimum RTT as a floor before applying the
/// startup gain, even for small control samples. Until a sample arrives State uses its
/// window-based fallback (RFC 9002 §7.7).
pub impl Control for Bbr with fn pacing_rate(self) {
  if self.btl_bw <= 0.0 {
    None
  } else {
    let gain = self.gain()
    let rate = self.btl_bw * gain
    if self.mode == Startup && self.min_rtt > 0L {
      let initial = bbr_initial_window(self.policy).to_double() /
        self.min_rtt.to_double()
      let floor = initial * startup_gain
      Some(if rate > floor { rate } else { floor })
    } else if self.mode == ProbeBw &&
      gain == 1.0 &&
      self.recovery_rate > 0.0 &&
      self.in_flight > 0L &&
      self.in_flight <= self.bdp() * 3L / 2L {
      Some(rate + self.recovery_rate)
    } else {
      Some(rate)
    }
  }
}

///|
pub extend Bbr with Control::{
  window,
  in_flight,
  on_sent,
  on_ack,
  on_ack_at,
  on_lost,
  on_congestion,
  on_persistent,
  on_rtt,
  pacing_rate,
}

///|
pub extend Mode with Debug::{to_repr}

///|
pub extend Mode with Eq::{not_equal, equal}

///|
pub impl Control for Bbr with fn on_new_path(self) {
  let fresh = Bbr::new(policy=self.policy)
  self.window = fresh.window
  self.btl_bw = fresh.btl_bw
  self.min_rtt = fresh.min_rtt
  self.min_rtt_at = fresh.min_rtt_at
  self.mode = fresh.mode
  self.delivered = fresh.delivered
  self.sample_at = fresh.sample_at
  self.sample_delivered = fresh.sample_delivered
  self.full_bw = fresh.full_bw
  self.full_bw_count = fresh.full_bw_count
  self.latest_ack_sent_at = fresh.latest_ack_sent_at
  self.startup_round_at = fresh.startup_round_at
  self.startup_round_end = fresh.startup_round_end
  self.cycle = fresh.cycle
  self.cycle_at = fresh.cycle_at
  self.lost_bytes = 0L
  self.recovery_rate = 0.0
  self.recovery_samples = 0
  self.probe_loss = false
  self.resumed = false
  self.resume_startup = false
  self.probe_rtt_window = fresh.probe_rtt_window
  self.probe_rtt_at = fresh.probe_rtt_at
  self.probe_rtt_done = fresh.probe_rtt_done
}
