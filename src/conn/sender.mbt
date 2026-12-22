// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0
// Modified by websprit for LunaCast. See NOTICE.

// The QUIC send loop, assembled (RFC 9000 §13, RFC 9002): the deterministic core a connection
// drives to put stream data on the wire and recover from loss. It composes the stream scheduler
// (which stream sends how much, bounded by flow control), the loss-recovery state (RTT,
// congestion window, loss detection), and a record of what each packet carried. `poll_send`
// yields the next packet: control frames, then a retransmission or freshly scheduled data,
// charging the congestion window. `on_ack` clears acknowledged packets and re-queues whatever
// the ACK reveals as lost.

///|
/// How many bytes of control frames go in a packet beside its stream data. A STREAM frame is at
/// most `max_frame`, so this has to leave the frame and the ACK that may join it inside a datagram.
let control_room : Int32 = 64

///|
/// The congestion algorithm for an outgoing connection. Each path gets its own
/// controller under the same recovery policy.
#derive(Eq, Debug)
pub(all) enum Congestion {
  /// RFC 9002's loss-based controller, the default.
  NewReno
  /// Estimate capacity from delivery rate and round-trip time.
  Bbr
}

///|
fn Congestion::recovery(
  self : Congestion,
  policy : @recovery.Policy,
) -> @recovery.State {
  match self {
    NewReno => @recovery.State::new(policy~)
    Bbr => @recovery.State::new(policy~, control=@recovery.Bbr::new(policy~))
  }
}

///|
/// A run of a stream's bytes, kept until all of it is acknowledged. `live` counts what is not.
priv struct Part {
  offset : UInt64
  bytes : Bytes
  mut live : UInt64
}

///|
/// What is still held for one stream, and where the next write starts.
priv struct Held {
  parts : Array[Part]
  mut unacked : UInt64
  mut end : UInt64
  mut finished : Bool
  // A separate FIN carries no bytes. ACKs for all payload ranges alone
  // cannot retire its priority or prevent a later reset from cancelling it.
  mut fin_acked : Bool
}

///|
/// A server stream awaiting permission to open. Its payload stays in Held.
priv enum PendingUni {
  Write
  Reset(UInt64)
}

///|
/// A probe duplicates a frame without declaring its original packet lost. Every
/// copy shares one receipt. Only the newest copy may schedule another send,
/// but an ACK for any outstanding copy settles the frame.
priv struct Reliable[T] {
  value : T
  mut state : Delivery
  mut retransmission : Bool
}

///|
priv enum Delivery {
  Queued
  Sent(Int64)
  Settled
}

///|
fn[T] Reliable::carried_by(self : Reliable[T], pn : Int64) -> Bool {
  self.state is Sent(owner) && owner == pn
}

///|
/// What one packet carried, for the day it is lost.
priv struct Carried {
  chunks : Array[Reliable[@stream.Chunk]]
  control : Array[Reliable[@frame.Frame]]
}

///|
fn Carried::pending(self : Carried) -> Bool {
  self.chunks.any(c => !(c.state is Settled)) ||
  self.control.any(c => !(c.state is Settled))
}

///|
/// A packet declared lost is out of flight. Keep just its shared frame
/// receipts briefly so reordering can still cancel a redundant transmission.
priv struct LateReceipt {
  pn : Int64
  expires : Int64
  carried : Carried
}

///|
let max_late_receipts : Int32 = 64

///|
/// A connection's send state for one packet-number space.
pub struct Sender {
  sched : @stream.Scheduler
  congestion : Congestion
  recovery : @recovery.State
  priv held : Map[UInt64, Held]
  priv mut server_uni : UInt64
  priv pending_uni : Map[UInt64, PendingUni]
  priv control : Array[Reliable[@frame.Frame]]
  priv in_packet : Map[Int64, Carried]
  priv late : Array[LateReceipt]
  priv mut late_from : Int64
  priv retransmit : Array[Reliable[@stream.Chunk]]
  // Only streams with a nonzero priority need an entry, through FIN
  // acknowledgement or reset. The fair interval belongs to the connection
  // so repeated short-lived priorities cannot starve untagged work.
  priv mut priorities : Map[UInt64, Int32]?
  priv mut priority_turn : Int32
  priv mut stream_observer : ((UInt64, UInt64, Int32, Bool, Bool) -> Unit)?
  /// Datagrams queued for the next 1-RTT packet. They are never re-queued: RFC 9221 makes
  /// them unreliable, so a lost one is simply lost.
  priv datagrams : Array[Bytes]
  /// The largest DATAGRAM frame the peer will accept (its max_datagram_frame_size); zero
  /// means it accepts none.
  mut datagram_max : UInt64
  max_datagram : Int64
  mut next_pn : Int64
  mut ack_exponent : Int32
  mut probes : Int32
  /// RFC 9002 §7.7: the bucket the window is spread over instead of sent as a burst.
  priv pacer : @recovery.Pacer
}

///|
/// A fresh sender: `initial_max_data`/`initial_max_stream_data` are the peer's advertised flow
/// limits, `max_datagram_size` sizes the congestion window, `max_ack_delay`/`granularity` tune
/// the timers (microseconds), and `max_frame` caps a STREAM frame's payload.
pub fn Sender::new(
  initial_max_data : UInt64,
  initial_max_stream_data : UInt64,
  max_datagram_size : Int64,
  max_ack_delay : Int64,
  granularity : Int64,
  max_frame : UInt64,
  congestion~ : Congestion = NewReno,
) -> Sender {
  let policy = @recovery.Policy::new(
    datagram=max_datagram_size,
    ack_delay=max_ack_delay,
    granularity~,
  )
  {
    sched: @stream.Scheduler::new(
      @stream.Budget::new(initial_max_data, initial_max_stream_data),
      frame=max_frame,
    ),
    congestion,
    recovery: congestion.recovery(policy),
    held: Map([]),
    server_uni: max_streams,
    pending_uni: Map([]),
    control: [],
    in_packet: Map([]),
    late: [],
    late_from: 0L,
    retransmit: [],
    priorities: None,
    priority_turn: 0,
    stream_observer: None,
    datagrams: [],
    datagram_max: 0UL,
    max_datagram: max_datagram_size,
    next_pn: 0L,
    ack_exponent: 3,
    probes: 0,
    pacer: @recovery.Pacer::new(burst_bytes=burst_of(max_datagram_size)),
  }
}

///|
/// A further path inherits the algorithm and policy, and starts with its own
/// congestion window, RTT estimate and outstanding packets.
fn Sender::new_path_recovery(self : Sender) -> @recovery.State {
  self.congestion.recovery(self.recovery.policy)
}

///|
/// How many bytes may leave back to back before the pacing rate applies: ten datagrams, enough
/// for the ack clock to keep the pipe full without building a queue.
fn burst_of(datagram : Int64) -> Int64 {
  10L * datagram
}

///|
/// Skip the send counter past `pn`, so a packet this sender did not build — a driver's
/// ACK-only packet in the same space — does not collide with a number it later assigns. A
/// `pn` the sender is already past leaves it alone.
pub fn Sender::advance_past(self : Sender, pn : Int64) -> Unit {
  if pn >= self.next_pn {
    self.next_pn = pn + 1L
  }
}

///|
/// Retain a sending stream until the peer has both the bytes and the FIN.
fn Sender::hold(self : Sender, id : UInt64) -> Held {
  match self.held.get(id) {
    Some(h) => h
    None => {
      let h : Held = {
        parts: [],
        unacked: 0UL,
        end: 0UL,
        finished: false,
        fin_acked: false,
      }
      self.held[id] = h
      h
    }
  }
}

///|
/// A reservation from Client::open_stream has a scheduler entry but
/// no held bytes yet. A retired bidi retains only its opened marker.
fn Sender::bidi_retired(self : Sender, id : UInt64) -> Bool {
  @stream.is_bidi(id) &&
  self.sched.opened(id) &&
  !self.held.contains(id) &&
  !self.sched.streams.contains(id)
}

///|
/// Queue `bytes` of application data to send on stream `id`, after anything queued before.
pub fn Sender::queue_stream(self : Sender, id : UInt64, bytes : Bytes) -> Unit {
  guard bytes.length() > 0 && !self.bidi_retired(id) else { return }
  let held = self.hold(id)
  let size = bytes.length().to_uint64()
  held.parts.push({ offset: held.end, bytes, live: size, })
  held.end = held.end + size
  held.unacked += size
  if self.uni_blocked(id) {
    self.pending_uni[id] = Write
  } else {
    self.sched.queue(id, size)
  }
}

///|
/// RFC 9000 §4.6 limits stream numbers, not the number of active streams.
/// Keep blocked writes out of the scheduler so they spend no byte credit.
fn Sender::uni_blocked(self : Sender, id : UInt64) -> Bool {
  !@stream.is_bidi(id) &&
  !@stream.is_client(id) &&
  @stream.sequence(id) >= self.server_uni
}

///|
/// Initial transport parameters and MAX_STREAMS_UNI grant absolute credit.
/// Admit each waiting stream once, including a FIN without any payload.
fn Sender::on_max_server_uni(self : Sender, limit : UInt64) -> Unit {
  guard limit > self.server_uni else { return }
  self.server_uni = limit
  self.pending_uni.retain((id, pending) => {
    if @stream.sequence(id) >= limit {
      return true
    }
    match pending {
      Write => {
        let held = self.held[id]
        self.sched.queue(id, held.end)
        if held.finished {
          self.sched.queue_fin(id)
        }
      }
      Reset(code) =>
        self.queue_control(ResetStream(id~, error_code=code, final_size=0UL))
    }
    false
  })
}

///|
/// Adopt the peer's max_datagram_frame_size (RFC 9221 §3). Zero means the peer will not
/// receive datagrams, and `queue_datagram` refuses them.
pub fn Sender::on_peer_datagram(self : Sender, limit : UInt64) -> Unit {
  self.datagram_max = limit
}

///|
/// Queue an unreliable datagram for the next 1-RTT packet, answering whether it was taken.
/// It is refused when the peer advertised no datagram support, when it is larger than the
/// peer accepts, or when it would not fit a datagram beside the header, tag and a small ACK.
/// A datagram is never retransmitted.
pub fn Sender::queue_datagram(self : Sender, data : Bytes) -> Bool {
  let size = data.length().to_uint64()
  // The frame is a type byte, a length varint of at most eight, and the data.
  if self.datagram_max == 0UL || size + 9UL > self.datagram_max {
    return false
  }
  // Leave room for the short header, the AEAD tag, an ACK and control frames.
  let reserve : UInt64 = 128
  if size + reserve > self.max_datagram.reinterpret_as_uint64() {
    return false
  }
  self.datagrams.push(data)
  true
}

///|
/// How many datagrams are waiting for a packet.
pub fn Sender::pending_datagrams(self : Sender) -> Int32 {
  self.datagrams.length()
}

///|
/// Mark stream `id` finished.
pub fn Sender::queue_fin(self : Sender, id : UInt64) -> Unit {
  guard !self.bidi_retired(id) else { return }
  self.hold(id).finished = true
  if self.uni_blocked(id) {
    self.pending_uni[id] = Write
  } else {
    self.sched.queue_fin(id)
  }
}

///|
/// Queue a control frame to go out reliably: it is sent again if the packet carrying it is lost.
pub fn Sender::queue_control(self : Sender, frame : @frame.Frame) -> Unit {
  self.control.push({ value: frame, state: Queued, retransmission: false, })
}

///|
/// Raise the connection-wide send limit from a received MAX_DATA frame.
pub fn Sender::on_max_data(self : Sender, new_max : UInt64) -> Unit {
  self.sched.on_max_data(new_max)
}

///|
/// Raise stream `id`'s send limit from a received MAX_STREAM_DATA frame.
pub fn Sender::on_max_stream_data(
  self : Sender,
  id : UInt64,
  new_max : UInt64,
) -> Unit {
  self.sched.on_max_stream_data(id, new_max)
}

///|
/// Stop sending on stream `id`: nothing queued or lost on it goes out from now on, and a
/// RESET_STREAM tells the peer where it ended.
pub fn Sender::abandon(self : Sender, id : UInt64, code : UInt64) -> Unit {
  self.clear_priority(id)
  if self.pending_uni.contains(id) {
    self.held.remove(id)
    self.pending_uni[id] = Reset(code)
    return
  }
  guard self.held.remove_and_get(id) is Some(_) else { return }
  // RFC 9000 §4.5: a reset consumes the stream's final size against MAX_DATA.
  // Charge only scheduled bytes, never unsent writes or retransmissions.
  // Stream credit retains this offset after FIN retires the scheduler entry.
  let final_size = match self.sched.budget.streams.get(id) {
    Some(credit) => credit.sent()
    None => 0UL
  }
  self.sched.cancel(id)
  self.queue_control(ResetStream(id~, error_code=code, final_size~))
}

///|
/// How many bytes written to stream `id` the peer has not acknowledged yet.
pub fn Sender::buffered(self : Sender, id : UInt64) -> UInt64 {
  match self.held.get(id) {
    Some(h) => h.unacked
    None => 0UL
  }
}

///|
fn Sender::materialize(self : Sender, send : @stream.Chunk) -> @frame.Frame {
  let data = self.chunk_bytes(send)
  Stream(id=send.stream, offset=send.offset, fin=send.fin, data~)
}

///|
fn Sender::chunk_bytes(self : Sender, send : @stream.Chunk) -> Bytes {
  guard send.length > 0UL && self.held.get(send.stream) is Some(held) else {
    return b""
  }
  let stop = send.offset + send.length
  let mut out : FixedArray[Byte] = []
  let mut pos = 0
  for part in held.parts {
    if part.offset >= stop {
      break
    }
    let end = part.offset + part.bytes.length().to_uint64()
    if end <= send.offset {
      continue
    }
    let from = (send.offset.max(part.offset) - part.offset).to_int()
    let n = (stop.min(end) - part.offset).to_int() - from
    if n == send.length.to_int() {
      // A relayed MTU-sized write often matches one whole chunk.
      return part.bytes[from:from + n].to_owned()
    }
    if pos == 0 {
      out = FixedArray::make(send.length.to_int(), 0)
    }
    out.blit_from_bytes(pos, part.bytes, from, n)
    pos += n
  }
  // The new array is local. No mutable alias survives this conversion.
  out.unsafe_reinterpret_as_bytes()
}

///|
/// Keep oldest-first retransmission and round robin for all untagged
/// connections. Probes always use the original recovery order too.
fn Sender::next_chunk(self : Sender) -> Reliable[@stream.Chunk]? raise {
  if self.probes == 0 && self.priorities is Some(priorities) {
    let next = self.prioritized_chunk(priorities)
    if next is Some(_) {
      self.priority_turn = (self.priority_turn + 1) % 8
    }
    return next
  }
  while self.retransmit.length() > 0 {
    let chunk = self.retransmit.remove(0)
    if self.can_repeat(chunk) {
      self.observe_stream(chunk.value, true)
      return Some(chunk)
    }
  }
  guard self.sched.next() is Some(chunk) else { return None }
  Some(self.fresh_chunk(chunk))
}

///|
fn Sender::can_repeat(self : Sender, chunk : Reliable[@stream.Chunk]) -> Bool {
  chunk.state is Queued && self.held.contains(chunk.value.stream)
}

///|
fn Sender::fresh_chunk(
  self : Sender,
  chunk : @stream.Chunk,
) -> Reliable[@stream.Chunk] {
  self.observe_stream(chunk, false)
  { value: chunk, state: Queued, retransmission: false, }
}

///|
fn Sender::observe_stream(
  self : Sender,
  chunk : @stream.Chunk,
  repeat : Bool,
) -> Unit {
  if self.stream_observer is Some(observe) {
    observe(
      chunk.stream,
      chunk.offset,
      chunk.length.to_int(),
      chunk.fin,
      repeat,
    )
  }
}

///|
/// In-flight frames alone require no polling. Retransmissions and reliable
/// control frames can remain queued after the last stream has retired.
fn Sender::has_pending(self : Sender) -> Bool {
  self.sched.has_pending() ||
  !self.retransmit.is_empty() ||
  !self.control.is_empty() ||
  !self.datagrams.is_empty()
}

///|
/// A short STREAM retry need not wait for a full MTU of pacing credit.
/// Only quote a smaller cost if the next selection is known without
/// consuming any queue or rotating the priority scheduler. Retain the
/// normal datagram reservation for probes, controls and uncertain ties.
fn Sender::pacing_cost(self : Sender) -> Int64 {
  guard self.congestion is Bbr &&
    self.probes == 0 &&
    self.control.is_empty() &&
    self.datagrams.is_empty() &&
    !self.retransmit.is_empty() &&
    (
      self.priorities is None ||
      self.priority_turn == 7 ||
      (self.retransmit.length() == 1 && !self.sched.has_pending())
    ) else {
    return self.max_datagram
  }
  let first = self.retransmit[0]
  guard first.retransmission && self.can_repeat(first) else {
    return self.max_datagram
  }
  first.value.length.reinterpret_as_int64().max(64L).min(self.max_datagram)
}

///|
/// The next packet to send at `now`, or `None` when the congestion window is closed or nothing
/// is queued (RFC 9002 §7). Control frames go first, then one retransmission or one fresh chunk;
/// the packet is recorded in the recovery state and its contents remembered for retransmission.
/// A probe is sent whatever the window says, since it is how a sender whose whole window was lost
/// finds out (RFC 9002 §7.5), and is a PING when there is nothing else to carry.
pub fn Sender::poll_send(
  self : Sender,
  now : Int64,
  zero~ : Bool = false,
) -> (Int64, Array[@frame.Frame])? raise {
  let probing = self.probes > 0
  guard probing || self.has_pending() else { return None }
  guard self.recovery.can_send(1L) || probing else { return None }
  // A probe exists to find out whether anything gets through, so it is not paced.
  guard probing || self.pacer.allow(now, self.pacing_cost()) else {
    return None
  }
  let frames : Array[@frame.Frame] = []
  let carried : Carried = { chunks: [], control: [], }
  let mut size = 0
  while self.control.length() > 0 {
    if self.control[0].state is Settled {
      self.control.remove(0) |> ignore
      continue
    }
    // A 0-RTT packet may carry only what RFC 9000 §12.4's Table 3 lets it; anything else waits
    // for the handshake rather than making the packet illegal.
    if zero && !permitted_zero_rtt(self.control[0].value) {
      break
    }
    let cost = @frame.encode(self.control[0].value).length()
    if size > 0 && size + cost > control_room {
      break
    }
    let frame = self.control.remove(0)
    frame.state = Sent(self.next_pn)
    frames.push(frame.value)
    carried.control.push(frame)
    size = size + cost
  }
  if self.datagrams.length() > 0 {
    // A datagram goes beside the control frames but instead of a stream chunk: it is nearly
    // a datagram's worth of payload, so a chunk would push the packet over the path. It is
    // not recorded in `carried`, because a lost datagram is not sent again.
    let data = self.datagrams.remove(0)
    let frame : @frame.Frame = @frame.Datagram(data~)
    frames.push(frame)
    size = size + @frame.encode(frame).length()
  } else if self.next_chunk() is Some(chunk) {
    chunk.state = Sent(self.next_pn)
    let frame = self.materialize(chunk.value)
    frames.push(frame)
    carried.chunks.push(chunk)
    size = size + chunk.value.length.to_int()
  }
  if frames.length() == 0 && probing {
    frames.push(Ping)
    size = 1
  }
  guard frames.length() > 0 else { return None }
  if probing {
    self.probes = self.probes - 1
  }
  let pn = self.next_pn
  self.next_pn = self.next_pn + 1L
  if zero {
    self.late_from = self.next_pn
  }
  let retry = self.congestion is Bbr &&
    !probing &&
    !zero &&
    !carried.chunks.is_empty() &&
    carried.chunks[0].retransmission
  // A FIN-only retry still consumes a packet. Match the reservation floor
  // without counting padding as STREAM bytes in loss recovery.
  self.pacer.spend(
    now,
    if retry {
      size.to_int64().max(64L)
    } else {
      size.to_int64()
    },
  )
  if retry {
    self.recovery.on_stream_retry(pn, at=now, size=size.to_int64())
  } else {
    self.recovery.on_sent(pn, at=now, size=size.to_int64())
  }
  self.in_packet[pn] = carried
  Some((pn, frames))
}

///|
/// Put everything still in flight back in the queue, for the case where a packet space's keys
/// change under it: 0-RTT refused by the server has to go again as 1-RTT (RFC 9000 §4.6.2).
/// The congestion state is left alone; those packets come out of flight when they are declared
/// lost, so the window is not opened twice.
pub fn Sender::requeue_all(self : Sender) -> Unit {
  self.late.clear()
  self.late_from = self.next_pn
  for pn in self.in_packet.keys().collect() {
    self.requeue(pn, replay=true)
  }
  self.probes = 0
}

///|
/// Keep outstanding packets in flight across migration. Only packets sent
/// on the new path may create late receipts, even before the first ACK.
fn Sender::on_new_path(self : Sender) -> Unit {
  self.late.clear()
  self.late_from = self.next_pn
  self.recovery.on_new_path()
}

///|
/// Put what packet `pn` carried back in line.
fn Sender::requeue(
  self : Sender,
  pn : Int64,
  probe~ : Bool = false,
  replay~ : Bool = false,
) -> Unit {
  guard self.in_packet.get(pn) is Some(carried) else { return }
  if !probe {
    self.in_packet.remove(pn)
  }
  for chunk in carried.chunks {
    if chunk.carried_by(pn) {
      if !probe {
        chunk.retransmission = !replay
      }
      chunk.state = Queued
      self.retransmit.push(chunk)
    }
  }
  for frame in carried.control {
    if frame.carried_by(pn) {
      frame.state = Queued
      self.control.push(frame)
    }
  }
}

///|
/// Any acknowledged copy settles these frames, independently of flight accounting.
fn Sender::settle(self : Sender, carried : Carried) -> Unit {
  for frame in carried.control {
    frame.state = Settled
  }
  for item in carried.chunks {
    if item.state is Settled {
      continue
    }
    item.state = Settled
    let chunk = item.value
    guard self.held.get(chunk.stream) is Some(held) else { continue }
    let stop = chunk.offset + chunk.length
    for part in held.parts {
      if part.offset >= stop {
        break
      }
      let end = part.offset + part.bytes.length().to_uint64()
      let from = if chunk.offset > part.offset {
        chunk.offset
      } else {
        part.offset
      }
      let to = if stop < end { stop } else { end }
      if to > from {
        let acknowledged = to - from
        part.live -= acknowledged
        held.unacked -= acknowledged
      }
    }
    while held.parts.length() > 0 && held.parts[0].live == 0UL {
      held.parts.remove(0) |> ignore
    }
    if chunk.fin {
      held.fin_acked = true
    }
    if held.fin_acked && held.parts.length() == 0 {
      self.held.remove(chunk.stream)
      self.clear_priority(chunk.stream)
    }
  }
}

///|
/// Process a received ACK `frame` at `now`: clear acknowledged packets from the recovery state
/// and re-queue the contents of any packet the ACK reveals as lost, to be retransmitted by a
/// later `poll_send` (RFC 9002 §6). Raises on a malformed ACK.
pub fn Sender::on_ack(
  self : Sender,
  frame : @frame.Frame,
  now : Int64,
) -> Unit raise {
  let delay = match frame {
    Ack(delay~, ..) | AckEcn(delay~, ..) =>
      delay.reinterpret_as_int64() << self.ack_exponent
    _ => 0L
  }
  let acked = frame.acked()
  // Sender assigns packet numbers in increasing order. Walk only the part
  // of the flight this ACK can cover before recovery removes it. Validate
  // all ranges first and never iterate over absent packet numbers.
  let mut i = 0
  for packet in self.recovery.flight.packets {
    let pn = packet.pn.reinterpret_as_uint64()
    while i < acked.length() && acked[i].1 < pn {
      i += 1
    }
    if i == acked.length() {
      break
    }
    if acked[i].0 <= pn &&
      self.in_packet.remove_and_get(packet.pn) is Some(carried) {
      self.settle(carried)
    }
  }
  let lost = self.recovery.on_ack(frame, now, ack_delay=delay)
  if !self.late.is_empty() {
    // Settle first. A single ACK can invalidate several receipts for
    // the same frames, including earlier entries in this array.
    let largest = if acked.is_empty() {
      0UL
    } else {
      acked[acked.length() - 1].1
    }
    for receipt in self.late {
      let n = receipt.pn.reinterpret_as_uint64()
      if now < receipt.expires &&
        n <= largest &&
        acked.any(r => n >= r.0 && n <= r.1) &&
        receipt.carried.pending() {
        if self.congestion is Bbr {
          self.recovery.on_spurious_loss(receipt.pn, now)
        }
        self.settle(receipt.carried)
      }
    }
    self.late.retain(r => now < r.expires && r.carried.pending())
  }
  self.after_recovery(lost, now)
}

///|
/// Both an ACK and the loss timer can empty the flight or change pacing.
/// Keep receipts for reordering even if no further ACK triggered the loss.
fn Sender::after_recovery(
  self : Sender,
  lost : Array[Int64],
  now : Int64,
) -> Unit {
  if self.probes > 0 && self.recovery.flight.packets.is_empty() {
    self.probes = 0
  }
  // Accrue elapsed credit at the old rate. Applying a new ProbeBW gain
  // retroactively creates a burst or needlessly defers a ready retry.
  if self.congestion is Bbr {
    self.pacer.spend(now, 0L)
  }
  self.pacer.set_rate(self.recovery.pacing_rate())
  if !lost.is_empty() {
    // Two base PTOs, capped at two seconds even on a stalled path.
    let pto = self.recovery.pto()
    let expires = now + (if pto > 1_000_000L { 2_000_000L } else { 2L * pto })
    for pn in lost {
      if pn >= self.late_from &&
        self.in_packet.get(pn) is Some(carried) &&
        carried.pending() {
        if self.late.length() >= max_late_receipts {
          self.late.remove(0) |> ignore
        }
        self.late.push({ pn, expires, carried, })
      }
      self.requeue(pn)
    }
  }
}

///|
/// Run the loss timer before the probe timer at `now` (RFC 9002 §6.2).
/// Time-threshold losses queue paced retransmissions and return false.
/// If the PTO deadline has passed with
/// packets still outstanding, re-queue the contents of the two oldest packets that still hold any
/// as probes (§6.2.4 allows two, so one lost does not cost another timeout) — a later `poll_send`
/// puts them back on the wire — and back off the timer for the next arming. A packet that went out
/// again at an earlier timeout stays outstanding until an ACK settles it, which is why the oldest
/// alone will not do. A PTO itself neither declares packets lost nor reduces the
/// congestion window. Returns whether a probe was armed.
pub fn Sender::on_pto_timeout(self : Sender, now : Int64) -> Bool {
  if !self.late.is_empty() {
    self.late.retain(receipt => now < receipt.expires)
  }
  if self.recovery.on_loss_timeout(now) is Some(lost) {
    self.after_recovery(lost, now)
    return false
  }
  guard self.recovery.pto_deadline() is Some(deadline) else { return false }
  guard now >= deadline else { return false }
  let out = self.recovery.outstanding()
  guard out.length() > 0 else { return false }
  let oldest = out.filter(pn => {
    guard self.in_packet.get(pn) is Some(carried) else { return false }
    carried.chunks.any(c => c.carried_by(pn)) ||
    carried.control.any(c => c.carried_by(pn))
  })
  oldest.sort()
  for pn in oldest[:if oldest.length() < 2 { oldest.length() } else { 2 }] {
    self.requeue(pn, probe=true)
  }
  self.probes = 2
  self.recovery.on_pto()
  true
}

///|
/// The packet numbers still outstanding (sent, not yet acknowledged or declared lost).
pub fn Sender::outstanding(self : Sender) -> Array[Int64] {
  self.recovery.outstanding()
}

///|
/// The current congestion window (bytes).
pub fn Sender::window(self : Sender) -> Int64 {
  self.recovery.window()
}

///|
/// The rate this sender paces at, in bytes per microsecond; zero while it is unpaced.
pub fn Sender::pacing_rate(self : Sender) -> Double {
  self.pacer.rate()
}

///|
/// When the next datagram's worth of credit accrues, or `None` when it is there now. A driver
/// that got `None` from `poll_send` arms a timer on this and comes back.
pub fn Sender::paced_at(self : Sender, now : Int64) -> Int64? {
  self.pacer.next_at(now, self.max_datagram)
}

///|
/// A pacing deadline for a driver after `poll_send` returned `None`. An idle
/// sender waits for new work, a full window for ACKs or loss recovery, and
/// probes bypass pacing. `paced_at` remains the raw credit query.
pub fn Sender::send_wakeup_at(self : Sender, now : Int64) -> Int64? {
  guard self.probes == 0 && self.has_pending() && self.recovery.can_send(1L) else {
    return None
  }
  self.pacer.next_at(now, self.pacing_cost())
}
