// SPDX-License-Identifier: Apache-2.0

///|
/// Choose the local scheduling priority for stream `id`. Higher numbers
/// go first. Zero restores the default. Set this after the first nonempty
/// write and before polling to affect the first packet. Unknown and
/// retired streams are ignored. Existing credit and pacing limits apply.
///
/// ```mbt check
/// test {
///   let s = @conn.Sender::new(128UL, 128UL, 1200L, 25000L, 1000L, 32UL)
///   s.queue_stream(2UL, b"preview")
///   s.set_stream_priority(2UL, -1)
///   s.queue_stream(6UL, b"audio")
///   assert_true(s.poll_send(0L).unwrap().1[0] is Stream(id=6UL, ..))
/// }
/// ```
pub fn Sender::set_stream_priority(
  self : Sender,
  id : UInt64,
  priority : Int32,
) -> Unit {
  if priority == 0 {
    self.clear_priority(id)
    return
  }
  guard self.held.contains(id) else { return }
  match self.priorities {
    Some(ranks) => ranks[id] = priority
    None => self.priorities = Some(Map([(id, priority)]))
  }
}

///|
fn Sender::clear_priority(self : Sender, id : UInt64) -> Unit {
  if self.priorities is Some(ranks) {
    ranks.remove(id)
    if ranks.is_empty() {
      self.priorities = None
    }
  }
}

///|
/// Six out of eight turns prefer the highest priority across both queues.
/// The fourth turn always offers fresh streams ordinary round robin, and
/// the eighth lets the oldest retransmission advance. Idle queues lend
/// their opportunity to the other queue. A PTO bypasses this function.
fn Sender::prioritized_chunk(
  self : Sender,
  ranks : Map[UInt64, Int32],
) -> Reliable[@stream.Chunk]? raise {
  let retries = self.retransmit
  if !retries.is_empty() {
    // Loss, abandonment and late ACKs can invalidate entries anywhere.
    retries.retain(chunk => self.can_repeat(chunk))
  }
  if self.priority_turn == 3 || (self.priority_turn == 7 && retries.is_empty()) {
    if self.sched.next() is Some(chunk) {
      return Some(self.fresh_chunk(chunk))
    }
  }
  let mut at = 0
  if self.priority_turn != 7 {
    let mut best = None
    for i, chunk in retries {
      let rank = ranks.get_or_default(chunk.value.stream, 0)
      // Equal ranks keep the original retransmission order.
      if best is Some(prev) && rank <= prev {
        continue
      }
      best = Some(rank)
      at = i
    }
    if self.sched.next_priority(ranks, above?=best) is Some(chunk) {
      return Some(self.fresh_chunk(chunk))
    }
  }
  guard !retries.is_empty() else { return None }
  let chunk = retries.remove(at)
  self.observe_stream(chunk.value, true)
  Some(chunk)
}

///|
/// Set a local priority on an existing sending stream after a nonempty
/// write. See `Sender::set_stream_priority` for ordering and lifetime.
pub fn[A] Session::set_stream_priority(
  self : Session[A],
  id : UInt64,
  priority : Int32,
) -> Unit {
  self.sender.set_stream_priority(id, priority)
}

///|
/// Set a local priority on an existing sending stream after a nonempty
/// write. See `Sender::set_stream_priority` for ordering and lifetime.
pub fn Client::set_stream_priority(
  self : Client,
  id : UInt64,
  priority : Int32,
) -> Unit {
  self.sender.set_stream_priority(id, priority)
}
