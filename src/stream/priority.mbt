// SPDX-License-Identifier: Apache-2.0

///|
/// Take one chunk from the highest eligible priority, round robin within
/// that priority. Missing IDs have priority zero. When an outstanding
/// retransmission has priority `above`, a fresh chunk must strictly exceed
/// it. A miss spends no credit and leaves both cursors unchanged.
///
/// Call `next` periodically for fair service across priority levels.
pub fn Scheduler::next_priority(
  self : Scheduler,
  priorities : Map[UInt64, Int32],
  above? : Int32,
) -> Chunk? raise Refused {
  guard self.has_pending() else { return None }
  let n = self.order.length()
  let mut best = above
  let mut chosen = -1
  let mut size = 0UL
  for k in 0..<n {
    let at = (self.priority_cursor + k) % n
    let id = self.order[at]
    let rank = priorities.get_or_default(id, 0)
    if best is Some(previous) && rank <= previous {
      continue
    }
    let out = self.streams[id]
    guard out.has_pending() else { continue }
    let take = min(min(out.pending, self.budget.available(id)), self.frame)
    if take == 0UL && out.pending > 0UL {
      continue
    }
    best = Some(rank)
    chosen = at
    size = take
  }
  guard chosen >= 0 else { return None }
  let out = self.streams[self.order[chosen]]
  Some(self.take_chunk(chosen, out, size, prioritized=true))
}
