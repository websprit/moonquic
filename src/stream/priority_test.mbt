// SPDX-License-Identifier: Apache-2.0

///|
test "a priority threshold cannot consume credit or promote a blocked stream" {
  let s = @stream.Scheduler::new(@stream.Budget::new(3UL, 0UL), frame=3UL)
  s.queue(2UL, 2UL)
  s.queue_fin(2UL)
  s.queue(6UL, 3UL)
  s.queue_fin(6UL)
  let ranks = Map([(2UL, 100), (6UL, 4)])
  s.on_max_stream_data(6UL, 3UL)
  assert_eq(s.next_priority(ranks, above=4), None)
  assert_eq(s.budget.available(6UL), 3UL)
  assert_eq(s.next_priority(ranks, above=3).unwrap().stream, 6UL)
  s.on_max_stream_data(2UL, 2UL)
  assert_eq(s.next_priority(ranks), None)
  s.queue_fin(10UL)
  let fin = s.next_priority(ranks).unwrap()
  assert_eq(fin.stream, 10UL)
  assert_true(fin.fin)
  assert_eq(fin.length, 0UL)
  s.on_max_data(5UL)
  assert_eq(s.next_priority(ranks).unwrap().stream, 2UL)
  assert_false(s.has_pending())
}

///|
test "priority and fair cursors survive cancellation and stream retirement" {
  let s = @stream.Scheduler::new(@stream.Budget::new(256UL, 64UL), frame=1UL)
  for id in [2UL, 6UL, 10UL, 14UL] {
    s.queue(id, 8UL)
  }
  let ranks = Map([(6UL, 2), (14UL, 2)])
  assert_eq(s.next_priority(ranks).unwrap().stream, 6UL)
  assert_eq(s.next().unwrap().stream, 2UL)
  s.cancel(2UL)
  assert_eq(s.next_priority(ranks).unwrap().stream, 14UL)
  assert_eq(s.next().unwrap().stream, 6UL)
  s.cancel(14UL)
  assert_eq(s.next_priority(ranks).unwrap().stream, 6UL)
  assert_eq(s.next().unwrap().stream, 10UL)
  s.cancel(6UL)
  s.cancel(10UL)
  assert_eq(s.next_priority(ranks), None)
}
