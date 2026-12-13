// SPDX-License-Identifier: Apache-2.0

///|
test "higher stream priorities go first and ties rotate without changing offsets" {
  let s = @conn.Sender::new(128UL, 128UL, 1200L, 25000L, 1000L, 2UL)
  s.queue_stream(2UL, b"lo")
  s.queue_stream(6UL, b"abcd")
  s.queue_stream(10UL, b"ef")
  s.queue_fin(2UL)
  s.queue_fin(6UL)
  s.queue_fin(10UL)
  s.set_stream_priority(2UL, -2)
  s.set_stream_priority(6UL, -1)
  s.set_stream_priority(10UL, -1)
  assert_true(
    s.poll_send(0L).unwrap().1[0]
    is Stream(id=6UL, offset=0UL, data=b"ab", fin=false),
  )
  assert_true(
    s.poll_send(0L).unwrap().1[0]
    is Stream(id=10UL, offset=0UL, data=b"ef", fin=true),
  )
  assert_true(
    s.poll_send(0L).unwrap().1[0]
    is Stream(id=6UL, offset=2UL, data=b"cd", fin=true),
  )
  assert_true(
    s.poll_send(0L).unwrap().1[0]
    is Stream(id=2UL, offset=0UL, data=b"lo", fin=true),
  )
}
