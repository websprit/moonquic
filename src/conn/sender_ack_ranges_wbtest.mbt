// SPDX-License-Identifier: Apache-2.0

///|
test "flight accepts unordered ACK ranges with newer packets still in flight" {
  let flight = @recovery.Flight::new()
  for pn in 0..<9 {
    flight.on_sent(pn.to_int64(), at=0L, size=100L)
  }
  assert_eq(flight.on_ack([]), 0L)
  assert_eq(flight.largest_acked(), -1L)
  let ranges = [(3L, 4L), (6L, 6L), (0L, 1L)]
  assert_eq(flight.on_ack(ranges), 500L)
  assert_eq(flight.on_ack(ranges), 0L)
  assert_eq(flight.outstanding(), [2L, 5L, 7L, 8L])
  assert_eq(flight.on_ack([(2L, 2L)]), 100L)
  assert_eq(flight.largest_acked(), 6L)
  assert_eq(flight.outstanding(), [5L, 7L, 8L])
}

///|
test "a sparse ACK followed by an older ACK settles only the covered chunks" {
  let s = Sender::new(10000UL, 10000UL, 1200L, 25000L, 1000L, 4UL)
  s.queue_stream(2UL, Bytes::make(32, 1))
  for _ in 0..<8 {
    let _ = s.poll_send(0L).unwrap()
  }
  // ACK [0,1] and [3,4]. Packet 2 is still within the reorder threshold.
  s.on_ack(
    Ack(largest=4UL, delay=0UL, first_range=1UL, ranges=[(0UL, 1UL)]),
    60_000L,
  )
  assert_eq(s.outstanding(), [2L, 5L, 6L, 7L])
  assert_eq(s.buffered(2UL), 16UL)
  s.on_ack(Ack(largest=2UL, delay=0UL, first_range=0UL, ranges=[]), 61_000L)
  assert_eq(s.outstanding(), [5L, 6L, 7L])
  assert_eq(s.buffered(2UL), 12UL)
}
