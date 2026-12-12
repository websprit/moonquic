// SPDX-License-Identifier: Apache-2.0

///|
/// A reordered packet in the first burst crosses the normal three-packet
/// threshold. A second burst sees the same gap after the late ACK.
fn reordered_bursts(
  cc : Congestion,
  gap : Int32,
  pause : Int64,
) -> Sender raise {
  let s = Sender::new(
    10000UL,
    10000UL,
    1200L,
    25000L,
    1000L,
    4UL,
    congestion=cc,
  )
  s.queue_stream(2UL, Bytes::make(8 * 40, 1))
  for _ in 0..<=gap {
    let _ = s.poll_send(0L).unwrap()
  }
  s.on_ack(
    Ack(largest=gap.to_uint64(), delay=0UL, first_range=gap.to_uint64() - 1UL, ranges=[]),
    60_000L,
  )
  assert_true(s.outstanding().is_empty())
  s.on_ack(Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[]), 61_000L)
  let sent = 62_000L + pause
  for _ in 0..<=gap {
    let _ = s.poll_send(sent).unwrap()
  }
  s.on_ack(
    Ack(
      largest=(gap * 2 + 1).to_uint64(),
      delay=0UL,
      first_range=gap.to_uint64() - 1UL,
      ranges=[],
    ),
    sent + 60_000L,
  )
  s
}

///|
test "BBR learns only a bounded recent packet gap from a late ACK" {
  assert_eq(reordered_bursts(Bbr, 3, 0L).outstanding(), [4L])
  assert_eq(reordered_bursts(Bbr, 15, 0L).outstanding(), [16L])
  assert_eq(reordered_bursts(Bbr, 16, 0L).outstanding(), [])
  assert_eq(reordered_bursts(Bbr, 3, 2_000_000L).outstanding(), [])
  assert_eq(reordered_bursts(NewReno, 3, 0L).outstanding(), [])
}

///|
test "after a spurious loss the time threshold tolerates jitter up to a quarter RTT" {
  let s = reordered_bursts(Bbr, 3, 0L)
  let ack : @frame.Frame = Ack(largest=7UL, delay=0UL, first_range=2UL, ranges=[])
  // The missing packet went out at 62 ms. Base threshold is 67.5 ms,
  // and the extra allowance cannot push it beyond 75 ms on a 60 ms path.
  s.on_ack(ack, 136_999L)
  assert_eq(s.outstanding(), [4L])
  s.on_ack(ack, 137_000L)
  assert_eq(s.outstanding(), [])
  assert_true(s.poll_send(138_000L).unwrap().1[0] is Stream(offset=16UL, ..))
}
