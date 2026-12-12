// SPDX-License-Identifier: Apache-2.0

///|
/// Four packets go out. An ACK of packets 1..3 declares packet 0 lost by
/// the packet threshold. Two more bytes of the same write await their turn.
fn late_loss_sender(zero~ : Bool = false) -> Sender raise {
  let s = Sender::new(10000UL, 10000UL, 1200L, 25000L, 1000L, 4UL)
  s.queue_control(MaxData(100UL))
  s.queue_stream(2UL, b"abcdefghijklmnopqr")
  s.queue_fin(2UL)
  for _ in 0..<4 {
    let _ = s.poll_send(0L, zero~).unwrap()
  }
  s.on_ack(Ack(largest=3UL, delay=0UL, first_range=2UL, ranges=[]), 60_000L)
  assert_eq(s.outstanding(), [])
  assert_eq(s.buffered(2UL), 6UL)
  s
}

///|
test "a late ACK before retransmission cancels lost STREAM and control frames" {
  let s = late_loss_sender()
  s.on_ack(Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[]), 61_000L)
  assert_eq(s.buffered(2UL), 2UL)
  assert_eq(s.recovery.in_flight(), 0L)
  assert_eq(s.recovery.rtt().latest(), 60_000L)
  let (_, frames) = s.poll_send(62_000L).unwrap()
  assert_eq(frames, [Stream(id=2UL, offset=16UL, fin=true, data=b"qr")])
}

///|
test "late ACK and retransmission ACK settle a partial write once in either order" {
  for original_first in [true, false] {
    let s = late_loss_sender()
    let (pn, _) = s.poll_send(61_000L).unwrap()
    assert_eq(pn, 4L)
    let flight = s.recovery.in_flight()
    assert_true(flight > 0L)
    let first = if original_first { 0UL } else { 4UL }
    for i, largest in [first, first, 4UL - first, 4UL - first] {
      s.on_ack(
        Ack(largest~, delay=0UL, first_range=0UL, ranges=[]),
        62_000L + i.to_int64(),
      )
      assert_eq(s.buffered(2UL), 2UL)
      assert_eq(
        s.recovery.in_flight(),
        if original_first && i < 2 {
          flight
        } else {
          0L
        },
      )
    }
    assert_eq(s.outstanding(), [])
    assert_true(s.late.is_empty())
  }
}

///|
test "late receipts expire at two base PTOs and on an idle timer tick" {
  let ack : @frame.Frame = Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[])
  let before = late_loss_sender()
  let expires = 60_000L + 2L * before.recovery.pto()
  before.on_ack(ack, expires - 1L)
  assert_eq(before.buffered(2UL), 2UL)
  let at = late_loss_sender()
  at.on_ack(ack, expires)
  assert_eq(at.buffered(2UL), 6UL)
  assert_true(at.late.is_empty())
  let idle = late_loss_sender()
  assert_false(idle.on_pto_timeout(expires))
  assert_true(idle.late.is_empty())
}

///|
test "only the most recent 64 lost packets retain receipts" {
  let s = Sender::new(10000UL, 10000UL, 1200L, 25000L, 1000L, 4UL)
  s.queue_stream(2UL, Bytes::make(68 * 4, 1))
  for _ in 0..<68 {
    let _ = s.poll_send(0L).unwrap()
  }
  s.on_ack(Ack(largest=67UL, delay=0UL, first_range=2UL, ranges=[]), 60_000L)
  assert_eq(s.late.length(), 64)
  s.on_ack(Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[]), 61_000L)
  assert_eq(s.buffered(2UL), 260UL)
  s.on_ack(Ack(largest=1UL, delay=0UL, first_range=0UL, ranges=[]), 62_000L)
  assert_eq(s.buffered(2UL), 256UL)
  assert_true(s.poll_send(63_000L).unwrap().1[0] is Stream(offset=0UL, ..))
}

///|
test "a long path PTO cannot keep receipts past two seconds" {
  let s = Sender::new(10000UL, 10000UL, 1200L, 25000L, 1000L, 4UL)
  s.queue_stream(2UL, b"abcdefghijklmnop")
  for _ in 0..<4 {
    let _ = s.poll_send(0L).unwrap()
  }
  s.on_ack(Ack(largest=3UL, delay=0UL, first_range=2UL, ranges=[]), 500_000L)
  assert_true(s.recovery.pto() > 1_000_000L)
  s.on_ack(Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[]), 2_500_000L)
  assert_eq(s.buffered(2UL), 4UL)
  assert_true(s.late.is_empty())
}

///|
test "rejected early data cannot settle the replacement from a late ACK" {
  let s = late_loss_sender(zero=true)
  assert_true(s.late.is_empty())
  s.requeue_all()
  s.on_ack(Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[]), 61_000L)
  assert_eq(s.buffered(2UL), 6UL)
  assert_true(s.poll_send(62_000L).unwrap().1[1] is Stream(offset=0UL, ..))
}

///|
test "a new path discards old loss receipts" {
  let s = late_loss_sender()
  s.on_new_path()
  assert_true(s.late.is_empty())
  s.on_ack(Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[]), 61_000L)
  assert_eq(s.buffered(2UL), 6UL)
  assert_true(s.late.is_empty())
}

///|
test "packets still outstanding during migration cannot create late receipts on the new path" {
  let s = Sender::new(10000UL, 10000UL, 1200L, 25000L, 1000L, 4UL)
  s.queue_stream(2UL, b"abcdefghijklmnopqrst")
  for _ in 0..<5 {
    let _ = s.poll_send(0L).unwrap()
  }
  s.on_ack(Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[]), 60_000L)
  s.on_new_path()
  s.on_ack(Ack(largest=4UL, delay=0UL, first_range=2UL, ranges=[]), 61_000L)
  assert_true(s.late.is_empty())
  assert_eq(s.buffered(2UL), 4UL)
  assert_true(s.poll_send(62_000L).unwrap().1[0] is Stream(offset=4UL, ..))
}

///|
test "migration before the first ACK keeps late receipts on the new path only" {
  let s = Sender::new(10000UL, 10000UL, 1200L, 25000L, 1000L, 4UL)
  s.queue_stream(2UL, Bytes::make(28, 1))
  for _ in 0..<4 {
    let _ = s.poll_send(0L).unwrap()
  }
  s.on_new_path()
  // The old packet 0 is declared lost only after migration.
  s.on_ack(Ack(largest=3UL, delay=0UL, first_range=2UL, ranges=[]), 60_000L)
  s.on_ack(Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[]), 61_000L)
  assert_eq(s.buffered(2UL), 16UL)
  // Packet 4 retransmits that range on the new path. Its late ACK is valid.
  for _ in 0..<4 {
    let _ = s.poll_send(62_000L).unwrap()
  }
  s.on_ack(Ack(largest=7UL, delay=0UL, first_range=2UL, ranges=[]), 122_000L)
  assert_eq(s.buffered(2UL), 4UL)
  s.on_ack(Ack(largest=4UL, delay=0UL, first_range=0UL, ranges=[]), 123_000L)
  assert_eq(s.buffered(2UL), 0UL)
}

///|
test "lost DATAGRAM packets never retain delivery receipts" {
  let s = Sender::new(10000UL, 10000UL, 1200L, 25000L, 1000L, 4UL)
  s.on_peer_datagram(1200UL)
  for _ in 0..<4 {
    assert_true(s.queue_datagram(b"test"))
    let _ = s.poll_send(0L).unwrap()
  }
  s.on_ack(Ack(largest=3UL, delay=0UL, first_range=2UL, ranges=[]), 60_000L)
  assert_true(s.late.is_empty())
  assert_eq(s.poll_send(61_000L), None)
}

///|
test "a late ACK frees all receipts for the same repeatedly lost stream range" {
  let s = Sender::new(10000UL, 10000UL, 1200L, 25000L, 1000L, 4UL)
  s.queue_stream(2UL, Bytes::make(28, 1))
  for i in 1..<=2 {
    let now = i.to_int64() * 60_000L
    for _ in 0..<4 {
      let _ = s.poll_send(now - 60_000L).unwrap()
    }
    s.on_ack(
      Ack(largest=(4 * i - 1).to_uint64(), delay=0UL, first_range=2UL, ranges=[]),
      now,
    )
  }
  assert_eq(s.late.length(), 2)
  s.on_ack(Ack(largest=4UL, delay=0UL, first_range=0UL, ranges=[]), 121_000L)
  assert_eq(s.buffered(2UL), 0UL)
  assert_true(s.late.is_empty())
}

///|
test "a sparse ACK settles only present receipts and leaves newer packets in flight" {
  let s = Sender::new(10000UL, 10000UL, 1200L, 25000L, 1000L, 4UL)
  s.queue_stream(2UL, Bytes::make(24, 1))
  let _ = s.poll_send(0L).unwrap()
  s.advance_past(1_000_000_000L)
  for _ in 0..<5 {
    let _ = s.poll_send(0L).unwrap()
  }
  let ack : @frame.Frame = Ack(
    largest=1_000_000_003UL,
    delay=0UL,
    first_range=0UL,
    ranges=[(0UL, 1_000_000_001UL)],
  )
  s.on_ack(ack, 60000L)
  assert_eq(s.outstanding(), [1_000_000_002L, 1_000_000_004L, 1_000_000_005L])
  assert_eq(s.in_packet.keys().collect(), s.outstanding())
  assert_eq(s.buffered(2UL), 12UL)
  s.on_ack(ack, 60001L)
  assert_eq(s.buffered(2UL), 12UL)
  s.on_ack(
    Ack(largest=1_000_000_002UL, delay=0UL, first_range=0UL, ranges=[]),
    60002L,
  )
  assert_eq(s.buffered(2UL), 8UL)
  assert_eq(s.in_packet.keys().collect(), s.outstanding())
  assert_eq(s.outstanding(), [1_000_000_004L, 1_000_000_005L])
}

///|
test "a malformed trailing ACK range leaves all receipts untouched" {
  let s = Sender::new(10000UL, 10000UL, 1200L, 25000L, 1000L, 4UL)
  s.queue_stream(2UL, b"abcdefgh")
  let _ = s.poll_send(0L).unwrap()
  let _ = s.poll_send(0L).unwrap()
  let ok = try {
    s.on_ack(
      Ack(largest=1UL, delay=0UL, first_range=1UL, ranges=[(0UL, 0UL)]),
      60000L,
    )
    true
  } catch {
    _ => false
  }
  assert_false(ok)
  assert_eq(s.in_packet.keys().collect(), [0L, 1L])
  assert_eq(s.outstanding(), [0L, 1L])
  assert_eq(s.buffered(2UL), 8UL)
}
