// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0
// Modified by websprit for LunaCast. See NOTICE.

// Pacing (RFC 9002 §7.7) as the send loop applies it: a window goes out over the round trip
// rather than all at once.

///|
/// A sender with one stream and room to send it, used by the tests below.
fn paced_sender() -> Sender {
  let sender = Sender::new(
    1_000_000UL, 1_000_000UL, 1200L, 25_000L, 1_000L, 1024UL,
  )
  sender.queue_stream(0UL, Bytes::make(20_000, b'x'))
  sender
}

///|
test "an acknowledgement sets a pacing rate from the window and the round trip" {
  let sender = paced_sender()
  assert_eq(sender.pacing_rate(), 0.0)
  let (pn, _) = sender.poll_send(0L).unwrap()
  sender.on_ack(
    Ack(largest=pn.reinterpret_as_uint64(), delay=0UL, first_range=0UL, ranges=[]),
    1000L,
  )
  // The window over one and a quarter round trips, in bytes per microsecond.
  assert_true(sender.pacing_rate() > 0.0)
}

///|
test "a paced sender sends a burst and then holds the rest for the timer" {
  let sender = paced_sender()
  let (pn, _) = sender.poll_send(0L).unwrap()
  sender.on_ack(
    Ack(largest=pn.reinterpret_as_uint64(), delay=0UL, first_range=0UL, ranges=[]),
    1000L,
  )
  let mut sent = 0
  while true {
    match sender.poll_send(1000L) {
      Some(_) => {
        sent = sent + 1
        if sent > 100 {
          break
        }
      }
      None => break
    }
  }
  // Ten datagrams of burst, and no more at one instant: 12000 bytes of credit, about 1024
  // bytes a packet.
  assert_true(sent > 0 && sent <= 12)
  guard sender.paced_at(1000L) is Some(at) else {
    fail("a paced sender with data left has no timer")
  }
  assert_true(at > 1000L)
  assert_eq(sender.send_wakeup_at(1000L), Some(at))
  assert_true(sender.poll_send(at) is Some(_))
}

///|
test "a pacing debt only wakes a sender with queued work" {
  let sender = Sender::new(10000UL, 10000UL, 1200L, 25000L, 1000L, 1024UL)
  sender.pacer.set_rate(1.0)
  sender.pacer.spend(1000L, 12000L)
  assert_eq(sender.paced_at(1000L), Some(2200L))
  assert_eq(sender.send_wakeup_at(1000L), None)
  sender.queue_stream(0UL, b"x")
  sender.queue_fin(0UL)
  assert_eq(sender.send_wakeup_at(1000L), Some(2200L))
  assert_true(sender.poll_send(2200L) is Some(_))
  // The bytes are still in flight, but no new packet is queued.
  assert_eq(sender.buffered(0UL), 1UL)
  assert_eq(sender.paced_at(2200L), Some(2201L))
  assert_eq(sender.send_wakeup_at(2200L), None)
  sender.requeue_all()
  assert_eq(sender.send_wakeup_at(2200L), Some(2201L))
  let (_, retry) = sender.poll_send(2201L).unwrap()
  assert_true(retry[0] is Stream(fin=true, data=b"x", ..))
  assert_eq(sender.send_wakeup_at(2201L), None)
}

///|
test "a FIN, control frame and datagram each wake a sender without stream data" {
  let sender = Sender::new(0UL, 0UL, 1200L, 25000L, 1000L, 1024UL)
  sender.pacer.set_rate(1.0)
  sender.pacer.spend(1000L, 12000L)
  sender.queue_fin(0UL)
  assert_eq(sender.send_wakeup_at(1000L), Some(2200L))
  assert_true(sender.poll_send(2200L).unwrap().1[0] is Stream(fin=true, ..))
  sender.pacer.spend(2200L, 1200L)
  sender.queue_control(Ping)
  assert_eq(sender.send_wakeup_at(2200L), Some(3400L))
  assert_eq(sender.poll_send(3400L).unwrap().1, [Ping])
  sender.on_peer_datagram(1200UL)
  assert_true(sender.queue_datagram(b"message"))
  assert_eq(sender.send_wakeup_at(3400L), Some(3401L))
  assert_true(
    sender.poll_send(3401L).unwrap().1[0] is Datagram(data=b"message"),
  )
  assert_eq(sender.send_wakeup_at(3401L), None)
}

///|
test "a full congestion window waits for feedback while a probe bypasses pacing" {
  let sender = paced_sender()
  sender.recovery.on_sent(0L, at=1000L, size=sender.window())
  sender.advance_past(0L)
  sender.pacer.set_rate(1.0)
  sender.pacer.spend(1000L, 12000L)
  assert_true(sender.paced_at(1000L) is Some(_))
  assert_eq(sender.send_wakeup_at(1000L), None)
  assert_eq(sender.poll_send(1000L), None)
  sender.probes = 1
  assert_true(sender.poll_send(1000L) is Some(_))
}

///|
fn short_lost_chunk(cc : Congestion) -> Sender raise {
  let s = Sender::new(
    65536UL,
    65536UL,
    1200L,
    25000L,
    1000L,
    1024UL,
    congestion=cc,
  )
  s.queue_stream(2UL, Bytes::make(250, b'x'))
  s.queue_fin(2UL)
  let (pn, _) = s.poll_send(0L).unwrap()
  s.requeue(pn)
  s.pacer.set_rate(1.0)
  s.pacer.spend(1000L, 12000L)
  s
}

///|
test "short BBR retransmission waits for its own credit and charges it once" {
  let s = short_lost_chunk(Bbr)
  assert_eq(s.paced_at(1000L), Some(2200L))
  assert_eq(s.send_wakeup_at(1000L), Some(1250L))
  assert_true(s.poll_send(1249L) is None)
  assert_true(s.poll_send(1250L).unwrap().1[0] is Stream(id=2UL, fin=true, ..))
  assert_eq(s.paced_at(1250L), Some(2450L))
  assert_true(s.send_wakeup_at(1250L) is None)
  let reno = short_lost_chunk(NewReno)
  assert_eq(reno.send_wakeup_at(1000L), Some(2200L))
  assert_true(reno.poll_send(1250L) is None)
}

///|
test "a scheduled fresh stream or control cannot inherit short retry credit" {
  let s = short_lost_chunk(Bbr)
  s.set_stream_priority(2UL, -4)
  assert_eq(s.send_wakeup_at(1000L), Some(1250L))
  s.queue_stream(6UL, Bytes::make(1024, b'y'))
  s.set_stream_priority(6UL, -1)
  assert_eq(s.send_wakeup_at(1000L), Some(2200L))
  assert_true(s.poll_send(1250L) is None)
  assert_true(s.poll_send(2200L).unwrap().1[0] is Stream(id=6UL, ..))
  let c = short_lost_chunk(Bbr)
  c.queue_control(MaxData(42UL))
  assert_eq(c.send_wakeup_at(1000L), Some(2200L))
  assert_true(c.poll_send(1250L) is None)
}

///|
test "BBR accrues old rate credit before an ACK changes the pace" {
  let s = short_lost_chunk(Bbr)
  s.after_recovery([], 1100L)
  let rate = s.pacing_rate()
  assert_true(rate > 0.0 && rate < 1.0)
  assert_eq(
    s.send_wakeup_at(1100L),
    Some(1100L + (150.0 / rate).ceil().to_int64()),
  )
}

///|
test "a lost BBR retry uses the base threshold while fresh packets keep the jitter margin" {
  let s = reordered_bursts(Bbr, 3, 0L)
  assert_false(s.on_pto_timeout(137000L))
  let (pn, first) = s.poll_send(137000L).unwrap()
  assert_eq(pn, 8L)
  s.poll_send(137000L) |> ignore
  s.poll_send(137000L) |> ignore
  s.on_ack(Ack(largest=10UL, delay=0UL, first_range=0UL, ranges=[]), 197000L)
  assert_eq(s.outstanding(), [8L, 9L])
  assert_false(s.on_pto_timeout(204499L))
  assert_eq(s.outstanding(), [8L, 9L])
  assert_false(s.on_pto_timeout(204500L))
  assert_eq(s.outstanding(), [9L])
  assert_eq(s.poll_send(204500L).unwrap().1, first)
  assert_eq(s.recovery.pto_count(), 0)
}

///|
test "BBR spends the reservation for each FIN-only retry" {
  let s = Sender::new(
    65536UL,
    65536UL,
    1200L,
    25000L,
    1000L,
    1024UL,
    congestion=Bbr,
  )
  s.queue_fin(2UL)
  s.queue_fin(6UL)
  let (first, _) = s.poll_send(0L).unwrap()
  let (second, _) = s.poll_send(0L).unwrap()
  s.requeue(first)
  s.requeue(second)
  s.pacer.set_rate(1.0)
  s.pacer.spend(1000L, 12000L)
  assert_eq(s.send_wakeup_at(1000L), Some(1064L))
  assert_true(s.poll_send(1064L) is Some(_))
  assert_true(s.poll_send(1064L) is None)
  assert_eq(s.send_wakeup_at(1064L), Some(1128L))
  assert_true(s.poll_send(1128L) is Some(_))
}

///|
test "rejected early data is replayed at normal BBR priority and cost" {
  let s = Sender::new(
    65536UL,
    65536UL,
    1200L,
    25000L,
    1000L,
    1024UL,
    congestion=Bbr,
  )
  s.queue_stream(2UL, b"hello")
  s.poll_send(0L, zero=true).unwrap() |> ignore
  s.requeue_all()
  s.pacer.set_rate(1.0)
  s.pacer.spend(1000L, 12000L)
  assert_eq(s.send_wakeup_at(1000L), Some(2200L))
  assert_true(s.poll_send(1064L) is None)
}
