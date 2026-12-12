// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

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
