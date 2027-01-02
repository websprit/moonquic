// SPDX-License-Identifier: Apache-2.0

///|
test "the stream observer reports offsets, FINs and PTO copies only when sent" {
  let s = Session::new(from, b"server", b"client", Config::default(), 0L)
  let id = s.open_uni()
  let seen : Array[(UInt64, UInt64, Int32, Bool, Bool)] = []
  s.set_stream_observer(
    Some((sid, offset, size, fin, repeat) => {
      seen.push((sid, offset, size, fin, repeat))
    }),
  )
  s.write(id, b"abc")
  assert_eq(s.sender.poll_send(0L), None)
  s.apply_peer_params(Limits::new(streams_uni=2UL).params())
  s.sender.queue_control(MaxData(1200UL))
  s.sender.poll_send(1L) |> ignore
  let due = s.sender.recovery.pto_deadline().unwrap()
  assert_true(s.sender.on_pto_timeout(due))
  s.sender.poll_send(due) |> ignore
  s.write(id, b"defg", fin=true)
  s.sender.poll_send(due + 1L) |> ignore
  assert_eq(seen, [
    (id, 0UL, 3, false, false),
    (id, 0UL, 3, false, true),
    (id, 3UL, 4, true, false),
  ])
  s.set_stream_observer(None)
  s.write(s.open_uni(), b"ignored", fin=true)
  assert_true(s.sender.poll_send(due + 2L) is Some(_))
  assert_eq(seen.length(), 3)
}
