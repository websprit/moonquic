// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0
// Modified by websprit for LunaCast. See NOTICE.

// What turns a connection with a TLS server into a real one (RFC 9001 §4): CRYPTO bytes go to
// `@tls.Conn`, and what it asks for comes back as keys to install and bytes to send. Datagrams are
// built here too, since a handshake needs several encryption levels in one datagram and loses
// nothing to the padding rule that way (RFC 9000 §12.2, §14.1).

///|
/// One level's outgoing CRYPTO stream, and what is in flight on it.
priv struct Outbox {
  mut bytes : Bytes
  mut next : Int32
  lost : Array[(Int32, Int32)]
  flight : Map[Int64, ((Int32, Int32), Int64)]
  // A replacement and its original settle the same CRYPTO bytes. Keep a
  // bounded history even across a timeout, without adding a second timer.
  copies : Array[(Int64, (Int32, Int32), Int64)]
  mut probe_for : Int64
  mut probes : Int32
  mut last_probe : Int64
  mut last_sent : Int64
  mut deadline : Int64
  mut backoff : Int32
}

///|
fn Outbox::new() -> Outbox {
  {
    bytes: b"",
    next: 0,
    lost: [],
    flight: Map([]),
    copies: [],
    probe_for: -1L,
    probes: 0,
    last_probe: 0L,
    last_sent: 0L,
    deadline: 0L,
    backoff: 0,
  }
}

///|
fn Outbox::write(self : Outbox, data : Bytes) -> Unit {
  self.bytes = join(self.bytes, data)
}

///|
/// The next run of at most `room` bytes to put in a CRYPTO frame: something lost, else something new.
fn Outbox::take(self : Outbox, room : Int32) -> (Int32, Int32)? {
  guard room > 0 else { return None }
  match self.lost.pop() {
    Some((at, size)) => {
      if size > room {
        self.lost.push((at + room, size - room))
      }
      Some((at, if size > room { room } else { size }))
    }
    None => {
      let left = self.bytes.length() - self.next
      guard left > 0 else { return None }
      let size = if left > room { room } else { left }
      let at = self.next
      self.next = self.next + size
      Some((at, size))
    }
  }
}

///|
fn Outbox::remember(
  self : Outbox,
  pn : Int64,
  run : (Int32, Int32),
  sent : Int64,
) -> Unit {
  if self.copies.length() == 16 {
    self.copies.remove(0) |> ignore
  }
  self.copies.push((pn, run, sent))
}

///|
/// A late ACK can race both the PTO and polling the replacement. Retire
/// only ranges fully covered by the ACK, including a split replacement.
fn Outbox::on_ack(
  self : Outbox,
  frame : @frame.Frame,
  largest : UInt64,
) -> Int64? raise {
  let acked = frame.acked()
  let covered = fn(pn : Int64) {
    let number = pn.reinterpret_as_uint64()
    acked.any(r => number >= r.0 && number <= r.1)
  }
  let mut sample = None
  let settled : Array[(Int32, Int32)] = []
  for pn, (run, sent) in self.flight {
    if covered(pn) {
      settled.push(run)
      if largest == pn.reinterpret_as_uint64() {
        sample = Some(sent)
      }
    }
  }
  for copy in self.copies {
    let (pn, run, sent) = copy
    if covered(pn) {
      settled.push(run)
      if largest == pn.reinterpret_as_uint64() {
        sample = Some(sent)
      }
    }
  }
  guard !settled.is_empty() else { return None }
  let pending = fn(run : (Int32, Int32)) {
    !settled.any(r => r.0 <= run.0 && r.0 + r.1 >= run.0 + run.1)
  }
  self.flight.retain((_, item) => pending(item.0))
  self.lost.retain(pending)
  // A single PTO range can split across smaller packets. Once its last
  // part settles, a late ACK of the old whole is no longer fresh feedback.
  self.copies.retain(copy => {
    let (at, n) = copy.1
    let overlaps = fn(run : (Int32, Int32)) {
      run.0 < at + n && at < run.0 + run.1
    }
    self.lost.any(overlaps) ||
    self.flight.values().any(item => overlaps(item.0))
  })
  if self.flight.is_empty() && self.lost.is_empty() {
    self.backoff = 0
    self.copies.clear()
  }
  sample
}

///|
/// A probe timeout for this level (RFC 9002 §6.2.4): everything in flight goes out again, and the
/// timer doubles.
fn Outbox::tick(
  self : Outbox,
  now : Int64,
  pto : Int64,
  remember~ : Bool = false,
) -> Unit {
  guard self.flight.length() > 0 && now >= self.deadline else { return }
  for pn, (run, sent) in self.flight {
    if remember {
      self.remember(pn, run, sent)
    }
    self.lost.push(run)
  }
  self.flight.clear()
  self.backoff = self.backoff + 1
  self.deadline = now + (pto << self.backoff)
}

///|
/// The server can measure the handshake before any application packet
/// is acknowledged. Initial and Handshake ACKs have no delay allowance.
fn[A] Session::crypto_pto(self : Session[A]) -> Int64 {
  if !self.crypto_rtt.sampled() {
    return self.sender.recovery.pto()
  }
  self.crypto_rtt.pto(
    policy=@recovery.Policy::new(granularity=self.cfg.granularity, ack_delay=0L),
  )
}

///|
/// Re-arm both outstanding flights on the same path. Only the largest
/// newly acknowledged CRYPTO packet can supply an RTT sample. A duplicate
/// ACK cannot defer recovery or count an original and its probe twice.
fn[A] Session::on_crypto_ack(
  self : Session[A],
  level : Level,
  frame : @frame.Frame,
  largest : UInt64,
  now : Int64,
) -> Unit raise {
  let box = self.outbox(level)
  let retried = box.backoff > 0
  guard box.on_ack(frame, largest) is Some(sent) && now > sent else { return }
  self.crypto_rtt.sample(now - sent, ack_delay=0L)
  // The first 1-RTT SETTINGS may be the only application data in flight.
  // Seed its timer from a Handshake-key ACK, never an Initial ACK. Keep
  // any estimate the application sender has already learned on its own.
  let app_rtt = self.sender.recovery.rtt()
  // An old Handshake packet may have waited at the client for the
  // retransmitted ServerHello to unlock it. Keep that sample in CRYPTO
  // recovery, but do not seed the first application PTO from it.
  let older_copy = retried && sent < box.last_sent
  if level == Handshake && self.validated && !older_copy && !app_rtt.sampled() {
    app_rtt.sample(now - sent, ack_delay=0L)
  }
  let pto = self.crypto_pto()
  for pending in [self.initial_out, self.handshake_out] {
    if !pending.flight.is_empty() {
      pending.backoff = 0
      pending.deadline = pending.last_sent + pto
    }
  }
}

///|
/// A client that has no more CRYPTO to retransmit can only send a
/// PING. A bare ACK keeps its PTO running without supplying the missing
/// keys. Use that ACK packet for a bounded copy of the oldest outstanding
/// range in the same space. Never postpone the normal PTO.
fn[A] Session::request_crypto_probe(
  self : Session[A],
  level : Level,
  space : @packet.Space,
  frames : Array[@frame.Frame],
  now : Int64,
) -> Unit {
  let box = self.outbox(level)
  guard self.phase == Active &&
    !self.confirmed &&
    !box.flight.is_empty() &&
    box.lost.is_empty() &&
    box.probes < 6 &&
    now < box.deadline &&
    self.out.is_empty() &&
    self.can_send(self.cfg.max_datagram.to_int()) &&
    space.ack_pending() else {
    return
  }
  let ping = frames.contains(Ping) && !frames.any(f => f is Crypto(..))
  let pto = self.crypto_pto()
  let gap = if ping { pto / 8L } else { pto / 16L }
  if now - box.last_sent < gap || (box.probes > 0 && now - box.last_probe < gap) {
    return
  }
  if !ping {
    // After losing a ServerHello the client can still be repeating its
    // ClientHello. Permit one matching prompt per flight through the
    // first two PTOs. An early copy never advances last_sent.
    guard level == Initial &&
      !self.crypto_rtt.sampled() &&
      box.backoff <= 2 &&
      (box.probes == 0 || box.last_probe < box.last_sent) else {
      return
    }
    let hello = self.first_flight.to_bytes()
    guard frames.any(f => {
      guard f is Crypto(offset~, data~) &&
        data.length() > 0 &&
        offset < hello.length().to_uint64() else {
        return false
      }
      let start = offset.to_int()
      data.length() <= hello.length() - start &&
      hello[start:start + data.length()] == data[:]
    }) else {
      return
    }
  }
  // Let poll_out choose the bytes. An ACK, Finished, or a regular PTO
  // can arrive before the driver drains the next batch.
  box.probe_for = space.largest_received()
}

///|
fn Outbox::probe_range(self : Outbox, room : Int32) -> (Int32, Int32)? {
  let mut first = self.bytes.length()
  let mut chosen = None
  for ((at, n), _) in self.flight.values() {
    if at < first &&
      1 + @quic.size(at.to_uint64()) + @quic.size(n.to_uint64()) + n <= room {
      chosen = Some((at, n))
      first = at
    }
  }
  chosen
}

///|
/// Send the stream from the start again, keeping what was written: what a Retry needs, since the
/// ClientHello has to go out under the new Initial keys at offset zero (RFC 9000 §17.2.5.3).
fn Outbox::rewind(self : Outbox) -> Unit {
  self.next = 0
  self.lost.clear()
  self.flight.clear()
  self.copies.clear()
  self.probe_for = -1L
  self.probes = 0
  self.backoff = 0
}

///|
fn Outbox::clear(self : Outbox) -> Unit {
  self.bytes = b""
  self.next = 0
  self.lost.clear()
  self.flight.clear()
  self.copies.clear()
  self.probe_for = -1L
  self.probes = 0
}

///|
/// The `@crypto.Suite` a TLS cipher suite names.
fn suite_of(suite : @record.Suite) -> @crypto.Suite {
  match suite {
    Aes128Gcm => @crypto.suite
    Aes256Gcm => @crypto.aes256
    ChaCha20Poly1305 => @crypto.chacha20
    Aes128Ccm => @crypto.ccm
    // RFC 9001 §5.3 defines no header protection for it, and moontls's QUIC entry points
    // neither offer nor choose it, so a negotiated one is a broken invariant, not a peer.
    Aes128Ccm8 => abort("moonquic: AES-128-CCM-8 was negotiated over QUIC")
  }
}

///|
fn tls_level(level : Level) -> @tls.Level {
  match level {
    Initial => Initial
    Handshake => Handshake
    Application => Application
  }
}

///|
/// The transport parameters this server declares for a connection (RFC 9000 §18.2), except
/// `version_information`. A server does not know its Chosen Version until the client's
/// ClientHello has been read (RFC 9368 §2.3), so that one parameter is appended afterwards by
/// `declared_for`; everything else is fixed when the connection is opened.
fn declared_base(
  cfg : Config,
  original : Bytes,
  cid : Bytes,
  token : Bytes,
  retry~ : Bytes?,
) -> Bytes {
  let limits = Limits::new(
    idle_timeout=(cfg.idle_timeout / 1000L).reinterpret_as_uint64(),
    data=cfg.initial_max_data,
    stream_data_bidi_local=cfg.initial_max_stream_data,
    stream_data_bidi_remote=cfg.initial_max_stream_data,
    stream_data_uni=cfg.initial_max_stream_data,
    streams_bidi=cfg.streams_bidi,
    streams_uni=cfg.streams_uni,
    max_ack_delay=(cfg.max_ack_delay / 1000L).reinterpret_as_uint64(),
    datagram_frame=cfg.max_datagram_frame_size,
  )
  let params = limits.params()
  params.push({ kind: OriginalDcid, value: original, })
  params.push({ kind: InitialScid, value: cid, })
  if cfg.max_path_id > 0UL {
    // draft-ietf-quic-multipath §3: offering a second path is this parameter and nothing else.
    params.push(Param::int(InitialMaxPathId, cfg.max_path_id))
  }
  // §7.3: after a Retry the client checks that this is the id the Retry named.
  match retry {
    Some(retry) => params.push({ kind: RetryScid, value: retry, })
    None => ()
  }
  // Without this a reset this endpoint sends means nothing to the peer (RFC 9000 §10.3).
  params.push({ kind: StatelessResetToken, value: token, })
  encode(params[:])
}

///|
/// How much of an application-level CRYPTO run goes in one frame: small enough to share a packet.
let app_crypto_chunk : Int32 = 1000

///|
/// What TLS says after the handshake, which is a server's tickets (RFC 9001 §4.1.3). It goes in
/// 1-RTT packets as control frames, so a lost one is sent again, and not through the handshake's
/// outbox, which is thrown away the moment the handshake is confirmed.
fn[A] Session::send_app_crypto(self : Session[A], data : Bytes) -> Unit {
  let mut at = 0
  while at < data.length() {
    let end = if data.length() - at > app_crypto_chunk {
      at + app_crypto_chunk
    } else {
      data.length()
    }
    self.sender.queue_control(
      Crypto(offset=self.app_crypto_at, data=data[at:end].to_owned()),
    )
    self.app_crypto_at = self.app_crypto_at + (end - at).to_uint64()
    at = end
  }
}

///|
fn[A] Session::outbox(self : Session[A], level : Level) -> Outbox {
  match level {
    Initial => self.initial_out
    _ => self.handshake_out
  }
}

///|
/// Feed a packet's CRYPTO frames to the handshake and do what it asks. An alert closes the
/// connection with the matching CRYPTO_ERROR (RFC 9001 §4.8).
fn[A] Session::on_crypto(
  self : Session[A],
  tls : @tls.Conn,
  level : Level,
  frames : Array[@frame.Frame],
  pn : Int64,
  now : Int64,
) -> Unit {
  self.core.conn.on_packet_received(
    level,
    pn,
    @packet.payload_elicits_ack(frames),
  )
  self.feed_crypto(tls, level, frames, now)
}

///|
/// Give a packet's CRYPTO bytes to the handshake and do what it asks, without touching the
/// packet-number space: the 1-RTT messages a connection reads after the handshake — a key
/// update, a ticket — arrive in packets already accounted for.
fn[A] Session::feed_crypto(
  self : Session[A],
  tls : @tls.Conn,
  level : Level,
  frames : Array[@frame.Frame],
  now : Int64,
) -> Unit {
  for frame in frames {
    guard frame is Crypto(offset~, data~) else { continue }
    let ready = self.core.conn.on_crypto_frame(level, offset, data) catch {
      _ => return self.close(crypto_buffer_exceeded, b"", now)
    }
    guard ready.length() > 0 else { continue }
    tls.crypto(tls_level(level), ready[:]) catch {
      @alert.Alert(kind~, ..) =>
        return self.close(
          crypto_error + kind.code().to_uint64(),
          b"TLS alert",
          now,
        )
    }
  }
  self.drain_steps(tls, now)
}

///|
/// Do what the handshake has asked since the last call: CRYPTO bytes to send at a level, keys
/// to install, and the HANDSHAKE_DONE that ends the server's handshake. Shared by the ordinary
/// CRYPTO path and by the first flight, which starts the handshake later than the connection.
fn[A] Session::drain_steps(
  self : Session[A],
  tls : @tls.Conn,
  now : Int64,
) -> Unit {
  for step in tls.steps() {
    match step {
      Send(Initial, data) => self.initial_out.write(data)
      Send(Handshake, data) => self.handshake_out.write(data)
      Send(Application, data) => self.send_app_crypto(data)
      Keys(Handshake, client~, server~) => {
        if tls.suite() is Some(suite) {
          self.suite = suite_of(suite)
        }
        self.adopt_declared(tls, now)
        self.install_handshake_keys(client, server)
      }
      Keys(Application, client~, server~) =>
        self.install_app_keys(client, server)
      Keys(_, ..) => ()
      Early(secret~, suite~) =>
        self.install_zero_rtt(
          @crypto.zero_rtt(secret[:], suite=suite_of(suite)),
        )
    }
  }
  if tls.is_connected() && !self.confirmed {
    self.confirmed = true
    self.handshake_gone = true
    self.sender.queue_control(HandshakeDone)
    self.events.push(Connected)
  }
}

///|
/// Reassemble the client's first flight before the TLS connection exists, and start the
/// handshake once the ClientHello is whole (RFC 9368 §2.3). Everything the CRYPTO stream has
/// given us is kept in order and handed to the handshake in one call when it opens: the
/// transport parameters that decide the version are in that ClientHello, and the handshake
/// writes its own `version_information` into EncryptedExtensions from the decision.
fn[A] Session::on_first_crypto(
  self : Session[A],
  frames : Array[@frame.Frame],
  pn : Int64,
  now : Int64,
) -> Unit {
  self.core.conn.on_packet_received(
    Level::Initial,
    pn,
    @packet.payload_elicits_ack(frames),
  )
  for frame in frames {
    guard frame is Crypto(offset~, data~) else { continue }
    let ready = self.core.conn.on_crypto_frame(Level::Initial, offset, data) catch {
      _ => return self.close(crypto_buffer_exceeded, b"", now)
    }
    self.first_flight.write_bytesview(ready)
  }
  let buffered = self.first_flight.to_bytes()
  match client_version_information(buffered[:]) {
    Incomplete =>
      // A ClientHello may span Initial packets. Bound what a peer can make us hold before it
      // finishes one (RFC 9000 §4.5).
      if buffered.length() > 65536 {
        return self.close(crypto_buffer_exceeded, b"", now)
      }
    Absent => self.begin_handshake(self.first_version, now)
    Malformed =>
      // §4: a parameter that does not parse closes the connection; version 1 names the
      // transport error it uses, every other version uses the version negotiation error.
      return self.close(
        if self.first_version == @packet.version1 {
          transport_parameter_error
        } else {
          version_negotiation_error
        },
        b"malformed version_information",
        now,
      )
    Present(chosen, available) => {
      // §4: Chosen Version has to be the version the first flight was carried in, and it has
      // to appear in the client's own Available Versions. Otherwise a middlebox could have
      // rewritten the list on the way.
      if chosen != self.first_version || !available.contains(chosen) {
        return self.close(version_negotiation_error, b"chosen version", now)
      }
      self.begin_handshake(choose_version(self.cfg, chosen, available), now)
    }
  }
}

///|
/// Open the handshake in `version`: convert the first flight, re-derive both directions'
/// Initial keys, declare the chosen version, and feed everything received so far to TLS.
fn[A] Session::begin_handshake(
  self : Session[A],
  version : UInt32,
  now : Int64,
) -> Unit {
  guard self.pending is Some(p) else { return }
  if version != self.first_version {
    // A client that has not yet seen our answer may still be sending Initial packets in the
    // version it started in; those keys stay readable until the handshake is confirmed, while
    // everything this server sends from now on is in the Negotiated Version (§2.3).
    self.initial_rx_other = Some(self.core.initial_keys)
    self.core.convert_to(version)
    self.version = version
    self.constants = @crypto.Version::of(version).unwrap()
  }
  let tls = @tls.Conn::quic_server(
    p.config,
    params=declared_for(p.base, version, self.cfg.versions[:]),
    rand=p.rand,
    now?=p.wall,
  )
  self.tls = Some(tls)
  self.pending = None
  let buffered = self.first_flight.to_bytes()
  tls.crypto(tls_level(Level::Initial), buffered[:]) catch {
    @alert.Alert(kind~, ..) =>
      return self.close(
        crypto_error + kind.code().to_uint64(),
        b"TLS alert",
        now,
      )
  }
  self.drain_steps(tls, now)
}

///|
/// Take the client's transport parameters from the handshake, holding them to the connection id
/// it actually used (RFC 9000 §7.3).
fn[A] Session::adopt_declared(
  self : Session[A],
  tls : @tls.Conn,
  now : Int64,
) -> Unit {
  guard tls.peer_params() is Some(raw) else { return }
  guard decode_opt(raw[:]) is Some(params) else {
    return self.close(transport_parameter_error, b"", now)
  }
  match params_fault(params[:], server=true) {
    Some(fault) => return self.close(fault.code, fault.reason, now)
    None => ()
  }
  // RFC 9368 §4: the client's Chosen Version is the version its first flight was carried in,
  // not the version this connection later settled on — a compatible negotiation changes the
  // latter, not the former.
  match find(params[:], VersionInformation) {
    Some(p) =>
      match read_version_information(p.value[:]) {
        Some((chosen, _)) =>
          if chosen != self.first_version {
            return self.close(version_negotiation_error, b"chosen version", now)
          }
        None => return self.close(transport_parameter_error, b"", now)
      }
    None => ()
  }
  match find(params[:], InitialScid) {
    Some(p) if p.value == self.peer_cid => ()
    _ => return self.close(transport_parameter_error, b"", now)
  }
  self.apply_peer_params(params)
  let peer = Limits::read(params[:])
  self.ids.limit = peer.active_connection_ids
  // The peer's limits name streams by who opened them, so what limits a response on a stream the
  // client opened is the client's bidi_local (RFC 9000 §18.2).
  self.sender.sched.on_params(
    data=peer.data,
    bidi=peer.stream_data_bidi_local,
    uni=peer.stream_data_uni,
  )
  self.sender.ack_exponent = peer.ack_delay_exponent.to_int()
}

///|
/// The bytes a packet at `level` spends on anything but frames, with the Length field and the
/// packet number at the widest this connection writes them.
fn[A] Session::overhead(self : Session[A], level : Level) -> Int32 {
  match level {
    Initial => 31 + self.peer_cid.length() + self.cid.length()
    Handshake => 30 + self.peer_cid.length() + self.cid.length()
    Application => 21 + self.peer_cid.length()
  }
}

///|
/// A fragment ACK might have been lost along with the missing fragment.
/// Delay by a quarter PTO so the ACK for this Initial does not inflate
/// the peer’s first RTT sample by an entire PTO. Check once, carrying
/// fresh ACK ranges. No timer is rearmed and no CRYPTO is outstanding.
fn[A] Session::hello_feedback(
  self : Session[A],
  p : Pending,
  space : @packet.Space,
  frames : Array[@frame.Frame],
  now : Int64,
) -> Unit {
  match p.feedback {
    Acknowledge if !frames.is_empty() =>
      p.feedback = if self.can_send(self.cfg.max_datagram.to_int()) {
        Wait(now + self.crypto_pto() / 4L)
      } else {
        Done
      }
    Wait(due) if now >= due => {
      p.feedback = Done
      guard frames.is_empty() &&
        self.can_send(self.cfg.max_datagram.to_int()) &&
        self.core.conn.crypto_stream(Initial).buffered() > 0UL &&
        !self.initial_gone &&
        !self.confirmed &&
        space.received.ack(
          ((now - self.last_rx) >> 3).reinterpret_as_uint64(),
          max_bytes=48,
        )
        is Some(ack) else {
        return
      }
      frames.push(ack)
      frames.push(Ping)
    }
    _ => ()
  }
}

///|
/// Build a datagram for a connection with a TLS server: the handshake levels' ACKs and CRYPTO in
/// one coalesced datagram, or a 1-RTT packet alone (RFC 9000 §12.2).
fn[A] Session::assemble(self : Session[A], now : Int64) -> Unit raise {
  if self.initial_gone && self.handshake_gone {
    return self.next_app_packet(now)
  }
  let limit = self.cfg.max_datagram.to_int()
  let planned : Array[(Level, Bytes, Int64)] = []
  let mut used = 0
  let mut floor = false
  for level in [Level::Initial, Level::Handshake] {
    if (level == Level::Initial && self.initial_gone) ||
      (level == Level::Handshake && (self.handshake_gone || self.hs_tx is None)) {
      continue
    }
    let frames : Array[@frame.Frame] = []
    let cost = self.overhead(level)
    let mut room = limit - used - cost
    let space = self.core.conn.space(level)
    if space.ack_pending() && space.build_ack(0UL) is Some(ack) {
      frames.push(ack)
      room = room - @frame.encode(ack).length()
    }
    if level == Initial && self.pending is Some(p) {
      self.hello_feedback(p, space, frames, now)
    }
    let outbox = self.outbox(level)
    let requested = outbox.probe_for >= 0L &&
      outbox.probe_for == space.largest_received() &&
      !frames.is_empty() &&
      now < outbox.deadline &&
      self.can_send(limit)
    outbox.probe_for = -1L
    // One byte of type, four of offset, two of length.
    let mut run = outbox.take(room - 7)
    let probing = requested && run is None
    if probing {
      run = outbox.probe_range(room)
    }
    if run is Some((at, size)) {
      let data = outbox.bytes[at:at + size].to_owned()
      frames.push(Crypto(offset=at.to_uint64(), data~))
    }
    guard frames.length() > 0 else { continue }
    let pn = self.core.conn.next_packet_number(level)
    if run is Some(sent) {
      if probing {
        outbox.remember(pn, sent, now)
        outbox.probes += 1
        outbox.last_probe = now
      } else {
        outbox.flight[pn] = (sent, now)
        outbox.last_sent = now
        outbox.deadline = now + (self.crypto_pto() << outbox.backoff)
      }
    }
    let payload = @packet.payload(frames)
    // An Initial datagram is padded to the 1200-byte floor even when it carries only an
    // ACK: RFC 9000 §14.1 requires it of ack-eliciting ones and permits it of the rest, and
    // a peer that cannot yet answer a split hello still expects a full-size first datagram.
    floor = floor || level == Level::Initial
    used = used + payload.length() + cost
    planned.push((level, payload, pn))
    // One encryption level per datagram. A Handshake packet cannot be read until the
    // ServerHello is whole, and the keys come from it; coalescing the two lets a large
    // post-quantum ServerHello hand the peer a packet it has no keys for.
    break
  }
  guard planned.length() > 0 else { return self.next_app_packet(now) }
  let datagram = Buffer()
  for i, packet in planned {
    let (level, payload, pn) = packet
    let build = (body : Bytes) => self.seal(level, body, pn)
    if i == planned.length() - 1 && floor {
      // A small tail or bare ACK can fit a one-byte Length. At the
      // minimum MTU, measure it with the final two-byte Length or the
      // padded packet can exceed the datagram limit by one.
      let body = if limit == min_datagram {
        @packet.pad(payload, 64)
      } else {
        payload
      }
      datagram.write_bytesview(
        pad(body, build, min_datagram - datagram.length()),
      )
    } else {
      datagram.write_bytesview(build(payload))
    }
  }
  self.out.push(datagram.to_bytes())
}

///|
/// After a gap in the peer's packet numbers, even a subsequent ACK-only
/// packet can expose a lost STREAM to its sender (RFC 9000 §13.2.1).
/// Report a new high only alongside existing data, never as a packet of
/// its own. Leave control packets and the sender's recovery state alone.
fn[A] Session::feedback_ack(
  self : Session[A],
  space : @packet.Space,
  frames : Array[@frame.Frame],
  now : Int64,
) -> @frame.Frame? {
  let at = self.ack_only_at
  guard at >= 0L && now >= at && now - at <= self.cfg.max_ack_delay else {
    self.ack_only_at = -1L
    return None
  }
  let runs = space.received.runs
  guard runs.length() > 1 else { return None }
  // A clean path needs no extra feedback. Stop after 32 contiguous
  // packets, even when an old gap persists in the duplicate history.
  let (start, largest) = runs[runs.length() - 1]
  guard largest - start < 32UL else { return None }
  let body = match frames {
    [Stream(id~, offset~, data~, ..)] => {
      let n = data.length()
      1 + @quic.size(id) + @quic.size(offset) + @quic.size(n.to_uint64()) + n
    }
    [Datagram(data~)] => {
      let n = data.length()
      1 + @quic.size(n.to_uint64()) + n
    }
    _ => return None
  }
  let room = self.cfg.max_datagram.to_int() - self.overhead(Application) - body
  self.ack_only_at = -1L
  // We advertise the default ACK delay exponent (3). Keep the same
  // range budget as an ordinary ACK and respect the packet's true size.
  guard room > 0 else { return None }
  space.received.ack(
    ((now - at) >> 3).reinterpret_as_uint64(),
    max_bytes=room.min(48),
  )
}

///|
/// A 1-RTT packet: whatever the send loop has ready, with the ACK owed.
fn[A] Session::next_app_packet(self : Session[A], now : Int64) -> Unit raise {
  guard self.app_tx is Some(_) else { return }
  let space = self.core.conn.space(Level::Application)
  let ack = if space.ack_pending() {
    self.ack_only_at = -1L
    space.build_ack(0UL)
  } else {
    None
  }
  match self.sender.poll_send(now) {
    Some((pn, frames)) => {
      space.advance_past(pn)
      let ack = if ack is None && self.ack_only_at >= 0L {
        self.feedback_ack(space, frames, now)
      } else {
        ack
      }
      match ack {
        Some(a) if @frame.encode(a).length() <= control_room =>
          self.emit(Level::Application, [a, ..frames], pn)
        Some(a) => {
          self.emit(Level::Application, frames, pn)
          self.send(Level::Application, [a])
        }
        None => self.emit(Level::Application, frames, pn)
      }
    }
    None => if ack is Some(a) { self.send(Level::Application, [a]) }
  }
}

///|
/// One direction's next key phase (RFC 9001 §6.1): the secret after this one and its keys. The
/// header-protection key is the one thing that does not change.
fn roll(
  secret : Bytes,
  keys : @crypto.Keys,
  suite : @crypto.Suite,
  app_cipher? : (@crypto.Keys) -> @crypto.Suite?,
  version~ : @crypto.Version = @crypto.version,
) -> (Bytes, @crypto.Keys) {
  let (next, rolled) = @crypto.next(secret[:], suite~, version~)
  (next, prepare_app_keys({ ..rolled, hp: keys.hp, }, app_cipher?))
}

///|
/// A short-header packet's frames. One that does not open under the current keys may be the first
/// under the next phase (RFC 9001 §6): only a real packet opens under those, so one that does
/// settles it, and the keys in both directions move on. The header-protection key stays.
fn[A] Session::open_app(
  self : Session[A],
  packet : Bytes,
  keys : @crypto.Keys,
  largest : Int64,
  path~ : UInt64 = 0UL,
) -> (Array[@frame.Frame], Int64)? raise @packet.Refused {
  let n = self.cid.length()
  let opened = recv_short(packet, n, keys, largest~, path~)
  guard opened is None && self.app_rx_secret.length() > 0 else { return opened }
  let (rx_secret, next) = roll(
    self.app_rx_secret,
    keys,
    self.suite,
    app_cipher?=self.app_cipher,
    version=self.constants,
  )
  let moved = recv_short(packet, n, next, largest~, path~)
  guard moved is Some(_) && self.app_tx is Some(tx) else { return None }
  let (tx_secret, written) = roll(
    self.app_tx_secret,
    tx,
    self.suite,
    app_cipher?=self.app_cipher,
    version=self.constants,
  )
  self.app_rx = Some(next)
  self.app_rx_secret = rx_secret
  self.app_tx = Some(written)
  self.app_tx_secret = tx_secret
  self.key_phase = !self.key_phase
  moved
}
