// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0
// Modified by websprit for LunaCast. See NOTICE.

///|
/// The cipher a packet is protected with (RFC 9001 §5.1, §5.3, §5.4.3): how many bytes
/// of key, IV, header-protection key and authentication tag a traffic secret expands
/// to, which hash the expansion runs under, the AEAD that seals a payload, and the
/// cipher that turns a ciphertext sample into a header-protection mask.
///
/// The preset is AEAD_AES_128_GCM with SHA-256, which §5.2 fixes for Initial packets
/// and every space uses until TLS negotiates otherwise. `aes256`, `chacha20` and `ccm`
/// are the others; a suite beyond these is a `@spec.Aead` implementation away and needs
/// no change here.
pub(all) struct Suite {
  digest : @keys.Digest
  key : Int32
  iv : Int32
  hp : Int32
  tag : Int32
  aead : (Bytes) -> &@spec.Aead
  mask : (Bytes, BytesView) -> Bytes
}

///|
/// AEAD_AES_128_GCM with SHA-256 (RFC 9001 §5.2).
pub let suite : Suite = {
  digest: Sha256,
  key: 16,
  iv: 12,
  hp: 16,
  tag: 16,
  aead: aes_gcm,
  mask: aes_mask,
}

///|
/// AEAD_AES_256_GCM with SHA-384 (RFC 9001 §5.3).
pub let aes256 : Suite = { ..suite, digest: Sha384, key: 32, hp: 32, }

///|
/// AEAD_AES_128_CCM with SHA-256 (RFC 9001 §5.3), under AES header protection (§5.4.3).
pub let ccm : Suite = { ..suite, aead: aes_ccm, }

///|
/// AEAD_CHACHA20_POLY1305 with SHA-256 (RFC 9001 §5.3, §5.4.4).
pub let chacha20 : Suite = {
  ..suite,
  key: 32,
  hp: 32,
  aead: chacha_poly,
  mask: chacha_mask,
}

///|
/// A suite by name, each part defaulting to the AES-128-GCM preset.
pub fn Suite::new(
  digest~ : @keys.Digest = Sha256,
  key~ : Int32 = 16,
  iv~ : Int32 = 12,
  hp~ : Int32 = 16,
  tag~ : Int32 = 16,
  aead~ : (Bytes) -> &@spec.Aead = aes_gcm,
  mask~ : (Bytes, BytesView) -> Bytes = aes_mask,
) -> Suite {
  { digest, key, iv, hp, tag, aead, mask, }
}

///|
/// How many bytes of ciphertext a header-protection mask is sampled from (RFC 9001
/// §5.4.2). Every AEAD QUIC defines samples sixteen, so this is the protocol's number
/// rather than a suite's.
pub let sample : Int32 = 16

///|
/// AES-GCM over a key of the length the caller passes: AES-128 for sixteen bytes,
/// AES-256 for thirty-two.
///
/// A key of another length aborts rather than raising. Key lengths come from a suite,
/// which is a constant of the program, so a wrong one is a mistake in the code and not
/// something a peer can provoke.
pub fn aes_gcm(key : Bytes) -> &@spec.Aead {
  let cipher = @aes.Cipher::new(key[:]) catch {
    _ => abort("moonquic: \{key.length()} bytes is not an AES key")
  }
  @gcm.Gcm::new(cipher) catch {
    _ => abort("moonquic: GCM refused the AES cipher")
  }
}

///|
/// AES-128-CCM with a sixteen-byte tag, the only CCM QUIC defines header protection for.
pub fn aes_ccm(key : Bytes) -> &@spec.Aead {
  let cipher = @aes.Cipher::new(key[:]) catch {
    _ => abort("moonquic: \{key.length()} bytes is not an AES key")
  }
  @ccm.Ccm::new(cipher) catch {
    _ => abort("moonquic: CCM refused the AES cipher")
  }
}

///|
/// The AES header-protection mask: the first five bytes of one ECB block over the
/// sample (RFC 9001 §5.4.3).
pub fn aes_mask(hp : Bytes, sample : BytesView) -> Bytes {
  let cipher = @aes.Cipher::new(hp[:]) catch {
    _ => abort("moonquic: \{hp.length()} bytes is not an AES key")
  }
  cipher.encrypt(sample)[0:5].to_owned()
}

///|
/// ChaCha20-Poly1305 over a 32-byte key.
pub fn chacha_poly(key : Bytes) -> &@spec.Aead {
  @chachapoly.ChaChaPoly::new(key[:]) catch {
    _ => abort("moonquic: \{key.length()} bytes is not a ChaCha20 key")
  }
}

///|
/// The ChaCha20 header-protection mask (RFC 9001 §5.4.4): the sample's first four bytes are the
/// block counter, little-endian, the other twelve the nonce, and the mask the first five bytes of
/// that keystream block.
pub fn chacha_mask(hp : Bytes, sample : BytesView) -> Bytes {
  let counter = sample[0].to_uint() |
    (sample[1].to_uint() << 8) |
    (sample[2].to_uint() << 16) |
    (sample[3].to_uint() << 24)
  let block = @chacha20.Cipher::new(hp[:]).block(counter, sample[4:16]) catch {
    _ => abort("moonquic: \{hp.length()} bytes is not a ChaCha20 key")
  }
  block[0:5].to_owned()
}

///|
/// The constants a QUIC version fixes (RFC 9001 §5.2, §5.8): the Initial salt, the four
/// HKDF labels, and the key and nonce a Retry's integrity tag is computed under.
///
/// The preset is version 1. RFC 9369 changes every one of them for version 2 — the salt and the
/// Retry key and nonce by its §3.3, and all four labels by prefixing them with `quicv2 ` — which
/// is why a version is a value here and not a constant in the code.
#derive(Eq, Debug)
pub(all) struct Version {
  salt : Bytes
  key : Bytes
  iv : Bytes
  hp : Bytes
  ku : Bytes
  retry : Bytes
  nonce : Bytes
}

///|
/// QUIC version 1 (RFC 9001 §5.2 and §5.8).
pub let version : Version = {
  salt: b"\x38\x76\x2c\xf7\xf5\x59\x34\xb3\x4d\x17\x9a\xe6\xa4\xc8\x0c\xad\xcc\xbb\x7f\x0a",
  key: b"quic key",
  iv: b"quic iv",
  hp: b"quic hp",
  ku: b"quic ku",
  retry: b"\xbe\x0c\x69\x0b\x9f\x66\x57\x5a\x1d\x76\x6b\x54\xe3\x68\xc8\x4e",
  nonce: b"\x46\x15\x99\xd3\x5d\x63\x2b\xf2\x23\x98\x25\xbb",
}

///|
/// QUIC version 2 (RFC 9369 §3.3, Appendix A.5): a different Initial salt, four labels with `v2`
/// in front of the word they carry, and a Retry tag under its own key and nonce.
pub let version2 : Version = {
  salt: b"\x0d\xed\xe3\xde\xf7\x00\xa6\xdb\x81\x93\x81\xbe\x6e\x26\x9d\xcb\xf9\xbd\x2e\xd9",
  key: b"quicv2 key",
  iv: b"quicv2 iv",
  hp: b"quicv2 hp",
  ku: b"quicv2 ku",
  retry: b"\x8f\xb4\xb0\x1b\x56\xac\x48\xe2\x60\xfb\xcb\xce\xad\x7c\xcc\x92",
  nonce: b"\xd8\x69\x69\xbc\x2d\x7c\x6d\x99\x90\xef\xb0\x4a",
}

///|
/// The constants of the version a long header carries, or `None` for a version this library does
/// not speak — the answer that decides whether a first flight can be read at all.
pub fn Version::of(number : UInt32) -> Version? {
  if number == @packet.version1 {
    Some(version)
  } else if number == @packet.version2 {
    Some(version2)
  } else {
    None
  }
}

///|
/// A version's constants by name, each defaulting to version 1's.
pub fn Version::new(
  salt~ : Bytes = version.salt,
  key~ : Bytes = version.key,
  iv~ : Bytes = version.iv,
  hp~ : Bytes = version.hp,
  ku~ : Bytes = version.ku,
  retry~ : Bytes = version.retry,
  nonce~ : Bytes = version.nonce,
) -> Version {
  { salt, key, iv, hp, ku, retry, nonce, }
}

///|
/// One direction's packet-protection keys (RFC 9001 §5.1): the AEAD key, the IV each
/// packet's nonce is built from, and the header-protection key.
pub(all) struct Keys {
  key : Bytes
  iv : Bytes
  hp : Bytes
  suite : Suite
}

///|
/// Keys are equal when their material is. A suite holds functions, which have no equality, and
/// the same bytes under two suites do not arise: the suite sets the lengths and the expansion.
pub impl Eq for Keys with fn equal(self, other) {
  self.key == other.key && self.iv == other.iv && self.hp == other.hp
}

///|
pub impl @debug.Debug for Keys with fn to_repr(self) {
  @debug.Repr((self.key, self.iv, self.hp))
}

///|
/// The keys a traffic secret expands to (RFC 9001 §5.1), under the three labels the
/// version fixes and at the lengths the suite fixes.
pub fn Keys::of(
  secret : BytesView,
  suite~ : Suite = suite,
  version~ : Version = version,
) -> Keys {
  let expand = (label : Bytes, len : Int32) => {
    @keys.expand_label(secret, label[:], b""[:], len~, digest=suite.digest)
  }
  {
    key: expand(version.key, suite.key),
    iv: expand(version.iv, suite.iv),
    hp: expand(version.hp, suite.hp),
    suite,
  }
}

///|
/// The Initial secret both endpoints share: `HKDF-Extract(salt, dcid)` over the
/// Destination Connection ID from the client's first packet (RFC 9001 §5.2).
pub fn secret(
  dcid : BytesView,
  suite~ : Suite = suite,
  version~ : Version = version,
) -> Bytes {
  @keys.extract(version.salt[:], dcid, digest=suite.digest)
}

///|
/// The client's and server's Initial keys, in that order (RFC 9001 §5.2).
///
/// These are the one part of the handshake that needs no TLS exchange: both sides can
/// compute them from the connection ID alone, which is also why Initial packets are
/// protected against off-path observers rather than against anybody at all.
pub fn initial(
  dcid : BytesView,
  suite~ : Suite = suite,
  version~ : Version = version,
) -> (Keys, Keys) {
  let shared = secret(dcid, suite~, version~)
  let side = (label : Bytes) => {
    @keys.expand_label(
      shared[:],
      label[:],
      b""[:],
      len=suite.digest.size(),
      digest=suite.digest,
    )
  }
  (
    Keys::of(side(b"client in")[:], suite~, version~),
    Keys::of(side(b"server in")[:], suite~, version~),
  )
}

///|
/// This endpoint's Handshake-space keys, from the handshake traffic secret over the
/// ClientHello..ServerHello transcript (RFC 9001 §5.2).
pub fn handshake(
  handshake_secret : BytesView,
  transcript : BytesView,
  client~ : Bool,
  suite~ : Suite = suite,
  version~ : Version = version,
) -> Keys {
  let secret = if client {
    @keys.client_handshake(handshake_secret, transcript, digest=suite.digest)
  } else {
    @keys.server_handshake(handshake_secret, transcript, digest=suite.digest)
  }
  Keys::of(secret[:], suite~, version~)
}

///|
/// This endpoint's Application (1-RTT) keys, from the master secret over the
/// ClientHello..server Finished transcript (RFC 9001 §5.2).
pub fn application(
  master : BytesView,
  transcript : BytesView,
  client~ : Bool,
  suite~ : Suite = suite,
  version~ : Version = version,
) -> Keys {
  let secret = if client {
    @keys.client_application(master, transcript, digest=suite.digest)
  } else {
    @keys.server_application(master, transcript, digest=suite.digest)
  }
  Keys::of(secret[:], suite~, version~)
}

///|
/// A 0-RTT packet's keys from the client's early traffic secret (RFC 9001 §5.2). The early
/// secret is TLS's to derive; expanding it into key, IV and header-protection key is the same
/// as for any other traffic secret.
pub fn zero_rtt(
  secret : BytesView,
  suite~ : Suite = suite,
  version~ : Version = version,
) -> Keys {
  Keys::of(secret, suite~, version~)
}

///|
/// The next generation's 1-RTT traffic secret (RFC 9001 §6.1). Applying it again
/// advances another generation; the Key Phase bit in the short header says which
/// generation protects a packet.
pub fn update(
  secret : BytesView,
  suite~ : Suite = suite,
  version~ : Version = version,
) -> Bytes {
  @keys.expand_label(
    secret,
    version.ku[:],
    b""[:],
    len=suite.digest.size(),
    digest=suite.digest,
  )
}

///|
/// Roll to the next key generation: the updated traffic secret and the keys it expands
/// to, which is what an endpoint installs when it flips the Key Phase bit.
pub fn next(
  secret : BytesView,
  suite~ : Suite = suite,
  version~ : Version = version,
) -> (Bytes, Keys) {
  let rolled = update(secret, suite~, version~)
  (rolled, Keys::of(rolled[:], suite~, version~))
}

///|
/// The AEAD nonce for a packet number: the number, left-padded to the IV's length,
/// XORed with the IV (RFC 9001 §5.3). The number occupies the low eight bytes and any
/// higher IV bytes pass through.
pub fn Keys::nonce(self : Keys, number : Int64) -> Bytes {
  path_nonce(self.iv[:], 0UL, number)
}

///|
/// The AEAD nonce for a packet on path `path`, whose packet numbers start over at zero
/// (draft-ietf-quic-multipath §2.4). The draft composes a 96-bit Path-and-Packet-Number from
/// the 32 bits of the path id in network byte order, two zero bits, and the 62-bit packet
/// number, and XORs it with the IV: two paths may then use the same number without using the
/// same nonce. Path 0 gives the number RFC 9001 §5.3 describes, so a connection with one path
/// computes exactly what it did before.
pub fn Keys::nonce_at(self : Keys, path : UInt64, number : Int64) -> Bytes {
  path_nonce(self.iv[:], path, number)
}

///|
/// The nonce `Keys::nonce_at` computes, from an IV. Split out so the draft's own vector can be
/// checked against it without a key schedule.
fn path_nonce(iv : BytesView, path : UInt64, number : Int64) -> Bytes {
  let n = iv.length()
  // The PPN is the path id in the four bytes just above the packet number, then the number in
  // the low eight. An IV longer than twelve bytes leaves the top ones alone.
  Bytes::makei(n, i => {
    let at = n - 1 - i
    let byte = if at >= 8 {
      if at < 12 {
        ((path >> ((at - 8) * 8)) & 0xffUL).to_int()
      } else {
        0
      }
    } else {
      ((number >> (at * 8)) & 0xffL).to_int()
    }
    (iv[i].to_int() ^ byte).to_byte()
  })
}

///|
/// The header-protection mask for a ciphertext sample (RFC 9001 §5.4.2).
pub fn Keys::mask(self : Keys, sample : BytesView) -> Bytes {
  (self.suite.mask)(self.hp, sample)
}

///|
/// Which of the first byte's bits are protected: the low four of a long header, the low
/// five of a short one (RFC 9001 §5.4.1). The header form is bit 0x80 and is never
/// itself protected, which is what lets a receiver tell the two apart before it has any
/// keys at all.
fn masked(first : Int32) -> Int32 {
  if (first & 0x80) != 0 {
    0x0f
  } else {
    0x1f
  }
}

///|
/// Apply header protection: XOR the first byte's protected bits and the `size`
/// packet-number bytes at `at` with the mask (RFC 9001 §5.4.1).
///
/// The sample starts at `at + 4`, the fixed position that assumes the longest
/// packet-number field whatever this packet's is, so a receiver can take the sample
/// before it knows how long the field is.
pub fn Keys::protect(
  self : Keys,
  packet : BytesView,
  at~ : Int32,
  size~ : Int32,
) -> Bytes {
  let cut = at + size
  self.protect_parts(packet[:cut], packet[cut:], size)
}

///|
fn Keys::protect_parts(
  self : Keys,
  header : BytesView,
  body : BytesView,
  size : Int32,
) -> Bytes {
  let start = 4 - size
  let mask = self.mask(body[start:start + sample])
  let first = header[0].to_int() ^
    (mask[0].to_int() & masked(header[0].to_int()))
  join_packet(header, body, mask, first, size)
}

///|
/// Remove header protection: recover the first byte, read the packet-number length from
/// its low two bits, and unmask that many bytes. Returns the unprotected packet and the
/// recovered length (RFC 9001 §5.4.1).
pub fn Keys::unprotect(
  self : Keys,
  packet : BytesView,
  at~ : Int32,
) -> (Bytes, Int32) {
  let mask = self.mask(packet[at + 4:at + 4 + sample])
  let first = packet[0].to_int() ^
    (mask[0].to_int() & masked(packet[0].to_int()))
  let size = (first & 0x03) + 1
  let cut = at + size
  (join_packet(packet[:cut], packet[cut:], mask, first, size), size)
}

///|
/// A protected packet: seal `payload` with `header` as associated data, then protect
/// the header (RFC 9001 §5.3–§5.4).
///
/// `header` ends in the packet number, and its first byte's low two bits say how many
/// bytes that is, so both header forms are handled without being told which is which —
/// build it with `@packet.Long::header` or `@packet.Short::header`.
pub fn Keys::seal(
  self : Keys,
  header : BytesView,
  payload : BytesView,
  number~ : Int64,
  path~ : UInt64 = 0UL,
) -> Bytes {
  let size = (header[0].to_int() & 0x03) + 1
  let body = (self.suite.aead)(self.key).seal(
    nonce=self.nonce_at(path, number)[:],
    plain=payload,
    aad=header,
  )
  self.protect_parts(header, body[:], size)
}

///|
/// A received packet opened: header protection removed, the packet number recovered
/// against `largest`, and the payload AEAD-opened with the recovered header as
/// associated data (RFC 9001 §5.3–§5.4).
///
/// `largest` is the largest packet number already received in this space, or `-1` when
/// none has been: the number on the wire is truncated, and RFC 9000 §A.3 recovers the
/// full one from what the receiver has seen.
///
/// `at` is where the packet number starts. Leave it out for a long header, whose own
/// Length field says where; a short header needs it, because how long the connection ID
/// is is something only the receiver knows.
///
/// `None` when the packet is too short to sample, when a long header does not parse, or
/// when the tag does not match — one answer for every way of being unreadable, because
/// a receiver's response to all of them is to drop the packet.
pub fn Keys::open(
  self : Keys,
  packet : BytesView,
  largest~ : Int64,
  at? : Int32,
  path~ : UInt64 = 0UL,
) -> (Bytes, Int64)? {
  let long = packet.length() > 0 && (packet[0].to_int() & 0x80) != 0
  let tail = if long { @packet.read_header(packet) } else { None }
  let at = match at {
    Some(at) => at
    None =>
      match tail {
        Some((_, t)) => t.at
        None => return None
      }
  }
  if at < 0 || packet.length() < at + 4 + sample {
    return None
  }
  // Only the header changes. Authenticate the ciphertext in its original
  // datagram, including when this is the first of several coalesced packets.
  let (recovered, size) = self.unprotect(packet[:at + 4 + sample], at~)
  // `unprotect` has just read these bytes, so the read cannot come up short.
  let truncated = @fixed.read_uint(recovered[:], at~, size~)
    .unwrap()
    .reinterpret_as_int64()
  let number = @packet.read_number(largest, truncated, size * 8)
  let from = at + size
  // A long header's Length bounds the packet, so a datagram carrying more than one is
  // read correctly; a short header's payload runs to the end of the datagram.
  let stop = match tail {
    Some((_, t)) => t.at + t.length.to_int()
    None => packet.length()
  }
  if from > stop || stop > packet.length() {
    return None
  }
  let plain = (self.suite.aead)(self.key).open(
    nonce=self.nonce_at(path, number)[:],
    cipher=packet[from:stop],
    aad=recovered[0:from],
  ) catch {
    _ => return None
  }
  Some((plain, number))
}

///|
/// A Retry packet's integrity tag (RFC 9001 §5.8), over everything up to but not
/// including the tag, bound to the original Destination Connection ID.
///
/// The associated data is the Retry Pseudo-Packet: the ODCID's length byte, the ODCID,
/// then the Retry packet. The plaintext is empty, so the AEAD's output is the tag alone.
pub fn retry_tag(
  body : BytesView,
  odcid : BytesView,
  suite~ : Suite = suite,
  version~ : Version = version,
) -> Bytes {
  let pseudo = Buffer()
  pseudo.write_byte(odcid.length().to_byte())
  pseudo.write_bytesview(odcid)
  pseudo.write_bytesview(body)
  (suite.aead)(version.retry).seal(
    nonce=version.nonce[:],
    plain=b""[:],
    aad=pseudo.to_bytes()[:],
  )
}

///|
/// Whether a Retry packet's trailing integrity tag is the right one for `odcid`.
///
/// The comparison accumulates the difference rather than stopping at the first byte
/// that differs, so how long it takes says nothing about how much of the tag was right.
pub fn retry_ok(
  packet : BytesView,
  odcid : BytesView,
  suite~ : Suite = suite,
  version~ : Version = version,
) -> Bool {
  if packet.length() < suite.tag {
    return false
  }
  let cut = packet.length() - suite.tag
  let want = retry_tag(packet[0:cut], odcid, suite~, version~)
  if want.length() != suite.tag {
    return false
  }
  let mut diff = 0
  for i = 0; i < suite.tag; i = i + 1 {
    diff = diff | (want[i].to_int() ^ packet[cut + i].to_int())
  }
  diff == 0
}

///|
/// A tag binding `body` to `key`, for a token an endpoint hands out and takes back (RFC 9000
/// §8.1.2's address validation token). The construction is the Retry integrity tag's: an AEAD
/// over an empty plaintext with `body` as associated data, so the answer is the tag alone and a
/// forgery costs a tag forgery.
pub fn token_tag(
  key : BytesView,
  body : BytesView,
  suite~ : Suite = suite,
) -> Bytes {
  (suite.aead)(key.to_owned()).seal(
    nonce=Bytes::make(suite.iv, 0),
    plain=b""[:],
    aad=body,
  )
}

///|
/// Whether a token's trailing tag is the one `key` gives for everything before it. As with the
/// Retry tag, the comparison accumulates, so its duration says nothing about the match.
pub fn token_ok(
  key : BytesView,
  token : BytesView,
  suite~ : Suite = suite,
) -> Bool {
  guard token.length() > suite.tag else { return false }
  let cut = token.length() - suite.tag
  let want = token_tag(key, token[0:cut], suite~)
  let mut diff = 0
  for i = 0; i < suite.tag; i = i + 1 {
    diff = diff | (want[i].to_int() ^ token[cut + i].to_int())
  }
  diff == 0
}

///|
/// Copy unchanged spans directly. Only the first byte and the one to four
/// packet-number bytes need individual writes.
fn join_packet(
  header : BytesView,
  body : BytesView,
  mask : Bytes,
  first : Int32,
  size : Int32,
) -> Bytes {
  let at = header.length() - size
  let out : FixedArray[Byte] = FixedArray::make(
    header.length() + body.length(),
    0,
  )
  out[0] = first.to_byte()
  out.blit_from_bytesview(1, header[1:at])
  for i in 0..<size {
    out[at + i] = (header[at + i].to_int() ^ mask[i + 1].to_int()).to_byte()
  }
  out.blit_from_bytesview(header.length(), body)
  // Only this function owns the array. Publish it without copying again.
  out.unsafe_reinterpret_as_bytes()
}

///|
pub extend Keys with Debug::{to_repr}

///|
pub extend Keys with Eq::{not_equal, equal}

///|
pub extend Version with Debug::{to_repr}

///|
pub extend Version with Eq::{not_equal, equal}
