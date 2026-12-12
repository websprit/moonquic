// Copyright 2026 LunaCast contributors
// SPDX-License-Identifier: Apache-2.0

///|
test "AES application keys reuse only their own AEAD and match uncached packet protection" {
  let header = b"\x41\x00\x01"
  let data = Bytes::make(1152, 9)
  for suite in [@crypto.suite, @crypto.aes256] {
    let secret = Bytes::make(48, 12)
    let original = @crypto.Keys::of(secret[:], suite~)
    let keys = prepare_app_keys(original)
    let a = (keys.suite.aead)(keys.key)
    let b = (keys.suite.aead)(keys.key)
    assert_true(physical_equal(a, b))
    let wire = original.seal(header[:], data[:], number=1L)
    assert_eq(keys.seal(header[:], data[:], number=1L), wire)
    let (rolled_secret, next) = roll(secret, keys, suite)
    let (_, next2) = roll(rolled_secret, next, suite)
    for fresh in [next, next2] {
      assert_eq(keys.hp, fresh.hp)
      assert_eq(keys.mask(data[3:19]), fresh.mask(data[3:19]))
      assert_true(fresh.open(wire[:], largest=0L, at=1) is None)
      let rebound = { ..fresh, suite: keys.suite, }
      assert_eq(
        rebound.seal(header[:], data[:], number=1L),
        fresh.seal(header[:], data[:], number=1L),
      )
      let alternate = { ..keys, hp: fresh.key, }
      assert_eq(
        alternate.mask(data[3:19]),
        @crypto.aes_mask(fresh.key, data[3:19]),
      )
    }
    assert_eq(keys.open(wire[:], largest=0L, at=1), Some((data, 1L)))
  }
}

///|
test "an application-provided suite retains its own key factories" {
  let mut masks = 0
  let mut ciphers = 0
  let custom : @crypto.Suite = {
    ..@crypto.suite,
    aead: key => {
      ciphers += 1
      @crypto.aes_gcm(key)
    },
    mask: (key, data) => {
      masks += 1
      @crypto.aes_mask(key, data)
    },
  }
  let keys = prepare_app_keys(@crypto.Keys::of(b"hello"[:], suite=custom))
  for _ in 0..<2 {
    ignore((keys.suite.aead)(keys.key))
    ignore(keys.mask(b"abcdefghijklmnop"[:]))
  }
  assert_eq(masks, 2)
  assert_eq(ciphers, 2)
}
