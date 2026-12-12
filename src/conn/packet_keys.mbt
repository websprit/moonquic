// SPDX-License-Identifier: Apache-2.0

///|
/// Install the two AES schedules once per 1-RTT direction. The AEAD holds
/// only the block cipher and GHASH subkey. GCM still computes a fresh
/// counter and verifies a separate tag for every packet. Never wrap a
/// caller-provided suite. Key update replaces the payload key while
/// retaining the header key, so bind only after the final HP is known.
fn prepare_app_keys(
  keys : @crypto.Keys,
  app_cipher? : (@crypto.Keys) -> @crypto.Suite?,
) -> @crypto.Keys {
  let suite = keys.suite
  // Preserve the negotiated parameters and key material. Only the two
  // packet-protection functions are replaceable.
  if app_cipher is Some(provider) && provider(keys) is Some(impls) {
    return { ..keys, suite: { ..suite, aead: impls.aead, mask: impls.mask, }, }
  }
  guard physical_equal(suite, @crypto.suite) ||
    physical_equal(suite, @crypto.aes256) else {
    return keys
  }
  let key = keys.key
  let hp = keys.hp
  let aead = (suite.aead)(key)
  let mask = @aes.Cipher::new(hp[:]) catch { _ => return keys }
  // Keys and Suite support record updates. A different Bytes object
  // must go through the original factory, even on a copied record.
  let prepared = {
    ..suite,
    aead: k => if physical_equal(k, key) { aead } else { (suite.aead)(k) },
    mask: (k, sample) => {
      if physical_equal(k, hp) {
        mask.encrypt(sample)[0:5].to_owned()
      } else {
        (suite.mask)(k, sample)
      }
    },
  }
  { ..keys, suite: prepared, }
}
