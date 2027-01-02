//! `crypto-rust` on `wasm32` with `simd128`: AES from `aes-wasm-turbo`.
//!
//! The same seam as the other backends. Only the four AES-CBC types differ
//! from the RustCrypto backend: RustCrypto's AES is bitsliced on `wasm32`, and
//! `aes-wasm-turbo` computes it in 128-bit vectors, in constant time as well.
//! HMAC-SHA256, SHA-256 and the test encrypt helpers are re-exported from
//! [`super::rust`], so ciphertext a test builds comes from the other library.
//!
//! Selected by `target_feature` here because Cargo cannot key a dependency on
//! one. A `wasm32` build without `simd128` compiles `aes-wasm-turbo` and never
//! names it.
//!
//! The `cbc` types of that crate carry the chaining value across calls, as the
//! seam requires, and overwrite it and the round keys when dropped.

use aes_wasm_turbo::cbc::{Decryptor, Encryptor};

#[allow(unused_imports)]
pub(crate) use super::rust::{
    HmacSha256Key, encrypt_aes128_cbc_for_test, encrypt_aes256_cbc_for_test, hmac_sha256,
    hmac_sha256_key, sha256,
};

use crate::crypto::AES_BLOCK;

/// The library behind this module's AES (see [`crate::crypto::aes_backend`]).
pub(crate) const AES_BACKEND: &str = "aes-wasm-turbo";

/// Every caller passes a 16- or 32-byte array, and the key length is all a
/// constructor refuses.
const KEY_LENGTH: &str = "16 and 32 bytes are AES key lengths";

/// Decrypt the whole blocks of `data` in place, advancing `dec`'s chaining
/// value. Bytes after the last whole block stay as they are, which is what the
/// RustCrypto backend does with them; the seam's callers never pass any.
#[inline]
fn decrypt_whole_blocks(dec: &mut Decryptor, data: &mut [u8]) {
    debug_assert!(data.len().is_multiple_of(AES_BLOCK));
    let whole = data.len() - data.len() % AES_BLOCK;
    dec.decrypt(&mut data[..whole])
        .expect("a partial block is all a decrypt refuses");
}

/// AES-256-CBC block encryptor, in place, no padding.
pub(crate) struct Aes256CbcEnc(Encryptor);

impl Aes256CbcEnc {
    #[inline]
    pub(crate) fn new(key: &[u8; 32], iv: &[u8; AES_BLOCK]) -> Self {
        Self(Encryptor::new(key, iv).expect(KEY_LENGTH))
    }

    #[inline]
    pub(crate) fn encrypt_blocks(&mut self, data: &mut [u8]) -> bool {
        debug_assert!(data.len().is_multiple_of(AES_BLOCK));
        self.0.encrypt(data).is_ok()
    }
}

/// AES-128-CBC block encryptor (RAR4), in place, no padding.
pub(crate) struct Aes128CbcEnc(Encryptor);

impl Aes128CbcEnc {
    #[inline]
    pub(crate) fn new(key: &[u8; 16], iv: &[u8; AES_BLOCK]) -> Self {
        Self(Encryptor::new(key, iv).expect(KEY_LENGTH))
    }

    #[inline]
    pub(crate) fn encrypt_blocks(&mut self, data: &mut [u8]) -> bool {
        debug_assert!(data.len().is_multiple_of(AES_BLOCK));
        self.0.encrypt(data).is_ok()
    }
}

/// AES-256-CBC block decryptor.
pub(crate) struct Aes256CbcDec(Decryptor);

impl Aes256CbcDec {
    #[inline]
    pub(crate) fn new(key: &[u8; 32], iv: &[u8; AES_BLOCK]) -> Self {
        Self(Decryptor::new(key, iv).expect(KEY_LENGTH))
    }

    #[inline]
    pub(crate) fn decrypt_blocks(&mut self, data: &mut [u8]) {
        decrypt_whole_blocks(&mut self.0, data);
    }
}

/// AES-128-CBC block decryptor (RAR4).
pub(crate) struct Aes128CbcDec(Decryptor);

impl Aes128CbcDec {
    #[inline]
    pub(crate) fn new(key: &[u8; 16], iv: &[u8; AES_BLOCK]) -> Self {
        Self(Decryptor::new(key, iv).expect(KEY_LENGTH))
    }

    #[inline]
    pub(crate) fn decrypt_blocks(&mut self, data: &mut [u8]) {
        decrypt_whole_blocks(&mut self.0, data);
    }
}

/// Both libraries compiled to WebAssembly and run side by side: the same key,
/// chaining value and bytes, in the same and in different pieces.
#[cfg(test)]
mod tests {
    use super::super::rust;
    use super::*;

    struct XorShift64(u64);

    impl XorShift64 {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn bytes(&mut self, len: usize) -> Vec<u8> {
            (0..len).map(|_| (self.next() >> 56) as u8).collect()
        }

        fn array<const N: usize>(&mut self) -> [u8; N] {
            self.bytes(N).try_into().expect("N bytes")
        }

        /// Piece lengths of 1 to 24 blocks that add up to `blocks` blocks.
        fn pieces(&mut self, blocks: usize) -> Vec<usize> {
            let mut left = blocks;
            let mut pieces = Vec::new();
            while left > 0 {
                let take = (1 + (self.next() >> 32) as usize % 24).min(left);
                pieces.push(take * AES_BLOCK);
                left -= take;
            }
            pieces
        }
    }

    macro_rules! matches_rustcrypto {
        ($name:ident, $key_len:literal, $enc:ident, $dec:ident) => {
            #[test]
            fn $name() {
                let mut rng = XorShift64(0xA5C3_0F1E_2D3C_4B5A);
                // Every length around the widths either library works at, then
                // the sizes a stream is read in.
                for blocks in (0..=70).chain([128, 255, 1024, 4097]) {
                    let key: [u8; $key_len] = rng.array();
                    let iv: [u8; AES_BLOCK] = rng.array();
                    let plain = rng.bytes(blocks * AES_BLOCK);

                    let mut expected = plain.clone();
                    assert!(rust::$enc::new(&key, &iv).encrypt_blocks(&mut expected));

                    let mut whole = plain.clone();
                    assert!($enc::new(&key, &iv).encrypt_blocks(&mut whole));
                    assert_eq!(whole, expected, "encrypt, {blocks} blocks");

                    $dec::new(&key, &iv).decrypt_blocks(&mut whole);
                    assert_eq!(whole, plain, "decrypt, {blocks} blocks");

                    let mut enc = $enc::new(&key, &iv);
                    let mut rest = &mut whole[..];
                    for piece in rng.pieces(blocks) {
                        let (head, tail) = rest.split_at_mut(piece);
                        assert!(enc.encrypt_blocks(head));
                        rest = tail;
                    }
                    assert_eq!(whole, expected, "encrypt in pieces, {blocks} blocks");

                    let mut dec = $dec::new(&key, &iv);
                    let mut reference = rust::$dec::new(&key, &iv);
                    let mut check = expected.clone();
                    let mut offset = 0;
                    for piece in rng.pieces(blocks) {
                        let range = offset..offset + piece;
                        dec.decrypt_blocks(&mut whole[range.clone()]);
                        reference.decrypt_blocks(&mut check[range.clone()]);
                        assert_eq!(whole[range.clone()], check[range], "decrypt in pieces");
                        offset += piece;
                    }
                    assert_eq!(whole, plain, "decrypt in pieces, {blocks} blocks");
                }
            }
        };
    }

    matches_rustcrypto!(
        aes256_cbc_matches_rustcrypto,
        32,
        Aes256CbcEnc,
        Aes256CbcDec
    );
    matches_rustcrypto!(
        aes128_cbc_matches_rustcrypto,
        16,
        Aes128CbcEnc,
        Aes128CbcDec
    );
}
