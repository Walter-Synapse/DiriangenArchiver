//! Pure-Rust RAR4 and RAR5 key derivation and AES-CBC decryption.
//!
//! Zero unsafe code, zero C/C++ bindings, automatic secret zeroization.

use std::io::{self, Read};

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::DiriangenError;

type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

/// Maximum allowed `lg2_count` for RAR5 KDF (2^24 = 16,777,216 iterations) to prevent DoS.
pub const MAX_RAR5_LG2_COUNT: u8 = 24;

/// Derived key material for RAR5 AES-256-CBC decryption.
pub struct Rar5KeyMaterial {
    pub aes_key: Zeroizing<[u8; 32]>,
    pub hash_key: Zeroizing<[u8; 32]>,
    pub psw_check: Zeroizing<[u8; 8]>,
    pub psw_check_csum: [u8; 4],
}

/// Derives RAR5 AES-256 key, hash key, and password check value using PBKDF2-HMAC-SHA256.
///
/// Follows the official RAR5 specification:
/// - Base iterations = `1 << lg2_count`
/// - `aes_key` = PBKDF2-HMAC-SHA256(password, salt, base)
/// - `hash_key` = PBKDF2-HMAC-SHA256(password, salt, base + 16)
/// - `psw_check_raw` = PBKDF2-HMAC-SHA256(password, salt, base + 32)
/// - `psw_check[i]` = XOR of the 4 bytes `psw_check_raw[i], [i+8], [i+16], [i+24]`
/// - `psw_check_csum` = first 4 bytes of `SHA-256(psw_check)`
pub fn derive_rar5_keys(
    password: &str,
    salt: &[u8; 16],
    lg2_count: u8,
) -> Result<Rar5KeyMaterial, DiriangenError> {
    if lg2_count > MAX_RAR5_LG2_COUNT {
        return Err(DiriangenError::CorruptArchive(format!(
            "RAR5 KDF lg2_count {} exceeds safety limit {}",
            lg2_count, MAX_RAR5_LG2_COUNT
        )));
    }

    let base_iters = 1u32
        .checked_shl(u32::from(lg2_count))
        .ok_or_else(|| DiriangenError::CorruptArchive("RAR5 KDF iteration overflow".into()))?;

    let pw_bytes = password.as_bytes();
    let mut aes_key = Zeroizing::new([0u8; 32]);
    let mut hash_key = Zeroizing::new([0u8; 32]);
    let mut psw_raw = Zeroizing::new([0u8; 32]);

    pbkdf2::pbkdf2::<Hmac<Sha256>>(pw_bytes, salt, base_iters, &mut *aes_key)
        .map_err(|e| DiriangenError::Crypto(format!("RAR5 PBKDF2 failed: {e}")))?;
    pbkdf2::pbkdf2::<Hmac<Sha256>>(
        pw_bytes,
        salt,
        base_iters.saturating_add(16),
        &mut *hash_key,
    )
    .map_err(|e| DiriangenError::Crypto(format!("RAR5 PBKDF2 hash_key failed: {e}")))?;
    pbkdf2::pbkdf2::<Hmac<Sha256>>(pw_bytes, salt, base_iters.saturating_add(32), &mut *psw_raw)
        .map_err(|e| DiriangenError::Crypto(format!("RAR5 PBKDF2 psw_check failed: {e}")))?;

    let mut psw_check = Zeroizing::new([0u8; 8]);
    for i in 0..8 {
        psw_check[i] = psw_raw[i] ^ psw_raw[i + 8] ^ psw_raw[i + 16] ^ psw_raw[i + 24];
    }

    let csum_full = Sha256::digest(*psw_check);
    let mut psw_check_csum = [0u8; 4];
    psw_check_csum.copy_from_slice(&csum_full[..4]);

    Ok(Rar5KeyMaterial {
        aes_key,
        hash_key,
        psw_check,
        psw_check_csum,
    })
}

/// Verifies a RAR5 password check value (8-byte `psw_check` + 4-byte `psw_check_csum`).
pub fn verify_rar5_psw_check(
    keys: &Rar5KeyMaterial,
    expected_check: &[u8; 8],
    expected_csum: &[u8; 4],
) -> bool {
    let mut diff = 0u8;
    for (a, b) in keys.psw_check.iter().zip(expected_check.iter()) {
        diff |= a ^ b;
    }
    for (a, b) in keys.psw_check_csum.iter().zip(expected_csum.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Computes the RAR5 HMAC-SHA256 tweaked CRC32 (`FHEX_CRYPT_HASHMAC`).
/// Per the RAR5 specification, the 32-byte HMAC-SHA256 digest of the little-endian
/// CRC32 is folded into 4 bytes by XORing all eight 32-bit little-endian words.
pub fn tweak_rar5_crc32(hash_key: &[u8; 32], crc32: u32) -> u32 {
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(hash_key) else {
        return crc32;
    };
    mac.update(&crc32.to_le_bytes());
    let digest = mac.finalize().into_bytes();
    let mut folded = 0u32;
    for &chunk in digest.as_chunks::<4>().0 {
        folded ^= u32::from_le_bytes(chunk);
    }
    folded
}

/// Derived key material for RAR4 AES-128-CBC decryption.
pub struct Rar4KeyMaterial {
    pub aes_key: Zeroizing<[u8; 16]>,
    pub iv: Zeroizing<[u8; 16]>,
}

/// Derives RAR 3.x / 4.x AES-128 key and IV using the official 262,144-round SHA-1 KDF.
pub fn derive_rar4_keys(password: &str, salt: Option<&[u8; 8]>) -> Rar4KeyMaterial {
    let mut raw = Zeroizing::new(Vec::with_capacity(password.len() * 2 + 8));
    for unit in password.encode_utf16() {
        raw.extend_from_slice(&unit.to_le_bytes());
    }
    if let Some(s) = salt {
        raw.extend_from_slice(s);
    }

    const ROUNDS: u32 = 0x40000;
    let mut sha = Sha1::new();
    let mut iv = Zeroizing::new([0u8; 16]);

    for i in 0..ROUNDS {
        sha.update(&raw);
        let psw_num = [
            (i & 0xFF) as u8,
            ((i >> 8) & 0xFF) as u8,
            ((i >> 16) & 0xFF) as u8,
        ];
        sha.update(&psw_num);
        if i % (ROUNDS / 16) == 0 {
            let digest = sha.clone_finalize();
            let iv_idx = (i / (ROUNDS / 16)) as usize;
            if iv_idx < 16 {
                iv[iv_idx] = digest[19];
            }
        }
    }

    let final_digest = sha.finalize();
    let mut aes_key = Zeroizing::new([0u8; 16]);
    for i in 0..4 {
        for j in 0..4 {
            // RAR4 swaps each 32-bit word of the SHA-1 digest to little-endian.
            aes_key[i * 4 + j] = final_digest[i * 4 + (3 - j)];
        }
    }

    Rar4KeyMaterial { aes_key, iv }
}

/// Decrypts a buffer in place using RAR5 AES-256-CBC (buffer length must be a multiple of 16).
pub fn decrypt_rar5_cbc_in_place(
    key: &[u8; 32],
    iv: &[u8; 16],
    buf: &mut [u8],
) -> Result<(), DiriangenError> {
    if !buf.len().is_multiple_of(16) {
        return Err(DiriangenError::CorruptArchive(
            "RAR5 encrypted block is not 16-byte aligned".into(),
        ));
    }
    let mut dec = Aes256CbcDec::new(key.into(), iv.into());
    for chunk in buf.as_chunks_mut::<16>().0 {
        dec.decrypt_block_mut(GenericArray::from_mut_slice(chunk));
    }
    Ok(())
}

/// Decrypts a buffer in place using RAR4 AES-128-CBC (buffer length must be a multiple of 16).
pub fn decrypt_rar4_cbc_in_place(
    key: &[u8; 16],
    iv: &[u8; 16],
    buf: &mut [u8],
) -> Result<(), DiriangenError> {
    if !buf.len().is_multiple_of(16) {
        return Err(DiriangenError::CorruptArchive(
            "RAR4 encrypted block is not 16-byte aligned".into(),
        ));
    }
    let mut dec = Aes128CbcDec::new(key.into(), iv.into());
    for chunk in buf.as_chunks_mut::<16>().0 {
        dec.decrypt_block_mut(GenericArray::from_mut_slice(chunk));
    }
    Ok(())
}

/// Streaming AES-CBC decrypting reader for RAR4 (AES-128) and RAR5 (AES-256).
#[allow(clippy::large_enum_variant)]
pub enum RarDecryptReader<R> {
    Aes256 {
        inner: R,
        dec: Aes256CbcDec,
        buf: [u8; 4096],
        pos: usize,
        len: usize,
    },
    Aes128 {
        inner: R,
        dec: Aes128CbcDec,
        buf: [u8; 4096],
        pos: usize,
        len: usize,
    },
}

impl<R: Read> RarDecryptReader<R> {
    pub fn new_rar5(inner: R, key: &[u8; 32], iv: &[u8; 16]) -> Self {
        Self::Aes256 {
            inner,
            dec: Aes256CbcDec::new(key.into(), iv.into()),
            buf: [0u8; 4096],
            pos: 0,
            len: 0,
        }
    }

    pub fn new_rar4(inner: R, key: &[u8; 16], iv: &[u8; 16]) -> Self {
        Self::Aes128 {
            inner,
            dec: Aes128CbcDec::new(key.into(), iv.into()),
            buf: [0u8; 4096],
            pos: 0,
            len: 0,
        }
    }
}

impl<R: Read> Read for RarDecryptReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        match self {
            Self::Aes256 {
                inner,
                dec,
                buf,
                pos,
                len,
            } => {
                if *pos >= *len {
                    let read_bytes = read_aligned_blocks(inner, buf)?;
                    if read_bytes == 0 {
                        return Ok(0);
                    }
                    for block in buf[..read_bytes].as_chunks_mut::<16>().0 {
                        dec.decrypt_block_mut(GenericArray::from_mut_slice(block));
                    }
                    *pos = 0;
                    *len = read_bytes;
                }
                let avail = *len - *pos;
                let n = avail.min(out.len());
                out[..n].copy_from_slice(&buf[*pos..*pos + n]);
                *pos += n;
                Ok(n)
            }
            Self::Aes128 {
                inner,
                dec,
                buf,
                pos,
                len,
            } => {
                if *pos >= *len {
                    let read_bytes = read_aligned_blocks(inner, buf)?;
                    if read_bytes == 0 {
                        return Ok(0);
                    }
                    for block in buf[..read_bytes].as_chunks_mut::<16>().0 {
                        dec.decrypt_block_mut(GenericArray::from_mut_slice(block));
                    }
                    *pos = 0;
                    *len = read_bytes;
                }
                let avail = *len - *pos;
                let n = avail.min(out.len());
                out[..n].copy_from_slice(&buf[*pos..*pos + n]);
                *pos += n;
                Ok(n)
            }
        }
    }
}

fn read_aligned_blocks<R: Read>(inner: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = inner.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
        if filled >= 16 && filled.is_multiple_of(16) {
            break;
        }
    }
    if filled == 0 {
        return Ok(0);
    }
    if !filled.is_multiple_of(16) {
        // Pad final partial block if stream was truncated at a non-16 boundary.
        let aligned = (filled + 15) & !15;
        if aligned <= buf.len() {
            for b in &mut buf[filled..aligned] {
                *b = 0;
            }
            return Ok(aligned);
        }
    }
    Ok(filled)
}

/// Minimal, pure-Rust FIPS 180-4 SHA-1 implementation for RAR4 KDF.
#[derive(Clone)]
struct Sha1 {
    state: [u32; 5],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha1 {
    fn new() -> Self {
        Self {
            state: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) << 3);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn clone_finalize(&self) -> [u8; 20] {
        self.clone().finalize()
    }

    fn finalize(mut self) -> [u8; 20] {
        let bits = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 20];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_matches_fips_vector() {
        let mut sha = Sha1::new();
        sha.update(b"abc");
        let digest = sha.finalize();
        assert_eq!(
            digest,
            [
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
                0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
            ]
        );
    }

    #[test]
    fn rar5_kdf_is_deterministic_and_verifies_psw_check() {
        let salt = [0x11u8; 16];
        let k1 = derive_rar5_keys("secret", &salt, 4).expect("k1");
        let k2 = derive_rar5_keys("secret", &salt, 4).expect("k2");
        let wrong = derive_rar5_keys("wrong", &salt, 4).expect("wrong");

        assert!(verify_rar5_psw_check(
            &k1,
            &k2.psw_check,
            &k2.psw_check_csum
        ));
        assert!(!verify_rar5_psw_check(
            &wrong,
            &k1.psw_check,
            &k1.psw_check_csum
        ));
    }

    #[test]
    fn rar5_kdf_rejects_excessive_lg2_count() {
        let salt = [0u8; 16];
        assert!(derive_rar5_keys("pw", &salt, 25).is_err());
    }

    #[test]
    fn rar4_kdf_is_deterministic() {
        let salt = [1, 2, 3, 4, 5, 6, 7, 8];
        let a = derive_rar4_keys("pass", Some(&salt));
        let b = derive_rar4_keys("pass", Some(&salt));
        assert_eq!(&*a.aes_key, &*b.aes_key);
        assert_eq!(&*a.iv, &*b.iv);
    }
}
