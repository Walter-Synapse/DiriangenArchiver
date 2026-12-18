//! Pure-Rust authenticated encryption and key derivation primitives.
//!
//! Provides `AES-256-GCM` and `AES-256-CBC + HMAC-SHA256` authenticated
//! encryption helpers, PBKDF2-HMAC-SHA256 and Argon2id key derivation, plus a
//! `SecretString` wrapper that zeroizes passwords when dropped.

use std::fmt;

use aes::Aes256;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::DiriangenError;

type HmacSha256 = Hmac<Sha256>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

/// Password / secret wrapper whose contents are zeroized on drop and redacted in `Debug`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Wraps a secret string.
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Exposes the secret as a string slice for APIs that require `&str`.
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }

    /// Returns `true` when the secret is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Length in bytes of the secret.
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(***)")
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

/// Fills a fixed-size buffer with cryptographically secure random bytes.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], DiriangenError> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf)
        .map_err(|err| DiriangenError::Crypto(format!("random source failed: {err}")))?;
    Ok(buf)
}

/// Derives a 256-bit key using PBKDF2-HMAC-SHA256.
pub fn derive_key_pbkdf2(
    password: &str,
    salt: &[u8],
    iterations: u32,
) -> Result<Zeroizing<[u8; 32]>, DiriangenError> {
    if iterations == 0 {
        return Err(DiriangenError::Crypto(
            "PBKDF2 iteration count must be greater than zero".to_string(),
        ));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations, &mut *key);
    Ok(key)
}

/// Derives a 256-bit key using Argon2id with the provided cost parameters.
pub fn derive_key_argon2id(
    password: &str,
    salt: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, DiriangenError> {
    if salt.len() < 8 {
        return Err(DiriangenError::Crypto(
            "Argon2id salt must be at least 8 bytes".to_string(),
        ));
    }
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|err| DiriangenError::Crypto(format!("invalid Argon2id parameters: {err}")))?;
    let hasher = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    hasher
        .hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|err| DiriangenError::Crypto(format!("Argon2id derivation failed: {err}")))?;
    Ok(key)
}

/// Encrypts and authenticates `plaintext` with AES-256-GCM.
/// Returns `(nonce, ciphertext_with_tag)`.
pub fn encrypt_aes_256_gcm(
    key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; 12], Vec<u8>), DiriangenError> {
    let nonce = random_bytes::<12>()?;
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| DiriangenError::Crypto("invalid AES-256-GCM key length".to_string()))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| DiriangenError::Crypto("AES-256-GCM encryption failed".to_string()))?;
    Ok((nonce, ciphertext))
}

/// Decrypts and verifies an AES-256-GCM ciphertext.
pub fn decrypt_aes_256_gcm(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, DiriangenError> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| DiriangenError::Crypto("invalid AES-256-GCM key length".to_string()))?;
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| DiriangenError::Crypto("AES-256-GCM authentication failed".to_string()))
}

/// Result of `seal_aes_256_cbc_hmac`: `(iv, ciphertext, hmac_tag)`.
pub type SealedCbc = ([u8; 16], Vec<u8>, [u8; 32]);

/// Encrypts `plaintext` using AES-256-CBC + PKCS#7 and authenticates the IV and
/// ciphertext with HMAC-SHA256 (encrypt-then-MAC). Returns `(iv, ciphertext, tag)`.
pub fn seal_aes_256_cbc_hmac(
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<SealedCbc, DiriangenError> {
    let iv = random_bytes::<16>()?;
    let ciphertext =
        Aes256CbcEnc::new(enc_key.into(), &iv.into()).encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    let tag = compute_cbc_tag(mac_key, &iv, aad, &ciphertext)?;
    Ok((iv, ciphertext, tag))
}

/// Verifies the HMAC tag and decrypts an AES-256-CBC + HMAC-SHA256 ciphertext.
pub fn open_aes_256_cbc_hmac(
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
    iv: &[u8; 16],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 32],
) -> Result<Vec<u8>, DiriangenError> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(mac_key)
        .map_err(|_| DiriangenError::Crypto("invalid HMAC key".to_string()))?;
    mac.update(iv);
    mac.update(aad);
    mac.update(ciphertext);
    mac.verify_slice(tag)
        .map_err(|_| DiriangenError::Crypto("HMAC verification failed".to_string()))?;
    Aes256CbcDec::new(enc_key.into(), iv.into())
        .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|_| DiriangenError::Crypto("AES-256-CBC decryption failed".to_string()))
}

fn compute_cbc_tag(
    mac_key: &[u8; 32],
    iv: &[u8; 16],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<[u8; 32], DiriangenError> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(mac_key)
        .map_err(|_| DiriangenError::Crypto("invalid HMAC key".to_string()))?;
    mac.update(iv);
    mac.update(aad);
    mac.update(ciphertext);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_redacts_debug_and_compares() {
        let secret = SecretString::from("hunter2");
        assert_eq!(secret.expose_secret(), "hunter2");
        assert_eq!(format!("{secret:?}"), "SecretString(***)");
        assert_eq!(secret, SecretString::from("hunter2"));
        assert_ne!(secret, SecretString::from("other"));
    }

    #[test]
    fn pbkdf2_matches_known_sha256_vector() {
        let key = derive_key_pbkdf2("password", b"salt", 1).expect("derive");
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        assert!(derive_key_pbkdf2("password", b"salt", 0).is_err());
    }

    #[test]
    fn argon2id_is_deterministic_and_salted() {
        let a = derive_key_argon2id("secret", b"0123456789abcdef", 4096, 1, 1).expect("derive");
        let b = derive_key_argon2id("secret", b"0123456789abcdef", 4096, 1, 1).expect("derive");
        let c = derive_key_argon2id("secret", b"fedcba9876543210", 4096, 1, 1).expect("derive");
        assert_eq!(*a, *b);
        assert_ne!(*a, *c);
        assert!(derive_key_argon2id("secret", b"short", 4096, 1, 1).is_err());
    }

    #[test]
    fn aes_gcm_round_trip_and_tamper_detection() {
        let key = [7u8; 32];
        let (nonce, ciphertext) = encrypt_aes_256_gcm(&key, b"aad", b"top secret").expect("enc");
        assert_ne!(ciphertext, b"top secret");
        let plain = decrypt_aes_256_gcm(&key, &nonce, b"aad", &ciphertext).expect("dec");
        assert_eq!(plain, b"top secret");
        assert!(decrypt_aes_256_gcm(&key, &nonce, b"wrong", &ciphertext).is_err());
        let mut tampered = ciphertext.clone();
        tampered[0] ^= 0x01;
        assert!(decrypt_aes_256_gcm(&key, &nonce, b"aad", &tampered).is_err());
        assert!(decrypt_aes_256_gcm(&[8u8; 32], &nonce, b"aad", &ciphertext).is_err());
    }

    #[test]
    fn aes_cbc_hmac_round_trip_and_tamper_detection() {
        let enc_key = [3u8; 32];
        let mac_key = [9u8; 32];
        let (iv, ciphertext, tag) =
            seal_aes_256_cbc_hmac(&enc_key, &mac_key, b"hdr", b"authenticated payload")
                .expect("seal");
        let plain = open_aes_256_cbc_hmac(&enc_key, &mac_key, &iv, b"hdr", &ciphertext, &tag)
            .expect("open");
        assert_eq!(plain, b"authenticated payload");

        let mut bad_tag = tag;
        bad_tag[0] ^= 0x80;
        assert!(
            open_aes_256_cbc_hmac(&enc_key, &mac_key, &iv, b"hdr", &ciphertext, &bad_tag).is_err()
        );
        let mut bad_ct = ciphertext.clone();
        bad_ct[0] ^= 0x01;
        assert!(open_aes_256_cbc_hmac(&enc_key, &mac_key, &iv, b"hdr", &bad_ct, &tag).is_err());
    }
}
