//! Local authenticated encryption. Independent of the blockchain code.
//!
//! * AES-256-GCM with a fresh random 96-bit nonce per encryption.
//! * Key and nonce come from the OS CSPRNG (`OsRng`), never from timestamps,
//!   usernames or password hashes.
//! * The ciphertext is bound to a fixed AAD label + format version.
//! * Keys and decrypted plaintext live in `Zeroizing` buffers.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{Result, VaultCliError};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const FORMAT_VERSION: u8 = 1;
const AAD: &[u8] = b"digital-vault/v1/secret";

pub type VaultKey = Zeroizing<[u8; KEY_LEN]>;

/// Serialized ciphertext (JSON with base64 fields).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EncryptedBlob {
    pub version: u8,
    #[serde(with = "b64")]
    pub nonce: Vec<u8>,
    #[serde(with = "b64")]
    pub ciphertext: Vec<u8>,
}

mod b64 {
    use super::*;
    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&B64.encode(b))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        B64.decode(s).map_err(serde::de::Error::custom)
    }
}

pub fn generate_key() -> VaultKey {
    let mut k = Zeroizing::new([0u8; KEY_LEN]);
    OsRng.fill_bytes(&mut k[..]);
    k
}

pub fn encrypt(key: &VaultKey, plaintext: &[u8]) -> Result<EncryptedBlob> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key[..]));
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: AAD })
        .map_err(|_| VaultCliError::Crypto("encryption failed"))?;
    Ok(EncryptedBlob { version: FORMAT_VERSION, nonce: nonce.to_vec(), ciphertext })
}

pub fn decrypt(key: &VaultKey, blob: &EncryptedBlob) -> Result<Zeroizing<Vec<u8>>> {
    if blob.version != FORMAT_VERSION {
        return Err(VaultCliError::Format(format!("unsupported version {}", blob.version)));
    }
    if blob.nonce.len() != NONCE_LEN {
        return Err(VaultCliError::Format("nonce must be 12 bytes".into()));
    }
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key[..]));
    cipher
        .decrypt(Nonce::from_slice(&blob.nonce), Payload { msg: &blob.ciphertext, aad: AAD })
        .map(Zeroizing::new)
        .map_err(|_| VaultCliError::Crypto("decryption failed (wrong key or tampered data)"))
}

/// SHA-256 over `version || nonce || ciphertext`. This is the value stored
/// on-chain as `encrypted_data_hash`.
pub fn hash_blob(blob: &EncryptedBlob) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([blob.version]);
    h.update(&blob.nonce);
    h.update(&blob.ciphertext);
    h.finalize().into()
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn from_hex_32(s: &str) -> Result<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return Err(VaultCliError::Format("hash must be 64 hex chars".into()));
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
            .map_err(|_| VaultCliError::Format("hash is not valid hex".into()))?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let key = generate_key();
        let blob = encrypt(&key, b"the launch codes").unwrap();
        assert_ne!(blob.ciphertext, b"the launch codes");
        assert_eq!(&decrypt(&key, &blob).unwrap()[..], b"the launch codes");
    }

    #[test]
    fn empty_plaintext_round_trips() {
        let key = generate_key();
        let blob = encrypt(&key, b"").unwrap();
        assert!(decrypt(&key, &blob).unwrap().is_empty());
    }

    #[test]
    fn keys_and_nonces_are_unique() {
        assert_ne!(&generate_key()[..], &generate_key()[..]);
        let key = generate_key();
        let a = encrypt(&key, b"x").unwrap();
        let b = encrypt(&key, b"x").unwrap();
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let key = generate_key();
        let mut blob = encrypt(&key, b"secret").unwrap();
        blob.ciphertext[0] ^= 1;
        assert!(matches!(decrypt(&key, &blob), Err(VaultCliError::Crypto(_))));
    }

    #[test]
    fn tampered_tag_is_rejected() {
        let key = generate_key();
        let mut blob = encrypt(&key, b"secret").unwrap();
        let last = blob.ciphertext.len() - 1;
        blob.ciphertext[last] ^= 0x80;
        assert!(decrypt(&key, &blob).is_err());
    }

    #[test]
    fn tampered_nonce_is_rejected() {
        let key = generate_key();
        let mut blob = encrypt(&key, b"secret").unwrap();
        blob.nonce[0] ^= 1;
        assert!(decrypt(&key, &blob).is_err());
    }

    #[test]
    fn wrong_key_is_rejected() {
        let blob = encrypt(&generate_key(), b"secret").unwrap();
        assert!(decrypt(&generate_key(), &blob).is_err());
    }

    #[test]
    fn bad_version_and_nonce_length_are_format_errors() {
        let key = generate_key();
        let mut blob = encrypt(&key, b"s").unwrap();
        blob.version = 99;
        assert!(matches!(decrypt(&key, &blob), Err(VaultCliError::Format(_))));
        blob.version = FORMAT_VERSION;
        blob.nonce.pop();
        assert!(matches!(decrypt(&key, &blob), Err(VaultCliError::Format(_))));
    }

    #[test]
    fn hash_changes_with_any_field() {
        let key = generate_key();
        let blob = encrypt(&key, b"s").unwrap();
        let h = hash_blob(&blob);
        assert_eq!(h, hash_blob(&blob.clone()));
        let mut t = blob.clone();
        t.ciphertext[0] ^= 1;
        assert_ne!(h, hash_blob(&t));
        let mut t = blob.clone();
        t.nonce[0] ^= 1;
        assert_ne!(h, hash_blob(&t));
    }

    #[test]
    fn json_round_trip() {
        let blob = encrypt(&generate_key(), b"abc").unwrap();
        let s = serde_json::to_string(&blob).unwrap();
        assert_eq!(serde_json::from_str::<EncryptedBlob>(&s).unwrap(), blob);
    }

    #[test]
    fn hex_round_trip_and_rejects_garbage() {
        let h = [0xabu8; 32];
        assert_eq!(from_hex_32(&to_hex(&h)).unwrap(), h);
        assert!(from_hex_32("zz").is_err());
        assert!(from_hex_32(&"zz".repeat(32)).is_err());
    }
}
