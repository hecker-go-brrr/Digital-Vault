//! Local file storage. Layout inside the data dir:
//!   key.b64         the data-encryption key (mode 0600, never uploaded)
//!   vault.enc.json  the ciphertext blob
//!   meta.json       recorded ciphertext hash (integrity reference)

use std::fs;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{self, EncryptedBlob, VaultKey, KEY_LEN};
use crate::error::{Result, VaultCliError};

const KEY_FILE: &str = "key.b64";
const BLOB_FILE: &str = "vault.enc.json";
const META_FILE: &str = "meta.json";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    pub version: u8,
    /// Hex SHA-256 of the blob; the same value that goes on-chain.
    pub ciphertext_hash: String,
    pub ciphertext_bytes: usize,
}

pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn p(&self, f: &str) -> PathBuf {
        self.dir.join(f)
    }

    /// Create the data dir and a fresh random key. Refuses to overwrite.
    pub fn init(&self) -> Result<()> {
        fs::create_dir_all(&self.dir)?;
        let key = crypto::generate_key();
        let encoded = Zeroizing::new(B64.encode(&key[..]));
        write_new_private(&self.p(KEY_FILE), encoded.as_bytes()).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                VaultCliError::AlreadyInitialized(self.dir.display().to_string())
            } else {
                e.into()
            }
        })
    }

    pub fn is_initialized(&self) -> bool {
        self.p(KEY_FILE).exists()
    }

    pub fn load_key(&self) -> Result<VaultKey> {
        let raw = fs::read_to_string(self.p(KEY_FILE))
            .map(Zeroizing::new)
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => VaultCliError::NotInitialized(self.dir.display().to_string()),
                _ => e.into(),
            })?;
        let bytes = Zeroizing::new(
            B64.decode(raw.trim()).map_err(|_| VaultCliError::Format("key file is not base64".into()))?,
        );
        if bytes.len() != KEY_LEN {
            return Err(VaultCliError::Format("key must be 32 bytes".into()));
        }
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(&bytes);
        Ok(key)
    }

    /// Encrypt `plaintext`, store blob + meta, return the ciphertext hash.
    pub fn save_secret(&self, plaintext: &[u8]) -> Result<[u8; 32]> {
        let key = self.load_key()?;
        let blob = crypto::encrypt(&key, plaintext)?;
        let hash = crypto::hash_blob(&blob);
        let meta = Meta {
            version: blob.version,
            ciphertext_hash: crypto::to_hex(&hash),
            ciphertext_bytes: blob.ciphertext.len(),
        };
        // Write blob first; meta last, so a crash leaves a detectable mismatch
        // rather than a "valid-looking" meta for missing data.
        write_atomic(&self.p(BLOB_FILE), serde_json::to_string_pretty(&blob)?.as_bytes())?;
        write_atomic(&self.p(META_FILE), serde_json::to_string_pretty(&meta)?.as_bytes())?;
        Ok(hash)
    }

    pub fn load_meta(&self) -> Result<Meta> {
        let s = fs::read_to_string(self.p(META_FILE)).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => VaultCliError::NotInitialized(format!("{} (no secret stored yet: run `vault put`)", self.dir.display())),
            _ => e.into(),
        })?;
        Ok(serde_json::from_str(&s)?)
    }

    /// Load the blob and verify it against the recorded hash.
    pub fn load_blob(&self) -> Result<(EncryptedBlob, [u8; 32])> {
        let meta = self.load_meta()?;
        let blob: EncryptedBlob = serde_json::from_str(&fs::read_to_string(self.p(BLOB_FILE))?)?;
        let actual = crypto::hash_blob(&blob);
        if crypto::to_hex(&actual) != meta.ciphertext_hash {
            return Err(VaultCliError::Integrity(
                "ciphertext hash does not match meta.json (file tampered or out of sync)".into(),
            ));
        }
        Ok((blob, actual))
    }

    pub fn decrypt_secret(&self) -> Result<Zeroizing<Vec<u8>>> {
        let (blob, _) = self.load_blob()?;
        crypto::decrypt(&self.load_key()?, &blob)
    }
}

fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path)
}

#[cfg(unix)]
fn write_new_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(data)
}

#[cfg(not(unix))]
fn write_new_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    f.write_all(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngCore;

    fn tmp() -> PathBuf {
        let mut n = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut n);
        std::env::temp_dir().join(format!("vault-test-{}", crypto::to_hex(&n)))
    }

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn encrypt_store_verify_decrypt_round_trip() {
        let d = tmp();
        let _c = Cleanup(d.clone());
        let s = Store::new(&d);
        s.init().unwrap();
        let hash = s.save_secret(b"hello vault").unwrap();
        let (_, loaded_hash) = s.load_blob().unwrap();
        assert_eq!(hash, loaded_hash);
        assert_eq!(&s.decrypt_secret().unwrap()[..], b"hello vault");
        assert_eq!(s.load_meta().unwrap().ciphertext_hash, crypto::to_hex(&hash));
    }

    #[test]
    fn init_refuses_to_overwrite_key() {
        let d = tmp();
        let _c = Cleanup(d.clone());
        let s = Store::new(&d);
        s.init().unwrap();
        let k1 = s.load_key().unwrap();
        assert!(matches!(s.init(), Err(VaultCliError::AlreadyInitialized(_))));
        assert_eq!(&k1[..], &s.load_key().unwrap()[..]);
    }

    #[test]
    fn tampered_blob_file_is_detected() {
        let d = tmp();
        let _c = Cleanup(d.clone());
        let s = Store::new(&d);
        s.init().unwrap();
        s.save_secret(b"top secret").unwrap();
        // Flip a ciphertext byte on disk, keep meta intact.
        let path = d.join(BLOB_FILE);
        let mut blob: EncryptedBlob = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        blob.ciphertext[0] ^= 1;
        fs::write(&path, serde_json::to_string(&blob).unwrap()).unwrap();
        assert!(matches!(s.load_blob(), Err(VaultCliError::Integrity(_))));
        assert!(s.decrypt_secret().is_err());
    }

    #[test]
    fn tampered_blob_with_forged_meta_still_fails_gcm() {
        let d = tmp();
        let _c = Cleanup(d.clone());
        let s = Store::new(&d);
        s.init().unwrap();
        s.save_secret(b"top secret").unwrap();
        let path = d.join(BLOB_FILE);
        let mut blob: EncryptedBlob = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        blob.ciphertext[0] ^= 1;
        fs::write(&path, serde_json::to_string(&blob).unwrap()).unwrap();
        // Attacker also rewrites meta to match.
        let meta = Meta {
            version: blob.version,
            ciphertext_hash: crypto::to_hex(&crypto::hash_blob(&blob)),
            ciphertext_bytes: blob.ciphertext.len(),
        };
        fs::write(d.join(META_FILE), serde_json::to_string(&meta).unwrap()).unwrap();
        assert!(s.load_blob().is_ok(), "hash now matches");
        assert!(matches!(s.decrypt_secret(), Err(VaultCliError::Crypto(_))), "but the AEAD tag does not");
    }

    #[test]
    fn missing_init_and_missing_secret_are_clear_errors() {
        let d = tmp();
        let _c = Cleanup(d.clone());
        let s = Store::new(&d);
        assert!(matches!(s.load_key(), Err(VaultCliError::NotInitialized(_))));
        s.init().unwrap();
        assert!(matches!(s.load_meta(), Err(VaultCliError::NotInitialized(_))));
    }

    #[cfg(unix)]
    #[test]
    fn key_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmp();
        let _c = Cleanup(d.clone());
        let s = Store::new(&d);
        s.init().unwrap();
        let mode = fs::metadata(d.join(KEY_FILE)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn overwriting_secret_updates_hash() {
        let d = tmp();
        let _c = Cleanup(d.clone());
        let s = Store::new(&d);
        s.init().unwrap();
        let h1 = s.save_secret(b"v1").unwrap();
        let h2 = s.save_secret(b"v2").unwrap();
        assert_ne!(h1, h2);
        assert_eq!(&s.decrypt_secret().unwrap()[..], b"v2");
    }
}
