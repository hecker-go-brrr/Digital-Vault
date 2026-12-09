use std::fmt;

#[derive(Debug)]
pub enum VaultCliError {
    /// Encryption/decryption failed (wrong key or tampered data).
    Crypto(&'static str),
    /// Stored data doesn't match its recorded hash.
    Integrity(String),
    /// Malformed file or unsupported format version.
    Format(String),
    AlreadyInitialized(String),
    NotInitialized(String),
    Io(std::io::Error),
}

impl fmt::Display for VaultCliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(m) => write!(f, "crypto error: {m}"),
            Self::Integrity(m) => write!(f, "integrity check failed: {m}"),
            Self::Format(m) => write!(f, "bad file format: {m}"),
            Self::AlreadyInitialized(p) => write!(f, "already initialized: {p} (refusing to overwrite the key)"),
            Self::NotInitialized(p) => write!(f, "no local vault at {p}: run `vault init` first"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for VaultCliError {}

impl From<std::io::Error> for VaultCliError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<serde_json::Error> for VaultCliError {
    fn from(e: serde_json::Error) -> Self {
        Self::Format(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, VaultCliError>;
