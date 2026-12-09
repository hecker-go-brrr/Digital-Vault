//! Pure state machine for the Digital Vault dead man's switch.
//!
//! This crate has **no** Solana dependency on purpose: the exact same rules
//! that the on-chain program enforces can be unit-tested natively, and the CLI
//! can reuse them to explain state to the user.
//!
//! All timestamps are Unix seconds (`i64`), matching Solana's `Clock`.
//! Every transition takes `now` explicitly; the caller supplies the chain clock.

use std::fmt;

pub mod sha256;
pub use sha256::sha256;

pub const MAX_RECIPIENTS: usize = 5;

pub type PubkeyBytes = [u8; 32];
pub type Hash32 = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Active,
    /// First warning period has been initiated (Warning 1: Missed check-in notice).
    PendingRelease,
    /// Second warning period has been initiated (Warning 2: Final emergency notice).
    Warning2,
    /// The contract has *authorized* the release workflow. It does not mean
    /// the contract decrypted or delivered anything.
    Released,
}

#[allow(non_upper_case_globals)]
impl Status {
    /// Alias for Warning 1 (PendingRelease)
    pub const Warning1: Status = Status::PendingRelease;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultError {
    InvalidInactivityPeriod,
    InvalidWarningPeriod,
    TooManyRecipients,
    DuplicateRecipient,
    InvalidRecipient,
    NoRecipients,
    NotOwner,
    NotRecipient,
    VaultNotActive,
    NotPendingRelease,
    NotReleased,
    AlreadyReleased,
    InactivityPeriodNotElapsed,
    WarningPeriodNotElapsed,
    MathOverflow,
    InvalidPassword,
    Warning1NotElapsed,
    Warning2NotElapsed,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::InvalidInactivityPeriod => "inactivity period must be positive",
            Self::InvalidWarningPeriod => "warning period must not be negative",
            Self::TooManyRecipients => "too many recipients (max 5)",
            Self::DuplicateRecipient => "duplicate recipient",
            Self::InvalidRecipient => "invalid recipient (zero key or the owner)",
            Self::NoRecipients => "vault has no recipients",
            Self::NotOwner => "caller is not the vault owner",
            Self::NotRecipient => "caller is not an authorized recipient",
            Self::VaultNotActive => "vault is not Active",
            Self::NotPendingRelease => "vault is not in a pending warning state",
            Self::NotReleased => "vault release has not been finalized",
            Self::AlreadyReleased => "vault has already been released (terminal state)",
            Self::InactivityPeriodNotElapsed => "inactivity period has not elapsed yet",
            Self::WarningPeriodNotElapsed => "warning period has not elapsed yet",
            Self::MathOverflow => "arithmetic overflow",
            Self::InvalidPassword => "invalid encrypted password for check-in",
            Self::Warning1NotElapsed => "warning 1 grace period has not elapsed yet",
            Self::Warning2NotElapsed => "warning 2 grace period has not elapsed yet",
        };
        f.write_str(s)
    }
}

impl std::error::Error for VaultError {}

pub type Result<T> = std::result::Result<T, VaultError>;

/// Compute salted SHA-256 password hash.
pub fn hash_password(salt: &[u8; 16], password: &[u8]) -> Hash32 {
    let mut payload = Vec::with_capacity(16 + password.len());
    payload.extend_from_slice(salt);
    payload.extend_from_slice(password);
    sha256(&payload)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultState {
    pub owner: PubkeyBytes,
    pub recipients: Vec<PubkeyBytes>,
    pub last_check_in: i64,
    pub inactivity_period: i64,
    /// Duration of Warning 1.
    pub warning_period: i64,
    /// Duration of Warning 2 (final notice). Defaults to `warning_period`.
    pub warning_2_period: i64,
    /// When Warning 1 was initiated.
    pub pending_since: Option<i64>,
    /// When Warning 2 was initiated.
    pub warning_2_since: Option<i64>,
    pub status: Status,
    pub encrypted_data_hash: Hash32,
    pub password_hash: Option<Hash32>,
    pub password_salt: [u8; 16],
}

fn add(a: i64, b: i64) -> Result<i64> {
    a.checked_add(b).ok_or(VaultError::MathOverflow)
}

/// Validate a recipient list against the owner: bounded, unique, non-zero,
/// and not the owner (the owner already holds the key).
pub fn validate_recipients(owner: &PubkeyBytes, recipients: &[PubkeyBytes]) -> Result<()> {
    if recipients.len() > MAX_RECIPIENTS {
        return Err(VaultError::TooManyRecipients);
    }
    for (i, r) in recipients.iter().enumerate() {
        if *r == [0u8; 32] || r == owner {
            return Err(VaultError::InvalidRecipient);
        }
        if recipients[..i].contains(r) {
            return Err(VaultError::DuplicateRecipient);
        }
    }
    Ok(())
}

impl VaultState {
    pub fn new(
        owner: PubkeyBytes,
        inactivity_period: i64,
        warning_period: i64,
        recipients: Vec<PubkeyBytes>,
        encrypted_data_hash: Hash32,
        now: i64,
    ) -> Result<Self> {
        Self::new_full(
            owner,
            inactivity_period,
            warning_period,
            0,
            recipients,
            encrypted_data_hash,
            None,
            [0u8; 16],
            now,
        )
    }

    pub fn new_with_password(
        owner: PubkeyBytes,
        inactivity_period: i64,
        warning_1_period: i64,
        warning_2_period: i64,
        recipients: Vec<PubkeyBytes>,
        encrypted_data_hash: Hash32,
        password: &[u8],
        salt: [u8; 16],
        now: i64,
    ) -> Result<Self> {
        let p_hash = hash_password(&salt, password);
        Self::new_full(
            owner,
            inactivity_period,
            warning_1_period,
            warning_2_period,
            recipients,
            encrypted_data_hash,
            Some(p_hash),
            salt,
            now,
        )
    }

    pub fn new_full(
        owner: PubkeyBytes,
        inactivity_period: i64,
        warning_period: i64,
        warning_2_period: i64,
        recipients: Vec<PubkeyBytes>,
        encrypted_data_hash: Hash32,
        password_hash: Option<Hash32>,
        password_salt: [u8; 16],
        now: i64,
    ) -> Result<Self> {
        if inactivity_period <= 0 {
            return Err(VaultError::InvalidInactivityPeriod);
        }
        if warning_period < 0 || warning_2_period < 0 {
            return Err(VaultError::InvalidWarningPeriod);
        }
        validate_recipients(&owner, &recipients)?;
        Ok(Self {
            owner,
            recipients,
            last_check_in: now,
            inactivity_period,
            warning_period,
            warning_2_period,
            pending_since: None,
            warning_2_since: None,
            status: Status::Active,
            encrypted_data_hash,
            password_hash,
            password_salt,
        })
    }

    pub fn is_owner(&self, caller: &PubkeyBytes) -> bool {
        &self.owner == caller
    }

    pub fn is_recipient(&self, caller: &PubkeyBytes) -> bool {
        self.recipients.contains(caller)
    }

    fn require_owner(&self, caller: &PubkeyBytes) -> Result<()> {
        if self.is_owner(caller) { Ok(()) } else { Err(VaultError::NotOwner) }
    }

    fn require_recipient(&self, caller: &PubkeyBytes) -> Result<()> {
        if self.is_recipient(caller) { Ok(()) } else { Err(VaultError::NotRecipient) }
    }

    /// Warning level indicator: 0 = Active, 1 = Warning 1, 2 = Warning 2, 3 = Released.
    pub fn warning_level(&self) -> u8 {
        match self.status {
            Status::Active => 0,
            Status::PendingRelease => 1,
            Status::Warning2 => 2,
            Status::Released => 3,
        }
    }

    /// Earliest timestamp at which Warning 1 (`initiate_release`) becomes legal.
    pub fn inactivity_deadline(&self) -> Result<i64> {
        add(self.last_check_in, self.inactivity_period)
    }

    /// Earliest timestamp at which Warning 2 (`trigger_warning_2`) becomes legal.
    pub fn warning_2_deadline(&self) -> Result<Option<i64>> {
        match self.pending_since {
            Some(p) => Ok(Some(add(p, self.warning_period)?)),
            None => Ok(None),
        }
    }

    /// Earliest timestamp at which `finalize_release` becomes legal.
    pub fn release_deadline(&self) -> Result<Option<i64>> {
        match self.status {
            Status::Active => Ok(None),
            Status::PendingRelease => {
                let p = self.pending_since.ok_or(VaultError::NotPendingRelease)?;
                let total_warning = add(self.warning_period, self.warning_2_period)?;
                Ok(Some(add(p, total_warning)?))
            }
            Status::Warning2 => {
                if let Some(w2) = self.warning_2_since {
                    Ok(Some(add(w2, self.warning_2_period)?))
                } else if let Some(p) = self.pending_since {
                    let total_warning = add(self.warning_period, self.warning_2_period)?;
                    Ok(Some(add(p, total_warning)?))
                } else {
                    Ok(None)
                }
            }
            Status::Released => Ok(None),
        }
    }

    // ---- owner management (only while Active) -------------------------

    pub fn add_recipient(&mut self, caller: &PubkeyBytes, recipient: PubkeyBytes) -> Result<()> {
        self.require_owner(caller)?;
        self.require_active()?;
        let mut next = self.recipients.clone();
        next.push(recipient);
        validate_recipients(&self.owner, &next)?;
        self.recipients = next;
        Ok(())
    }

    pub fn set_data_hash(&mut self, caller: &PubkeyBytes, hash: Hash32) -> Result<()> {
        self.require_owner(caller)?;
        self.require_active()?;
        self.encrypted_data_hash = hash;
        Ok(())
    }

    pub fn set_password(&mut self, caller: &PubkeyBytes, password: &[u8], salt: [u8; 16]) -> Result<()> {
        self.require_owner(caller)?;
        self.require_active()?;
        self.password_salt = salt;
        self.password_hash = Some(hash_password(&salt, password));
        Ok(())
    }

    fn require_active(&self) -> Result<()> {
        match self.status {
            Status::Active => Ok(()),
            Status::PendingRelease | Status::Warning2 => Err(VaultError::VaultNotActive),
            Status::Released => Err(VaultError::AlreadyReleased),
        }
    }

    // ---- lifecycle & password check-in --------------------------------

    /// Owner proof-of-life without password.
    /// Allowed if no password was configured. If a password is set, returns `InvalidPassword`.
    pub fn check_in(&mut self, caller: &PubkeyBytes, now: i64) -> Result<()> {
        if self.password_hash.is_some() {
            return Err(VaultError::InvalidPassword);
        }
        self.execute_check_in(caller, now)
    }

    /// Owner proof-of-life with encrypted/authenticated password.
    pub fn check_in_with_password(&mut self, caller: &PubkeyBytes, password: &[u8], now: i64) -> Result<()> {
        self.require_owner(caller)?;
        if let Some(expected_hash) = self.password_hash {
            let actual_hash = hash_password(&self.password_salt, password);
            if actual_hash != expected_hash {
                return Err(VaultError::InvalidPassword);
            }
        }
        self.execute_check_in(caller, now)
    }

    fn execute_check_in(&mut self, caller: &PubkeyBytes, now: i64) -> Result<()> {
        self.require_owner(caller)?;
        if self.status == Status::Released {
            return Err(VaultError::AlreadyReleased);
        }
        self.last_check_in = now;
        self.pending_since = None;
        self.warning_2_since = None;
        self.status = Status::Active;
        Ok(())
    }

    /// A recipient starts Warning 1 once the owner has been silent for `inactivity_period`.
    pub fn initiate_release(&mut self, caller: &PubkeyBytes, now: i64) -> Result<()> {
        self.require_recipient(caller)?;
        self.require_active()?;
        if self.recipients.is_empty() {
            return Err(VaultError::NoRecipients);
        }
        if now < self.inactivity_deadline()? {
            return Err(VaultError::InactivityPeriodNotElapsed);
        }
        self.status = Status::PendingRelease;
        self.pending_since = Some(now);
        self.warning_2_since = None;
        Ok(())
    }

    /// Trigger Warning 2 (final notice) after Warning 1 duration has elapsed.
    pub fn trigger_warning_2(&mut self, caller: &PubkeyBytes, now: i64) -> Result<()> {
        self.require_recipient(caller)?;
        match self.status {
            Status::PendingRelease => {}
            Status::Warning2 => return Ok(()),
            Status::Active => return Err(VaultError::NotPendingRelease),
            Status::Released => return Err(VaultError::AlreadyReleased),
        }
        let w2_deadline = self.warning_2_deadline()?.ok_or(VaultError::NotPendingRelease)?;
        if now < w2_deadline {
            return Err(VaultError::Warning1NotElapsed);
        }
        self.status = Status::Warning2;
        self.warning_2_since = Some(now);
        Ok(())
    }

    /// Owner aborts a pending release (works from Warning 1 OR Warning 2).
    /// Counts as a check-in, resetting the inactivity timer.
    pub fn cancel_release(&mut self, caller: &PubkeyBytes, now: i64) -> Result<()> {
        self.require_owner(caller)?;
        match self.status {
            Status::PendingRelease | Status::Warning2 => {}
            Status::Released => return Err(VaultError::AlreadyReleased),
            Status::Active => return Err(VaultError::NotPendingRelease),
        }
        self.status = Status::Active;
        self.pending_since = None;
        self.warning_2_since = None;
        self.last_check_in = now;
        Ok(())
    }

    /// A recipient finalizes after the warning period has elapsed. Irreversible.
    pub fn finalize_release(&mut self, caller: &PubkeyBytes, now: i64) -> Result<()> {
        self.require_recipient(caller)?;
        match self.status {
            Status::PendingRelease | Status::Warning2 => {}
            Status::Released => return Err(VaultError::AlreadyReleased),
            Status::Active => return Err(VaultError::NotPendingRelease),
        }
        let deadline = self.release_deadline()?.ok_or(VaultError::NotPendingRelease)?;
        if now < deadline {
            return Err(VaultError::WarningPeriodNotElapsed);
        }
        self.status = Status::Released;
        Ok(())
    }

    /// Gate used by the recovery workflow: caller must be a listed
    /// recipient and the release must be finalized.
    pub fn check_recovery_access(&self, caller: &PubkeyBytes) -> Result<()> {
        self.require_recipient(caller)?;
        if self.status != Status::Released {
            return Err(VaultError::NotReleased);
        }
        Ok(())
    }
}
