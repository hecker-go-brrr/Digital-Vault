use anchor_lang::prelude::*;
use vault_core::{Status, VaultState};

pub use vault_core::MAX_RECIPIENTS;

pub const VAULT_SEED: &[u8] = b"vault";

// `#[max_len]` below is a literal; keep it in sync with the shared constant.
const _: () = assert!(MAX_RECIPIENTS == 5);

/// One vault per owner, at PDA ["vault", owner].
#[account]
#[derive(InitSpace)]
pub struct Vault {
    pub owner: Pubkey,
    #[max_len(5)]
    pub recipients: Vec<Pubkey>,
    pub last_check_in: i64,
    pub inactivity_period: i64,
    pub warning_period: i64,
    pub warning_2_period: i64,
    pub pending_since: Option<i64>,
    pub warning_2_since: Option<i64>,
    pub status: VaultStatus,
    /// SHA-256 over (version || nonce || ciphertext) of the locally stored blob.
    pub encrypted_data_hash: [u8; 32],
    pub password_hash: [u8; 32],
    pub password_salt: [u8; 16],
    pub has_password: bool,
    pub bump: u8,
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, Debug, InitSpace)]
pub enum VaultStatus {
    Active,
    PendingRelease,
    Warning2,
    Released,
}

impl From<VaultStatus> for Status {
    fn from(s: VaultStatus) -> Self {
        match s {
            VaultStatus::Active => Status::Active,
            VaultStatus::PendingRelease => Status::PendingRelease,
            VaultStatus::Warning2 => Status::Warning2,
            VaultStatus::Released => Status::Released,
        }
    }
}

impl From<Status> for VaultStatus {
    fn from(s: Status) -> Self {
        match s {
            Status::Active => VaultStatus::Active,
            Status::PendingRelease => VaultStatus::PendingRelease,
            Status::Warning2 => VaultStatus::Warning2,
            Status::Released => VaultStatus::Released,
        }
    }
}

impl Vault {
    /// Snapshot into the pure state machine (where all rules live and are tested).
    pub fn to_core(&self) -> VaultState {
        VaultState {
            owner: self.owner.to_bytes(),
            recipients: self.recipients.iter().map(|p| p.to_bytes()).collect(),
            last_check_in: self.last_check_in,
            inactivity_period: self.inactivity_period,
            warning_period: self.warning_period,
            warning_2_period: self.warning_2_period,
            pending_since: self.pending_since,
            warning_2_since: self.warning_2_since,
            status: self.status.into(),
            encrypted_data_hash: self.encrypted_data_hash,
            password_hash: if self.has_password { Some(self.password_hash) } else { None },
            password_salt: self.password_salt,
        }
    }

    /// Write a successfully-transitioned state back into the account.
    pub fn apply(&mut self, s: &VaultState) {
        self.owner = Pubkey::new_from_array(s.owner);
        self.recipients = s.recipients.iter().map(|b| Pubkey::new_from_array(*b)).collect();
        self.last_check_in = s.last_check_in;
        self.inactivity_period = s.inactivity_period;
        self.warning_period = s.warning_period;
        self.warning_2_period = s.warning_2_period;
        self.pending_since = s.pending_since;
        self.warning_2_since = s.warning_2_since;
        self.status = s.status.into();
        self.encrypted_data_hash = s.encrypted_data_hash;
        if let Some(h) = s.password_hash {
            self.password_hash = h;
            self.password_salt = s.password_salt;
            self.has_password = true;
        } else {
            self.has_password = false;
        }
    }
}
