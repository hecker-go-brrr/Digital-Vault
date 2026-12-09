use anchor_lang::prelude::*;
use vault_core::VaultError;

#[error_code]
pub enum VaultErrorCode {
    #[msg("Inactivity period must be positive")]
    InvalidInactivityPeriod,
    #[msg("Warning period must not be negative")]
    InvalidWarningPeriod,
    #[msg("Too many recipients (max 5)")]
    TooManyRecipients,
    #[msg("Duplicate recipient")]
    DuplicateRecipient,
    #[msg("Invalid recipient (zero key or the owner)")]
    InvalidRecipient,
    #[msg("Vault has no recipients")]
    NoRecipients,
    #[msg("Caller is not the vault owner")]
    NotOwner,
    #[msg("Caller is not an authorized recipient")]
    NotRecipient,
    #[msg("Vault is not Active")]
    VaultNotActive,
    #[msg("Vault is not in a pending warning state")]
    NotPendingRelease,
    #[msg("Vault release has not been finalized")]
    NotReleased,
    #[msg("Vault has already been released")]
    AlreadyReleased,
    #[msg("Inactivity period has not elapsed yet")]
    InactivityPeriodNotElapsed,
    #[msg("Warning period has not elapsed yet")]
    WarningPeriodNotElapsed,
    #[msg("Arithmetic overflow")]
    MathOverflow,
    #[msg("Invalid encrypted password for check-in")]
    InvalidPassword,
    #[msg("Warning 1 grace period has not elapsed yet")]
    Warning1NotElapsed,
    #[msg("Warning 2 grace period has not elapsed yet")]
    Warning2NotElapsed,
}

/// Map the pure state-machine error into an Anchor error.
pub fn to_anchor(e: VaultError) -> Error {
    use VaultErrorCode as C;
    let code = match e {
        VaultError::InvalidInactivityPeriod => C::InvalidInactivityPeriod,
        VaultError::InvalidWarningPeriod => C::InvalidWarningPeriod,
        VaultError::TooManyRecipients => C::TooManyRecipients,
        VaultError::DuplicateRecipient => C::DuplicateRecipient,
        VaultError::InvalidRecipient => C::InvalidRecipient,
        VaultError::NoRecipients => C::NoRecipients,
        VaultError::NotOwner => C::NotOwner,
        VaultError::NotRecipient => C::NotRecipient,
        VaultError::VaultNotActive => C::VaultNotActive,
        VaultError::NotPendingRelease => C::NotPendingRelease,
        VaultError::NotReleased => C::NotReleased,
        VaultError::AlreadyReleased => C::AlreadyReleased,
        VaultError::InactivityPeriodNotElapsed => C::InactivityPeriodNotElapsed,
        VaultError::WarningPeriodNotElapsed => C::WarningPeriodNotElapsed,
        VaultError::MathOverflow => C::MathOverflow,
        VaultError::InvalidPassword => C::InvalidPassword,
        VaultError::Warning1NotElapsed => C::Warning1NotElapsed,
        VaultError::Warning2NotElapsed => C::Warning2NotElapsed,
    };
    code.into()
}
