//! Digital Vault: a Dead Man's Switch on Solana.
//!
//! The on-chain program is intentionally thin. Every rule (who may do what,
//! when) lives in the pure `vault-core` crate, which is unit-tested natively.
//! Handlers here only: load the account, read the chain clock, call the state
//! machine, and write the result back.
//!
//! "Released" means the contract authorized the release workflow. The contract
//! never decrypts or delivers a secret, and account data is public.

use anchor_lang::prelude::*;

pub mod errors;
pub mod instructions;
pub mod state;

pub use instructions::*;

// Placeholder. Run `anchor keys sync` to replace it with your own program id.
declare_id!("56d5JS5H1WrpGyKZYC6kwRXVzJ8TLZEhBTmtzvHx9cH6");

#[program]
pub mod digital_vault {
    use super::*;

    pub fn initialize_vault(
        ctx: Context<InitializeVault>,
        inactivity_period: i64,
        warning_period: i64,
        recipients: Vec<Pubkey>,
        encrypted_data_hash: [u8; 32],
    ) -> Result<()> {
        initialize_handler(ctx, inactivity_period, warning_period, recipients, encrypted_data_hash)
    }

    pub fn initialize_vault_with_password(
        ctx: Context<InitializeVault>,
        inactivity_period: i64,
        warning_1_period: i64,
        warning_2_period: i64,
        recipients: Vec<Pubkey>,
        encrypted_data_hash: [u8; 32],
        password: Vec<u8>,
        salt: [u8; 16],
    ) -> Result<()> {
        initialize_with_password_handler(
            ctx,
            inactivity_period,
            warning_1_period,
            warning_2_period,
            recipients,
            encrypted_data_hash,
            password,
            salt,
        )
    }

    pub fn add_recipient(ctx: Context<AddRecipient>, recipient: Pubkey) -> Result<()> {
        add_recipient_handler(ctx, recipient)
    }

    pub fn set_data_hash(ctx: Context<SetDataHash>, hash: [u8; 32]) -> Result<()> {
        set_data_hash_handler(ctx, hash)
    }

    pub fn check_in(ctx: Context<CheckIn>) -> Result<()> {
        check_in_handler(ctx)
    }

    pub fn check_in_with_password(ctx: Context<CheckIn>, password: Vec<u8>) -> Result<()> {
        check_in_with_password_handler(ctx, password)
    }

    pub fn initiate_release(ctx: Context<InitiateRelease>) -> Result<()> {
        initiate_release_handler(ctx)
    }

    pub fn trigger_warning_2(ctx: Context<TriggerWarning2>) -> Result<()> {
        trigger_warning_2_handler(ctx)
    }

    pub fn cancel_release(ctx: Context<CancelRelease>) -> Result<()> {
        cancel_release_handler(ctx)
    }

    pub fn finalize_release(ctx: Context<FinalizeRelease>) -> Result<()> {
        finalize_release_handler(ctx)
    }
}
