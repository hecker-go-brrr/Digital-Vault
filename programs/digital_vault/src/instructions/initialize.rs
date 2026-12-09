use anchor_lang::prelude::*;
use vault_core::VaultState;

use crate::errors::to_anchor;
use crate::state::{Vault, VAULT_SEED};

#[derive(Accounts)]
pub struct InitializeVault<'info> {
    #[account(
        init,
        payer = owner,
        space = 8 + Vault::INIT_SPACE,
        seeds = [VAULT_SEED, owner.key().as_ref()],
        bump
    )]
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub owner: Signer<'info>,
    pub system_program: Program<'info, System>,
}

pub fn initialize_handler(
    ctx: Context<InitializeVault>,
    inactivity_period: i64,
    warning_period: i64,
    recipients: Vec<Pubkey>,
    encrypted_data_hash: [u8; 32],
) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let state = VaultState::new(
        ctx.accounts.owner.key().to_bytes(),
        inactivity_period,
        warning_period,
        recipients.iter().map(|p| p.to_bytes()).collect(),
        encrypted_data_hash,
        now,
    )
    .map_err(to_anchor)?;

    let vault = &mut ctx.accounts.vault;
    vault.apply(&state);
    vault.bump = ctx.bumps.vault;
    Ok(())
}

pub fn initialize_with_password_handler(
    ctx: Context<InitializeVault>,
    inactivity_period: i64,
    warning_1_period: i64,
    warning_2_period: i64,
    recipients: Vec<Pubkey>,
    encrypted_data_hash: [u8; 32],
    password: Vec<u8>,
    salt: [u8; 16],
) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let state = VaultState::new_with_password(
        ctx.accounts.owner.key().to_bytes(),
        inactivity_period,
        warning_1_period,
        warning_2_period,
        recipients.iter().map(|p| p.to_bytes()).collect(),
        encrypted_data_hash,
        &password,
        salt,
        now,
    )
    .map_err(to_anchor)?;

    let vault = &mut ctx.accounts.vault;
    vault.apply(&state);
    vault.bump = ctx.bumps.vault;
    Ok(())
}
