use anchor_lang::prelude::*;

use crate::errors::to_anchor;
use crate::state::{Vault, VAULT_SEED};

#[derive(Accounts)]
pub struct CheckIn<'info> {
    #[account(
        mut,
        seeds = [VAULT_SEED, vault.owner.as_ref()],
        bump = vault.bump,
        has_one = owner @ crate::errors::VaultErrorCode::NotOwner
    )]
    pub vault: Account<'info, Vault>,
    pub owner: Signer<'info>,
}

pub fn check_in_handler(ctx: Context<CheckIn>) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let vault = &mut ctx.accounts.vault;
    let mut s = vault.to_core();
    s.check_in(&ctx.accounts.owner.key().to_bytes(), now).map_err(to_anchor)?;
    vault.apply(&s);
    Ok(())
}

pub fn check_in_with_password_handler(ctx: Context<CheckIn>, password: Vec<u8>) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let vault = &mut ctx.accounts.vault;
    let mut s = vault.to_core();
    s.check_in_with_password(&ctx.accounts.owner.key().to_bytes(), &password, now).map_err(to_anchor)?;
    vault.apply(&s);
    Ok(())
}
