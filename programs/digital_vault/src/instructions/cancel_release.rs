use anchor_lang::prelude::*;

use crate::errors::to_anchor;
use crate::state::{Vault, VAULT_SEED};

#[derive(Accounts)]
pub struct CancelRelease<'info> {
    #[account(
        mut,
        seeds = [VAULT_SEED, vault.owner.as_ref()],
        bump = vault.bump,
        has_one = owner @ crate::errors::VaultErrorCode::NotOwner
    )]
    pub vault: Account<'info, Vault>,
    pub owner: Signer<'info>,
}

pub fn cancel_release_handler(ctx: Context<CancelRelease>) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let vault = &mut ctx.accounts.vault;
    let mut s = vault.to_core();
    s.cancel_release(&ctx.accounts.owner.key().to_bytes(), now).map_err(to_anchor)?;
    vault.apply(&s);
    Ok(())
}
