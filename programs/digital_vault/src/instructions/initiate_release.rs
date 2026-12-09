use anchor_lang::prelude::*;

use crate::errors::to_anchor;
use crate::state::{Vault, VAULT_SEED};

#[derive(Accounts)]
pub struct InitiateRelease<'info> {
    #[account(
        mut,
        seeds = [VAULT_SEED, vault.owner.as_ref()],
        bump = vault.bump
    )]
    pub vault: Account<'info, Vault>,
    /// Must be one of `vault.recipients` (enforced in the state machine).
    pub caller: Signer<'info>,
}

pub fn initiate_release_handler(ctx: Context<InitiateRelease>) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let vault = &mut ctx.accounts.vault;
    let mut s = vault.to_core();
    s.initiate_release(&ctx.accounts.caller.key().to_bytes(), now).map_err(to_anchor)?;
    vault.apply(&s);
    Ok(())
}
