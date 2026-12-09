use anchor_lang::prelude::*;

use crate::errors::to_anchor;
use crate::state::{Vault, VAULT_SEED};

#[derive(Accounts)]
pub struct FinalizeRelease<'info> {
    #[account(
        mut,
        seeds = [VAULT_SEED, vault.owner.as_ref()],
        bump = vault.bump
    )]
    pub vault: Account<'info, Vault>,
    pub caller: Signer<'info>,
}

pub fn finalize_release_handler(ctx: Context<FinalizeRelease>) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let vault = &mut ctx.accounts.vault;
    let mut s = vault.to_core();
    s.finalize_release(&ctx.accounts.caller.key().to_bytes(), now).map_err(to_anchor)?;
    vault.apply(&s);
    Ok(())
}
