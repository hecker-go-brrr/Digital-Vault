use anchor_lang::prelude::*;

use crate::errors::to_anchor;
use crate::state::{Vault, VAULT_SEED};

#[derive(Accounts)]
pub struct TriggerWarning2<'info> {
    #[account(
        mut,
        seeds = [VAULT_SEED, vault.owner.as_ref()],
        bump = vault.bump
    )]
    pub vault: Account<'info, Vault>,
    pub caller: Signer<'info>,
}

pub fn trigger_warning_2_handler(ctx: Context<TriggerWarning2>) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let vault = &mut ctx.accounts.vault;
    let mut s = vault.to_core();
    s.trigger_warning_2(&ctx.accounts.caller.key().to_bytes(), now).map_err(to_anchor)?;
    vault.apply(&s);
    Ok(())
}
