use anchor_lang::prelude::*;

use crate::errors::to_anchor;
use crate::state::{Vault, VAULT_SEED};

#[derive(Accounts)]
pub struct AddRecipient<'info> {
    #[account(
        mut,
        seeds = [VAULT_SEED, vault.owner.as_ref()],
        bump = vault.bump,
        has_one = owner @ crate::errors::VaultErrorCode::NotOwner
    )]
    pub vault: Account<'info, Vault>,
    pub owner: Signer<'info>,
}

pub fn add_recipient_handler(ctx: Context<AddRecipient>, recipient: Pubkey) -> Result<()> {
    let vault = &mut ctx.accounts.vault;
    let mut s = vault.to_core();
    s.add_recipient(&ctx.accounts.owner.key().to_bytes(), recipient.to_bytes())
        .map_err(to_anchor)?;
    vault.apply(&s);
    Ok(())
}

#[derive(Accounts)]
pub struct SetDataHash<'info> {
    #[account(
        mut,
        seeds = [VAULT_SEED, vault.owner.as_ref()],
        bump = vault.bump,
        has_one = owner @ crate::errors::VaultErrorCode::NotOwner
    )]
    pub vault: Account<'info, Vault>,
    pub owner: Signer<'info>,
}

pub fn set_data_hash_handler(ctx: Context<SetDataHash>, hash: [u8; 32]) -> Result<()> {
    let vault = &mut ctx.accounts.vault;
    let mut s = vault.to_core();
    s.set_data_hash(&ctx.accounts.owner.key().to_bytes(), hash).map_err(to_anchor)?;
    vault.apply(&s);
    Ok(())
}
