#![allow(dead_code)]
use vault_core::*;

pub const OWNER: PubkeyBytes = [1; 32];
pub const R1: PubkeyBytes = [2; 32];
pub const R2: PubkeyBytes = [3; 32];
pub const STRANGER: PubkeyBytes = [9; 32];
pub const T0: i64 = 1_000_000;
pub const TIMEOUT: i64 = 120;
pub const WARNING: i64 = 30;

pub fn fresh() -> VaultState {
    VaultState::new(OWNER, TIMEOUT, WARNING, vec![R1, R2], [7; 32], T0).unwrap()
}

/// A vault that has been pending since `T0 + TIMEOUT`.
pub fn pending() -> VaultState {
    let mut v = fresh();
    v.initiate_release(&R1, T0 + TIMEOUT).unwrap();
    v
}
