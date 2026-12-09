//! ============================  SIMULATED  ================================
//! This is NOT a trustless key-release mechanism.
//!
//! The data-encryption key sits in a local file on the machine running the
//! demo. "Release" here just means the CLI is willing to read that file after
//! the on-chain state and the caller's key check out. Anyone with the file
//! (or root on the machine) can decrypt without the contract. A real system
//! needs a recipient-key wrapping or threshold-release protocol.
//! ==========================================================================

use crate::crypto::VaultKey;
use crate::error::Result;
use crate::storage::Store;

pub const BANNER: &str = "\
############################################################
#  SIMULATED KEY RELEASE (demo only, not trustless)         #
#  The key is read from a local file; the chain only gates  #
#  this CLI, it does not protect the secret cryptographically.#
############################################################";

pub fn simulated_key_release(store: &Store) -> Result<VaultKey> {
    eprintln!("{BANNER}");
    store.load_key()
}
