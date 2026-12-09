//! Local simulated on-chain client for Digital Vault.
//!
//! Executes the exact same pure state-machine rules from `vault-core` and
//! persists on-chain account state to disk (`sim_chain.json`).
//! This allows running and verifying the entire dead man's switch lifecycle
//! from the CLI without needing a running Solana validator.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use vault_core::{hash_password, Status, VaultState};

use crate::cli::{Cli, Command};
use crate::crypto;
use crate::demo_release;
use crate::storage::Store;

const SIM_STATE_FILE: &str = "sim_chain.json";
const PROGRAM_ID: &str = "7BZpgHBf4Kj4tq5xYH23MkS35YeSFvfzxySb9yzFt87Y";

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SimAccount {
    pub program_id: String,
    pub pda: String,
    pub owner: String,
    pub recipients: Vec<String>,
    pub last_check_in: i64,
    pub inactivity_period: i64,
    pub warning_period: i64,
    pub warning_2_period: i64,
    pub pending_since: Option<i64>,
    pub warning_2_since: Option<i64>,
    pub status: String,
    pub encrypted_data_hash: String,
    pub password_hash: Option<String>,
    pub password_salt_hex: String,
    pub slot: u64,
    pub lamports: u64,
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn state_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SIM_STATE_FILE)
}

fn load_state(data_dir: &Path) -> Result<SimAccount> {
    let p = state_path(data_dir);
    let s = fs::read_to_string(&p).with_context(|| {
        format!("no simulated on-chain vault found at {} (run `vault --sim create` first)", p.display())
    })?;
    Ok(serde_json::from_str(&s)?)
}

fn save_state(data_dir: &Path, acct: &SimAccount) -> Result<()> {
    let p = state_path(data_dir);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&p, serde_json::to_string_pretty(acct)?)?;
    Ok(())
}

fn pubkey_from_str(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    let bytes = s.as_bytes();
    let len = bytes.len().min(32);
    out[..len].copy_from_slice(&bytes[..len]);
    out
}

fn to_core_state(acct: &SimAccount) -> Result<VaultState> {
    let status = match acct.status.as_str() {
        "Active" => Status::Active,
        "PendingRelease" | "Warning1" => Status::PendingRelease,
        "Warning2" => Status::Warning2,
        "Released" => Status::Released,
        other => bail!("unknown status {other}"),
    };

    let hash_bytes = crypto::from_hex_32(&acct.encrypted_data_hash)?;
    let p_hash = match &acct.password_hash {
        Some(h) => Some(crypto::from_hex_32(h)?),
        None => None,
    };

    let mut salt = [0u8; 16];
    if let Ok(b) = hex::decode(&acct.password_salt_hex) {
        if b.len() == 16 {
            salt.copy_from_slice(&b);
        }
    }

    Ok(VaultState {
        owner: pubkey_from_str(&acct.owner),
        recipients: acct.recipients.iter().map(|r| pubkey_from_str(r)).collect(),
        last_check_in: acct.last_check_in,
        inactivity_period: acct.inactivity_period,
        warning_period: acct.warning_period,
        warning_2_period: acct.warning_2_period,
        pending_since: acct.pending_since,
        warning_2_since: acct.warning_2_since,
        status,
        encrypted_data_hash: hash_bytes,
        password_hash: p_hash,
        password_salt: salt,
    })
}

fn apply_core_state(acct: &mut SimAccount, s: &VaultState) {
    acct.last_check_in = s.last_check_in;
    acct.inactivity_period = s.inactivity_period;
    acct.warning_period = s.warning_period;
    acct.warning_2_period = s.warning_2_period;
    acct.pending_since = s.pending_since;
    acct.warning_2_since = s.warning_2_since;
    acct.status = format!("{:?}", s.status);
    acct.encrypted_data_hash = crypto::to_hex(&s.encrypted_data_hash);
    acct.slot += 1;
}

fn fake_sig() -> String {
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    format!("5Kn{}", crypto::to_hex(&b[..16]))
}

fn default_owner_pubkey() -> String {
    "9k2mHQoE7p4x9n2L8kY1m4rT7sP3wQ6vX8tZ1yU5".to_string()
}

fn fake_pda(owner: &str) -> String {
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    format!("pda_{}_{}", &owner[..6.min(owner.len())], crypto::to_hex(&b[..4]))
}

fn rel(target: i64, now: i64) -> String {
    let d = target - now;
    if d > 0 { format!("in {d}s") } else { format!("{}s ago", -d) }
}

pub fn run(cli: &Cli, store: &Store) -> Result<()> {
    match &cli.command {
        Command::Create { timeout, warning, warning2, password } => {
            let hash = store
                .load_meta()
                .ok()
                .and_then(|m| crypto::from_hex_32(&m.ciphertext_hash).ok())
                .unwrap_or([0u8; 32]);

            let owner = default_owner_pubkey();
            let pda = fake_pda(&owner);
            let t = now();

            let (p_hash_str, salt_hex) = match password {
                Some(p) => {
                    let mut salt = [0u8; 16];
                    rand::rngs::OsRng.fill_bytes(&mut salt);
                    let h = hash_password(&salt, p.as_bytes());
                    (Some(crypto::to_hex(&h)), hex::encode(salt))
                }
                None => (None, hex::encode([0u8; 16])),
            };

            let acct = SimAccount {
                program_id: PROGRAM_ID.to_string(),
                pda: pda.clone(),
                owner: owner.clone(),
                recipients: vec![],
                last_check_in: t,
                inactivity_period: *timeout,
                warning_period: *warning,
                warning_2_period: *warning2,
                pending_since: None,
                warning_2_since: None,
                status: "Active".to_string(),
                encrypted_data_hash: crypto::to_hex(&hash),
                password_hash: p_hash_str,
                password_salt_hex: salt_hex,
                slot: 104_829_110,
                lamports: 2_630_000,
            };

            save_state(&cli.data_dir, &acct)?;
            let sig = fake_sig();

            println!("[SIMULATED SOLANA TRANSACTION]");
            println!("  Program ID     : {}", PROGRAM_ID);
            println!("  Instruction    : InitializeVaultWithPassword");
            println!("  Vault PDA      : {}", pda);
            println!("  Owner          : {}", owner);
            println!("  Inactivity Sec : {}s", timeout);
            println!("  Warning 1 Sec  : {}s", warning);
            println!("  Warning 2 Sec  : {}s", warning2);
            println!("  Password Auth  : {}", if password.is_some() { "ENABLED (Salted SHA-256)" } else { "DISABLED" });
            println!("  Tx Signature   : {}", sig);
            println!("  Status         : SUCCESS (Confirmed in slot {})", acct.slot);
        }

        Command::AddRecipient { recipient } => {
            let mut acct = load_state(&cli.data_dir)?;
            if acct.recipients.contains(recipient) {
                bail!("duplicate recipient");
            }
            if acct.recipients.len() >= 5 {
                bail!("too many recipients (max 5)");
            }
            acct.recipients.push(recipient.clone());
            acct.slot += 1;
            save_state(&cli.data_dir, &acct)?;

            println!("[SIMULATED SOLANA TRANSACTION]");
            println!("  Instruction    : AddRecipient");
            println!("  Vault PDA      : {}", acct.pda);
            println!("  Recipient Added: {}", recipient);
            println!("  Tx Signature   : {}", fake_sig());
            println!("  Status         : SUCCESS");
        }

        Command::Status { .. } => {
            let acct = load_state(&cli.data_dir)?;
            let core = to_core_state(&acct)?;
            let t = now();

            println!("============================================================");
            println!("  DIGITAL VAULT ON-CHAIN STATE (SIMULATED SOLANA ACCOUNT)");
            println!("============================================================");
            println!("Program ID     : {}", acct.program_id);
            println!("Vault PDA      : {}", acct.pda);
            println!("Owner          : {}", acct.owner);
            println!("Status         : {}", acct.status);
            println!("Recipients     : {}", if acct.recipients.is_empty() { "(none)".into() } else { format!("{} recipient(s)", acct.recipients.len()) });
            for r in &acct.recipients {
                println!("  - {r}");
            }
            println!("Timeout/Warning: {}s / {}s (Warning 2: {}s)", acct.inactivity_period, acct.warning_period, acct.warning_2_period);
            println!("Last Check-in  : {} ({})", acct.last_check_in, rel(acct.last_check_in, t));

            match core.status {
                Status::Active => {
                    let d = core.inactivity_deadline().map_err(|e| anyhow::anyhow!("{e}"))?;
                    println!("Warning 1 in   : {d} ({})", rel(d, t));
                }
                Status::PendingRelease => {
                    let d = core.warning_2_deadline().map_err(|e| anyhow::anyhow!("{e}"))?.unwrap_or(0);
                    println!("Status         : WARNING 1 (Pending Release)");
                    println!("Pending Since  : {}", acct.pending_since.unwrap_or(0));
                    println!("Warning 2 in   : {d} ({})", rel(d, t));
                }
                Status::Warning2 => {
                    let d = core.release_deadline().map_err(|e| anyhow::anyhow!("{e}"))?.unwrap_or(0);
                    println!("Status         : WARNING 2 (Final Notice)");
                    println!("Warning 2 Since: {}", acct.warning_2_since.unwrap_or(0));
                    println!("May Finalize   : {d} ({})", rel(d, t));
                }
                Status::Released => {
                    println!("Status         : RELEASED (Smart contract release authorized)");
                }
            }

            println!("Password Auth  : {}", if acct.password_hash.is_some() { "ENABLED" } else { "DISABLED" });
            println!("Ciphertext Hash: {}", acct.encrypted_data_hash);
            println!("Slot / Balance : {} / {} SOL", acct.slot, acct.lamports as f64 / 1e9);
            println!("============================================================");
        }

        Command::CheckIn { password } => {
            let mut acct = load_state(&cli.data_dir)?;
            let mut core = to_core_state(&acct)?;
            let t = now();
            let caller = pubkey_from_str(&acct.owner);

            match password {
                Some(p) => {
                    core.check_in_with_password(&caller, p.as_bytes(), t)
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                }
                None => {
                    core.check_in(&caller, t)
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                }
            }

            apply_core_state(&mut acct, &core);
            save_state(&cli.data_dir, &acct)?;

            println!("[SIMULATED SOLANA TRANSACTION]");
            println!("  Instruction    : CheckInWithPassword");
            println!("  Vault PDA      : {}", acct.pda);
            println!("  Proof of Life  : VERIFIED (Status reset to Active)");
            println!("  New Check-in   : {}", t);
            println!("  Tx Signature   : {}", fake_sig());
            println!("  Status         : SUCCESS");
        }

        Command::InitiateRelease { .. } => {
            let mut acct = load_state(&cli.data_dir)?;
            if acct.recipients.is_empty() {
                bail!("vault has no recipients");
            }
            let mut core = to_core_state(&acct)?;
            let t = now();
            let caller = pubkey_from_str(&acct.recipients[0]);

            core.initiate_release(&caller, t).map_err(|e| anyhow::anyhow!("{e}"))?;
            apply_core_state(&mut acct, &core);
            save_state(&cli.data_dir, &acct)?;

            println!("[SIMULATED SOLANA TRANSACTION]");
            println!("  Instruction    : InitiateRelease (Warning 1)");
            println!("  Vault PDA      : {}", acct.pda);
            println!("  Status         : WARNING 1 ACTIVE (Grace period 1 running)");
            println!("  Tx Signature   : {}", fake_sig());
        }

        Command::TriggerWarning2 { .. } => {
            let mut acct = load_state(&cli.data_dir)?;
            let mut core = to_core_state(&acct)?;
            let t = now();
            let caller = pubkey_from_str(&acct.recipients[0]);

            core.trigger_warning_2(&caller, t).map_err(|e| anyhow::anyhow!("{e}"))?;
            apply_core_state(&mut acct, &core);
            save_state(&cli.data_dir, &acct)?;

            println!("[SIMULATED SOLANA TRANSACTION]");
            println!("  Instruction    : TriggerWarning2 (Final Notice)");
            println!("  Vault PDA      : {}", acct.pda);
            println!("  Status         : WARNING 2 ACTIVE (Final emergency period running)");
            println!("  Tx Signature   : {}", fake_sig());
        }

        Command::CancelRelease => {
            let mut acct = load_state(&cli.data_dir)?;
            let mut core = to_core_state(&acct)?;
            let t = now();
            let caller = pubkey_from_str(&acct.owner);

            core.cancel_release(&caller, t).map_err(|e| anyhow::anyhow!("{e}"))?;
            apply_core_state(&mut acct, &core);
            save_state(&cli.data_dir, &acct)?;

            println!("[SIMULATED SOLANA TRANSACTION]");
            println!("  Instruction    : CancelRelease");
            println!("  Vault PDA      : {}", acct.pda);
            println!("  Status         : CANCELLED (Vault returned to Active)");
            println!("  Tx Signature   : {}", fake_sig());
        }

        Command::FinalizeRelease { .. } => {
            let mut acct = load_state(&cli.data_dir)?;
            let mut core = to_core_state(&acct)?;
            let t = now();
            let caller = pubkey_from_str(&acct.recipients[0]);

            core.finalize_release(&caller, t).map_err(|e| anyhow::anyhow!("{e}"))?;
            apply_core_state(&mut acct, &core);
            save_state(&cli.data_dir, &acct)?;

            println!("[SIMULATED SOLANA TRANSACTION]");
            println!("  Instruction    : FinalizeRelease");
            println!("  Vault PDA      : {}", acct.pda);
            println!("  Status         : RELEASED (Terminal state reached; release authorized)");
            println!("  Tx Signature   : {}", fake_sig());
        }

        Command::Recover { out, .. } => {
            let acct = load_state(&cli.data_dir)?;
            let core = to_core_state(&acct)?;

            if core.status != Status::Released {
                bail!("recovery denied: vault release has not been finalized (status: {})", acct.status);
            }

            println!("1. On-chain access check passed: release finalized.");
            let (_, local_hash) = store.load_blob()?;
            if crypto::to_hex(&local_hash) != acct.encrypted_data_hash {
                bail!(
                    "ciphertext tampering detected! Local hash {} does not match on-chain hash {}",
                    crypto::to_hex(&local_hash),
                    acct.encrypted_data_hash
                );
            }
            println!("2. Local ciphertext hash matches on-chain reference: {}", acct.encrypted_data_hash);

            let key = demo_release::simulated_key_release(store)?;
            let (blob, _) = store.load_blob()?;
            let plaintext = crypto::decrypt(&key, &blob)?;

            match out {
                Some(p) => {
                    fs::write(p, &plaintext[..])?;
                    println!("3. Recovered secret written to {}", p.display());
                }
                None => {
                    println!("3. Recovered secret decrypted with verified AEAD tag:\n{}", String::from_utf8_lossy(&plaintext));
                }
            }
        }

        Command::Init | Command::Put { .. } | Command::Inspect { .. } | Command::Serve { .. } => {
            unreachable!()
        }
    }
    Ok(())
}

pub fn set_data_hash(cli: &Cli, hash: [u8; 32]) -> Result<()> {
    let mut acct = load_state(&cli.data_dir)?;
    acct.encrypted_data_hash = crypto::to_hex(&hash);
    acct.slot += 1;
    save_state(&cli.data_dir, &acct)?;
    println!("[SIMULATED SOLANA TRANSACTION]");
    println!("  Instruction    : SetDataHash");
    println!("  New Hash       : {}", acct.encrypted_data_hash);
    println!("  Tx Signature   : {}", fake_sig());
    println!("  Status         : SUCCESS");
    Ok(())
}

mod hex {
    pub fn encode(b: impl AsRef<[u8]>) -> String {
        b.as_ref().iter().map(|byte| format!("{byte:02x}")).collect()
    }
    pub fn decode(s: &str) -> Result<Vec<u8>, ()> {
        if s.len() % 2 != 0 { return Err(()); }
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| ()))
            .collect()
    }
}
