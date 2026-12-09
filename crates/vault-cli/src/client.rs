//! All Solana/Anchor SDK details live here and nowhere else.
//! (Crypto and storage never import anything from this file.)

use std::path::PathBuf;
use std::rc::Rc;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use anchor_client::solana_sdk::commitment_config::CommitmentConfig;
use anchor_client::solana_sdk::pubkey::Pubkey;
use anchor_client::solana_sdk::signature::{read_keypair_file, Keypair, Signer};
use anchor_client::solana_sdk::system_program;
use anchor_client::{Client, Cluster, Program};
use anyhow::{anyhow, bail, Context, Result};
use digital_vault::state::{Vault, VAULT_SEED};
use digital_vault::{accounts, instruction};
use vault_core::{Status, VaultState};

use crate::cli::{Cli, Command};
use crate::crypto;
use crate::demo_release;
use crate::storage::Store;

struct Ctx {
    payer: Rc<Keypair>,
    program: Program<Rc<Keypair>>,
}

fn default_keypair_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".config/solana/id.json")
}

/// http://host:8899 -> ws://host:8900 (Solana's convention: RPC port + 1).
fn ws_url(rpc: &str) -> String {
    let swapped = if let Some(r) = rpc.strip_prefix("https://") {
        format!("wss://{r}")
    } else if let Some(r) = rpc.strip_prefix("http://") {
        format!("ws://{r}")
    } else {
        return rpc.to_string();
    };
    match swapped.rsplit_once(':') {
        Some((head, port)) if port.trim_end_matches('/').parse::<u16>().is_ok() => {
            let p: u16 = port.trim_end_matches('/').parse().unwrap();
            format!("{head}:{}", p + 1)
        }
        _ => swapped,
    }
}

fn ctx(cli: &Cli) -> Result<Ctx> {
    let path = cli.keypair.clone().unwrap_or_else(default_keypair_path);
    let kp = read_keypair_file(&path)
        .map_err(|e| anyhow!("cannot read keypair {}: {e}", path.display()))?;
    let payer = Rc::new(kp);
    let cluster = Cluster::Custom(cli.rpc_url.clone(), ws_url(&cli.rpc_url));
    let client = Client::new_with_options(cluster, payer.clone(), CommitmentConfig::confirmed());
    let program = client.program(digital_vault::ID)?;
    Ok(Ctx { payer, program })
}

fn vault_pda(owner: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[VAULT_SEED, owner.as_ref()], &digital_vault::ID).0
}

fn resolve_vault(c: &Ctx, arg: &Option<String>) -> Result<Pubkey> {
    match arg {
        Some(s) => Pubkey::from_str(s).map_err(|e| anyhow!("bad vault address: {e}")),
        None => Ok(vault_pda(&c.payer.pubkey())),
    }
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn fetch(c: &Ctx, addr: &Pubkey) -> Result<(Vault, VaultState)> {
    let v: Vault = c
        .program
        .account(*addr)
        .with_context(|| format!("no vault account at {addr}"))?;
    let s = v.to_core();
    Ok((v, s))
}

fn rel(target: i64, now: i64) -> String {
    let d = target - now;
    if d > 0 { format!("in {d}s") } else { format!("{}s ago", -d) }
}

pub fn run(cli: &Cli, store: &Store) -> Result<()> {
    let c = ctx(cli)?;
    let me = c.payer.pubkey();
    let my_vault = vault_pda(&me);

    match &cli.command {
        Command::Create { timeout, warning, warning2, password } => {
            // Include the existing ciphertext hash if `vault put --local-only` ran first.
            let hash = store
                .load_meta()
                .ok()
                .and_then(|m| crypto::from_hex_32(&m.ciphertext_hash).ok())
                .unwrap_or([0u8; 32]);
            let sig = match password {
                Some(p) => {
                    let mut salt = [0u8; 16];
                    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut salt);
                    c.program
                        .request()
                        .accounts(accounts::InitializeVault {
                            vault: my_vault,
                            owner: me,
                            system_program: system_program::ID,
                        })
                        .args(instruction::InitializeVaultWithPassword {
                            inactivity_period: *timeout,
                            warning_1_period: *warning,
                            warning_2_period: *warning2,
                            recipients: vec![],
                            encrypted_data_hash: hash,
                            password: p.as_bytes().to_vec(),
                            salt,
                        })
                        .send()?
                }
                None => {
                    c.program
                        .request()
                        .accounts(accounts::InitializeVault {
                            vault: my_vault,
                            owner: me,
                            system_program: system_program::ID,
                        })
                        .args(instruction::InitializeVault {
                            inactivity_period: *timeout,
                            warning_period: *warning,
                            recipients: vec![],
                            encrypted_data_hash: hash,
                        })
                        .send()?
                }
            };
            println!("Vault created: {my_vault}");
            println!("  timeout {timeout}s, warning 1: {warning}s, warning 2: {warning2}s  (tx {sig})");
            if password.is_some() {
                println!("  check-in password authentication: ENABLED");
            }
        }

        Command::AddRecipient { recipient } => {
            let r = Pubkey::from_str(recipient).map_err(|e| anyhow!("bad recipient key: {e}"))?;
            let sig = c
                .program
                .request()
                .accounts(accounts::AddRecipient { vault: my_vault, owner: me })
                .args(instruction::AddRecipient { recipient: r })
                .send()?;
            println!("Recipient added: {r}  (tx {sig})");
        }

        Command::Status { vault } => {
            let addr = resolve_vault(&c, vault)?;
            let (v, s) = fetch(&c, &addr)?;
            let t = now();
            println!("Vault          : {addr}");
            println!("Owner          : {}", v.owner);
            println!("Status         : {:?}", s.status);
            println!("Recipients     : {}", if s.recipients.is_empty() { "(none)".into() } else { String::new() });
            for r in &v.recipients {
                println!("  - {r}");
            }
            println!("Timeout/warning: {}s / {}s (W2: {}s)", s.inactivity_period, s.warning_period, s.warning_2_period);
            println!("Last check-in  : {} ({})", s.last_check_in, rel(s.last_check_in, t));
            match s.status {
                Status::Active => {
                    let d = s.inactivity_deadline().map_err(|e| anyhow!("{e}"))?;
                    println!("Release may start: {d} ({})", rel(d, t));
                }
                Status::PendingRelease => {
                    let d = s.warning_2_deadline().map_err(|e| anyhow!("{e}"))?.unwrap_or(0);
                    println!("Status         : Warning 1 (Pending Release)");
                    println!("Pending since  : {}", s.pending_since.unwrap_or(0));
                    println!("Warning 2 in   : {d} ({})", rel(d, t));
                }
                Status::Warning2 => {
                    let d = s.release_deadline().map_err(|e| anyhow!("{e}"))?.unwrap_or(0);
                    println!("Status         : Warning 2 (Final Notice)");
                    println!("Warning 2 since: {}", s.warning_2_since.unwrap_or(0));
                    println!("May finalize   : {d} ({})", rel(d, t));
                }
                Status::Released => println!("Released: the release workflow is authorized (terminal)."),
            }
            if s.password_hash.is_some() {
                println!("Password auth  : REQUIRED");
            }
            println!("Ciphertext hash: {}", crypto::to_hex(&s.encrypted_data_hash));
            println!("(Times shown vs. your local clock; the program uses the cluster clock.)");
        }

        Command::CheckIn { password } => {
            let sig = match password {
                Some(p) => {
                    c.program
                        .request()
                        .accounts(accounts::CheckIn { vault: my_vault, owner: me })
                        .args(instruction::CheckInWithPassword {
                            password: p.as_bytes().to_vec(),
                        })
                        .send()?
                }
                None => {
                    c.program
                        .request()
                        .accounts(accounts::CheckIn { vault: my_vault, owner: me })
                        .args(instruction::CheckIn {})
                        .send()?
                }
            };
            println!("Checked in. Timer reset.  (tx {sig})");
        }

        Command::InitiateRelease { vault } => {
            let addr = resolve_vault(&c, vault)?;
            let sig = c
                .program
                .request()
                .accounts(accounts::InitiateRelease { vault: addr, caller: me })
                .args(instruction::InitiateRelease {})
                .send()?;
            println!("Release initiated (Warning 1); warning period running.  (tx {sig})");
        }

        Command::TriggerWarning2 { vault } => {
            let addr = resolve_vault(&c, vault)?;
            let sig = c
                .program
                .request()
                .accounts(accounts::TriggerWarning2 { vault: addr, caller: me })
                .args(instruction::TriggerWarning2 {})
                .send()?;
            println!("Warning 2 triggered (FINAL NOTICE); final warning period running.  (tx {sig})");
        }

        Command::CancelRelease => {
            let sig = c
                .program
                .request()
                .accounts(accounts::CancelRelease { vault: my_vault, owner: me })
                .args(instruction::CancelRelease {})
                .send()?;
            println!("Release cancelled; vault Active again.  (tx {sig})");
        }

        Command::FinalizeRelease { vault } => {
            let addr = resolve_vault(&c, vault)?;
            let sig = c
                .program
                .request()
                .accounts(accounts::FinalizeRelease { vault: addr, caller: me })
                .args(instruction::FinalizeRelease {})
                .send()?;
            println!("Release FINALIZED (terminal).  (tx {sig})");
        }

        Command::Recover { vault, out } => {
            let addr = Pubkey::from_str(vault).map_err(|e| anyhow!("bad vault address: {e}"))?;
            // 1. load on-chain state
            let (_, state) = fetch(&c, &addr)?;
            // 2 + 3. finalized AND caller is an authorized recipient
            state
                .check_recovery_access(&me.to_bytes())
                .map_err(|e| anyhow!("recovery denied: {e}"))?;
            println!("On-chain check passed: release finalized, {me} is an authorized recipient.");
            // 4. verify ciphertext hash against the on-chain reference
            let (_, local_hash) = store.load_blob()?;
            if local_hash != state.encrypted_data_hash {
                bail!(
                    "local ciphertext hash {} does not match on-chain hash {}",
                    crypto::to_hex(&local_hash),
                    crypto::to_hex(&state.encrypted_data_hash)
                );
            }
            println!("Ciphertext hash matches the on-chain reference.");
            // 5. SIMULATED key release
            let key = demo_release::simulated_key_release(store)?;
            let (blob, _) = store.load_blob()?;
            let plaintext = crypto::decrypt(&key, &blob)?;
            match out {
                Some(p) => {
                    std::fs::write(p, &plaintext[..])?;
                    println!("Recovered secret written to {}", p.display());
                }
                None => println!("Recovered secret:\n{}", String::from_utf8_lossy(&plaintext)),
            }
        }

        Command::Init | Command::Put { .. } | Command::Inspect { .. } | Command::Serve { .. } => {
            unreachable!("local commands are handled in main.rs")
        }
    }
    Ok(())
}

/// Used by `vault put` to record the new ciphertext hash on-chain.
pub fn set_data_hash(cli: &Cli, hash: [u8; 32]) -> Result<()> {
    let c = ctx(cli)?;
    let me = c.payer.pubkey();
    let sig = c
        .program
        .request()
        .accounts(accounts::SetDataHash { vault: vault_pda(&me), owner: me })
        .args(instruction::SetDataHash { hash })
        .send()
        .context("updating on-chain hash (did you run `vault create`? use --local-only to skip)")?;
    println!("On-chain hash updated.  (tx {sig})");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::ws_url;

    #[test]
    fn ws_url_follows_solana_convention() {
        assert_eq!(ws_url("http://127.0.0.1:8899"), "ws://127.0.0.1:8900");
        assert_eq!(ws_url("https://api.devnet.solana.com"), "wss://api.devnet.solana.com");
    }
}
