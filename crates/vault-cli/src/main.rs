#![cfg_attr(not(feature = "chain"), allow(dead_code))]

mod cli;
#[cfg(feature = "chain")]
mod client;
mod crypto;
mod demo_release;
mod error;
mod server;
mod sim_client;
mod storage;

use std::fs;

use anyhow::{bail, Context, Result};
use clap::Parser;

use cli::{Cli, Command};
use storage::Store;

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let store = Store::new(&cli.data_dir);

    match &cli.command {
        Command::Init => {
            store.init()?;
            println!("Initialized local vault at {}", store.dir().display());
            println!("A random 256-bit key was written to key.b64 (mode 0600).");
            println!("BACK IT UP: if this key and its backups are lost, the secret is unrecoverable.");
            Ok(())
        }

        Command::Inspect { decrypt } => {
            let meta = store.load_meta()?;
            let (_, hash) = store.load_blob()?; // verifies against meta.json
            println!("Ciphertext integrity: OK");
            println!("  format version : {}", meta.version);
            println!("  ciphertext size: {} bytes", meta.ciphertext_bytes);
            println!("  sha256         : {}", crypto::to_hex(&hash));
            if *decrypt {
                let pt = store.decrypt_secret()?;
                println!("Decrypted (AEAD tag verified):");
                println!("{}", String::from_utf8_lossy(&pt));
            }
            Ok(())
        }

        Command::Put { file, local_only } => {
            let plaintext = zeroize::Zeroizing::new(
                fs::read(file).with_context(|| format!("reading {}", file.display()))?,
            );
            let hash = store.save_secret(&plaintext)?;
            println!("Encrypted {} bytes -> {}", plaintext.len(), store.dir().display());
            println!("Ciphertext sha256: {}", crypto::to_hex(&hash));
            if *local_only {
                println!("(--local-only: on-chain hash not updated)");
                return Ok(());
            }
            put_on_chain(&cli, hash)
        }

        Command::Serve { port, host } => {
            server::run_server(host, *port)
        }

        _ => {
            if cli.sim {
                sim_client::run(&cli, &store)
            } else {
                chain_commands(&cli, &store)
            }
        }
    }
}

fn put_on_chain(cli: &Cli, hash: [u8; 32]) -> Result<()> {
    if cli.sim {
        return sim_client::set_data_hash(cli, hash);
    }
    #[cfg(feature = "chain")]
    return client::set_data_hash(cli, hash);
    #[cfg(not(feature = "chain"))]
    {
        println!("(built without the `chain` feature: on-chain hash not updated)");
        Ok(())
    }
}

#[cfg(feature = "chain")]
fn chain_commands(cli: &Cli, store: &Store) -> Result<()> {
    client::run(cli, store)
}

#[cfg(not(feature = "chain"))]
fn chain_commands(_: &Cli, _: &Store) -> Result<()> {
    bail!("this binary was built without the `chain` feature; rebuild with default features")
}
