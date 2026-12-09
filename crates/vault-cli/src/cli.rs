use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "vault",
    version,
    about = "Digital Vault: dead man's switch demo (Rust CLI + Anchor program + Simulator)"
)]
pub struct Cli {
    /// Solana JSON-RPC endpoint (local validator by default).
    #[arg(long, global = true, default_value = "http://127.0.0.1:8899")]
    pub rpc_url: String,

    /// Signing wallet (default: ~/.config/solana/id.json).
    #[arg(long, global = true)]
    pub keypair: Option<PathBuf>,

    /// Where the encryption key and ciphertext live.
    #[arg(long, global = true, default_value = ".vault-data")]
    pub data_dir: PathBuf,

    /// Run in local simulated blockchain mode (executes on-chain rules without a live validator).
    #[arg(long, global = true)]
    pub sim: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Generate the local encryption key and data directory (local only).
    Init,

    /// Create your on-chain vault. Times are in SECONDS (demo values).
    Create {
        /// Inactivity timeout before recipients may start a release.
        #[arg(long)]
        timeout: i64,
        /// Warning 1 period between initiate and warning 2.
        #[arg(long, default_value_t = 30)]
        warning: i64,
        /// Warning 2 period between warning 2 and finalize.
        #[arg(long, default_value_t = 30)]
        warning2: i64,
        /// Optional encrypted password required for check-in.
        #[arg(long)]
        password: Option<String>,
    },

    /// Authorize a recipient (owner only, max 5).
    AddRecipient {
        /// Recipient's Solana public key.
        recipient: String,
    },

    /// Encrypt a file locally, store it, and record its hash on-chain.
    Put {
        file: PathBuf,
        /// Skip the on-chain hash update.
        #[arg(long)]
        local_only: bool,
    },

    /// Local only: verify the stored ciphertext against its hash.
    Inspect {
        /// Also decrypt and print the secret (owner's machine only).
        #[arg(long)]
        decrypt: bool,
    },

    /// Show on-chain vault state.
    Status {
        /// Vault PDA address (default: your own).
        #[arg(long)]
        vault: Option<String>,
    },

    /// Owner proof-of-life. Resets the timer; aborts a pending release.
    CheckIn {
        /// Encrypted/authenticated password for check-in.
        #[arg(long)]
        password: Option<String>,
    },

    /// Recipient: start Warning 1 after the owner has been inactive.
    InitiateRelease {
        #[arg(long)]
        vault: Option<String>,
    },

    /// Recipient: escalate to Warning 2 after Warning 1 duration has elapsed.
    TriggerWarning2 {
        #[arg(long)]
        vault: Option<String>,
    },

    /// Owner: cancel a pending release (Warning 1 or Warning 2).
    CancelRelease,

    /// Recipient: finalize after Warning 2 period has elapsed.
    FinalizeRelease {
        #[arg(long)]
        vault: Option<String>,
    },

    /// DEMO ONLY: check on-chain release state + recipient, then run the
    /// SIMULATED key release and decrypt the local ciphertext.
    Recover {
        #[arg(long)]
        vault: String,
        /// Write the recovered secret to this file instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Launch the interactive Web frontend & simulation server.
    Serve {
        /// Port to bind the server on.
        #[arg(long, default_value_t = 8080)]
        port: u16,
        /// Host to bind the server on.
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
    },
}
