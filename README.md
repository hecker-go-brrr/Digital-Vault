# Digital Vault: a Dead Man's Switch on Solana

A 6-day prototype: a Rust/Anchor smart contract that enforces an inactivity →
warning → release workflow, plus a Rust CLI that encrypts a secret locally,
signs transactions, and runs a **clearly simulated** recovery.

> **Honest scope.** The on-chain rules are real. The key release is a
> *demo simulation*: the contract cannot decrypt or privately deliver a secret,
> and account data on a public chain is readable by everyone. See
> [`docs/threat-model.md`](docs/threat-model.md).

## Layout

```
programs/digital_vault   Anchor program: accounts, PDA checks, Clock, thin handlers
crates/vault-core        Pure state machine (no Solana deps): ALL rules live here
crates/vault-cli         `vault` binary: crypto.rs, storage.rs, client.rs, cli.rs
docs/                    architecture, threat model, demo script
```

`vault-core` is one addition to the original blueprint. Both the program and
the CLI use it, so the exact on-chain rules are unit-tested natively, with no
validator, and the program's handlers stay tiny (load → read Clock → call
state machine → save).

## State machine

```
Active ──initiate_release (recipient, now ≥ last_check_in + timeout)──▶ PendingRelease
  ▲                                                                        │
  └──── check_in / cancel_release (owner) ◀────────────────────────────────┤
                                                                           │
                    finalize_release (recipient, now ≥ pending_since + warning)
                                                                           ▼
                                                                       Released (terminal)
```

| Instruction | Who | Requires |
|---|---|---|
| `initialize_vault` | owner | timeout > 0, warning ≥ 0, ≤ 5 unique recipients (not owner) |
| `add_recipient`, `set_data_hash` | owner | Active |
| `check_in` | owner | not Released; resets timer, clears pending |
| `initiate_release` | recipient | Active, timeout elapsed, ≥ 1 recipient |
| `cancel_release` | owner | PendingRelease (also resets the timer) |
| `finalize_release` | recipient | PendingRelease, warning elapsed |

Design notes worth knowing:
* `cancel_release` also resets `last_check_in`. Otherwise the old deadline would
  still be in the past and a recipient could immediately re-initiate.
* The owner can still cancel *after* the warning period elapses, until someone
  actually finalizes. Whichever transaction executes first wins. Tested.
* The owner is deliberately not a valid recipient (they already hold the key).
* All time math is `checked_*`; overflow is an error, never a wrap.

## Prerequisites

* Rust (rustup, a recent stable; Anchor 0.31 needs ≥ 1.79)
* Solana CLI (Agave) and Anchor CLI **0.31.1**: `avm install 0.31.1 && avm use 0.31.1`
* If you use a different Anchor version, change `anchor-lang` in
  `programs/digital_vault/Cargo.toml`, `anchor-client` in
  `crates/vault-cli/Cargo.toml`, and `anchor_version` in `Anchor.toml` **together**.

## Build and test

```bash
# 1. Rules + crypto: no validator, no Solana toolchain required for these crates
cargo test -p vault-core
cargo test -p vault-cli --no-default-features

# 2. Full workspace (program + CLI with chain client)
anchor keys sync            # replace the placeholder program id
anchor build
cargo test --workspace
```

## Run the demo

See [`docs/demo-script.md`](docs/demo-script.md): a copy-pasteable terminal
run with a 20 s timeout and a 10 s warning.

## Status of verification

| Piece | Verified how |
|---|---|
| `vault-core` state machine | 27 automated tests (lifecycle, authorization, deadline boundaries, overflow) |
| `crypto.rs` / `storage.rs` | 18 automated tests (round-trip, tamper, wrong key, forged meta, 0600 key file) |
| CLI local commands | smoke-tested (`init`, `put --local-only`, `inspect`, tamper detection) |
| Anchor program | **written but not compiled in the authoring environment**: build it first |
| `client.rs` (anchor-client) | **written but not compiled**: expect small API/version fixes |
| Program-level (on-chain) tests | **not written**: see "Next steps" |

## Next steps

* Compile the program and fix any Anchor-version nits.
* Add LiteSVM (or `solana-program-test`) tests that call each instruction with
  wrong signers and a warped Clock, to prove the handlers wire the rules up
  correctly. The rules themselves are already covered in `vault-core`.
* Devnet deployment.
* Replace the simulated release with recipient-key wrapping (e.g. encrypt the
  data key to each recipient's X25519 key) or a threshold scheme.
