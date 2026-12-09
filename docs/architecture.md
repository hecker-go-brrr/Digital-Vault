# Architecture

```
 vault CLI ──────────────────────────────────────────────┐
  cli.rs      clap commands                              │
  crypto.rs   AES-256-GCM, OsRng, zeroize (no chain deps)│
  storage.rs  key.b64 · vault.enc.json · meta.json       │
  client.rs   ONLY file that touches Solana/Anchor SDKs  │
  demo_release.rs   SIMULATED key release (labelled)     │
        │ signed transactions                            │
        ▼                                                │
 Solana program (Anchor)                                 │
  handlers: load account → Clock → vault-core → save     │
        │ uses                                           │
        ▼                                                │
 vault-core (pure Rust, no deps) ◀───────────────────────┘
  VaultState + transitions + errors; all rules, all tests
```

## Why a separate `vault-core`

The program's job is I/O (accounts, signers, clock). The *rules* are pure
functions of `(state, caller, now)`. Isolating them means:

1. The rules run under plain `cargo test`: milliseconds, no validator.
2. The CLI can reuse them (e.g. `recover` pre-checks access with the exact
   function the contract uses).
3. Handlers stay ~6 lines each, so there's little glue to get wrong.

## Account

PDA `["vault", owner]`, one vault per owner. Size = 8 + 263 bytes
(`#[derive(InitSpace)]`, `#[max_len(5)]`): owner 32, recipients 4+5·32,
three i64s, `Option<i64>` 9, status 1, hash 32, bump 1.

## Time

`Clock::unix_timestamp` is read at execution time. The program has no timer;
nothing happens until someone sends a transaction. Deadlines are enforced at
execution, so a transaction "submitted after a deadline" doesn't beat a
competing transaction that executes first.

## On-chain vs off-chain

| On-chain | Off-chain (local) |
|---|---|
| owner, recipients, timestamps, status | encryption key |
| SHA-256 of ciphertext | ciphertext file |
| | plaintext (only transiently, in zeroized buffers) |

## Integrity chain

`hash_blob = SHA256(version ‖ nonce ‖ ciphertext)`. `vault put` writes it to
`meta.json` and on-chain. `vault recover` re-hashes the local file and
compares to the on-chain value before any decryption. AES-GCM's tag is a
second, independent integrity check.
