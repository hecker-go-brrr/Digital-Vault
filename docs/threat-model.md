# Threat model

## What this prototype does protect

| Threat | Mitigation |
|---|---|
| Stranger triggers or finalizes a release | Recipient allow-list checked in the state machine; tested |
| Stranger/recipient checks in or cancels | Owner-only (`has_one` + state-machine check); tested |
| Premature release | Timestamp checks at execution; boundary-tested (±1 s) |
| Owner is alive but a recipient races | Owner can check in or cancel through the whole warning period and until finalize executes |
| Invalid transitions | Explicit error for every illegal (state, instruction) pair; failed calls leave state unchanged |
| Time arithmetic overflow | `checked_add` → `MathOverflow` |
| Ciphertext tampering at rest | SHA-256 reference (local + on-chain) and AES-GCM tag |
| Weak key | 256-bit key from the OS CSPRNG; no password-derived keys |
| Key file leakage via permissions | Created `0600`, `create_new` (never overwritten) |

## What it does NOT protect (by design)

1. **The release is simulated.** The data key is a local file. The contract
   cannot hold, decrypt, or deliver a secret. Anyone with the key file can
   decrypt without the chain; anyone without it cannot, whatever the chain says.
2. **Chain state is public.** Owner, recipients, timestamps, status and the
   ciphertext hash are readable by anyone. Recipient identities are not private.
3. **Key loss = secret loss.** If the owner's machine and backups are lost, no
   on-chain state recovers the key. A real system needs recipient-key wrapping
   (encrypt the data key to each recipient) or threshold release (Shamir /
   MPC / timelock).
4. **Liveness assumptions.** Release needs a recipient to send two transactions.
   Nothing fires on its own. The owner must be able to check in (wallet access).
5. **Clock.** `Clock` is an approximate validator-consensus time. Don't rely
   on second-level precision in production.
6. **Single-owner key compromise.** An attacker holding the owner's wallet can
   check in forever (keep the vault alive) or add recipients.
7. **Social/legal.** A recipient could initiate the moment the timeout elapses
   even if the owner is merely travelling; the warning period is the only guard.

## Trust assumptions

* Solana consensus executes the program as written.
* The machine holding `.vault-data/` is trusted.
* The CLI binary is trusted.
