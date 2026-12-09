# Demo script (~3 minutes)

Three terminals' worth of identities, one machine. Short timers so you don't wait.

## Setup (once)

```bash
solana-keygen new --no-bip39-passphrase -o owner.json
solana-keygen new --no-bip39-passphrase -o alice.json     # authorized recipient
solana-keygen new --no-bip39-passphrase -o mallory.json   # stranger

solana-test-validator --reset &                           # local chain
sleep 5
anchor build && anchor deploy                             # after `anchor keys sync`

for k in owner alice mallory; do solana airdrop 5 $(solana-keygen pubkey $k.json) -u localhost; done

cargo build --release -p vault-cli
export V=./target/release/vault
O="--keypair owner.json"; A="--keypair alice.json"; M="--keypair mallory.json"
ALICE=$(solana-keygen pubkey alice.json)
```

## 1. Create a vault and store an encrypted secret

```bash
echo "the safe combination is 31-4-15" > secret.txt
$V $O init
$V $O create --timeout 20 --warning 10
$V $O add-recipient $ALICE
$V $O put secret.txt            # encrypts locally, records hash on-chain
$V $O inspect                   # local integrity check
$V $O status                    # note the vault address
VAULT=<address from status>
```

## 2. Unauthorized users are refused

```bash
$V $M initiate-release --vault $VAULT     # fails: not a recipient (also too early)
$V $M check-in                            # fails: no vault of her own / not owner
$V $M recover --vault $VAULT              # fails: recovery denied
```

## 3. Check-in resets the timer

```bash
$V $O check-in
$V $A initiate-release --vault $VAULT     # fails: inactivity period has not elapsed
```

## 4. Inactivity → release → recover

```bash
sleep 21
$V $A initiate-release --vault $VAULT     # succeeds: PendingRelease
$V $A finalize-release --vault $VAULT     # fails: warning period not elapsed
$V $A recover --vault $VAULT              # fails: release not finalized
sleep 11
$V $A finalize-release --vault $VAULT     # succeeds: Released
$V $M recover --vault $VAULT              # fails: Mallory isn't a recipient
$V $A recover --vault $VAULT              # SIMULATED key release banner, prints the secret
```

## 5. Owner recovery during the warning period (alternate ending)

Re-run from step 1 with a fresh owner key, then after `initiate-release`:

```bash
$V $O cancel-release            # vault Active again, timer reset
$V $A finalize-release --vault $VAULT   # fails: not pending
```

## Talking points

* The rules are enforced by the program; try breaking them.
* `recover` is explicitly labelled SIMULATED, and the threat model says why.
* Public chain ⇒ no secret on-chain, only a ciphertext hash.
