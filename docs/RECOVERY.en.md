# Recovery without Satsworld

[中文](RECOVERY.md)

## Scope and status

Version 0.1.0-rc.1 contains `web/scripts/claim-gift.mjs`, a technical recovery CLI for claims, refunds and letter reading without running Satsworld or opening its website. It is not a production-ready graphical recovery app. The separate v3 graphical demonstration is not included; real wallet-extension and hardware-wallet compatibility has not completed production acceptance.

Historical local-chain evidence is in `evidence/previous-r5/regtest-r5-results.json`; r6 regression evidence is in `evidence/tests-r6.log`. Bitcoin data/broadcast access and the relevant drand beacon remain external dependencies. This is not an independent professional audit or proof of parity with store binaries.

## Preserve before a service outage

- The complete original gift card or recovery link, including its fragment after `#`. A screenshot, title, address or password alone is insufficient.
- Network, opening height H, refund flag and interval, both public keys, reveal transaction ID and all encrypted key fields. Keep an unmodified original.
- For a password-protected gift: the encrypted claim key and correct password.
- For an independent recipient public key: the corresponding private key or signing wallet. This CLI accepts raw keys; hardware signing is not integrated.
- For a refund: the original sender refund private key and complete script parameters. A replacement wallet is not equivalent. A mnemonic is not the CLI `key` value.
- For an incomplete reveal: preserve the commit transaction, reveal key and sealing draft as well. Interrupted commit/reveal recovery is not covered by the three completed-gift experiments.

Do not send actual cards, passwords, seed phrases, private keys or spendable signed transactions to support, AI services or public issues.

## Request format and execution

Install the locked dependencies with `npm ci --ignore-scripts` using Node.js 22.22.0 or newer. Prepare a local JSON request in a private directory, readable only by you. Never place secrets in command-line arguments or shell history.

| Field | Meaning |
|---|---|
| card | Complete original card text or link |
| action | `claim`, `refund` or `letter` |
| destination | Your claim/refund destination; verify network and ownership |
| password | Required for encrypted gift keys/private letters |
| key | Raw private key in hex for independent-key claims/refunds; not a mnemonic |
| esplora | Trusted Bitcoin Esplora endpoint; otherwise a network-specific public default |
| feeRate | sat/vB, default 2; must be positive and at most 50 |
| confirmTxid | Exact preview transaction ID required to broadcast when the fee exceeds 10% of inputs; preview again after any change |
| photoOut | Photo output path, default `letter.jpg`; existing files are not overwritten |
| beacon | Optional cached public drand quicknet beacon JSON for the required round |
| serverHalf | Optional previously preserved server share; not required by the server-independent decryption path |

```sh
node web/scripts/claim-gift.mjs --request-stdin < /secure/location/request.json
```

For claim/refund the default produces a **signed transaction without broadcasting**. It is not an unsigned simulation: protect the output as spendable sensitive data. Verify inputs, destination, network, amount and fee. Only an explicit `--broadcast` sends it. This candidate's review does not authorize real-fund testing.

For `letter`, the CLI reads encrypted content from the Bitcoin reveal transaction, recovers the letter key using the appropriate drand round, then applies the private-letter password where required. Text goes to stdout; the photo is exclusively created with owner-only permissions. Existing files or symbolic links cause a stop. Choose another `photoOut` instead of overwriting. Protect terminal output and recovered files.

## What still needs to work

Bitcoin recovery requires an actual unspent output, matching key material, sufficient block height and Bitcoin access through a node or compatible Esplora service. It does not require Satsworld permission.

Letter reading requires the historical reveal data/ciphertext, complete backup, any required password and the corresponding drand quicknet beacon. A released and cached beacon can be used offline; an unpublished future beacon cannot. Permanent drand failure, missing secrets or incomplete backups can prevent recovery.

The local experiment uses historical drand round 1. It proves a fallback decryption path, not future beacon availability. Satsworld was not running and experiment fetches were restricted to loopback.

## Claim/refund behavior and troubleshooting

A sender who retains or can recover the claim key can claim at H. This is intentional gift behavior, not irrevocable escrow. A refund branch, when present, matures at H + R; the default R is 52,560 blocks, not a guaranteed calendar year. Refunds require a new signed transaction and fees, and are not automatically sent to the original address. Once both branches mature, the first confirmed valid spend wins.

1. Recompute the script/address from the card and verify the actual UTXO; do not trust a UI status label alone.
2. Before H, wait for blocks; do not pay again.
3. If the card cannot be decrypted after H, verify password and backup. A server cannot reset the chain key.
4. If spent, inspect the spending transaction; the output cannot be claimed or refunded twice.
5. For a refund, verify that its leaf exists and H + R has matured.
6. If the letter cannot be read, separately check Bitcoin ciphertext retrieval, drand and the password; this is not itself evidence of missing BTC.

## Current App key derivation: engineering reference

This applies only to the reviewed Manent self-managed wallet. Do not apply it blindly to historical accounts, external wallets or other derivation paths. See `web/lib/newwallet.ts`, `mobile/src/keys.ts` and `web/lib/giftseal.ts`.

- BIP39: 16 bytes of entropy, 12 English words; current seed derivation uses an empty BIP39 passphrase. A letter password is not a BIP39 passphrase.
- Current BIP86 path: `m/86'/0'/0'/0/0`, shared across network encodings in the reviewed App. The legacy `m/86'/1'/0'/0/0` path remains relevant to historical records.
- Refund signing uses the raw, untweaked 32-byte private key. Verify its x-only public key against card `sk` and reconstruct the on-chain scriptPubKey. Stop on mismatch. Do not use a tweaked ordinary P2TR output key or the mnemonic directly.

Default App bearer claim-key derivation:

```text
HKDF-SHA256
IKM = walletSecret (raw 32-byte private key above)
salt = UTF8("manent/v1")
info = UTF8(label + ":" + fingerprint + suffix)
length = 32 bytes
```

The label is `gift-key` for the ordinary variant and `gift-key-locked` for the private variant. Start with an empty suffix; if the result is not a valid secp256k1 scalar, try `#1`, `#2`, etc. Use the exact original encrypted-letter fingerprint string; do not change case, hash plaintext or substitute the title. Verify the derived x-only public key against `rk`. These labels are not interchangeable. Recovering a claim key does not recover a private letter's password. Historical web-generated random keys cannot be assumed recoverable from an App mnemonic.

This section supports independent implementation and review; it is not an instruction to disclose seed phrases or manually export private keys to a website.

## Replacement transactions and historical cards

Claim/refund transactions set `nSequence=0xfffffffd`, signaling replaceability while preserving the absolute lock. This is not a complete one-click acceleration interface. A replacement needs a fresh status check, correct inputs, applicable node fee policy and explicit user review.

For historical cards without `rb`, verify the reveal transaction's raw bytes, ID and first output script. Without a reveal identifier, inspect candidate-address raw transaction history. Stop if evidence is ambiguous, retrieval fails or bytes do not match their claimed ID. Never silently assume the one-year interval. Limited history requires better original evidence, not weaker verification.

Native boundary results are documented in `CHANGES-R6.md`. The retained r5 chain evidence is historical; no new chain experiment is claimed for this documentation release.
