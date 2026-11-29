# Manent Funds Core

Version: **0.1.0-rc.2** · Reference and verification release.

Verifiable Bitcoin gift locking, claims, refunds, and independent recovery.

[简体中文](README.zh-CN.md) · [License](LICENSE) · [Copyright and scope](COPYRIGHT.md)

Maintained by **Satsworld Digital Limited**, the company listed as the seller of Manent on the App Store.

## Status

Based on the reviewed **r6 core**, this repository contains a narrowly scoped reference and verification package, not the full Manent application, a production recovery release, or a reproducible build of an App Store / Google Play binary.

The companion graphical recovery tool **v3 remains an isolated test build**. Do not import real backups, passwords, seed phrases, or private keys into that demonstration. Actual wallet-extension and hardware-wallet compatibility is not yet accepted for production use.

## What is included

- Bitcoin Taproot gift scripts and transaction construction for sealing, claiming, and refunds.
- Gift-card encoding, password encryption, letter encryption, and drand time-lock integration.
- New-gift password checks and conservative repair logic for unpaid legacy drafts.
- The minimum wallet-key derivation and native PBKDF2 implementation needed to inspect those mechanisms.
- An independent recovery CLI, boundary tests, and reproducible local Bitcoin Core experiments.

The complete website, mobile application, campaign and administration systems, deployment configuration, user records, wallets, signing credentials, and operational databases are **not included**. This publication does not license code outside its stated scope. Third-party components retain their own licenses.

## Where the bitcoin is held

After successful commit/reveal sealing, the gift is a Bitcoin UTXO controlled by a Taproot script—not an account balance in a Satsworld database. A commit without its completed reveal is a different recovery situation and must not be treated as a finished gift.

The claim branch requires the recipient claim key and an opening block height `H`. Where a refund branch exists, it requires the sender refund key and height `H + R`. The current default `R` is 52,560 blocks, approximately one year; historical gifts can differ. Always use the parameters that reproduce the actual on-chain output.

- Block heights do not guarantee an exact calendar opening time. Letter decryption uses a drand round and is a separate condition.
- **A sender who retains or can recover the claim key can also claim after `H`.** This is an intentional gift design, not irrevocable commercial escrow.
- Refunds require a signed transaction, network fees, and confirmation. They are not automatic and are not forced back to the original address by the script.
- After both branches mature, the first confirmed valid spend consumes the output. A claimed gift cannot subsequently be refunded, and vice versa.

## Passwords and trust boundaries

Passwords protect encrypted key material locally. Bitcoin validates signatures and time locks, not a password submitted to Satsworld. The new-gift checks verify that the letter is actually encrypted with the supplied password; the low-level protocol and historical recovery routines remain distinct from this product policy.

Anyone holding an encrypted gift card can attempt offline password guesses. A strong password matters. Open code does not eliminate device compromise, malicious software, supply-chain risk, or leaked backups. Memory cleanup is best effort and cannot promise that every runtime or bridge copy is erased.

## If Satsworld becomes unavailable

Recovery can operate without a Satsworld account or running Satsworld service, provided the required material was preserved:

1. Keep the full original gift card / recovery backup, including link-fragment data, script parameters, and transaction information. A screenshot, address, or password alone is insufficient.
2. Preserve the correct password and claim key, or access to the original signing wallet. Refunds require the original refund key; a replacement wallet is not equivalent.
3. Obtain the Bitcoin transaction data and access a Bitcoin node or compatible data/broadcast service.
4. Reading a letter may also require the corresponding drand beacon. A cached released beacon allows offline decryption; it cannot unlock an unpublished future round.

This is independence from **our service**, not independence from Bitcoin, drand, all external infrastructure, or the need for complete backups. The package does not promise one-click recovery for every interrupted commit/reveal or every historical App backup.

## Verify locally

Use Node.js 22.22.0 or newer. Install the locked dependencies:

```sh
npm ci --ignore-scripts
npm test
```

For the local chain experiment, provide an independently verified Bitcoin Core 28.1 binary:

```sh
BITCOIND=/path/to/bitcoin-28.1/bin/bitcoind npm run experiment
```

The experiment creates a fresh temporary `regtest` node, disables peer connections, permits only loopback requests, and creates test coins. It does not use an existing wallet. Never fund synthetic test keys with real bitcoin.

The detailed mechanisms and backup requirements are in [Protocol](docs/PROTOCOL.md), [Sealing](docs/SEALING.md), and [English recovery guide](docs/RECOVERY.en.md) ([中文](docs/RECOVERY.md)) in the core package. Native reference probes are in `tests/native-probe.py`; JVM and macOS results are not Android/iOS device acceptance.

## Evidence and limitations

- r6: **98 core regression tests passed**.
- r6 native reference checks: **16 vectors and 6 invalid-input cases per platform**, using JVM and macOS CommonCrypto with the cryptographic bodies extracted from the modules.
- r5: **20 local Bitcoin Core checks passed**, including the full 52,560-block refund interval. These retained results are explicitly historical; r6 did not change the chain scripts or rerun that experiment.
- Companion v3: **24 recovery-tool tests passed**, plus browser checks for import, local reading, language switching, and responsive layout. This does not certify real-wallet or mainnet operation.

Internal review and Gemini-assisted review are not an independent professional security audit, a formal proof, or a guarantee against loss. This package does not prove equivalence to distributed App binaries. Source origins and file checksums accompany the core package.

## Responsible reports

Report security concerns privately to **support@satsworld.io** with affected version, reproduction steps, and synthetic examples. Never send seed phrases, private keys, passwords, or real gift-card secrets. No response-time or bounty promise is implied here.

## License

Project-owned code within this package is licensed under the **Mozilla Public License 2.0**. See [LICENSE](LICENSE) and [COPYRIGHT.md](COPYRIGHT.md). This does not grant rights to the unpublished commercial application or to Manent/Satsworld trademarks. Third-party notices and license texts remain applicable.

`private: true` may remain in `package.json` to prevent accidental npm publication; it does not make a publicly distributed MPL repository proprietary.

Copyright © 2026 KevinHu. Published and maintained by Satsworld Digital Limited with permission; see [copyright and scope](COPYRIGHT.md).
