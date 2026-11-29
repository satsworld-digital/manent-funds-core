# Verification record

## r6 technical results (2026-11-28)
- Core regression: 98/98 passed.
- Android implementation: 16 reference vectors and 6 invalid-input cases passed in a JVM probe. The empty-key failure was reproduced before the fix.
- Swift implementation: 16 reference vectors and 6 invalid-input cases passed using macOS CommonCrypto. Empty-input failure was not reproduced; explicit sentinel buffers were added defensively.
- Vectors independently checked with Python hashlib, including empty/zero-byte/Unicode inputs and SHA-256/SHA-512 parameters.
- Memory cleanup is best-effort and cannot guarantee removal of runtime/provider copies or JavaScript strings.
- The legacy gift-repair storage prefix is retained for compatibility.
- 20 r5 Bitcoin Core regtest checks, including the full 52,560-block refund interval, are retained historical evidence, not a new r6 run.

## Documentation revision (2026-11-29)
Version 0.1.0-rc.2 standardizes the public author name as KevinHu, retains Satsworld Digital Limited as authorized publisher, and replaces internal delivery logs with community-facing documentation. License remains MPL-2.0; private:true prevents npm publication. No transaction, cryptographic or wallet behavior changed. Existing test evidence is preserved; runtime tests are not reported as newly rerun.

## Limits and reproduction
These results are not device acceptance, a professional independent audit, store-binary parity, or production wallet/hardware compatibility certification. The separate graphical recovery tool v3 is excluded and remains restricted to isolated test networks.

Native probes: `python3 tests/native-probe.py android` or `swift`. Android requires the Kotlin 2.2.10 compiler and dependencies in KOTLIN_CLASSPATH; Swift requires macOS CommonCrypto. Probes use the included cryptographic function bodies with bridge/coroutine wrappers adapted for the host.

See [review boundaries](REVIEW.md), [English recovery guide](RECOVERY.en.md), and the retained evidence directory.
