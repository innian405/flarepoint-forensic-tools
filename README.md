# Flarepoint Forensic Tools

Offline verification of every cryptographic layer in a **Flarepoint Forensic ZIP**, using only standard open-source tools (`bash`, `jq`, `python3`, optionally `openssl`).

A Forensic ZIP is the audit-trail artefact Flarepoint ships alongside every AI-model probe report. It contains every model response Flarepoint captured, hashed, signed, and timestamped at the moment of capture. This repository contains the verifier so you can independently confirm — without Flarepoint software, without trusting Flarepoint — that the bundle hasn't been altered since it was sealed.

## What the verifier checks

For each captured response inside the bundle:

| Layer | What it proves |
|---|---|
| **SHA-256 hash** | The response text bytes are exactly what Flarepoint observed. One-byte tamper → hash mismatch. |
| **Ed25519 signature** | Flarepoint signed the hash with its private key. Verifiable against the public key shipped in the ZIP (`signing_keys.json`). |
| **Merkle path** | The hash is a leaf in a Merkle tree whose root was timestamped. Hash leaks elsewhere don't escape this batch. |
| **RFC-3161 timestamp** | An independent Time Stamp Authority (FreeTSA + DigiCert dual-anchored) signed the Merkle root with a date and time. |
| **OpenTimestamps (optional)** | The Merkle root is anchored to a confirmed Bitcoin block. Mathematically permanent — verifiable forever against any Bitcoin chain source. |

A passing verification reports:

```
================================================
Verify summary: 247 passed, 0 failed (of 247)
================================================
```

A passing verification with the TSA certificate aged out reports:

```
Verify summary: 0 passed, 247 passed-with-caveat
                (math intact, TSA cert aged out), 0 failed
                (of 247)
```

A failed verification — meaning the bundle has been altered since Flarepoint sealed it — reports per-row failures and exits non-zero.

## Requirements

- `bash` 4+ (any Linux, modern macOS, WSL)
- `jq` 1.6+
- `python3` 3.8+
- **One of** OpenSSL 1.1.1+ with Ed25519 support **OR** Python `cryptography` library (`pip install cryptography`)
- For the OpenTimestamps Bitcoin layer (optional, deferred to `ots-proofs/`):
  ```
  pip install opentimestamps-client
  ots verify ots-proofs/*.ots
  ```

## How to run

```bash
unzip Flarepoint_<subject>_<date>_forensic.zip -d forensic
cd forensic
./verify.sh
```

Exit code 0 → every row passed (including PASS-WITH-CAVEAT). Non-zero → at least one row failed cryptographic verification.

## What this is NOT

- **Not a courtroom claim.** This script proves the bundle hasn't been altered since Flarepoint sealed it. It does NOT prove that the model's output is true, defamatory, accurate, or relevant to any legal theory.
- **Not a Flarepoint product endorsement.** This verifier is independent open-source software you can audit. It does not communicate with Flarepoint's servers when run.
- **Not a substitute for a lawyer.** If you intend to use a Forensic ZIP in litigation or regulatory proceedings, a qualified solicitor or expert witness should review both the bundle and the verification output.

## The cryptographic primitives

| Primitive | Standard | Strength |
|---|---|---|
| SHA-256 | NIST FIPS 180-4 | Hash collision resistance up to ~2^128 work. NIST guidance: safe through 2030+, deprecation announced for new use after 2030. |
| Ed25519 | RFC 8032 / FIPS 186-5 | Signature forgery requires solving discrete log on Curve25519. No practical attack known; quantum threat after large-scale CRQC (mid-to-late 2030s consensus). |
| RFC-3161 timestamps | IETF RFC 3161 | Validity tied to the TSA's signing certificate (typically ~10 years from issuance). After expiry, the timestamp's math is still verifiable but `openssl ts -verify` may need `-attime` to confirm the cert was valid when issued. |
| OpenTimestamps | Bitcoin block headers | Confirmation depth equivalent to total Bitcoin mining work since the block. Reorging a 6-confirmation-deep block requires redoing all Bitcoin mining since then — economically and physically infeasible at any depth >100 blocks. |

For long-term archival beyond ~10 years, the OpenTimestamps Bitcoin anchor is the durable witness. The RFC-3161 timestamps are the more legally-recognised layer today; the Bitcoin anchor is the one that survives infrastructure decay.

## Where this script comes from

The canonical version of `verify.sh` lives inside the Flarepoint `export-forensic-bundle` edge function source — the same code that generates every Forensic ZIP also generates this verifier and bundles it. This repository is a public mirror, kept in sync on every Flarepoint release.

This means: the verifier shipped *inside* your ZIP and the verifier published *here* are byte-identical for the version of Flarepoint that sealed your bundle. You can verify this by comparing the hash of the in-ZIP `verify.sh` against the hash of the corresponding tag in this repository.

## Reporting issues

If you find a verification edge case, a portability bug, or a security issue:

- Public bugs / portability issues: open an Issue.
- Security issues / verification bypass: email security@flarepoint.io (PGP key on the website).

## License

Apache License 2.0 — see [LICENSE](./LICENSE).

The explicit patent grant in Apache-2.0 (vs. MIT) matters in adversarial deployment contexts. Auditors and defamation defendants' IT teams routinely review the licence of any verifier they run; Apache-2.0 is friendlier in regulated contexts.

## About Flarepoint

[Flarepoint](https://flarepoint.io) is an AI information integrity platform. It probes frontier large language models with structured questions about a subject, captures every response with a cryptographic chain of custody, and produces a deterministic report plus the Forensic ZIP this tool verifies.

Flarepoint Technologies Ltd is a UK company (Companies House #17055624).
