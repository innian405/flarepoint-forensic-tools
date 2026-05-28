# Changelog

All notable changes to `verify.sh` will be documented here. The verifier is kept in sync with the canonical version inside Flarepoint's `export-forensic-bundle` edge function on every Flarepoint release.

## [Unreleased]

### Added
- OpenTimestamps Bitcoin-anchor verification pointer (`ots-proofs/` directory). When `ots-proofs/*.ots` files are present, the verifier prints instructions for `ots upgrade` + `ots verify` from the `opentimestamps-client` PyPI package.
- Cert-expiry-aware Layer 3 (RFC-3161) verification — distinguishes `PASS-WITH-CAVEAT` (cryptographic math intact, TSA cert aged out, timestamp valid when issued) from `FAIL` (genuine forgery).

### Changed
- Per-row output now reports three states instead of two: `PASS`, `PASS-WITH-CAVEAT`, `FAIL`.
- Summary line includes `EXPIRED_OK` count when any row passed-with-caveat.
- Exit code 0 ⇔ zero `FAIL` rows (PASS-WITH-CAVEAT counts as passing).

## [1.0.0] — 2026-05-28

Initial public release.

### Verifier layers
- **Layer 1 — Ed25519 signature** over the UTF-8 hex-encoded `response_hash`, verified against the public key in `signing_keys.json`. OpenSSL primary; Python `cryptography` fallback for hosts shipping LibreSSL (e.g. stock macOS).
- **Layer 2 — Merkle path** from the response hash to the per-batch Merkle root.
- **Layer 3 — RFC-3161 timestamp** of the Merkle root, dual-anchored to FreeTSA and DigiCert, with bundled CA certificates so verification is fully offline.

### Tooling
- Pure bash + jq + python3. OpenSSL is required for Layer 3 only; if absent, Layer 3 is skipped (Layers 1 and 2 still verify).
- Dynamic prompt-pack provenance check when `dynamic-pack-system-prompt.txt` is present.
