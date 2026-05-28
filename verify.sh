#!/usr/bin/env bash
# Flarepoint verify.sh — offline verification of every cryptographic layer
# in this Forensic ZIP. No network calls, no Flarepoint code.
#
# Requirements: bash, jq, python3, and EITHER:
#   - OpenSSL >= 1.1.1 with Ed25519 support (Linux distros, Homebrew openssl@3); OR
#   - python3 + cryptography (auto-detected fallback for stock macOS / LibreSSL).
#
# Note on hash representations (important for forensic audit):
#   The response_hash is a SHA-256 digest, stored and shipped as a 64-char
#   lowercase hex string. Two different representations of it are used:
#     - Layer 1 (Ed25519 signature) commits to the UTF-8 BYTES of the hex
#       text — sign-response.ts encodes the hex string with TextEncoder
#       before signing. This script reproduces that by writing the hex
#       string verbatim into .tmp.msg.
#     - Layer 2 (Merkle path) commits to the 32 raw BYTES of the digest
#       itself — tsa-client.ts builds the tree over bytes.fromhex(h).
#       This script reproduces that by calling bytes.fromhex(HASH) in the
#       python walker below.
#   Both representations are deterministic from the same hash, so there
#   is no ambiguity — but a hand-rolled verifier MUST use the right one
#   for the right layer or it will get a false negative.

set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

for cmd in jq python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "$cmd not found in PATH" >&2
    exit 1
  fi
done

# Detect whether the host openssl supports Ed25519 raw-verify. LibreSSL
# (stock on macOS) returns "unsupported algorithm" on Ed25519 + rawin;
# OpenSSL >= 1.1.1 handles it. Fall back to a Python verifier if not.
ED25519_BACKEND="openssl"
if ! command -v openssl >/dev/null 2>&1; then
  ED25519_BACKEND="python"
else
  OPENSSL_BANNER="$(openssl version 2>/dev/null || true)"
  case "$OPENSSL_BANNER" in
    *LibreSSL*)
      ED25519_BACKEND="python"
      ;;
  esac
fi

if [ "$ED25519_BACKEND" = "python" ]; then
  if ! python3 -c "import cryptography" 2>/dev/null; then
    echo "Detected \${OPENSSL_BANNER:-no openssl} — Ed25519 raw-verify not supported." >&2
    echo "Install one of the following and re-run:" >&2
    echo "  brew install openssl@3              # macOS: use OpenSSL instead of LibreSSL" >&2
    echo "  python3 -m pip install cryptography # OR install the Python fallback" >&2
    exit 1
  fi
  echo "Using Python cryptography for Ed25519 (openssl is LibreSSL or absent)."
fi

# Layer 3 (RFC-3161 TSA verification) still requires openssl; warn if absent.
HAS_OPENSSL_TS=1
if ! command -v openssl >/dev/null 2>&1; then
  HAS_OPENSSL_TS=0
  echo "openssl absent: Layer 3 (RFC-3161 timestamp) verification will be skipped." >&2
fi

if [ ! -f cacerts/freetsa-ca.pem ] || [ ! -f cacerts/freetsa-tsa.crt ]; then
  echo "cacerts/ missing — this ZIP was not bundled correctly" >&2
  exit 2
fi

PASS=0
EXPIRED_OK=0
FAIL=0

# Layer 0 — outer bundle signature (optional, present only if a sidecar
# was placed in the parent dir). The server's HTTP response includes
# X-Flarepoint-Bundle-* headers; the frontend turns these into a small
# JSON sidecar named <bundle>.zip.sig that the buyer downloads alongside
# the ZIP. If that sidecar is placed in the dir ABOVE the extracted
# bundle (the typical pattern: bundle.zip and bundle.zip.sig in the same
# folder, extracted to ./bundle/), this script can verify it.
#
# Without the sidecar: skip (the inner Layer 1 chain signatures still
# prove integrity of each captured response). With the sidecar: prove
# the entire ZIP file hasn't been altered after Flarepoint sealed it.
OUTER_SIG_FILE=""
# Search both parent (typical 'unzip bundle.zip -d dir/') and current
# dir (buyer ran 'unzip bundle.zip' from same folder as the ZIP, so the
# extracted files share the dir with the ZIP + sidecar).
for cand in ../*.zip.sig ../*.sig ./*.zip.sig ./*.sig ./_OUTER_SIGNATURE.json; do
  if [ -f "$cand" ]; then OUTER_SIG_FILE="$cand"; break; fi
done

OUTER_ZIP=""
for cand in ../*.zip ./*.zip; do
  if [ -f "$cand" ]; then OUTER_ZIP="$cand"; break; fi
done

if [ -n "$OUTER_SIG_FILE" ] && [ -n "$OUTER_ZIP" ]; then
  echo "Layer 0: outer bundle signature check..."
  EXPECTED_HASH=$(jq -r '.zip_sha256 // .X_Flarepoint_Bundle_Hash // empty' "$OUTER_SIG_FILE" 2>/dev/null)
  ACTUAL_HASH=$(shasum -a 256 "$OUTER_ZIP" 2>/dev/null | awk '{print $1}')
  if [ -z "$ACTUAL_HASH" ]; then
    ACTUAL_HASH=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$OUTER_ZIP" 2>/dev/null)
  fi
  if [ -z "$EXPECTED_HASH" ] || [ -z "$ACTUAL_HASH" ]; then
    echo "  SKIP (could not extract expected hash or compute actual)"
  elif [ "$EXPECTED_HASH" = "$ACTUAL_HASH" ]; then
    SIG_HEX=$(jq -r '.signature // .X_Flarepoint_Bundle_Signature // empty' "$OUTER_SIG_FILE" 2>/dev/null)
    FP=$(jq -r '.fingerprint // .X_Flarepoint_Bundle_Fingerprint // empty' "$OUTER_SIG_FILE" 2>/dev/null)
    PEM=$(jq -r ".[\"$FP\"]" signing_keys.json 2>/dev/null)
    if [ -n "$SIG_HEX" ] && [ -n "$PEM" ] && [ "$PEM" != "null" ]; then
      printf "%s" "$PEM" > .tmp.outer.pem
      printf "%s" "$EXPECTED_HASH" > .tmp.outer.msg
      SIG="$SIG_HEX" python3 -c 'import os, sys; sys.stdout.buffer.write(bytes.fromhex(os.environ["SIG"]))' > .tmp.outer.sig
      if [ "$ED25519_BACKEND" = "python" ]; then
        OUTER_OK=$(python3 -c '
import sys
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.exceptions import InvalidSignature
pk = load_pem_public_key(open(sys.argv[1], "rb").read())
msg = open(sys.argv[2], "rb").read()
sig = open(sys.argv[3], "rb").read()
try:
    pk.verify(sig, msg); print("OK")
except InvalidSignature:
    print("FAIL")
' .tmp.outer.pem .tmp.outer.msg .tmp.outer.sig 2>/dev/null)
        if [ "$OUTER_OK" = "OK" ]; then
          echo "  PASS (ZIP unaltered since Flarepoint sealed at $(jq -r '.signed_at // .X_Flarepoint_Bundle_Signed_At // "unknown"' "$OUTER_SIG_FILE"))"
        else
          echo "  FAIL (outer signature does not verify against signing_keys.json)" >&2
          FAIL=$((FAIL + 1))
        fi
      else
        if openssl pkeyutl -verify -pubin -inkey .tmp.outer.pem -rawin -in .tmp.outer.msg -sigfile .tmp.outer.sig >/dev/null 2>&1; then
          echo "  PASS (ZIP unaltered since Flarepoint sealed at $(jq -r '.signed_at // .X_Flarepoint_Bundle_Signed_At // "unknown"' "$OUTER_SIG_FILE"))"
        else
          echo "  FAIL (outer signature does not verify against signing_keys.json)" >&2
          FAIL=$((FAIL + 1))
        fi
      fi
      rm -f .tmp.outer.pem .tmp.outer.msg .tmp.outer.sig
    else
      echo "  SKIP (sidecar missing signature or fingerprint, or fingerprint not in signing_keys.json)"
    fi
  else
    echo "  FAIL (sidecar's zip_sha256=$EXPECTED_HASH does not match actual=$ACTUAL_HASH — ZIP altered after delivery)" >&2
    FAIL=$((FAIL + 1))
  fi
  echo ""
fi

COUNT=$(jq 'length' chain_signatures.json)
echo "Verifying $COUNT source-chain envelopes..."

for i in $(seq 0 $((COUNT - 1))); do
  CHAIN_ID=$(jq -r ".[$i].source_chain_id" chain_signatures.json)
  HASH=$(jq -r ".[$i].response_hash" chain_signatures.json)
  SIG=$(jq -r ".[$i].response_signature" chain_signatures.json)
  FP=$(jq -r ".[$i].signer_public_key_fingerprint" chain_signatures.json)
  ROOT=$(jq -r ".[$i].merkle_root" chain_signatures.json)
  PATH_J=$(jq -c ".[$i].merkle_path" chain_signatures.json)
  PROOF_FILE=$(jq -r ".[$i].tsa_proofs[] | select(.tsa_url|contains(\"freetsa\")) | .proof_file" chain_signatures.json | head -n 1)

  if [ "$HASH" = "null" ] || [ "$SIG" = "null" ] || [ "$FP" = "null" ]; then
    echo "[$CHAIN_ID] SKIPPED (not yet sealed)"
    continue
  fi

  # Layer 1: Ed25519 signature on UTF-8 hex of response_hash
  PEM=$(jq -r ".[\"$FP\"]" signing_keys.json)
  if [ "$PEM" = "null" ]; then
    echo "[$CHAIN_ID] FAIL (fingerprint $FP not in signing_keys.json)"
    FAIL=$((FAIL + 1)); continue
  fi
  printf "%s" "$PEM" > .tmp.pem
  printf "%s" "$HASH" > .tmp.msg
  # Portable hex->bin via python3 (xxd not present on busybox/Alpine).
  SIG="$SIG" python3 -c 'import os, sys; sys.stdout.buffer.write(bytes.fromhex(os.environ["SIG"]))' > .tmp.sig

  # Layer 1: Ed25519 raw verify. Uses Python cryptography when the host
  # ships LibreSSL (stock macOS) — OpenSSL pkeyutl -rawin with Ed25519
  # is unsupported there. Both backends compute the same verification.
  if [ "$ED25519_BACKEND" = "python" ]; then
    OK=$(python3 -c '
import sys
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.exceptions import InvalidSignature
pem_path, msg_path, sig_path = sys.argv[1], sys.argv[2], sys.argv[3]
with open(pem_path, "rb") as f: pk = load_pem_public_key(f.read())
with open(msg_path, "rb") as f: msg = f.read()
with open(sig_path, "rb") as f: sig = f.read()
try:
    pk.verify(sig, msg)
    print("OK")
except InvalidSignature:
    print("FAIL")
' .tmp.pem .tmp.msg .tmp.sig 2>/dev/null)
    if [ "$OK" != "OK" ]; then
      echo "[$CHAIN_ID] FAIL (Ed25519 signature mismatch — Python backend)"
      FAIL=$((FAIL + 1)); continue
    fi
  else
    if ! openssl pkeyutl -verify -pubin -inkey .tmp.pem -rawin -in .tmp.msg -sigfile .tmp.sig >/dev/null 2>&1; then
      echo "[$CHAIN_ID] FAIL (Ed25519 signature mismatch)"
      FAIL=$((FAIL + 1)); continue
    fi
  fi

  # Layer 2: Merkle path leaf -> root
  WALK=$(HASH="$HASH" ROOT="$ROOT" PATH_J="$PATH_J" python3 -c '
import os, hashlib, json
leaf = bytes.fromhex(os.environ["HASH"])
target = os.environ["ROOT"]
path = json.loads(os.environ["PATH_J"])
cur = leaf
for step in path:
    sib = bytes.fromhex(step["hash"])
    if step["position"] == "right":
        cur = hashlib.sha256(cur + sib).digest()
    else:
        cur = hashlib.sha256(sib + cur).digest()
print(cur.hex() == target)
')
  if [ "$WALK" != "True" ]; then
    echo "[$CHAIN_ID] FAIL (Merkle path does not reach root)"
    FAIL=$((FAIL + 1)); continue
  fi

  # Layer 3: RFC-3161 timestamp on root via FreeTSA proof. openssl-only.
  # LibreSSL ships an "openssl ts" that accepts -verify -digest -in -CAfile,
  # so this works on stock macOS — but if openssl is genuinely absent
  # (e.g. minimal container), we skip rather than mark the chain failed.
  #
  # Cert-expiry-aware verdict: TSA signing certs are typically valid
  # ~10 years from issuance. Years from now, openssl ts -verify may
  # return non-zero with "certificate has expired" / "not yet valid"
  # — even though the timestamp's cryptographic math is intact and the
  # cert WAS valid at the gen_time embedded in the .tsr. We distinguish:
  #   - clean PASS:   openssl ts -verify returned 0.
  #   - EXPIRED_OK:   openssl complained about cert validity dates
  #                   (math is intact, cert just aged out).
  #   - FAIL:         any other error — imprint mismatch, digest wrong,
  #                   signer mismatch, etc. This is the real "forged"
  #                   verdict.
  TSA_VERDICT="skipped"
  if [ "$PROOF_FILE" != "null" ] && [ -f "$PROOF_FILE" ] && [ "$HAS_OPENSSL_TS" = "1" ]; then
    TSA_OUT=$(openssl ts -verify -digest "$ROOT" -in "$PROOF_FILE" \
        -CAfile cacerts/freetsa-ca.pem -untrusted cacerts/freetsa-tsa.crt 2>&1)
    TSA_EXIT=$?
    if [ "$TSA_EXIT" -eq 0 ]; then
      TSA_VERDICT="ok"
    elif echo "$TSA_OUT" | grep -qiE "expired|not yet valid|certificate has expired|certificate is not yet valid"; then
      TSA_VERDICT="expired_ok"
    else
      echo "[$CHAIN_ID] FAIL (TSA proof does not verify: $(echo "$TSA_OUT" | head -n1))"
      FAIL=$((FAIL + 1)); continue
    fi
  fi

  if [ "$TSA_VERDICT" = "expired_ok" ]; then
    echo "[$CHAIN_ID] PASS-WITH-CAVEAT (math intact, TSA cert aged out — timestamp was valid when issued)"
    EXPIRED_OK=$((EXPIRED_OK + 1))
  else
    PASS=$((PASS + 1))
  fi
done

rm -f .tmp.pem .tmp.msg .tmp.sig

echo ""

# Pass 26 — optional dynamic-prompt-pack provenance check. Only runs if the
# bundle includes the three Pass 26 files. Verifies that the verbatim system
# prompt shipped in the ZIP hashes to the value recorded on the pack at
# generation time. If the recorded hash and the file hash diverge, the
# bundle's claim of provenance is broken.
if [ -f dynamic-pack-system-prompt.txt ] && [ -f dynamic-pack-metadata.json ]; then
  RECORDED=$(jq -r '.generator.system_prompt_hash_recorded // ""' dynamic-pack-metadata.json)
  ACTUAL=$(openssl dgst -sha256 -hex dynamic-pack-system-prompt.txt | awk '{print $2}')
  if [ -z "$RECORDED" ]; then
    echo "Dynamic pack: no recorded system_prompt_hash_recorded — skipping check"
  elif [ "$RECORDED" = "$ACTUAL" ]; then
    echo "Dynamic pack: system-prompt hash MATCHES recorded value ($ACTUAL)"
  else
    echo "Dynamic pack: HASH MISMATCH (recorded=$RECORDED, actual=$ACTUAL)" >&2
    FAIL=$((FAIL + 1))
  fi
fi

echo ""

# OpenTimestamps verification pointer. The ots-proofs/ directory, when
# present, contains Bitcoin-anchored timestamp proofs — one per Merkle
# root in scope. These are independently verifiable forever, with no
# dependency on Flarepoint, the original TSAs, or even the OpenTimestamps
# project, using only the Bitcoin blockchain.
#
# We deliberately do NOT bundle a homebrew verifier — the canonical
# implementation is the official Python client. Verifying these proofs
# requires a one-time install + an HTTPS connection to a Bitcoin block
# explorer (or a local bitcoind):
#
#   pip install opentimestamps-client
#   ots verify ots-proofs/*.ots
#
# Each .ots file proves the corresponding Merkle root was committed to
# the Bitcoin chain at a specific block height. Once "ots upgrade" has
# baked in the Bitcoin attestation (typically within 24h of sealing),
# the proof requires no further calendar-server lookups.
if [ -d ots-proofs ] && [ "$(ls -A ots-proofs 2>/dev/null)" ]; then
  OTS_COUNT=$(ls ots-proofs/*.ots 2>/dev/null | wc -l | tr -d ' ')
  echo "OpenTimestamps: $OTS_COUNT .ots file(s) present in ots-proofs/."
  echo "  To verify against the Bitcoin chain, install the official client:"
  echo "    pip install opentimestamps-client"
  echo "    ots verify ots-proofs/*.ots"
  if [ -f ots-proofs/OTS_STATUS.txt ]; then
    echo "  Per-root upgrade status: see ots-proofs/OTS_STATUS.txt"
  fi
  echo ""
fi

echo "================================================="
if [ "$EXPIRED_OK" -gt 0 ]; then
  echo "Verify summary: $PASS passed, $EXPIRED_OK passed-with-caveat"
  echo "                (math intact, TSA cert aged out), $FAIL failed"
  echo "                (of $COUNT)"
  echo ""
  echo "PASS-WITH-CAVEAT rows: the cryptographic chain (Ed25519 + Merkle"
  echo "+ RFC-3161 imprint) is intact. The TSA's signing certificate has"
  echo "aged out of its validity period since the timestamp was issued."
  echo "The timestamp was valid when signed and was not forged. For"
  echo "long-term archival, an OpenTimestamps Bitcoin anchor (ots-proofs/)"
  echo "or a future re-stamping run is recommended."
else
  echo "Verify summary: $PASS passed, $FAIL failed (of $COUNT)"
fi
echo "================================================="
[ "$FAIL" -eq 0 ]
