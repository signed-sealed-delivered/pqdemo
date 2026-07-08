#!/usr/bin/env bash
#
# Copyright 2026 The Sigstore Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Tlog container signing test
# Signs localhost:5050/test-image:latest with a standard X.509 Fulcio cert
# (no dual-key cert or MTC flags) using the signing-config / trusted-root approach.
# The focus of this test is the transparency log: Rekor runs with both ECDSA
# and ML-DSA-65 signers, so every entry produces a checkpoint and SETs carrying
# signatures from both keys. This test confirms multi-signer Rekor is operating
# correctly even on the standard (non-dual-key-cert, non-MTC) signing path.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/common.sh"

TEST_ARTIFACTS_DIR="${SCRIPT_DIR}/test-artifacts"
OUT_DIR="${TEST_ARTIFACTS_DIR}/tlog"
ARTIFACT="${OUT_DIR}/artifact.txt"

# ── Main ─────────────────────────────────────────────────────────────────────

main() {
    log_info "=== Tlog (multi-signer Rekor) Container Signing Test ==="
    mkdir -p "${OUT_DIR}"

    get_oidc_token

    echo "sigstore tlog e2e test artifact" > "${ARTIFACT}"

    log_info "Signing ${ARTIFACT}..."
    cosign_sign "${ARTIFACT}" --bundle="${OUT_DIR}/tlog.bundle" \
        2>&1 | tee "${OUT_DIR}/sign.log"

    # ── Bundle assertions ─────────────────────────────────────────────────────

    log_info "Inspecting bundle for multi-signer evidence..."

    # Confirm AdditionalSignedEntryTimestamps is populated (ML-DSA SET present)
    local additional_sets
    additional_sets=$(jq '
        .verificationMaterial.tlogEntries[0].inclusionPromise.additionalSignedEntryTimestamps
        | length' "${OUT_DIR}/tlog.bundle" 2>/dev/null || echo "0")
    if [[ "${additional_sets}" -ge 1 ]]; then
        log_info "  AdditionalSignedEntryTimestamps: ${additional_sets} entry/entries (multi-signer SETs present)"
    else
        log_error "  No AdditionalSignedEntryTimestamps in bundle — ML-DSA SET missing"
        exit 1
    fi

    # Confirm checkpoint carries multiple signatures (one per signer)
    local checkpoint_envelope
    checkpoint_envelope=$(jq -r '
        .verificationMaterial.tlogEntries[0].inclusionProof.checkpoint.envelope'  \
        "${OUT_DIR}/tlog.bundle" 2>/dev/null || echo "")
    local sig_count
    sig_count=$(echo "${checkpoint_envelope}" | grep -c $'—' || echo "0")
    if [[ "${sig_count}" -ge 2 ]]; then
        log_info "  Checkpoint signatures: ${sig_count} (ECDSA + ML-DSA confirmed)"
    else
        log_error "  Checkpoint has only ${sig_count} signature(s) — expected at least 2"
        exit 1
    fi

    # ── Verification ──────────────────────────────────────────────────────────

    log_info "Verifying ${ARTIFACT}..."
    # This exercises the multi-signer checkpoint verification path in sigstore-go:
    # all signers the client supports must have valid checkpoint signatures.
    cosign_verify "${ARTIFACT}" --bundle="${OUT_DIR}/tlog.bundle" \
        2>&1 | tee "${OUT_DIR}/verify.log"

    log_info "Classical-only verification check..."
    # cosign built without -tags pq_circl sees additionalSignedEntryTimestamps
    # but has no verifier registered for ML-DSA.  It will skip SETs with unrecognised
    # algorithms and verifies using the primary ECDSA SET alone.
    cosign_verify_classical "${ARTIFACT}" --bundle="${OUT_DIR}/tlog.bundle" \
        2>&1 | tee "${OUT_DIR}/verify-classical.log"

    # ── Rekor key count check ─────────────────────────────────────────────────

    log_info "Checking Rekor signing keys..."
    local rekor_keys_json
    rekor_keys_json=$(curl -s http://localhost:3000/api/v1/log/publicKeys 2>/dev/null)
    local rekor_keys_count
    rekor_keys_count=$(echo "${rekor_keys_json}" | jq 'length' 2>/dev/null || echo "0")

    log_info "=== Rekor Signing Keys ==="
    if [[ "${rekor_keys_count}" -ge 2 ]]; then
        log_info "  Rekor has ${rekor_keys_count} signing keys (multi-signer Rekor confirmed)"
        log_info "  Checkpoint and SETs are signed by both ECDSA and ML-DSA keys"
    elif [[ "${rekor_keys_count}" -eq 1 ]]; then
        log_error "  Rekor has only 1 signing key — ML-DSA key may not have loaded"
        exit 1
    else
        log_error "  Could not determine Rekor key count"
        exit 1
    fi

    log_info "=== Tlog (multi-signer Rekor) signing test PASSED ==="
}

main "$@"
