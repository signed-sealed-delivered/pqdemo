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

# MTC container signing test
# Signs localhost:5050/test-image (by digest) with --fulcio-use-mtc, then issues
# four additional concurrent signing requests to trigger a batch flush (threshold=5).
# Inspects the bundle for dual (ECDSA + ML-DSA) subtree signatures and the
# Rekor entry for hybrid SETs.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/common.sh"

TEST_ARTIFACTS_DIR="${SCRIPT_DIR}/test-artifacts"
OUT_DIR="${TEST_ARTIFACTS_DIR}/mtc"
COSIGN_BINARY="${COSIGN_BINARY:-$(cd "${SCRIPT_DIR}/../cosign" && pwd)/cosign}"
ARTIFACT="${OUT_DIR}/artifact.txt"

# ── Bundle inspection ────────────────────────────────────────────────────────

inspect_bundle_subtree_sigs() {
    local bundle="$1"
    log_info "Inspecting bundle for hybrid subtree signatures: $(basename "${bundle}")"

    local sig_count
    sig_count=$(jq -r '.verificationMaterial.mtcCertificate.mtcProof.subtreeSignatures | length' \
        "${bundle}" 2>/dev/null || echo "0")

    if [[ "${sig_count}" -ge 2 ]]; then
        log_info "  Found ${sig_count} subtree signatures (hybrid Fulcio MTC confirmed)"
        jq -r '.verificationMaterial.mtcCertificate.mtcProof.subtreeSignatures[] |
            "  Algorithm: \(.algorithm // "unknown"), KeyHint: \(.keyHint // "none")"' \
            "${bundle}" 2>/dev/null || true

        local has_ecdsa has_mldsa
        has_ecdsa=$(jq -r '[.verificationMaterial.mtcCertificate.mtcProof.subtreeSignatures[] |
            select(.algorithm | test("ECDSA"; "i"))] | length' "${bundle}" 2>/dev/null || echo "0")
        has_mldsa=$(jq -r '[.verificationMaterial.mtcCertificate.mtcProof.subtreeSignatures[] |
            select(.algorithm | test("ML.DSA|MLDSA"; "i"))] | length' "${bundle}" 2>/dev/null || echo "0")

        if [[ "${has_ecdsa}" -ge 1 ]] && [[ "${has_mldsa}" -ge 1 ]]; then
            log_info "  Verified: both classical (ECDSA) and PQ (ML-DSA) subtree signatures present"
        else
            log_error "  Expected ECDSA + ML-DSA, found: ECDSA=${has_ecdsa}, ML-DSA=${has_mldsa}"
            exit 1
        fi
    elif [[ "${sig_count}" -eq 1 ]]; then
        log_error "  Only 1 subtree signature found (classical-only mode)"
        exit 1
    else
        log_error "  Could not parse subtree signatures from bundle"
        exit 1
    fi
}

inspect_bundle_rekor_sets() {
    local bundle="$1"
    log_info "Inspecting Rekor SETs in bundle: $(basename "${bundle}")"

    local primary_set
    primary_set=$(jq -r '.verificationMaterial.mtcCertificate.mtcProof.inclusionPromise.signedEntryTimestamp // empty' \
        "${bundle}" 2>/dev/null)
    if [[ -n "${primary_set}" ]]; then
        local set_len
        set_len=$(echo -n "${primary_set}" | base64 -d 2>/dev/null | wc -c || echo "0")
        log_info "  Primary SET present (${set_len} bytes)"
    fi

    local additional_sets
    additional_sets=$(jq -r '(.verificationMaterial.mtcCertificate.mtcProof.inclusionPromise.additionalSignedEntryTimestamps // []) | length' \
        "${bundle}" 2>/dev/null || echo "0")
    if [[ "${additional_sets}" -ge 1 ]]; then
        log_info "  Additional SETs: ${additional_sets} (hybrid Rekor confirmed)"
    else
        log_error "  No additional SETs found in bundle"
        exit 1
    fi
}

# ── Main ─────────────────────────────────────────────────────────────────────

main() {
    log_info "=== MTC Container Signing Test ==="
    mkdir -p "${OUT_DIR}"

    get_oidc_token

    echo "sigstore mtc e2e test artifact" > "${ARTIFACT}"

    # Sign the primary artifact in the foreground (captures the bundle)
    log_info "Signing ${ARTIFACT} with --fulcio-use-mtc..."
    cosign_sign "${ARTIFACT}" --fulcio-use-mtc --bundle="${OUT_DIR}/mtc.bundle" \
        2>&1 | tee "${OUT_DIR}/sign-primary.log" &
    local primary_pid=$!

    # Sign four more concurrently to trigger the batch flush (threshold=5)
    local batch_pids=()
    for i in $(seq 1 999); do
        cosign_sign "${ARTIFACT}" --fulcio-use-mtc --bundle="${OUT_DIR}/mtc-batch${i}.bundle" \
            > "${OUT_DIR}/sign-batch${i}.log" 2>&1 &
        batch_pids+=($!)
    done

    # Wait for all signers to complete, checking each exit code individually
    wait "${primary_pid}"
    for pid in "${batch_pids[@]}"; do
        wait "${pid}"
    done

    log_info "All concurrent signing requests completed"

    # Verify
    log_info "Verifying ${ARTIFACT}..."
    cosign_verify "${ARTIFACT}" --bundle="${OUT_DIR}/mtc.bundle" \
        2>&1 | tee "${OUT_DIR}/verify.log"

    # Inspect bundle for hybrid Fulcio subtree sigs and hybrid Rekor SETs
    if [[ -f "${OUT_DIR}/mtc.bundle" ]]; then
        inspect_bundle_subtree_sigs "${OUT_DIR}/mtc.bundle"
        inspect_bundle_rekor_sets "${OUT_DIR}/mtc.bundle"
    else
        log_error "Primary bundle not found"
        exit 1
    fi

    log_info "=== MTC signing test PASSED ==="
}

main "$@"
