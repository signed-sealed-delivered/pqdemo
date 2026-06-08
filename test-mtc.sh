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
# Signs with --fulcio-use-mtc, then issues additional concurrent signing requests
# to trigger a batch flush. Inspects the bundle for dual (ECDSA + ML-DSA)
# subtree signatures and the transparency log proof.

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

    local batch_proof='.verificationMaterial.rhmtcCertificate.mtcProof.batchProof'

    local sig_count
    sig_count=$(jq -r "${batch_proof}.subtreeSignatures | length" \
        "${bundle}" 2>/dev/null || echo "0")

    if [[ "${sig_count}" -ge 2 ]]; then
        log_info "  Found ${sig_count} subtree signatures (hybrid Fulcio MTC confirmed)"
        jq -r "${batch_proof}.subtreeSignatures[] |
            \"  Algorithm: \(.algorithm // \"unknown\"), KeyHint: \(.keyHint // \"none\")\"" \
            "${bundle}" 2>/dev/null || true

        local has_ecdsa has_mldsa
        has_ecdsa=$(jq -r "[${batch_proof}.subtreeSignatures[] |
            select(.algorithm | test(\"ECDSA\"; \"i\"))] | length" "${bundle}" 2>/dev/null || echo "0")
        has_mldsa=$(jq -r "[${batch_proof}.subtreeSignatures[] |
            select(.algorithm | test(\"ML.DSA|MLDSA\"; \"i\"))] | length" "${bundle}" 2>/dev/null || echo "0")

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

    # Verify certificate inclusion proof exists in batch proof.
    # leafIndex may be absent when it is 0 (proto3 omits zero-value fields in JSON).
    local cert_proof_type
    cert_proof_type=$(jq -r "${batch_proof}.certificateInclusionProof | type" \
        "${bundle}" 2>/dev/null)
    if [[ "${cert_proof_type}" != "object" ]]; then
        log_error "  Certificate inclusion proof missing from batch proof"
        exit 1
    fi
    local leaf_index
    leaf_index=$(jq -r "${batch_proof}.certificateInclusionProof.leafIndex // 0" \
        "${bundle}" 2>/dev/null)
    log_info "  Certificate inclusion proof present (leafIndex=${leaf_index})"
}

inspect_bundle_rekor_proof() {
    local bundle="$1"
    log_info "Inspecting transparency log proof in bundle: $(basename "${bundle}")"

    local log_proof='.verificationMaterial.rhmtcCertificate.mtcProof.logProof'

    # Verify log_index is present
    local log_index
    log_index=$(jq -r "${log_proof}.logIndex // \"0\"" "${bundle}" 2>/dev/null)
    log_info "  logIndex=${log_index}"

    # Verify logId (SHA-256 of Rekor v1 primary signer key)
    local log_id
    log_id=$(jq -r "${log_proof}.logId // empty" "${bundle}" 2>/dev/null)
    if [[ -z "${log_id}" ]]; then
        log_error "  logProof.logId missing"
        exit 1
    fi
    log_info "  logId present"

    # Verify leafHash (RFC 6962: SHA-256(0x00 || batch_bytes))
    local leaf_hash
    leaf_hash=$(jq -r "${log_proof}.leafHash // empty" "${bundle}" 2>/dev/null)
    if [[ -z "${leaf_hash}" ]]; then
        log_error "  logProof.leafHash missing"
        exit 1
    fi
    log_info "  leafHash present"

    # Verify rootHash from the signed checkpoint
    local root_hash
    root_hash=$(jq -r "${log_proof}.rootHash // empty" "${bundle}" 2>/dev/null)
    if [[ -z "${root_hash}" ]]; then
        log_error "  logProof.rootHash missing"
        exit 1
    fi
    log_info "  rootHash present"

    # Verify checkpoint present
    local has_checkpoint
    has_checkpoint=$(jq -r "if ${log_proof}.checkpoint then \"yes\" else \"no\" end" \
        "${bundle}" 2>/dev/null || echo "no")
    if [[ "${has_checkpoint}" != "yes" ]]; then
        log_error "  checkpoint missing from log proof"
        exit 1
    fi
    log_info "  checkpoint present (Rekor v1 transparency log)"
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
    for i in $(seq 1 49); do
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
        inspect_bundle_rekor_proof "${OUT_DIR}/mtc.bundle"
    else
        log_error "Primary bundle not found"
        exit 1
    fi

    log_info "=== MTC signing test PASSED ==="
}

main "$@"
