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

# Rekor v2 (tiles) hybrid checkpoint signing test
# Tests Rekor tiles with hybrid Ed25519 + ML-DSA-65 signing keys.
# Every checkpoint carries signatures from both keys, demonstrating
# post-quantum hybrid transparency log operation.
#
# NOTE: This test uses key-based signing instead of OIDC because Rekor v2
# integrated timestamp verification with OIDC is not yet fully supported in cosign.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "${SCRIPT_DIR}")"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/common.sh"

TEST_ARTIFACTS_DIR="${SCRIPT_DIR}/test-artifacts"
OUT_DIR="${TEST_ARTIFACTS_DIR}/tiles"
COSIGN_BINARY="${COSIGN_BINARY:-${ROOT_DIR}/cosign/cosign}"
COSIGN_KEY="${OUT_DIR}/cosign.key"
ARTIFACT="${OUT_DIR}/artifact.txt"
HTTP_PORT=3100

# ── Main ─────────────────────────────────────────────────────────────────────

main() {
    log_info "=== Rekor Tiles (v2) Hybrid Checkpoint Test ==="

    cd "${SCRIPT_DIR}"

    # Check if docker-compose stack is running
    if ! ${DOCKER_COMPOSE} -f docker-compose-tiles.yml ps rekor-tiles 2>/dev/null | grep -q "Up"; then
        log_error "Rekor tiles container not running"
        log_error "Run ./setup-env.sh tiles first"
        exit 1
    fi

    mkdir -p "${OUT_DIR}"

    # Generate cosign keypair for this test
    if [[ ! -f "${COSIGN_KEY}" ]]; then
        log_info "Generating cosign keypair for test..."
        COSIGN_PASSWORD="" "${COSIGN_BINARY}" generate-key-pair \
            --output-key-prefix="${OUT_DIR}/cosign"
        log_info "Generated ${COSIGN_KEY}"
    fi

    echo "sigstore tiles hybrid checkpoint test artifact" > "${ARTIFACT}"

    log_info "Signing ${ARTIFACT} (key-based signing)..."
    COSIGN_PASSWORD="" "${COSIGN_BINARY}" sign-blob \
        --yes \
        --key="${COSIGN_KEY}" \
        --signing-config="${TEST_ARTIFACTS_DIR}/signing-config.json" \
        --trusted-root="${TEST_ARTIFACTS_DIR}/trusted-root.json" \
        --bundle="${OUT_DIR}/tiles.bundle" \
        "${ARTIFACT}" \
        2>&1 | tee "${OUT_DIR}/sign.log"

    log_info "Verifying ${ARTIFACT}..."
    "${COSIGN_BINARY}" verify-blob \
        --key="${OUT_DIR}/cosign.pub" \
        --bundle="${OUT_DIR}/tiles.bundle" \
        --trusted-root="${TEST_ARTIFACTS_DIR}/trusted-root.json" \
        "${ARTIFACT}" \
        2>&1 | tee "${OUT_DIR}/verify.log"

    # Verify hybrid checkpoint by examining signatures in container
    log_info "=== Rekor Tiles Hybrid Checkpoint Verification ==="

    # Read checkpoint from container
    local checkpoint
    checkpoint=$(${DOCKER_COMPOSE} -f docker-compose-tiles.yml exec -T rekor-tiles cat /tiles-data/checkpoint 2>/dev/null || echo "")

    if [[ -z "$checkpoint" ]]; then
        log_error "Could not read checkpoint from container"
        exit 1
    fi

    # Count signature lines in checkpoint (C2SP signed note format)
    local sig_count
    sig_count=$(echo "$checkpoint" | grep -c "^— " || echo "0")

    log_info "Checkpoint signatures found: ${sig_count}"

    if [[ "${sig_count}" -ge 2 ]]; then
        log_info "Hybrid checkpoint confirmed (${sig_count} signatures)"

        # Show signature identifiers (first few chars after "— hostname ")
        log_info "Signature key IDs:"
        echo "$checkpoint" | grep "^— " | while IFS= read -r line; do
            # Extract key hint (first 6 base64 chars after hostname)
            local key_hint
            key_hint=$(echo "$line" | awk '{print substr($3, 1, 6)}')
            log_info "  - ${key_hint}..."
        done
    elif [[ "${sig_count}" -eq 1 ]]; then
        log_error "Checkpoint has only 1 signature — ML-DSA key may not have loaded"
        log_error "Expected hybrid signing with Ed25519 + ML-DSA"
        exit 1
    else
        log_error "No signatures found in checkpoint"
        exit 1
    fi

    # Display checkpoint content
    log_info "=== Checkpoint Content ==="
    echo "$checkpoint"
    echo ""

    log_info "=== Tiles (hybrid Rekor v2) signing test PASSED ==="
    log_info ""
    log_info "Note: This test uses key-based signing. OIDC-based signing with Rekor v2"
    log_info "requires cosign support for checkpoint-based integrated timestamp verification."
}

main "$@"
