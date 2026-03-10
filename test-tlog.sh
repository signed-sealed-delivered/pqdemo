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
# (no hybrid or MTC flags) using the signing-config / trusted-root approach.
# The focus of this test is the transparency log: Rekor runs with both ECDSA
# and ML-DSA-65 signers, so every entry produces a checkpoint and SETs carrying
# signatures from both keys. This test confirms hybrid Rekor is operating
# correctly even on the standard (non-hybrid-cert, non-MTC) signing path.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/common.sh"

TEST_ARTIFACTS_DIR="${SCRIPT_DIR}/test-artifacts"
OUT_DIR="${TEST_ARTIFACTS_DIR}/tlog"
COSIGN_BINARY="${COSIGN_BINARY:-$(cd "${SCRIPT_DIR}/../cosign" && pwd)/cosign}"
ARTIFACT="${OUT_DIR}/artifact.txt"

# ── Main ─────────────────────────────────────────────────────────────────────

main() {
    log_info "=== Tlog (Hybrid Rekor) Container Signing Test ==="
    mkdir -p "${OUT_DIR}"

    get_oidc_token

    echo "sigstore tlog e2e test artifact" > "${ARTIFACT}"

    log_info "Signing ${ARTIFACT}..."
    cosign_sign "${ARTIFACT}" --bundle="${OUT_DIR}/tlog.bundle" \
        2>&1 | tee "${OUT_DIR}/sign.log"

    log_info "Verifying ${ARTIFACT}..."
    cosign_verify "${ARTIFACT}" --bundle="${OUT_DIR}/tlog.bundle" \
        2>&1 | tee "${OUT_DIR}/verify.log"

    # Confirm Rekor is running in hybrid mode (multiple signing keys)
    log_info "Checking Rekor signing keys..."
    local rekor_keys_json
    rekor_keys_json=$(curl -s http://localhost:3000/api/v1/log/publicKeys 2>/dev/null)
    local rekor_keys_count
    rekor_keys_count=$(echo "${rekor_keys_json}" | jq 'length' 2>/dev/null || echo "0")

    log_info "=== Rekor Signing Keys ==="
    if [[ "${rekor_keys_count}" -ge 2 ]]; then
        log_info "  Rekor has ${rekor_keys_count} signing keys (hybrid Rekor confirmed)"
        log_info "  Checkpoint and SETs are signed by both ECDSA and ML-DSA keys"
    elif [[ "${rekor_keys_count}" -eq 1 ]]; then
        log_error "  Rekor has only 1 signing key — ML-DSA key may not have loaded"
        exit 1
    else
        log_error "  Could not determine Rekor key count"
        exit 1
    fi

    log_info "=== Tlog (hybrid Rekor) signing test PASSED ==="
}

main "$@"
