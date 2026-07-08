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

# MTC primary-slot certificate test.
#
# Targets the Fulcio instance on :5560, configured with --mtc-primary only
# (single cosigner: CA ECDSA P-256 key). Every issued leaf cert carries
# signatureAlgorithm = OIDAlgMTCProof (1.3.6.1.4.1.44363.47.0) and
# signatureValue = MTCProof (Merkle inclusion path + one cosignature).
#
# Checks:
#   - signatureAlgorithm OID is OIDAlgMTCProof
#   - No alt extensions (AltSignatureAlgorithm / AltSignatureValue) on the leaf
#   - MTCProof decodes successfully and carries exactly 1 cosigner
#
# Full end-to-end cosign verification uses the MTC CA entry in trusted-root-mtc.json
# (url=https://pqdemo.example/mtc-primary) as the log origin for cosignature verification.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/common.sh"

TEST_ARTIFACTS_DIR="${SCRIPT_DIR}/test-artifacts"
OUT_DIR="${TEST_ARTIFACTS_DIR}/mtc-primary"
export SIGNING_CONFIG="${TEST_ARTIFACTS_DIR}/trust/signing-config-mtc-primary.json"
export TRUSTED_ROOT="${TEST_ARTIFACTS_DIR}/trust/trusted-root-mtc.json"

main() {
    log_info "=== MTC Primary-Slot Certificate Test ==="
    mkdir -p "${OUT_DIR}"

    get_oidc_token

    local artifact="${OUT_DIR}/artifact.txt"
    local bundle="${OUT_DIR}/bundle.bundle"
    local cert="${OUT_DIR}/cert.pem"

    echo "sigstore mtc-primary artifact $(date +%s%N)-$$-${RANDOM}" > "${artifact}"

    fill_mtc_batch "${OUT_DIR}"

    cosign_sign "${artifact}" --bundle="${bundle}" \
        2>&1 | tee "${OUT_DIR}/sign.log"

    wait_fill_batch
    verify_fill_batch

    # Bundle carries a messageSignature (no DSSE; single classical artifact sig).
    local msg_sig
    msg_sig=$(jq -r '.messageSignature.signature // empty' "${bundle}" 2>/dev/null)
    if [[ -n "${msg_sig}" ]]; then
        log_info "  messageSignature: PRESENT (single artifact sig): OK"
    else
        log_error "  messageSignature: MISSING"
        exit 1
    fi

    extract_bundle_cert "${bundle}" "${cert}"

    # The MTC server is configured with one cosigner (ECDSA primary only),
    # so every proof carries exactly 1 cosignature.
    assert_mtc_primary_cert "${cert}" 1

    cosign_verify "${artifact}" --bundle="${bundle}"

    log_info "=== MTC primary-slot test PASSED ==="
}

main "$@"
