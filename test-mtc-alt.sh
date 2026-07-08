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

# MTC alt-slot certificate test.
#
# Targets the Fulcio instance on :5558, configured with --mtc-alt only (no
# --mtc-primary). The leaf cert's primary signatureAlgorithm is classical ECDSA;
# the MTCProof is placed in the AltSignatureValue extension
# (AltSignatureAlgorithm = OIDAlgMTCProof). One cosigner: ML-DSA alt key.
#
# Checks:
#   - signatureAlgorithm is NOT OIDAlgMTCProof (primary is classical)
#   - AltSignatureAlgorithm (2.5.29.73) extension is present
#   - AltSignatureValue (2.5.29.74) extension is present
#   - AltSignatureAlgorithm OID text contains OIDAlgMTCProof
#   - MTCProof in AltSignatureValue decodes with exactly 1 cosigner
#
# Full end-to-end cosign verification uses the MTC CA entry in trusted-root.json
# (url=https://pqdemo.example/mtc-alt) as the log origin for cosignature verification.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/common.sh"

TEST_ARTIFACTS_DIR="${SCRIPT_DIR}/test-artifacts"
OUT_DIR="${TEST_ARTIFACTS_DIR}/mtc-alt"
export SIGNING_CONFIG="${TEST_ARTIFACTS_DIR}/trust/signing-config-mtc-alt.json"
export TRUSTED_ROOT="${TEST_ARTIFACTS_DIR}/trust/trusted-root-mtc.json"

main() {
    log_info "=== MTC Alt-Slot Certificate Test ==="
    mkdir -p "${OUT_DIR}"

    get_oidc_token

    local artifact="${OUT_DIR}/artifact.txt"
    local bundle="${OUT_DIR}/bundle.bundle"
    local cert="${OUT_DIR}/cert.pem"

    echo "sigstore mtc-alt artifact $(date +%s%N)-$$-${RANDOM}" > "${artifact}"

    fill_mtc_batch "${OUT_DIR}"

    cosign_sign "${artifact}" --bundle="${bundle}" \
        2>&1 | tee "${OUT_DIR}/sign.log"

    wait_fill_batch
    verify_fill_batch

    # Bundle carries a messageSignature (classical ECDSA primary; no DSSE).
    local msg_sig
    msg_sig=$(jq -r '.messageSignature.signature // empty' "${bundle}" 2>/dev/null)
    if [[ -n "${msg_sig}" ]]; then
        log_info "  messageSignature: PRESENT (classical primary sig): OK"
    else
        log_error "  messageSignature: MISSING"
        exit 1
    fi

    extract_bundle_cert "${bundle}" "${cert}"

    # The MTC alt server is configured with one cosigner (ML-DSA alt key).
    assert_mtc_alt_cert "${cert}" 1

    cosign_verify "${artifact}" --bundle="${bundle}"

    log_info "=== MTC alt-slot test PASSED ==="
}

main "$@"
