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

# MTC dual-cosigner certificate test.
#
# Targets the Fulcio instance on :5556, configured with --mtc-primary and
# --mtc-alt. The BatchSigner has two cosigners (CA ECDSA P-256 primary key +
# CA ML-DSA-87 alt key), so every issued leaf cert's MTCProof carries exactly
# two distinct cosignatures over the same Merkle subtree root.
#
# Checks:
#   - signatureAlgorithm OID is OIDAlgMTCProof
#   - No alt extensions on the leaf (primary-slot MTC carries no AltSig*)
#   - MTCProof decodes with exactly 2 distinct cosigner IDs
#
# Full end-to-end cosign verification uses the MTC CA entry in trusted-root-mtc.json
# (url=https://pqdemo.example/mtc-dual) as the log origin for cosignature verification.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/common.sh"

TEST_ARTIFACTS_DIR="${SCRIPT_DIR}/test-artifacts"
OUT_DIR="${TEST_ARTIFACTS_DIR}/mtc-dual"
export SIGNING_CONFIG="${TEST_ARTIFACTS_DIR}/trust/signing-config-mtc-dual.json"
export TRUSTED_ROOT="${TEST_ARTIFACTS_DIR}/trust/trusted-root-mtc.json"

main() {
    log_info "=== MTC Dual-Cosigner Certificate Test ==="
    mkdir -p "${OUT_DIR}"

    get_oidc_token

    local artifact="${OUT_DIR}/artifact.txt"
    local bundle="${OUT_DIR}/bundle.bundle"
    local cert="${OUT_DIR}/cert.pem"

    echo "sigstore mtc-dual artifact $(date +%s%N)-$$-${RANDOM}" > "${artifact}"

    fill_mtc_batch "${OUT_DIR}"

    cosign_sign "${artifact}" --bundle="${bundle}" \
        2>&1 | tee "${OUT_DIR}/sign.log"

    wait_fill_batch
    verify_fill_batch

    local msg_sig
    msg_sig=$(jq -r '.messageSignature.signature // empty' "${bundle}" 2>/dev/null)
    if [[ -n "${msg_sig}" ]]; then
        log_info "  messageSignature: PRESENT (single artifact sig): OK"
    else
        log_error "  messageSignature: MISSING"
        exit 1
    fi

    extract_bundle_cert "${bundle}" "${cert}"

    assert_mtc_primary_cert "${cert}" 2

    cosign_verify "${artifact}" --bundle="${bundle}"

    log_info "=== MTC dual-cosigner test PASSED ==="
}

main "$@"
