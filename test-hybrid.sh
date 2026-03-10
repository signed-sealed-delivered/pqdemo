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

# Hybrid certificate container signing test
# Signs localhost:5050/test-image:latest with --fulcio-use-hybrid, writes a local
# bundle, and verifies that the ITU-T X.509 hybrid OID extensions are present:
#   2.5.29.72  SubjectAltPublicKeyInfo
#   2.5.29.73  AltSignatureAlgorithm
#   2.5.29.74  AltSignatureValue

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/common.sh"

TEST_ARTIFACTS_DIR="${SCRIPT_DIR}/test-artifacts"
OUT_DIR="${TEST_ARTIFACTS_DIR}/hybrid"
KEYS_DIR="${SCRIPT_DIR}/keys"
COSIGN_BINARY="${COSIGN_BINARY:-$(cd "${SCRIPT_DIR}/../cosign" && pwd)/cosign}"
ARTIFACT="${OUT_DIR}/artifact.txt"

OID_SUBJECT_ALT_PUBLIC_KEY_INFO="2.5.29.72"
OID_ALT_SIGNATURE_ALGORITHM="2.5.29.73"
OID_ALT_SIGNATURE_VALUE="2.5.29.74"

# ── Hybrid OID extension check ───────────────────────────────────────────────

check_hybrid_extensions() {
    local cert_pem="$1"
    local cert_text all_present=true
    cert_text=$(openssl x509 -in "${cert_pem}" -noout -text 2>/dev/null)

    check_oid() {
        local label="$1" oid="$2" pattern="$3"
        if echo "${cert_text}" | grep -qE "${pattern}"; then
            log_info "  ${label} (${oid}): PRESENT"
        else
            log_error "  ${label} (${oid}): NOT FOUND"
            all_present=false
        fi
    }

    log_info "=== Hybrid Certificate Extensions ==="
    check_oid "SubjectAltPublicKeyInfo" "${OID_SUBJECT_ALT_PUBLIC_KEY_INFO}" "${OID_SUBJECT_ALT_PUBLIC_KEY_INFO}|Subject Alternative Public Key Info"
    check_oid "AltSignatureAlgorithm"   "${OID_ALT_SIGNATURE_ALGORITHM}"     "${OID_ALT_SIGNATURE_ALGORITHM}|Alternative Signature Algorithm"
    check_oid "AltSignatureValue"       "${OID_ALT_SIGNATURE_VALUE}"         "${OID_ALT_SIGNATURE_VALUE}|Alternative Signature Value"

    if [[ "${all_present}" == "true" ]]; then
        log_info "All hybrid OID extensions present"
    else
        log_error "Some hybrid OID extensions missing"
        exit 1
    fi
}

# ── Main ─────────────────────────────────────────────────────────────────────

main() {
    log_info "=== Hybrid Certificate Container Signing Test ==="
    mkdir -p "${OUT_DIR}"

    if [[ -f "${KEYS_DIR}/.no-pq-keys" ]]; then
        log_warn "ML-DSA keys not available — hybrid test skipped"
        log_warn "Install OpenSSL 3.5+ and re-run setup-env.sh to enable"
        exit 0
    fi

    get_oidc_token

    echo "sigstore hybrid e2e test artifact" > "${ARTIFACT}"

    log_info "Signing ${ARTIFACT} with --fulcio-use-hybrid..."
    cosign_sign "${ARTIFACT}" --fulcio-use-hybrid --bundle="${OUT_DIR}/hybrid.bundle" \
        2>&1 | tee "${OUT_DIR}/sign.log"

    log_info "Verifying ${ARTIFACT}..."
    cosign_verify "${ARTIFACT}" --bundle="${OUT_DIR}/hybrid.bundle" \
        2>&1 | tee "${OUT_DIR}/verify.log"

    # Extract signing cert from the local bundle and check hybrid OID extensions
    if [[ -f "${OUT_DIR}/hybrid.bundle" ]]; then
        local cert_b64
        cert_b64=$(jq -r '.verificationMaterial.certificate.rawBytes // empty' \
            "${OUT_DIR}/hybrid.bundle" 2>/dev/null)
        if [[ -n "${cert_b64}" ]]; then
            echo "${cert_b64}" | base64 -d | \
                openssl x509 -inform DER -out "${OUT_DIR}/hybrid-cert.pem" 2>/dev/null
            log_info "Certificate saved to test-artifacts/hybrid/hybrid-cert.pem"
            check_hybrid_extensions "${OUT_DIR}/hybrid-cert.pem"
        else
            log_error "Could not extract certificate from bundle"
            exit 1
        fi
    else
        log_error "Bundle file not written"
        exit 1
    fi

    log_info "=== Hybrid signing test PASSED ==="
}

main "$@"
