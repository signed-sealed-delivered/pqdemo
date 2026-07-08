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

# Dual-key X.509 certificate test (ITU-T X.509 s9.8).
#
# Targets the Fulcio instance on :5555, configured with --alt-ca=fileca and
# --alt-fileca-key pointing at the ML-DSA-87 private key. The CA cert carries
# SubjectAltPublicKeyInfo (ML-DSA-87 alt public key); every issued leaf cert
# carries AltSignatureAlgorithm + AltSignatureValue (the CA's ML-DSA sig over
# the leaf TBS), regardless of whether the subject also has an alt key.
#
# Two sub-tests:
#
# single-subject: cosign sends one ephemeral ECDSA key. The leaf cert has NO
#   SubjectAltPublicKeyInfo (user has one key) but carries AltSignatureAlgorithm
#   + AltSignatureValue (CA dual-signed the TBS). One DSSE artifact signature.
#
# dual-subject: cosign sends two ephemeral keys (ECDSA + ML-DSA) via
#   --alt-signing-algorithm ml-dsa-87. The leaf cert additionally carries
#   SubjectAltPublicKeyInfo (user's ML-DSA key). Two DSSE artifact signatures.
#   Old clients fall back to the primary ECDSA path.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/common.sh"

TEST_ARTIFACTS_DIR="${SCRIPT_DIR}/test-artifacts"
OUT_DIR="${TEST_ARTIFACTS_DIR}/dual-key"
# ── run_case <label> [--alt-signing-algorithm <alg>] ─────────────────────────
# Signs a unique artifact, checks cert extensions and DSSE signature count, then
# verifies with cosign_pq and (if available) upstream cosign.
#
# With no alt algorithm: expects 1 DSSE sig, no SubjectAltPublicKeyInfo.
# With --alt-signing-algorithm ml-dsa-87: expects 2 DSSE sigs + SubjectAltPublicKeyInfo.

run_case() {
    local label="$1"; shift          # e.g. "single" or "dual"
    local alt_alg_flag=("$@")        # empty or (--alt-signing-algorithm ml-dsa-87)

    local out="${OUT_DIR}/${label}"
    mkdir -p "${out}"
    local artifact="${out}/artifact.txt"
    local bundle="${out}/bundle.bundle"
    local cert="${out}/cert.pem"

    log_info "--- ${label}-subject signer ---"
    echo "sigstore dual-key ${label} artifact $(date +%s%N)-$$-${RANDOM}" > "${artifact}"

    cosign_sign "${artifact}" "${alt_alg_flag[@]}" --bundle="${bundle}" \
        2>&1 | tee "${out}/sign.log"

    # ── Artifact signature check ──────────────────────────────────────────────
    # Single-subject sign-blob produces a messageSignature bundle (one sig, no DSSE).
    # Dual-subject (--alt-signing-algorithm) produces a dsseEnvelope with two sigs.
    if [[ ${#alt_alg_flag[@]} -gt 0 ]]; then
        local dsse_sig_count
        dsse_sig_count=$(jq '.dsseEnvelope.signatures | length' "${bundle}" 2>/dev/null || echo "0")
        if [[ "${dsse_sig_count}" -ge 2 ]]; then
            log_info "  DSSE signatures: ${dsse_sig_count} (ECDSA + ML-DSA): OK"
        else
            log_error "  DSSE signatures: ${dsse_sig_count} — expected 2 for dual-subject signer"
            return 1
        fi
    else
        local msg_sig
        msg_sig=$(jq -r '.messageSignature.signature // empty' "${bundle}" 2>/dev/null)
        if [[ -n "${msg_sig}" ]]; then
            log_info "  messageSignature: PRESENT (single-subject): OK"
        else
            log_error "  messageSignature: MISSING"
            return 1
        fi
    fi

    # ── Certificate extension checks ──────────────────────────────────────────
    log_info "  Certificate checks..."
    extract_bundle_cert "${bundle}" "${cert}"

    local cert_text failed=false
    cert_text=$(openssl x509 -in "${cert}" -noout -text 2>/dev/null)

    local sig_alg_oid
    sig_alg_oid=$(cert_signature_algorithm_oid "${cert}")
    if [[ "${sig_alg_oid}" != "${OID_MTC_PROOF}" ]]; then
        log_info "    signatureAlgorithm OID=${sig_alg_oid} (classical): OK"
    else
        log_error "    signatureAlgorithm OID=${sig_alg_oid} is OIDAlgMTCProof — expected classical"
        failed=true
    fi

    if [[ ${#alt_alg_flag[@]} -gt 0 ]]; then
        if echo "${cert_text}" | grep -qE "${OID_SUBJECT_ALT_PUBLIC_KEY_INFO}|Subject Alternative Public Key"; then
            log_info "    SubjectAltPublicKeyInfo (${OID_SUBJECT_ALT_PUBLIC_KEY_INFO}): PRESENT"
        else
            log_error "    SubjectAltPublicKeyInfo (${OID_SUBJECT_ALT_PUBLIC_KEY_INFO}): NOT FOUND"
            failed=true
        fi
    else
        if echo "${cert_text}" | grep -qE "${OID_SUBJECT_ALT_PUBLIC_KEY_INFO}|Subject Alternative Public Key"; then
            log_error "    SubjectAltPublicKeyInfo (${OID_SUBJECT_ALT_PUBLIC_KEY_INFO}): present but not expected"
            failed=true
        else
            log_info "    SubjectAltPublicKeyInfo (${OID_SUBJECT_ALT_PUBLIC_KEY_INFO}): absent (single-subject): OK"
        fi
    fi

    for oid_check in \
        "${OID_ALT_SIGNATURE_ALGORITHM}|Alternative Signature Algorithm" \
        "${OID_ALT_SIGNATURE_VALUE}|Alternative Signature Value"
    do
        local oid="${oid_check%%|*}" pattern="${oid_check##*|}"
        if echo "${cert_text}" | grep -qE "${oid}|${pattern}"; then
            log_info "    ${pattern} (${oid}): PRESENT"
        else
            log_error "    ${pattern} (${oid}): NOT FOUND"
            failed=true
        fi
    done

    if echo "${cert_text}" | grep -qE "${OID_MTC_PROOF}"; then
        log_error "    OIDAlgMTCProof (${OID_MTC_PROOF}) found — expected direct ML-DSA alt sig"
        failed=true
    else
        log_info "    AltSignatureAlgorithm is not OIDAlgMTCProof (direct ML-DSA): OK"
    fi

    [[ "${failed}" == "true" ]] && { log_error "    Extensions:"; echo "${cert_text}" | grep -A2 "X509v3" || true; return 1; }

    # ── Verification ──────────────────────────────────────────────────────────
    cosign_verify "${artifact}" --bundle="${bundle}" 2>&1 | tee "${out}/verify.log"
    cosign_verify_classical "${artifact}" --bundle="${bundle}" 2>&1 | tee "${out}/verify-classical.log"

    log_info "--- ${label}-subject signer PASSED ---"
}

# ── Main ─────────────────────────────────────────────────────────────────────

main() {
    log_info "=== Dual-Key X.509 Certificate Test ==="
    mkdir -p "${OUT_DIR}"

    get_oidc_token

    run_case "single"
    run_case "dual" --alt-signing-algorithm=ml-dsa-87

    log_info "=== Dual-key X.509 certificate test PASSED ==="
}

main "$@"
