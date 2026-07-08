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

# Shared helpers — sourced by all e2e scripts.

# Resolve the docker compose command (plugin v2 preferred, falls back to v1).
if docker compose version &>/dev/null 2>&1; then
    DOCKER_COMPOSE="docker compose"
elif command -v docker-compose &>/dev/null; then
    DOCKER_COMPOSE="docker-compose"
else
    echo "ERROR: neither 'docker compose' nor 'docker-compose' found" >&2
    exit 1
fi
export DOCKER_COMPOSE

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

COSIGN_BINARY="${COSIGN_BINARY:-${SCRIPT_DIR}/../cosign/cosign_pq}"
COSIGN_CLASSICAL_BINARY="${COSIGN_CLASSICAL_BINARY:-${SCRIPT_DIR}/../cosign/cosign}"

OID_SUBJECT_ALT_PUBLIC_KEY_INFO="2.5.29.72"
OID_ALT_SIGNATURE_ALGORITHM="2.5.29.73"
OID_ALT_SIGNATURE_VALUE="2.5.29.74"
OID_MTC_PROOF="1.3.6.1.4.1.44363.47.0"

log_info()  { echo -e "${GREEN}[INFO]${NC} $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $*"; }

# Obtain a Dex OIDC token and export it as SIGSTORE_ID_TOKEN.
get_oidc_token() {
    local cookie_jar
    cookie_jar=$(mktemp)
    local auth_url="http://localhost:8888/auth/auth?client_id=fulcio&redirect_uri=http://localhost:8888/callback&response_type=code&scope=openid+email&state=teststate"

    local login_url
    login_url=$(curl -sS -c "$cookie_jar" -b "$cookie_jar" -L -D - "$auth_url" 2>&1 | \
        grep -i "location:" | tail -1 | sed 's/.*Location: \(.*\)/\1/' | tr -d '\r\n')

    [[ -z "$login_url" ]] && { log_error "Failed to get Dex login URL"; rm -f "$cookie_jar"; return 1; }
    [[ "$login_url" =~ ^/ ]] && login_url="http://localhost:8888${login_url}"

    local callback_response
    callback_response=$(curl -sS -D - -c "$cookie_jar" -b "$cookie_jar" -X POST "$login_url" \
        -H "Content-Type: application/x-www-form-urlencoded" \
        -d "login=test%40example.com&password=password" 2>&1)

    local auth_code
    auth_code=$(echo "$callback_response" | grep -i "location:.*callback" | \
        sed 's/.*Location: \(.*\)/\1/' | tr -d '\r\n' | sed -n 's/.*code=\([^&]*\).*/\1/p')
    rm -f "$cookie_jar"

    [[ -z "$auth_code" ]] && { log_error "Failed to get Dex auth code"; return 1; }

    local token_response
    token_response=$(curl -sS -X POST "http://localhost:8888/auth/token" \
        -H "Content-Type: application/x-www-form-urlencoded" \
        -d "grant_type=authorization_code&code=${auth_code}&redirect_uri=http://localhost:8888/callback&client_id=fulcio")

    export SIGSTORE_ID_TOKEN
    SIGSTORE_ID_TOKEN=$(echo "$token_response" | grep -o '"id_token":"[^"]*"' | cut -d'"' -f4)
    [[ -z "$SIGSTORE_ID_TOKEN" ]] && { log_error "Failed to extract ID token"; return 1; }
    log_info "OIDC token obtained"
}

# Trust config paths. A test that targets a non-default fulcio instance (e.g. the
# primary or dual MTC server) overrides SIGNING_CONFIG / TRUSTED_ROOT to point at
# the per-mode configs written by setup-env.sh; otherwise the default :5555
# (alt-mode) configs are used.
signing_config() { echo "${SIGNING_CONFIG:-${TEST_ARTIFACTS_DIR}/trust/signing-config.json}"; }
trusted_root()   { echo "${TRUSTED_ROOT:-${TEST_ARTIFACTS_DIR}/trust/trusted-root.json}"; }

# Sign a blob with the common base flags. Extra flags (e.g. --fulcio-use-hybrid,
# --bundle=...) are passed as additional arguments before the artifact path.
# Requires: COSIGN_BINARY, TEST_ARTIFACTS_DIR, SIGSTORE_ID_TOKEN
cosign_sign() {
    local artifact="$1"; shift
    "${COSIGN_BINARY}" sign-blob \
        --yes \
        --signing-config="$(signing_config)" \
        --trusted-root="$(trusted_root)" \
        --identity-token="${SIGSTORE_ID_TOKEN}" \
        "$@" "${artifact}"
}

# Verify a blob with the common base flags. Extra flags (e.g. --bundle=...) are
# passed as additional arguments before the artifact path.
# Requires: COSIGN_BINARY, TEST_ARTIFACTS_DIR
cosign_verify() {
    local artifact="$1"; shift
    "${COSIGN_BINARY}" verify-blob \
        --trusted-root="$(trusted_root)" \
        --certificate-identity-regexp=".*" \
        --certificate-oidc-issuer-regexp=".*" \
        "$@" "${artifact}"
}

# Verify a blob using our locally-built plain cosign (no pq_circl tag), which
# has no knowledge of multi-signer SETs or dual-key cert extensions. Skips
# silently if the binary has not been built yet. Extra flags are passed after
# the artifact path.
# Requires: SCRIPT_DIR, TEST_ARTIFACTS_DIR
cosign_verify_classical() {
    local artifact="$1"; shift
    local classical_cosign="${COSIGN_CLASSICAL_BINARY}"
    if [[ ! -x "${classical_cosign}" ]]; then
        log_warn "  Classical cosign not built — classical-only check skipped (run: make cosign in ${SCRIPT_DIR}/../cosign)"
        return
    fi
    log_info "  Verifying with classical cosign (no PQ algorithms)..."
    "${classical_cosign}" verify-blob \
        --trusted-root="$(trusted_root)" \
        --certificate-identity-regexp=".*" \
        --certificate-oidc-issuer-regexp=".*" \
        "$@" "${artifact}"
    log_info "  Classical cosign: OK"
}

# Print the OID in a certificate's outer signatureAlgorithm field. For an
# MTC-primary cert this is OIDAlgMTCProof (1.3.6.1.4.1.44363.47.0); for a
# classical (alt-mode) cert it is the ECDSA OID. Parses the DER directly so an
# unknown signature-algorithm OID does not need library support.
# Args: <cert.pem>
cert_signature_algorithm_oid() {
    local cert_pem="$1"
    # The outer signatureAlgorithm OID is the last OBJECT in a flat asn1parse
    # output: extension values are opaque OCTET STRINGs that asn1parse does not
    # recurse into, so the only OIDs visible after TBSCertificate are the ones
    # in the signatureAlgorithm AlgorithmIdentifier.
    openssl asn1parse -in "${cert_pem}" | \
        awk -F: '/prim: OBJECT/{ v=$NF; gsub(/^[[:space:]]+|[[:space:]]+$/, "", v); oid=v } END{ print oid }'
}

# Count the cosignatures embedded in the MTCProof carried in a certificate's
# primary signatureValue (MTC-primary / dual certs) and print one cosigner ID
# per line. The proof wire format (sigstore/pkg/mtccrypto/wire.go) is:
#   uint16 ext_len | uint48 start | uint48 end |
#   uint16 path_len | path | uint16 sigs_len | sigs
# where each signature is: uint8 id_len | id | uint16 sig_len | sig.
# Args: <cert.pem>
mtc_primary_cosigner_ids() {
    local cert_pem="$1"
    python3 - "${cert_pem}" <<'PY'
import sys, base64, struct
def read_tlv(b, off):
    tag = b[off]; off += 1
    l = b[off]; off += 1
    if l & 0x80:
        n = l & 0x7f
        l = int.from_bytes(b[off:off+n], "big"); off += n
    return tag, b[off:off+l], off + l
pem = open(sys.argv[1]).read()
der = base64.b64decode("".join(l for l in pem.splitlines() if "-----" not in l))
_, cert, _ = read_tlv(der, 0)                      # outer SEQUENCE content
_, _, off = read_tlv(cert, 0)                      # skip tbsCertificate
_, _, off = read_tlv(cert, off)                    # skip signatureAlgorithm
_, sigval, _ = read_tlv(cert, off)                 # signatureValue BIT STRING
b = sigval[1:]                                     # drop unused-bits byte = MTCProof
off = 0
def u16():
    global off
    v = struct.unpack(">H", b[off:off+2])[0]; off += 2; return v
def u48():
    global off
    v = int.from_bytes(b[off:off+6], "big"); off += 6; return v
ext_len = u16(); off += ext_len
u48(); u48()                       # start, end
path_len = u16(); off += path_len  # inclusion path
sigs_len = u16()
sigs = b[off:off+sigs_len]
i = 0
while i < len(sigs):
    id_len = sigs[i]; i += 1
    cid = sigs[i:i+id_len].decode(); i += id_len
    sig_len = struct.unpack(">H", sigs[i:i+2])[0]; i += 2
    i += sig_len
    print(cid)
PY
}

# Sign N filler artifacts against the current SIGNING_CONFIG/TRUSTED_ROOT to
# fill the MTC batch. Call this before the real signing so that when the batch
# reaches --mtc-batch-size the seal fires on the measured artifact.
# Args: <out_dir> [count=49]
# Background PIDs from fill_mtc_batch; cleared by wait_fill_batch.
FILL_BATCH_PIDS=()
# Directory containing filler bundles; set by fill_mtc_batch.
FILL_BATCH_DIR=""

# fill_mtc_batch submits <count> filler signings in the background without
# waiting for them to complete.  This demonstrates the benefit of the
# MTC batch signer, supporting concurrent submissions prior to sealing.
# Call wait_fill_batch after the real cosign_sign to reap the background jobs.
fill_mtc_batch() {
    local out_dir="$1"
    local count="${2:-49}"
    log_info "  Filling MTC batch: launching ${count} filler signings in background..."
    local filler_dir="${out_dir}/fillers"
    mkdir -p "${filler_dir}"
    FILL_BATCH_PIDS=()
    FILL_BATCH_DIR="${filler_dir}"
    for i in $(seq 1 "${count}"); do
        local filler="${filler_dir}/filler_${i}.txt"
        echo "mtc-filler-${i}-$$-${RANDOM}" > "${filler}"
        cosign_sign "${filler}" \
            --bundle="${filler_dir}/filler_${i}.bundle" \
            2>"${filler_dir}/filler_${i}.log" &
        FILL_BATCH_PIDS+=($!)
    done
    log_info "  MTC batch: ${count} filler signings in flight (PIDs: ${FILL_BATCH_PIDS[*]})"
}

# wait_fill_batch waits for all background filler jobs launched by fill_mtc_batch.
# Filler failures are logged as warnings (they are not the artifact under test).
wait_fill_batch() {
    local failed=0
    for pid in "${FILL_BATCH_PIDS[@]}"; do
        if ! wait "${pid}" 2>/dev/null; then
            log_warn "  Filler PID ${pid} exited non-zero"
            failed=$(( failed + 1 ))
        fi
    done
    FILL_BATCH_PIDS=()
    if [[ ${failed} -gt 0 ]]; then
        log_warn "  ${failed} filler signing(s) failed (see fillers/*.log)"
    else
        log_info "  All filler signings completed"
    fi
}

# verify_fill_batch verifies every filler bundle produced by fill_mtc_batch.
# Must be called after wait_fill_batch so all bundles are complete.
verify_fill_batch() {
    if [[ -z "${FILL_BATCH_DIR}" ]]; then
        log_warn "  verify_fill_batch: FILL_BATCH_DIR not set"
        return
    fi
    local count=0 failed=0 filler_bundle artifact
    for filler_bundle in "${FILL_BATCH_DIR}"/filler_*.bundle; do
        [[ -f "${filler_bundle}" ]] || continue
        artifact="${filler_bundle%.bundle}.txt"
        if [[ ! -f "${artifact}" ]]; then
            log_warn "  Filler artifact missing for: ${filler_bundle}"
            (( failed++ )) || true
            continue
        fi
        if cosign_verify "${artifact}" --bundle="${filler_bundle}" >/dev/null 2>&1; then
            (( count++ )) || true
        else
            log_error "  Filler verification FAILED: ${filler_bundle}"
            (( failed++ )) || true
        fi
    done
    if [[ ${failed} -gt 0 ]]; then
        log_error "  Filler verification: ${count} passed, ${failed} FAILED"
        return 1
    fi
    log_info "  Filler verification: ${count} bundles verified OK"
}

# Extract the leaf certificate from a sigstore bundle into a PEM file.
# Args: <bundle> <out_pem>
extract_bundle_cert() {
    local bundle="$1" out_pem="$2"
    local cert_b64
    cert_b64=$(jq -r '.verificationMaterial.certificate.rawBytes // empty' "${bundle}" 2>/dev/null)
    if [[ -z "${cert_b64}" ]]; then
        log_error "  Could not extract certificate from bundle"
        return 1
    fi
    echo "${cert_b64}" | base64 -d | openssl x509 -inform DER -out "${out_pem}" 2>/dev/null
}

# Assert a leaf cert is an MTC-primary cert (cases 1/2/4 / dual): outer
# signatureAlgorithm is OIDAlgMTCProof, there are no alt extensions, and the
# MTCProof in signatureValue carries exactly <expected> distinct cosignatures.
# Args: <cert_pem> <expected_cosigner_count>
assert_mtc_primary_cert() {
    local cert_pem="$1" expected="$2"
    log_info "=== Certificate Checks (MTC-primary) ==="

    local oid
    oid=$(cert_signature_algorithm_oid "${cert_pem}")
    if [[ "${oid}" == "${OID_MTC_PROOF}" ]]; then
        log_info "  signatureAlgorithm OID=${oid} (OIDAlgMTCProof): OK"
    else
        log_error "  signatureAlgorithm OID=${oid}, want ${OID_MTC_PROOF}"
        return 1
    fi

    local cert_text
    cert_text=$(openssl x509 -in "${cert_pem}" -noout -text 2>/dev/null)
    if echo "${cert_text}" | grep -qE "2\.5\.29\.72|2\.5\.29\.73|2\.5\.29\.74|Alternative Signature|Subject Alternative Public Key"; then
        log_error "  unexpected alt extensions on an MTC-primary cert"
        return 1
    fi
    log_info "  no alt extensions: OK"

    local ids count distinct
    ids=$(mtc_primary_cosigner_ids "${cert_pem}")
    count=$(echo "${ids}" | grep -c . || true)
    distinct=$(echo "${ids}" | sort -u | grep -c . || true)
    if [[ "${count}" -eq "${expected}" && "${distinct}" -eq "${expected}" ]]; then
        log_info "  MTCProof cosignatures: ${count} distinct (OK)"
    else
        log_error "  MTCProof cosignatures: ${count} (${distinct} distinct), want ${expected}"
        return 1
    fi
}

# Assert the Rekor entry for a bundle uses certificate verifiers for each DSSE
# signature and carries at least one additional SET (the Rekor MTC cosigner's
# Merkle-tree signature over the batch root).
# Args: <bundle> <num_dsse_sigs>
assert_rekor_mtc() {
    local bundle="$1" num_sigs="$2"
    log_info "=== Rekor Checks ==="

    local log_index entry_json body
    log_index=$(jq -r '.verificationMaterial.tlogEntries[0].logIndex // empty' "${bundle}" 2>/dev/null)
    entry_json=$(curl -s "http://localhost:3000/api/v1/log/entries?logIndex=${log_index}" 2>/dev/null)
    if [[ -z "${entry_json}" ]]; then
        log_error "  Failed to fetch Rekor entry at logIndex=${log_index}"
        return 1
    fi
    body=$(echo "${entry_json}" | jq -r '.[keys[0]].body // empty' | base64 -d)

    local failed=false i kind
    kind=$(echo "${body}" | jq -r '.kind // empty')
    if [[ "${kind}" == "hashedrekord" ]]; then
        # A single classical artifact signature produces a hashedrekord entry
        # whose verifier is the leaf cert under spec.signature.publicKey.content.
        local verifier_pem
        verifier_pem=$(echo "${body}" | jq -r '.spec.signature.publicKey.content // empty' | base64 -d)
        if echo "${verifier_pem}" | grep -q "BEGIN CERTIFICATE"; then
            log_info "  hashedrekord signature.publicKey: CERTIFICATE (OK)"
        else
            log_error "  hashedrekord signature.publicKey: NOT a certificate"
            failed=true
        fi
    else
        # A DSSE envelope (e.g. --alt-signing-algorithm) records one verifier per
        # signature under spec.signatures[i].verifier.
        for ((i = 0; i < num_sigs; i++)); do
            local verifier_pem
            verifier_pem=$(echo "${body}" | jq -r ".spec.signatures[${i}].verifier // empty" | base64 -d)
            if echo "${verifier_pem}" | grep -q "BEGIN CERTIFICATE"; then
                log_info "  DSSE signatures[${i}].verifier: CERTIFICATE (OK)"
            else
                log_error "  DSSE signatures[${i}].verifier: NOT a certificate"
                failed=true
            fi
        done
    fi

    local additional_count
    additional_count=$(echo "${entry_json}" | \
        jq '[.[].verification.additionalSignedEntryTimestamps // []] | flatten | length' \
        2>/dev/null || echo "0")
    if [[ "${additional_count}" -ge 1 ]]; then
        log_info "  additionalSignedEntryTimestamps: ${additional_count} (OK)"
    else
        log_error "  additionalSignedEntryTimestamps: MISSING"
        failed=true
    fi

    [[ "${failed}" == "true" ]] && return 1
    return 0
}

# Count the cosignatures embedded in the MTCProof carried in a certificate's
# AltSignatureValue extension (OID 2.5.29.74) and print one cosigner ID per
# line. Parses the extension value (OCTET STRING wrapping a BIT STRING) then
# applies the same MTCProof wire decoding used by mtc_primary_cosigner_ids.
# Args: <cert.pem>
mtc_alt_cosigner_ids() {
    local cert_pem="$1"
    python3 - "${cert_pem}" <<'PY'
import sys, base64, struct

def read_tlv(b, off):
    tag = b[off]; off += 1
    l = b[off]; off += 1
    if l & 0x80:
        n = l & 0x7f
        l = int.from_bytes(b[off:off+n], "big"); off += n
    return tag, b[off:off+l], off + l

def decode_oid(c):
    first = c[0]; parts = [str(first // 40), str(first % 40)]
    v = 0
    for byte in c[1:]:
        v = (v << 7) | (byte & 0x7f)
        if not byte & 0x80:
            parts.append(str(v)); v = 0
    return ".".join(parts)

TARGET_OID = "2.5.29.74"  # AltSignatureValue

pem = open(sys.argv[1]).read()
der = base64.b64decode("".join(l for l in pem.splitlines() if "-----" not in l))
_, cert, _  = read_tlv(der, 0)       # outer Certificate SEQUENCE
_, tbs, _   = read_tlv(cert, 0)      # TBSCertificate

# Walk TBS fields to reach [3] EXPLICIT extensions.
off = 0
while off < len(tbs):
    tag, val, next_off = read_tlv(tbs, off)
    if tag == 0xa3:                   # [3] EXPLICIT
        _, exts, _ = read_tlv(val, 0) # SEQUENCE OF Extension
        ext_off = 0
        while ext_off < len(exts):
            _, ext, next_ext = read_tlv(exts, ext_off)
            _, oid_bytes, rest = read_tlv(ext, 0)
            if decode_oid(oid_bytes) == TARGET_OID:
                # Find extnValue OCTET STRING.
                t_off = rest
                while t_off < len(ext):
                    t, v, nt = read_tlv(ext, t_off)
                    if t == 0x04:     # OCTET STRING = extnValue
                        _, bitstr, _ = read_tlv(v, 0)  # inner BIT STRING
                        b = bitstr[1:]                 # skip unused-bits byte
                        # Parse MTCProof wire format (same as primary).
                        p = 0
                        def u16():
                            global p
                            v2 = struct.unpack(">H", b[p:p+2])[0]; p += 2; return v2
                        def u48():
                            global p
                            v2 = int.from_bytes(b[p:p+6], "big"); p += 6; return v2
                        ext_len = u16(); p += ext_len
                        u48(); u48()              # start, end
                        path_len = u16(); p += path_len
                        sigs_len = u16()
                        sigs = b[p:p+sigs_len]
                        i = 0
                        while i < len(sigs):
                            id_len = sigs[i]; i += 1
                            cid = sigs[i:i+id_len].decode(); i += id_len
                            sig_len = struct.unpack(">H", sigs[i:i+2])[0]; i += 2
                            i += sig_len
                            print(cid)
                        sys.exit(0)
                    t_off = nt
            ext_off = next_ext
    off = next_off

sys.stderr.write("AltSignatureValue extension (2.5.29.74) not found\n")
sys.exit(1)
PY
}

# Assert a leaf cert is an MTC-alt cert: primary signatureAlgorithm is classical
# (not OIDAlgMTCProof), AltSignatureAlgorithm is OIDAlgMTCProof, AltSignatureValue
# is present, and the MTCProof in AltSignatureValue carries exactly <expected>
# distinct cosignatures.
# Args: <cert_pem> <expected_cosigner_count>
assert_mtc_alt_cert() {
    local cert_pem="$1" expected="$2"
    log_info "=== Certificate Checks (MTC-alt) ==="

    local oid
    oid=$(cert_signature_algorithm_oid "${cert_pem}")
    if [[ "${oid}" != "${OID_MTC_PROOF}" ]]; then
        log_info "  signatureAlgorithm OID=${oid} (classical): OK"
    else
        log_error "  signatureAlgorithm OID=${oid} is OIDAlgMTCProof — expected classical primary"
        return 1
    fi

    local cert_text
    cert_text=$(openssl x509 -in "${cert_pem}" -noout -text 2>/dev/null)
    local failed=false

    if echo "${cert_text}" | grep -qE "${OID_ALT_SIGNATURE_ALGORITHM}|Alternative Signature Algorithm"; then
        log_info "  AltSignatureAlgorithm (${OID_ALT_SIGNATURE_ALGORITHM}): PRESENT"
    else
        log_error "  AltSignatureAlgorithm (${OID_ALT_SIGNATURE_ALGORITHM}): MISSING"
        failed=true
    fi

    if echo "${cert_text}" | grep -qE "${OID_ALT_SIGNATURE_VALUE}|Alternative Signature Value"; then
        log_info "  AltSignatureValue (${OID_ALT_SIGNATURE_VALUE}): PRESENT"
    else
        log_error "  AltSignatureValue (${OID_ALT_SIGNATURE_VALUE}): MISSING"
        failed=true
    fi

    # Confirm AltSignatureAlgorithm carries OIDAlgMTCProof, not a classical OID.
    # asn1parse -strparse at the extnValue OCTET STRING offset parses the inner
    # AlgorithmIdentifier, giving the OID in dotted form even for unknown values.
    local alt_sig_alg_oid offset
    offset=$(openssl asn1parse -in "${cert_pem}" | awk -F: '
        /OBJECT.*(2\.5\.29\.73|id-ce-altSignatureAlgorithm|X509v3 Alternative Signature Algorithm)/ { found=1; next }
        found && /BOOLEAN/      { next }
        found && /OCTET STRING/ { print $1+0; exit }
    ')
    if [[ -z "${offset}" ]]; then
        alt_sig_alg_oid="NOT_FOUND"
    else
        alt_sig_alg_oid=$(openssl asn1parse -in "${cert_pem}" -strparse "${offset}" | \
            awk -F: '/prim: OBJECT/{ v=$NF; gsub(/^[[:space:]]+|[[:space:]]+$/, "", v); print v; exit }')
    fi
    if [[ "${alt_sig_alg_oid}" == "${OID_MTC_PROOF}" ]]; then
        log_info "  AltSignatureAlgorithm OID=${alt_sig_alg_oid} (OIDAlgMTCProof): OK"
    else
        log_error "  AltSignatureAlgorithm OID=${alt_sig_alg_oid}, want ${OID_MTC_PROOF}"
        failed=true
    fi

    [[ "${failed}" == "true" ]] && return 1

    local ids count distinct
    ids=$(mtc_alt_cosigner_ids "${cert_pem}")
    count=$(echo "${ids}" | grep -c . || true)
    distinct=$(echo "${ids}" | sort -u | grep -c . || true)
    if [[ "${count}" -eq "${expected}" && "${distinct}" -eq "${expected}" ]]; then
        log_info "  AltSignatureValue MTCProof cosignatures: ${count} distinct (OK)"
    else
        log_error "  AltSignatureValue MTCProof cosignatures: ${count} (${distinct} distinct), want ${expected}"
        return 1
    fi
}
