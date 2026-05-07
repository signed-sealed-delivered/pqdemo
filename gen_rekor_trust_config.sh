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

# Generate trusted_root.json for local Rekor v2
# Supports single or multiple public keys (e.g., Ed25519 + ML-DSA hybrid)

set -euo pipefail

# ── Logging ──────────────────────────────────────────────────────────────────

log_info()  { echo -e "\033[0;32m[INFO]\033[0m  $*" >&2; }
log_warn()  { echo -e "\033[0;33m[WARN]\033[0m  $*" >&2; }
log_error() { echo -e "\033[0;31m[ERROR]\033[0m $*" >&2; }

# ── Defaults ─────────────────────────────────────────────────────────────────

PUBKEY_FILES=()
HOSTNAME="localhost"
BASE_URL="http://localhost:3000"
OUTPUT_DIR="."
TRUSTED_ROOT_FILE="trusted-root.json"

# ── Usage ────────────────────────────────────────────────────────────────────

usage() {
    cat <<EOF
Usage: $0 [OPTIONS] <public_key_file> [<public_key_file2> ...]

Generate trusted_root.json for a local Rekor v2 instance.

OPTIONS:
  --hostname <name>      Checkpoint origin (default: localhost)
  --base-url <url>       Rekor base URL (default: http://localhost:3000)
  --output-dir <dir>     Output directory (default: current directory)
  --help, -h             Show this help message

ARGUMENTS:
  public_key_file        One or more public key PEM files (Ed25519, ECDSA, RSA, ML-DSA)

EXAMPLES:
  # Single Ed25519 key:
  $0 rekor-ed25519-pub.pem

  # Hybrid ECDSA + ML-DSA keys:
  $0 --hostname localhost rekor-ecdsa-pub.pem rekor-mldsa-pub.pem

  # Custom output directory:
  $0 --output-dir ./config rekor-ed25519-pub.pem

SUPPORTED KEY TYPES:
  - Ed25519 (PKIX_ED25519) - Recommended for cosign v3.0.5+
  - ECDSA P-256 (PKIX_ECDSA_P256_SHA_256)
  - RSA (PKIX_RSA_PKCS1V15_2048_SHA256)
  - ML-DSA-65 (ML_DSA_65) - Post-quantum
  - ML-DSA-87 (ML_DSA_87) - Post-quantum

KEY ID COMPUTATION:
  Ed25519:  SHA-256(origin || 0x0A || 0x01 || 32-byte-key)
  ECDSA:    SHA-256(DER-encoded-key)  [no origin]
  RSA:      SHA-256(origin || 0x0A || 0xFF || "PKIX-RSA-PKCS#1v1.5" || DER-key)
  ML-DSA:   SHA-256(origin || 0x0A || 0x06 || raw-key)

EOF
}

# ── Argument parsing ─────────────────────────────────────────────────────────

parse_args() {
    while [[ $# -gt 0 ]]; do
        case $1 in
            --hostname)
                HOSTNAME="$2"
                shift 2
                ;;
            --base-url)
                BASE_URL="$2"
                shift 2
                ;;
            --output-dir)
                OUTPUT_DIR="$2"
                shift 2
                ;;
            --help|-h)
                usage
                exit 0
                ;;
            -*)
                log_error "Unknown option: $1"
                usage
                exit 1
                ;;
            *)
                if [[ -f "$1" ]]; then
                    PUBKEY_FILES+=("$1")
                else
                    log_error "File not found: $1"
                    exit 1
                fi
                shift
                ;;
        esac
    done

    if [[ ${#PUBKEY_FILES[@]} -eq 0 ]]; then
        log_error "At least one public key file is required"
        usage
        exit 1
    fi
}

# ── Key ID computation ───────────────────────────────────────────────────────

compute_key_id() {
    local pubkey_file="$1"
    local pubkey_der_b64 pubkey_der key_type key_algo key_id raw_key

    # Extract public key in DER format
    pubkey_der_b64=$(openssl pkey -pubin -in "${pubkey_file}" -outform DER | base64 -w0)
    pubkey_der=$(openssl pkey -pubin -in "${pubkey_file}" -outform DER | xxd -p | tr -d '\n')

    # Detect key type by OID in DER structure
    if [[ "${pubkey_der}" =~ 06032b6570 ]]; then
        # Ed25519 OID: 1.3.101.112
        key_type="PKIX_ED25519"
        key_algo="Ed25519"

        # Extract raw 32-byte key (last 64 hex chars)
        raw_key=$(echo "${pubkey_der}" | grep -o '[0-9a-f]\{64\}$')

        # Compute: SHA-256(origin || 0x0A || 0x01 || 32-byte-key)
        key_id=$({
            echo -n "${HOSTNAME}"
            echo -ne '\x0A\x01'
            echo "${raw_key}" | xxd -r -p
        } | sha256sum | cut -d' ' -f1 | xxd -r -p | base64 -w0)

    elif [[ "${pubkey_der}" =~ 06082a8648ce3d030107 ]]; then
        # ECDSA P-256 OID: 1.2.840.10045.3.1.7
        key_type="PKIX_ECDSA_P256_SHA_256"
        key_algo="ECDSA P-256"

        # Compute: SHA-256(DER-encoded-key) — NO origin
        key_id=$(echo "${pubkey_der}" | xxd -r -p | sha256sum | cut -d' ' -f1 | xxd -r -p | base64 -w0)

    elif [[ "${pubkey_der}" =~ 06092a864886f70d010101 ]]; then
        # RSA OID: 1.2.840.113549.1.1.1
        key_type="PKIX_RSA_PKCS1V15_2048_SHA256"
        key_algo="RSA"

        # Compute: SHA-256(origin || 0x0A || 0xFF || "PKIX-RSA-PKCS#1v1.5" || DER-key)
        key_id=$({
            echo -n "${HOSTNAME}"
            echo -ne '\x0A\xFF'
            echo -n "PKIX-RSA-PKCS#1v1.5"
            echo "${pubkey_der}" | xxd -r -p
        } | sha256sum | cut -d' ' -f1 | xxd -r -p | base64 -w0)

    elif [[ "${pubkey_der}" =~ 060960864801650304031[12] ]]; then
        # ML-DSA OID: 2.16.840.1.101.3.4.3.17 (ML-DSA-65) or .18 (ML-DSA-87)
        # Note: OpenSSL has a bug where it sometimes generates ML-DSA-65 keys with ML-DSA-87 OID
        # We detect the actual key size to determine the correct type

        # Try to extract ML-DSA-65 key (1952 bytes = 3904 hex chars)
        # Structure: ... 03 82 07 a1 00 [1952-byte key]
        raw_key=$(echo "${pubkey_der}" | grep -oP '(?<=038207a100)[0-9a-f]+' || echo "${pubkey_der}" | grep -oP '[0-9a-f]{3904}$')

        if [[ ${#raw_key} -eq 3904 ]]; then
            # ML-DSA-65 (1952 bytes = 3904 hex chars)
            key_type="ML_DSA_65"
            key_algo="ML-DSA-65"
        else
            # Try ML-DSA-87 (2592 bytes = 5184 hex chars)
            # Structure: ... 03 82 0a 21 00 [2592-byte key]
            raw_key=$(echo "${pubkey_der}" | grep -oP '(?<=03820a2100)[0-9a-f]+' || echo "${pubkey_der}" | grep -oP '[0-9a-f]{5184}$')

            if [[ ${#raw_key} -eq 5184 ]]; then
                # ML-DSA-87 (2592 bytes = 5184 hex chars)
                key_type="ML_DSA_87"
                key_algo="ML-DSA-87"
            else
                log_error "Invalid ML-DSA key size in ${pubkey_file}"
                log_error "Expected 3904 hex chars (ML-DSA-65) or 5184 hex chars (ML-DSA-87), got ${#raw_key}"
                return 1
            fi
        fi

        # Compute: SHA-256(origin || 0x0A || 0x06 || raw-key)
        key_id=$({
            echo -n "${HOSTNAME}"
            echo -ne '\x0A\x06'
            echo "${raw_key}" | xxd -r -p
        } | sha256sum | cut -d' ' -f1 | xxd -r -p | base64 -w0)

    else
        log_error "Unknown key type in ${pubkey_file}"
        log_error "Supported: Ed25519, ECDSA P-256, RSA, ML-DSA-65, ML-DSA-87"
        return 1
    fi

    # Return as JSON (stdout capture)
    cat <<EOF
{
    "file": "${pubkey_file}",
    "algo": "${key_algo}",
    "type": "${key_type}",
    "key_id": "${key_id}",
    "der_b64": "${pubkey_der_b64}"
}
EOF
}

# ── Trust root generation ────────────────────────────────────────────────────

generate_trust_root() {
    local valid_from
    valid_from=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

    log_info "Generating trusted_root.json..."
    log_info "  Base URL: ${BASE_URL}"
    log_info "  Hostname: ${HOSTNAME}"
    log_info "  Keys: ${#PUBKEY_FILES[@]}"

    local tlog_entries=()
    local key_info

    for pubkey_file in "${PUBKEY_FILES[@]}"; do
        log_info "Processing: ${pubkey_file}"

        if ! key_info=$(compute_key_id "${pubkey_file}"); then
            log_error "Failed to process ${pubkey_file}"
            return 1
        fi

        local algo type key_id der_b64
        algo=$(echo "${key_info}" | jq -r '.algo')
        type=$(echo "${key_info}" | jq -r '.type')
        key_id=$(echo "${key_info}" | jq -r '.key_id')
        der_b64=$(echo "${key_info}" | jq -r '.der_b64')

        log_info "  → ${algo} (${type})"
        log_info "  → Key ID: ${key_id}"

        tlog_entries+=("$(cat <<EOF
      {
         "baseUrl":"${BASE_URL}",
         "hashAlgorithm":"SHA2_256",
         "publicKey":{
            "rawBytes":"${der_b64}",
            "keyDetails":"${type}",
            "validFor":{
               "start":"${valid_from}"
            }
         },
         "logId":{
            "keyId":"${key_id}"
         },
         "operator":"local-test"
      }
EOF
        )")
    done

    mkdir -p "${OUTPUT_DIR}"

    # Generate JSON with proper comma separation
    {
        echo "{"
        echo '   "mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1",'
        echo '   "tlogs":['

        for i in "${!tlog_entries[@]}"; do
            if [[ $i -lt $((${#tlog_entries[@]} - 1)) ]]; then
                # Not the last entry - add comma at the end
                echo "${tlog_entries[$i]}" | sed '$ s/$/,/'
            else
                # Last entry - no comma
                echo "${tlog_entries[$i]}"
            fi
        done

        echo "   ]"
        echo "}"
    } > "${OUTPUT_DIR}/${TRUSTED_ROOT_FILE}"

    log_info "✅ Created: ${OUTPUT_DIR}/${TRUSTED_ROOT_FILE}"
}

# ── Summary ──────────────────────────────────────────────────────────────────

print_summary() {
    log_info ""
    log_info "=== Configuration Summary ==="
    log_info "Output file:"
    log_info "  ${OUTPUT_DIR}/${TRUSTED_ROOT_FILE}"
    log_info ""
    log_info "Start Rekor server:"
    log_info "  ./rekor-server-posix-pqc serve \\"
    log_info "    --hostname=${HOSTNAME} \\"
    log_info "    --storage-dir=./test-storage \\"
    log_info "    --signer-filepath=<private_key.pem> \\"
    log_info "    --http-port=$(echo "${BASE_URL}" | grep -oP ':\K[0-9]+' || echo 3000) \\"
    log_info "    --grpc-port=3001"
    log_info ""
    log_info "This trusted-root.json contains Rekor tlog entries only."
    log_info "For full trust config, merge with Fulcio CA entries."
    log_info ""

    # Validate JSON
    if command -v jq &>/dev/null; then
        log_info "Validating JSON..."
        jq '.' "${OUTPUT_DIR}/${TRUSTED_ROOT_FILE}" > /dev/null && log_info "  ✓ trusted-root.json is valid"
    fi
}

# ── Main ─────────────────────────────────────────────────────────────────────

main() {
    log_info "=== Rekor v2 Trusted Root Generator ==="

    parse_args "$@"
    generate_trust_root
    print_summary

    log_info "=== Done ==="
}

main "$@"
