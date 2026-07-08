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

# E2E Test Environment Setup
# Generates keys and starts the docker-compose stack.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT_DIR="$(dirname "${SCRIPT_DIR}")"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/common.sh"

KEYS_DIR="${SCRIPT_DIR}/keys"
TEST_ARTIFACTS_DIR="${SCRIPT_DIR}/test-artifacts"
# ── Prereq check ────────────────────────────────────────────────────────────

GITHUB_ORG="signed-sealed-delivered"

REQUIRED_REPOS=(cosign rekor fulcio protobuf-specs sigstore sigstore-go ctlog-tiles tessera)

REQUIRED_BRANCH="full-x509"

check_prereqs() {
    log_info "Checking prerequisites..."
    local missing=()
    for cmd in docker openssl curl jq; do
        if ! command -v "$cmd" &>/dev/null; then
            missing+=("$cmd")
        fi
    done

    local repos_ok=true
    for repo in "${REQUIRED_REPOS[@]}"; do
        local dir="${ROOT_DIR}/${repo}"
        local url="git@github.com:${GITHUB_ORG}/${repo}.git"

        if [[ ! -d "${dir}" ]]; then
            log_warn "Required repo '${repo}' not found at ${dir}"
            read -r -p "  Clone ${url} (branch ${REQUIRED_BRANCH})? [y/N] " answer
            if [[ "${answer,,}" == "y" ]]; then
                git clone --branch "${REQUIRED_BRANCH}" "${url}" "${dir}" \
                    || { log_error "Failed to clone ${repo}"; repos_ok=false; continue; }
                log_info "Cloned ${repo} (${REQUIRED_BRANCH})"
            else
                log_error "Cannot proceed without ${repo}"
                repos_ok=false
            fi
        else
            local current_branch
            current_branch=$(git -C "${dir}" rev-parse --abbrev-ref HEAD 2>/dev/null || echo "")
            if [[ "${current_branch}" != "${REQUIRED_BRANCH}" ]]; then
                log_warn "${repo} is on branch '${current_branch}', expected '${REQUIRED_BRANCH}'"
                read -r -p "  Switch ${repo} to branch ${REQUIRED_BRANCH}? [y/N] " answer
                if [[ "${answer,,}" == "y" ]]; then
                    git -C "${dir}" checkout "${REQUIRED_BRANCH}" \
                        || { log_error "Failed to switch ${repo} to ${REQUIRED_BRANCH}"; repos_ok=false; continue; }
                    log_info "Switched ${repo} to ${REQUIRED_BRANCH}"
                else
                    log_warn "Continuing with ${repo} on '${current_branch}' — build/test may fail"
                fi
            fi
        fi
    done

    if [[ "${repos_ok}" != "true" ]]; then
        log_error "One or more required repos are missing; aborting"
        exit 1
    fi

    if [[ ! -f "${COSIGN_BINARY}" ]]; then
        log_warn "cosign_pq binary not found at ${COSIGN_BINARY}"
        read -r -p "  Build it now (make cosign cosign_pq in ${ROOT_DIR}/cosign)? [y/N] " answer
        if [[ "${answer,,}" == "y" ]]; then
            make -C "${ROOT_DIR}/cosign" cosign cosign_pq \
                || { log_error "Failed to build cosign"; missing+=("cosign_pq"); }
        else
            missing+=("cosign_pq (expected at ${COSIGN_BINARY})")
        fi
    fi
    if [[ ! -f "${ROOT_DIR}/fulcio/gen-dual-key-ca" ]]; then
        log_warn "gen-dual-key-ca binary not found at ${ROOT_DIR}/fulcio/gen-dual-key-ca"
        read -r -p "  Build it now (make gen-dual-key-ca in ${ROOT_DIR}/fulcio)? [y/N] " answer
        if [[ "${answer,,}" == "y" ]]; then
            make -C "${ROOT_DIR}/fulcio" gen-dual-key-ca \
                || { log_error "Failed to build gen-dual-key-ca"; missing+=("gen-dual-key-ca"); }
        else
            missing+=("gen-dual-key-ca (expected at ${ROOT_DIR}/fulcio/gen-dual-key-ca)")
        fi
    fi
    if [[ ! -f "${ROOT_DIR}/ctlog-tiles/genkey" ]]; then
        log_warn "ctlog-tiles/genkey binary not found"
        read -r -p "  Build it now (make genkey in ${ROOT_DIR}/ctlog-tiles)? [y/N] " answer
        if [[ "${answer,,}" == "y" ]]; then
            make -C "${ROOT_DIR}/ctlog-tiles" genkey \
                || { log_error "Failed to build ctlog-tiles/genkey"; missing+=("ctlog-tiles/genkey"); }
        else
            missing+=("ctlog-tiles/genkey (expected at ${ROOT_DIR}/ctlog-tiles/genkey)")
        fi
    fi
    if [[ ${#missing[@]} -gt 0 ]]; then
        log_error "Missing required tools: ${missing[*]}"
        exit 1
    fi
    log_info "All prerequisites satisfied"
}

# ── Key generation ───────────────────────────────────────────────────────────

gen_ecdsa_key() {
    local path="$1" label="$2" curve="${3:-P-384}"
    if [[ ! -f "${path}" ]]; then
        openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:${curve}" -out "${path}"
        log_info "Generated ${label} (${curve})"
    else
        log_info "Using existing ${label}"
    fi
}

gen_mldsa_key() {
    local path="$1" label="$2"
    if [[ ! -f "${path}" ]]; then
        if openssl genpkey -algorithm ML-DSA-87 -out "${path}" 2>/dev/null; then
            log_info "Generated ${label}"
        else
            log_warn "Could not generate ML-DSA-87 key (requires OpenSSL 3.5+)"
            return 1
        fi
    else
        log_info "Using existing ${label}"
    fi
}

generate_keys() {
    log_info "Generating signing keys..."
    mkdir -p "${KEYS_DIR}"

    log_info "OpenSSL version: $(openssl version | awk '{print $2}')"

    gen_ecdsa_key "${KEYS_DIR}/ca-ecdsa.pem"  "Fulcio CA ECDSA key"
    gen_mldsa_key "${KEYS_DIR}/ca-mldsa.pem" "Fulcio CA ML-DSA key" || {
        log_error "ML-DSA key generation failed; cannot create dual-key CA certificate"
        exit 1
    }

    # --- Fulcio fileca self-signed dual-key CA certificate ---
    # The raw ML-DSA cosigner key is stored directly in SubjectAltPublicKeyInfo.
    # The verifier reconstructs the MTCTrustAnchor from that key plus the log
    # origin sourced from the trusted root (CertificateAuthority.uri), so no
    # MTC-specific data is encoded into the certificate.
    if [[ ! -f "${KEYS_DIR}/ca-cert.pem" ]]; then
        "${ROOT_DIR}/fulcio/gen-dual-key-ca" \
            -primary-key="${KEYS_DIR}/ca-ecdsa.pem" \
            -alt-key="${KEYS_DIR}/ca-mldsa.pem" \
            -out="${KEYS_DIR}/ca-cert.pem"
        log_info "Generated Fulcio dual-key CA certificate (raw alt key in SubjectAltPublicKeyInfo)"
    else
        log_info "Using existing Fulcio CA certificate"
    fi

    gen_ecdsa_key "${KEYS_DIR}/rekor-ecdsa.pem" "Rekor ECDSA key"        "P-256"
    gen_mldsa_key "${KEYS_DIR}/rekor-mldsa.pem" "Rekor ML-DSA key"         || log_warn "Rekor multi-signer SETs will not be available"

    # --- CT log keys (note signer for tessera checkpoints + ECDSA for SCT/STH) ---
    local ctlog_keys_dir="${KEYS_DIR}/ctlog"
    mkdir -p "${ctlog_keys_dir}"
    if [[ ! -f "${ctlog_keys_dir}/note.key" ]]; then
        "${ROOT_DIR}/ctlog-tiles/genkey" \
            --origin pqdemo-ctlog \
            --out-dir "${ctlog_keys_dir}"
        log_info "Generated CT log note + ECDSA keys"
    else
        log_info "Using existing CT log keys"
    fi
    gen_mldsa_key "${ctlog_keys_dir}/mldsa.pem" "CT log ML-DSA key" || log_warn "CT log ML-DSA SCTs will not be available"
    if [[ -f "${ctlog_keys_dir}/mldsa.pem" ]] && [[ ! -f "${ctlog_keys_dir}/mldsa.pub.pem" ]]; then
        openssl pkey -in "${ctlog_keys_dir}/mldsa.pem" -pubout -out "${ctlog_keys_dir}/mldsa.pub.pem" 2>/dev/null \
            && log_info "Extracted CT log ML-DSA public key"
    fi

    # --- TLS certs for CT log server (self-signed, local CA) ---
    local tls_dir="${ctlog_keys_dir}/tls"
    mkdir -p "${tls_dir}"
    if [[ ! -f "${tls_dir}/tls.key" ]]; then
        openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 \
            -out "${tls_dir}/ca.key" 2>/dev/null
        openssl req -new -x509 -key "${tls_dir}/ca.key" \
            -out "${tls_dir}/ca.crt" -days 3650 \
            -subj "/CN=CT Log CA" \
            -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null
        openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 \
            -out "${tls_dir}/tls.key" 2>/dev/null
        openssl req -new -key "${tls_dir}/tls.key" \
            -out "${tls_dir}/tls.csr" \
            -subj "/CN=ctlog-tiles" 2>/dev/null
        openssl x509 -req -in "${tls_dir}/tls.csr" \
            -CA "${tls_dir}/ca.crt" -CAkey "${tls_dir}/ca.key" \
            -CAcreateserial -out "${tls_dir}/tls.crt" -days 3650 \
            -extfile <(printf "subjectAltName=DNS:ctlog-tiles,DNS:ctlog-mtc,DNS:localhost,IP:127.0.0.1") 2>/dev/null
        rm -f "${tls_dir}/tls.csr" "${tls_dir}/ca.key" "${tls_dir}/ca.srl"
        log_info "Generated CT log TLS certificates"
    else
        log_info "Using existing CT log TLS certificates"
    fi

    # --- CT log MTC (second CT log for MTC Fulcio instances, MTC batch signing with ML-DSA cosigner) ---
    local ctlog_mtc_keys_dir="${KEYS_DIR}/ctlog-mtc"
    mkdir -p "${ctlog_mtc_keys_dir}"
    if [[ ! -f "${ctlog_mtc_keys_dir}/note.key" ]]; then
        "${ROOT_DIR}/ctlog-tiles/genkey" \
            --origin pqdemo-ctlog-mtc \
            --out-dir "${ctlog_mtc_keys_dir}"
        log_info "Generated CT log MTC note + ECDSA keys (primary SCT signing)"
    else
        log_info "Using existing CT log MTC keys"
    fi
    gen_mldsa_key "${ctlog_mtc_keys_dir}/mtc-cosigner.pem" "CT log MTC cosigner key"
    if [[ ! -f "${ctlog_mtc_keys_dir}/mtc-cosigner.pub.pem" ]]; then
        openssl pkey -in "${ctlog_mtc_keys_dir}/mtc-cosigner.pem" -pubout \
            -out "${ctlog_mtc_keys_dir}/mtc-cosigner.pub.pem" 2>/dev/null \
            && log_info "Extracted CT log MTC cosigner public key"
    fi

    log_info "=== Key summary ==="
    log_info "  Fulcio CA ECDSA:     keys/ca-ecdsa.pem"
    log_info "  Fulcio CA ML-DSA:    keys/ca-mldsa.pem"
    log_info "  Fulcio CA cert:      keys/ca-cert.pem (dual-key)"
    log_info "  Rekor ECDSA:         keys/rekor-ecdsa.pem"
    log_info "  Rekor ML-DSA:        keys/rekor-mldsa.pem $([ -f "${KEYS_DIR}/rekor-mldsa.pem" ] || echo '(MISSING)')"
    log_info "  CT log note key:     keys/ctlog/note.key (keys/ctlog/note.pub)"
    log_info "  CT log ECDSA:        keys/ctlog/ecdsa.pem (keys/ctlog/ecdsa.pub.pem)"
    log_info "  CT log ML-DSA:       keys/ctlog/mldsa.pem (keys/ctlog/mldsa.pub.pem) $([ -f "${ctlog_keys_dir}/mldsa.pem" ] || echo '(MISSING)')"
    log_info "  CT log TLS:          keys/ctlog/tls/ca.crt, keys/ctlog/tls/tls.crt"
}

# ── Stack startup ────────────────────────────────────────────────────────────

wait_for_service() {
    local name="$1" url="$2" compose_service="$3"
    shift 3
    log_info "Waiting for ${name}..."
    for i in {1..30}; do
        if curl -sf "$@" "${url}" > /dev/null 2>&1; then
            log_info "${name} is ready"
            return
        fi
        [[ $i -eq 30 ]] && { log_error "${name} did not become ready"; ${DOCKER_COMPOSE} -p pqdemo logs "${compose_service}"; exit 1; }
        sleep 2
    done
}

start_stack() {
    log_info "Starting pqdemo docker-compose stack..."
    cd "${SCRIPT_DIR}"
    ${DOCKER_COMPOSE} -p pqdemo up -d --build

    wait_for_service "Dex"                  http://localhost:8888/auth/healthz         dex-idp
    wait_for_service "Rekor".               http://localhost:3000/api/v1/log/publicKey rekor-server
    wait_for_service "Fulcio"               http://localhost:5555/healthz              fulcio-server
    wait_for_service "Fulcio (MTC-primary)" http://localhost:5560/healthz              fulcio-mtc-primary-server
    wait_for_service "Fulcio (MTC-dual)"    http://localhost:5556/healthz              fulcio-mtc-dual-server
    wait_for_service "Fulcio (MTC-alt)"     http://localhost:5558/healthz              fulcio-mtc-alt-server
    wait_for_service "CT log"               https://localhost:6962/ct/v1/get-sth       ctlog-tiles -k
    wait_for_service "CT log MTC"           https://localhost:6963/ct/v1/get-sth       ctlog-mtc -k

    log_info "All services are healthy"
}

# ── Trust config ─────────────────────────────────────────────────────────────

create_trust_config() {
    log_info "Creating trusted root and signing config..."
    local trust_dir="${TEST_ARTIFACTS_DIR}/trust"
    mkdir -p "${trust_dir}"

    # Fulcio root certificate
    curl -s http://localhost:5555/api/v1/rootCert > "${trust_dir}/root.pem"

    # Rekor public keys
    local rekor_keys_json
    rekor_keys_json=$(curl -s http://localhost:3000/api/v1/log/publicKeys 2>/dev/null)
    local rekor_keys_count
    rekor_keys_count=$(echo "${rekor_keys_json}" | jq 'length' 2>/dev/null || echo "0")

    if [[ "${rekor_keys_count}" -ge 1 ]]; then
        echo "${rekor_keys_json}" | jq -r '.[0]' > "${trust_dir}/rekor-pub-1.pem"
    fi
    if [[ "${rekor_keys_count}" -ge 2 ]]; then
        echo "${rekor_keys_json}" | jq -r '.[1]' > "${trust_dir}/rekor-pub-2.pem"
        log_info "Rekor has ${rekor_keys_count} signing keys (multi-signer mode confirmed)"
    fi

    if ! grep -q "BEGIN PUBLIC KEY" "${trust_dir}/rekor-pub-1.pem" 2>/dev/null; then
        curl -s http://localhost:3000/api/v1/log/publicKey > "${trust_dir}/rekor-pub-1.pem"
    fi

    # Build rekor args — include both signing keys when available.
    # The ECDSA key goes into tlogs (hard-fail on unknown by all clients); the
    # ML-DSA key goes into extended_tlogs (old clients ignore it entirely).
    local rekor_args="--rekor=url=http://localhost:3000,public-key=${trust_dir}/rekor-pub-1.pem,start-time=2026-01-01T00:00:00Z"
    if [[ -f "${trust_dir}/rekor-pub-2.pem" ]] && \
       grep -q "BEGIN PUBLIC KEY" "${trust_dir}/rekor-pub-2.pem" 2>/dev/null; then
        rekor_args="${rekor_args} --extended-rekor=url=http://localhost:3000,public-key=${trust_dir}/rekor-pub-2.pem,start-time=2026-01-01T00:00:00Z"
    fi

    # Fetch root certificates from all Fulcio instances.
    curl -s http://localhost:5560/api/v1/rootCert > "${trust_dir}/root-mtc-primary.pem"
    curl -s http://localhost:5556/api/v1/rootCert > "${trust_dir}/root-mtc-dual.pem"
    curl -s http://localhost:5558/api/v1/rootCert > "${trust_dir}/root-mtc-alt.pem"

    local ctlog_pub="${KEYS_DIR}/ctlog/ecdsa.pub.pem"
    local ctlog_mldsa_pub="${KEYS_DIR}/ctlog/mldsa.pub.pem"
    local ctlog_mtc_pub="${KEYS_DIR}/ctlog-mtc/ecdsa.pub.pem"

    # Build ctfe args for the standard Fulcio (ctlog-tiles: ECDSA + ML-DSA).
    local ctfe_args="--ctfe=url=https://localhost:6962,public-key=${ctlog_pub},start-time=2026-01-01T00:00:00Z"
    if [[ -f "${ctlog_mldsa_pub}" ]]; then
        ctfe_args="${ctfe_args} --ctfe=url=https://localhost:6962,public-key=${ctlog_mldsa_pub},start-time=2026-01-01T00:00:00Z"
    fi

    # Build ctfe args for MTC Fulcio instances (ctlog-mtc: ECDSA primary SCT key only).
    local ctfe_mtc_args=""
    if [[ -f "${ctlog_mtc_pub}" ]]; then
        ctfe_mtc_args="--ctfe=url=https://localhost:6963,public-key=${ctlog_mtc_pub},start-time=2026-01-01T00:00:00Z"
    fi

    # shellcheck disable=SC2086
    "${COSIGN_BINARY}" trusted-root create \
        --fulcio="url=http://localhost:5555,certificate-chain=${trust_dir}/root.pem" \
        --fulcio="url=https://pqdemo.example/mtc-primary,certificate-chain=${trust_dir}/root-mtc-primary.pem" \
        --fulcio="url=https://pqdemo.example/mtc-dual,certificate-chain=${trust_dir}/root-mtc-dual.pem" \
        --fulcio="url=https://pqdemo.example/mtc-alt,certificate-chain=${trust_dir}/root-mtc-alt.pem" \
        ${rekor_args} \
        ${ctfe_args} \
        --out="${trust_dir}/trusted-root.json"

    # shellcheck disable=SC2086
    "${COSIGN_BINARY}" trusted-root create \
        --fulcio="url=https://pqdemo.example/mtc-primary,certificate-chain=${trust_dir}/root-mtc-primary.pem" \
        --fulcio="url=https://pqdemo.example/mtc-dual,certificate-chain=${trust_dir}/root-mtc-dual.pem" \
        --fulcio="url=https://pqdemo.example/mtc-alt,certificate-chain=${trust_dir}/root-mtc-alt.pem" \
        ${rekor_args} \
        ${ctfe_mtc_args} \
        --out="${trust_dir}/trusted-root-mtc.json"

    "${COSIGN_BINARY}" signing-config create \
        --fulcio="url=http://localhost:5555,api-version=1,start-time=2026-01-01T00:00:00Z,operator=pqdemo" \
        --rekor="url=http://localhost:3000,api-version=1,start-time=2026-01-01T00:00:00Z,operator=pqdemo" \
        --rekor-config=ANY \
        --out="${trust_dir}/signing-config.json"

    "${COSIGN_BINARY}" signing-config create \
        --fulcio="url=http://localhost:5560,api-version=1,start-time=2026-01-01T00:00:00Z,operator=pqdemo-mtc-primary" \
        --rekor="url=http://localhost:3000,api-version=1,start-time=2026-01-01T00:00:00Z,operator=pqdemo" \
        --rekor-config=ANY \
        --out="${trust_dir}/signing-config-mtc-primary.json"

    "${COSIGN_BINARY}" signing-config create \
        --fulcio="url=http://localhost:5556,api-version=1,start-time=2026-01-01T00:00:00Z,operator=pqdemo-mtc-dual" \
        --rekor="url=http://localhost:3000,api-version=1,start-time=2026-01-01T00:00:00Z,operator=pqdemo" \
        --rekor-config=ANY \
        --out="${trust_dir}/signing-config-mtc-dual.json"

    "${COSIGN_BINARY}" signing-config create \
        --fulcio="url=http://localhost:5558,api-version=1,start-time=2026-01-01T00:00:00Z,operator=pqdemo-mtc-alt" \
        --rekor="url=http://localhost:3000,api-version=1,start-time=2026-01-01T00:00:00Z,operator=pqdemo" \
        --rekor-config=ANY \
        --out="${trust_dir}/signing-config-mtc-alt.json"

    log_info "Trust configuration written to test-artifacts/trust/"
}

# ── Main ──────────────────────────────────────────────────────────────────────

main() {
    log_info "=== E2E Test Environment Setup ==="

    check_prereqs
    generate_keys
    start_stack
    create_trust_config

    log_info "=== Setup complete ==="
    log_info "Run individual tests:"
    log_info "  ./test-tlog.sh"
    log_info "  ./test-dual-key.sh"
    log_info "  ./test-mtc-primary.sh"
    log_info "  ./test-mtc-dual.sh"
    log_info "  ./test-mtc-alt.sh"
    log_info "Or run all: ./run-all-tests.sh"
    log_info "Teardown: ./teardown-env.sh"
}

main "$@"
