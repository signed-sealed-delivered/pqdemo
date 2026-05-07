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
COSIGN_BINARY="${COSIGN_BINARY:-${ROOT_DIR}/cosign/cosign}"

# Mode: v1 (default) or tiles
MODE="${1:-v1}"

# ── Prereq check ────────────────────────────────────────────────────────────

GITHUB_ORG="signed-sealed-delivered"

REQUIRED_REPOS=(cosign rekor fulcio protobuf-specs sigstore sigstore-go)

REQUIRED_BRANCH="securitycon"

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
        log_warn "cosign binary not found at ${COSIGN_BINARY}"
        read -r -p "  Build it now (make cosign-pq-circl in ${ROOT_DIR}/cosign)? [y/N] " answer
        if [[ "${answer,,}" == "y" ]]; then
            make -C "${ROOT_DIR}/cosign" cosign-pq-circl \
                || { log_error "Failed to build cosign"; missing+=("cosign"); }
        else
            missing+=("cosign (expected at ${COSIGN_BINARY})")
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
        if openssl genpkey -algorithm ML-DSA-65 -out "${path}" 2>/dev/null; then
            log_info "Generated ${label}"
        else
            log_warn "Could not generate ML-DSA-65 key (requires OpenSSL 3.5+)"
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

    # For tiles mode, also generate Ed25519 Rekor signing key
    if [[ "${MODE}" == "tiles" ]]; then
        if [[ ! -f "${KEYS_DIR}/rekor-ed25519.pem" ]]; then
            openssl genpkey -algorithm Ed25519 -out "${KEYS_DIR}/rekor-ed25519.pem" 2>/dev/null
            openssl pkey -in "${KEYS_DIR}/rekor-ed25519.pem" -pubout \
                -out "${KEYS_DIR}/rekor-ed25519-pub.pem" 2>/dev/null
            log_info "Generated Rekor Ed25519 key pair for tiles mode"
        else
            log_info "Using existing Rekor Ed25519 key"
            if [[ ! -f "${KEYS_DIR}/rekor-ed25519-pub.pem" ]]; then
                openssl pkey -in "${KEYS_DIR}/rekor-ed25519.pem" -pubout \
                    -out "${KEYS_DIR}/rekor-ed25519-pub.pem" 2>/dev/null
            fi
        fi
    fi

    # --- Fulcio fileca self-signed CA certificate ---
    if [[ ! -f "${KEYS_DIR}/ca-cert.pem" ]]; then
        openssl req -new -x509 -key "${KEYS_DIR}/ca-ecdsa.pem" \
            -out "${KEYS_DIR}/ca-cert.pem" \
            -days 365 \
            -subj "/CN=E2E Test CA/O=Sigstore/C=US" \
            -addext "basicConstraints=critical,CA:TRUE" \
            -addext "keyUsage=critical,keyCertSign,cRLSign"
        log_info "Generated Fulcio CA certificate"
    else
        log_info "Using existing Fulcio CA certificate"
    fi

    # --- Fulcio alt key (ML-DSA-65) for hybrid X.509 certs ---
    if ! gen_mldsa_key "${KEYS_DIR}/ca-mldsa.pem" "Fulcio CA ML-DSA key"; then
        log_warn "Hybrid certificate mode will not be available"
        touch "${KEYS_DIR}/.no-pq-keys"
    fi
    # Extract ML-DSA public key (needed for trusted root)
    if [[ -f "${KEYS_DIR}/ca-mldsa.pem" && ! -f "${KEYS_DIR}/ca-mldsa-pub.pem" ]]; then
        openssl pkey -in "${KEYS_DIR}/ca-mldsa.pem" \
            -pubout -out "${KEYS_DIR}/ca-mldsa-pub.pem" 2>/dev/null
        log_info "Extracted CA ML-DSA public key"
    fi

    gen_ecdsa_key "${KEYS_DIR}/mtc-ecdsa.pem"   "MTC subtree ECDSA key"  "P-256"
    gen_mldsa_key "${KEYS_DIR}/mtc-mldsa.pem"   "MTC subtree ML-DSA key"   || log_warn "MTC hybrid subtree signatures will not be available"
    gen_ecdsa_key "${KEYS_DIR}/rekor-ecdsa.pem" "Rekor ECDSA key"        "P-256"
    gen_mldsa_key "${KEYS_DIR}/rekor-mldsa.pem" "Rekor ML-DSA key"         || log_warn "Rekor hybrid SETs will not be available"

    # --- CT log ECDSA key (legacy-encrypted SEC1 PEM, for ctfe_init / ct_server) ---
    # The ct_server uses the trillian pemfile loader which expects the traditional
    # OpenSSL SEC1 format with DEK-Info header, not PKCS#8 encrypted PEM.
    if [[ ! -f "${KEYS_DIR}/ctfe-ecdsa.pem" ]]; then
        openssl ecparam -genkey -name prime256v1 -noout | \
            openssl ec -aes256 -passout pass:foobar \
            -out "${KEYS_DIR}/ctfe-ecdsa.pem" 2>/dev/null
        openssl ec -in "${KEYS_DIR}/ctfe-ecdsa.pem" -passin pass:foobar \
            -pubout -out "${KEYS_DIR}/ctfe-pub.pem" 2>/dev/null
        log_info "Generated CT log ECDSA key pair"
    else
        log_info "Using existing CT log ECDSA key"
    fi

    log_info "=== Key summary ==="
    log_info "  Fulcio CA ECDSA:   keys/ca-ecdsa.pem"
    log_info "  Fulcio CA cert:    keys/ca-cert.pem"
    log_info "  Fulcio CA ML-DSA:  keys/ca-mldsa.pem $([ -f "${KEYS_DIR}/ca-mldsa.pem" ] || echo '(MISSING)')"
    log_info "  MTC ECDSA:         keys/mtc-ecdsa.pem"
    log_info "  MTC ML-DSA:        keys/mtc-mldsa.pem $([ -f "${KEYS_DIR}/mtc-mldsa.pem" ] || echo '(MISSING)')"
    log_info "  Rekor ECDSA:       keys/rekor-ecdsa.pem"
    log_info "  Rekor ML-DSA:      keys/rekor-mldsa.pem $([ -f "${KEYS_DIR}/rekor-mldsa.pem" ] || echo '(MISSING)')"
    log_info "  CT log ECDSA:      keys/ctfe-ecdsa.pem (keys/ctfe-pub.pem)"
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
    cd "${SCRIPT_DIR}"

    if [[ "${MODE}" == "tiles" ]]; then
        log_info "Starting pqdemo-tiles docker-compose stack (Rekor v2)..."
        ${DOCKER_COMPOSE} -f docker-compose-tiles.yml -p pqdemo-tiles up -d --build

        wait_for_service "Dex"          http://localhost:8888/auth/healthz dex-idp
        wait_for_service "Fulcio"       http://localhost:5555/healthz      fulcio-server
        wait_for_service "CT server"    https://localhost:6962/healthz     ct_server -k

        log_info "Waiting for Rekor tiles..."
        for i in {1..30}; do
            if ${DOCKER_COMPOSE} -f docker-compose-tiles.yml exec -T rekor-tiles test -f /tiles-data/checkpoint 2>/dev/null; then
                log_info "Rekor tiles is ready"
                break
            fi
            [[ $i -eq 30 ]] && { log_error "Rekor tiles did not start"; ${DOCKER_COMPOSE} -f docker-compose-tiles.yml logs rekor-tiles; exit 1; }
            sleep 2
        done
    else
        log_info "Starting pqdemo docker-compose stack (Rekor v1)..."
        ${DOCKER_COMPOSE} -p pqdemo up -d --build

        wait_for_service "Dex"        http://localhost:8888/auth/healthz         dex-idp
        wait_for_service "Rekor"      http://localhost:3000/api/v1/log/publicKey rekor-server
        wait_for_service "Fulcio"     http://localhost:5555/healthz              fulcio-server
        wait_for_service "CT server"  https://localhost:6962/healthz             ct_server -k
    fi

    log_info "All services are healthy"
}

# ── Trust config ─────────────────────────────────────────────────────────────

create_trust_config() {
    log_info "Creating trusted root and signing config..."
    mkdir -p "${TEST_ARTIFACTS_DIR}"

    if [[ "${MODE}" == "tiles" ]]; then
        # Tiles mode: Merge Fulcio config (from cosign) with Rekor config (from gen_rekor_trust_config.sh)
        # We need both because:
        # - cosign handles Fulcio CA configuration correctly
        # - gen_rekor_trust_config.sh handles C2SP key ID computation for tiles correctly

        # Get Fulcio root certificate
        curl -s http://localhost:5555/api/v1/rootCert > "${TEST_ARTIFACTS_DIR}/root.pem"

        # Generate Fulcio-only trusted-root using cosign (with CT log)
        local ctfe_pub="${KEYS_DIR}/ctfe-pub.pem"
        "${COSIGN_BINARY}" trusted-root create \
            --fulcio="url=http://localhost:5555,certificate-chain=${TEST_ARTIFACTS_DIR}/root.pem" \
            --ctfe="url=https://localhost:6962/test,public-key=${ctfe_pub},start-time=2026-01-01T00:00:00Z" \
            --out="${TEST_ARTIFACTS_DIR}/fulcio-only.json"

        # Generate Rekor-only trusted-root using gen_rekor_trust_config.sh (C2SP key IDs)
        local config_script="${SCRIPT_DIR}/gen_rekor_trust_config.sh"
        local source_script="${ROOT_DIR}/rekor-tiles/test-hybrid-keys/test-hybrid-keys/gen_rekor_trust_config.sh"

        if [[ ! -f "${config_script}" ]] && [[ -f "${source_script}" ]]; then
            cp "${source_script}" "${config_script}"
            chmod +x "${config_script}"
            log_info "Copied trust config generator script"
        fi

        "${config_script}" \
            --hostname "localhost" \
            --base-url "http://localhost:3100" \
            --output-dir "${TEST_ARTIFACTS_DIR}" \
            "${KEYS_DIR}/rekor-ed25519-pub.pem" \
            "${KEYS_DIR}/rekor-mldsa-pub.pem"

        # Merge Fulcio CA from fulcio-only.json with tlogs from trusted-root.json
        jq -s '.[0] * {certificateAuthorities: .[1].certificateAuthorities}' \
            "${TEST_ARTIFACTS_DIR}/trusted-root.json" \
            "${TEST_ARTIFACTS_DIR}/fulcio-only.json" \
            > "${TEST_ARTIFACTS_DIR}/merged-root.json"
        mv "${TEST_ARTIFACTS_DIR}/merged-root.json" "${TEST_ARTIFACTS_DIR}/trusted-root.json"
        rm -f "${TEST_ARTIFACTS_DIR}/fulcio-only.json"

        log_info "Merged Fulcio CA with Rekor tlogs in trusted-root.json"

        # Generate signing-config.json using cosign
        "${COSIGN_BINARY}" signing-config create \
            --fulcio="url=http://localhost:5555,api-version=1,start-time=2026-01-01T00:00:00Z,operator=pqdemo-tiles" \
            --rekor="url=http://localhost:3100,api-version=2,start-time=2026-01-01T00:00:00Z,operator=pqdemo-tiles" \
            --rekor-config=ANY \
            --out="${TEST_ARTIFACTS_DIR}/signing-config.json"

    else
        # V1 mode: use cosign trusted-root create
        # Fulcio root certificate
        curl -s http://localhost:5555/api/v1/rootCert > "${TEST_ARTIFACTS_DIR}/root.pem"

        # Rekor public keys
        local rekor_keys_json
        rekor_keys_json=$(curl -s http://localhost:3000/api/v1/log/publicKeys 2>/dev/null)
        local rekor_keys_count
        rekor_keys_count=$(echo "${rekor_keys_json}" | jq 'length' 2>/dev/null || echo "0")

        if [[ "${rekor_keys_count}" -ge 1 ]]; then
            echo "${rekor_keys_json}" | jq -r '.[0]' > "${TEST_ARTIFACTS_DIR}/rekor-pub-1.pem"
        fi
        if [[ "${rekor_keys_count}" -ge 2 ]]; then
            echo "${rekor_keys_json}" | jq -r '.[1]' > "${TEST_ARTIFACTS_DIR}/rekor-pub-2.pem"
            log_info "Rekor has ${rekor_keys_count} signing keys (hybrid mode confirmed)"
        fi

        if ! grep -q "BEGIN PUBLIC KEY" "${TEST_ARTIFACTS_DIR}/rekor-pub-1.pem" 2>/dev/null; then
            curl -s http://localhost:3000/api/v1/log/publicKey > "${TEST_ARTIFACTS_DIR}/rekor-pub-1.pem"
        fi

        # Build rekor args (include both keys if available)
        local rekor_args="--rekor=url=http://localhost:3000,public-key=${TEST_ARTIFACTS_DIR}/rekor-pub-1.pem,start-time=2026-01-01T00:00:00Z"
        if [[ -f "${TEST_ARTIFACTS_DIR}/rekor-pub-2.pem" ]] && \
           grep -q "BEGIN PUBLIC KEY" "${TEST_ARTIFACTS_DIR}/rekor-pub-2.pem" 2>/dev/null; then
            rekor_args="${rekor_args} --rekor=url=http://localhost:3000,public-key=${TEST_ARTIFACTS_DIR}/rekor-pub-2.pem,start-time=2026-01-01T00:00:00Z"
        fi

        # CT log public key (generated by generate_keys, mounted into ctfe_init)
        local ctfe_pub="${KEYS_DIR}/ctfe-pub.pem"

        # Include ML-DSA alt public key if available (for hybrid cert verification)
        local fulcio_spec="url=http://localhost:5555,certificate-chain=${TEST_ARTIFACTS_DIR}/root.pem"
        if [[ -f "${KEYS_DIR}/ca-mldsa-pub.pem" ]]; then
            fulcio_spec="${fulcio_spec},alt-public-key=${KEYS_DIR}/ca-mldsa-pub.pem"
            log_info "Including CA ML-DSA alt public key in trusted root"
        fi

        # shellcheck disable=SC2086
        "${COSIGN_BINARY}" trusted-root create \
            --fulcio="${fulcio_spec}" \
            ${rekor_args} \
            --ctfe="url=https://localhost:6962/test,public-key=${ctfe_pub},start-time=2026-01-01T00:00:00Z" \
            --mtc="url=http://localhost:5555,start-time=2026-01-01T00:00:00Z,operator=pqdemo" \
            --out="${TEST_ARTIFACTS_DIR}/trusted-root.json"

        "${COSIGN_BINARY}" signing-config create \
            --fulcio="url=http://localhost:5555,api-version=1,start-time=2026-01-01T00:00:00Z,operator=pqdemo" \
            --rekor="url=http://localhost:3000,api-version=1,start-time=2026-01-01T00:00:00Z,operator=pqdemo" \
            --rekor-config=ANY \
            --out="${TEST_ARTIFACTS_DIR}/signing-config.json"
    fi

    log_info "Trust configuration written to test-artifacts/"
}

# ── Main ──────────────────────────────────────────────────────────────────────

main() {
    if [[ "${MODE}" == "tiles" ]]; then
        log_info "=== E2E Test Environment Setup (Rekor v2 Tiles) ==="
    else
        log_info "=== E2E Test Environment Setup (Rekor v1) ==="
    fi

    check_prereqs
    generate_keys
    start_stack
    create_trust_config

    log_info "=== Setup complete ==="

    if [[ "${MODE}" == "tiles" ]]; then
        log_info "Run test:"
        log_info "  ./test-tiles.sh"
        log_info "Teardown:"
        log_info "  ./teardown-env.sh tiles"
    else
        log_info "Run individual tests:"
        log_info "  ./test-tlog.sh"
        log_info "  ./test-hybrid.sh"
        log_info "  ./test-mtc.sh"
        log_info "Or run all: ./run-all-tests.sh"
        log_info "Teardown: ./teardown-env.sh"
    fi
}

main "$@"
