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

# Sign a blob with the common base flags. Extra flags (e.g. --fulcio-use-hybrid,
# --bundle=...) are passed as additional arguments before the artifact path.
# Requires: COSIGN_BINARY, TEST_ARTIFACTS_DIR, SIGSTORE_ID_TOKEN
cosign_sign() {
    local artifact="$1"; shift
    "${COSIGN_BINARY}" sign-blob \
        --yes \
        --signing-config="${TEST_ARTIFACTS_DIR}/signing-config.json" \
        --trusted-root="${TEST_ARTIFACTS_DIR}/trusted-root.json" \
        --identity-token="${SIGSTORE_ID_TOKEN}" \
        --insecure-skip-verify \
        "$@" "${artifact}"
}

# Verify a blob with the common base flags. Extra flags (e.g. --bundle=...) are
# passed as additional arguments before the artifact path.
# Requires: COSIGN_BINARY, TEST_ARTIFACTS_DIR
cosign_verify() {
    local artifact="$1"; shift
    "${COSIGN_BINARY}" verify-blob \
        --trusted-root="${TEST_ARTIFACTS_DIR}/trusted-root.json" \
        --certificate-identity-regexp=".*" \
        --certificate-oidc-issuer-regexp=".*" \
        "$@" "${artifact}"
}