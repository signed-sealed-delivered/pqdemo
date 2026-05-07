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

# E2E Test Environment Teardown
# Stops the docker-compose stack and (optionally) removes test artifacts.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/common.sh"

# Mode: v1 (default) or tiles
MODE="${1:-v1}"

log_info "=== E2E Test Environment Teardown ==="

cd "${SCRIPT_DIR}"

if [[ "${MODE}" == "tiles" ]]; then
    ${DOCKER_COMPOSE} -f docker-compose-tiles.yml -p pqdemo-tiles down -v
    log_info "Tiles stack stopped and volumes removed"
else
    ${DOCKER_COMPOSE} -p pqdemo down -v
    log_info "Stack stopped and volumes removed"
fi

if [[ "${SKIP_ARTIFACT_CLEANUP:-0}" == "1" ]]; then
    log_warn "SKIP_ARTIFACT_CLEANUP=1 — test-artifacts/ preserved"
else
    rm -rf "${SCRIPT_DIR}/test-artifacts"
    log_info "test-artifacts/ removed"
fi

log_info "Teardown complete"
