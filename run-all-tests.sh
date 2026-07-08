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

# Run all e2e tests sequentially and report aggregate results.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/common.sh"

declare -A RESULTS

run_test() {
    local name="$1"
    local script="$2"
    log_info "--- Running ${name} ---"
    if "${script}"; then
        RESULTS["${name}"]="PASS"
    else
        RESULTS["${name}"]="FAIL"
    fi
}

main() {
    log_info "=== E2E Test Suite ==="

    run_test "tlog"        "${SCRIPT_DIR}/test-tlog.sh"
    run_test "dual-key"    "${SCRIPT_DIR}/test-dual-key.sh"
    run_test "mtc-primary" "${SCRIPT_DIR}/test-mtc-primary.sh"
    run_test "mtc-dual"    "${SCRIPT_DIR}/test-mtc-dual.sh"
    run_test "mtc-alt"     "${SCRIPT_DIR}/test-mtc-alt.sh"

    log_info "=== Results ==="
    local failures=0
    for suite in tlog dual-key mtc-primary mtc-dual mtc-alt; do
        local result="${RESULTS[${suite}]:-UNKNOWN}"
        if [[ "${result}" == "PASS" ]]; then
            log_info "  ${suite}: ${GREEN}${result}${NC}"
        else
            log_error "  ${suite}: ${RED}${result}${NC}"
            ((failures++)) || true
        fi
    done

    if [[ "${failures}" -eq 0 ]]; then
        log_info "All tests passed"
        exit 0
    else
        log_error "${failures} test suite(s) failed"
        exit 1
    fi
}

main "$@"
