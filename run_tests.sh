#!/usr/bin/env bash
# ==============================================================================
# ICE INSTITUTE — AUTOMATED TEST SUITE RUNNER
# ==============================================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

export PYTHONPATH="${SCRIPT_DIR}:${PYTHONPATH}"

echo "=================================================================="
echo " Running ICE Institute Footprinting Lab Automated Test Suite"
echo "=================================================================="

python3 -m unittest discover -s tests -v

echo ""
echo "All automated tests passed successfully."
