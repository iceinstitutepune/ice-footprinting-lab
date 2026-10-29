#!/usr/bin/env bash
# ==============================================================================
# ICE INSTITUTE — FOOTPRINTING & RECONNAISSANCE LAB LAUNCHER
# Platform: Kali Linux / Debian-based Security Distributions
# ==============================================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

# ANSI Colors
BOLD="\033[1m"
CYAN="\033[36m"
GREEN="\033[32m"
YELLOW="\033[33m"
RED="\033[31m"
RESET="\033[0m"

echo -e "${BOLD}${CYAN}[*] Initializing ICE Institute Footprinting Lab...${RESET}"

# 1. Verify Python 3
if ! command -v python3 &>/dev/null; then
    echo -e "${BOLD}${RED}[-] Error: python3 is not installed or not in PATH.${RESET}"
    echo -e "    Please install Python 3: sudo apt update && sudo apt install -y python3"
    exit 1
fi

# 2. Check system binaries and inform student
MISSING_TOOLS=()
for tool in dig whois curl openssl; do
    if ! command -v "${tool}" &>/dev/null; then
        MISSING_TOOLS+=("${tool}")
    fi
done

if [ ${#MISSING_TOOLS[@]} -gt 0 ]; then
    echo -e "${YELLOW}[!] Notice: Optional/recommended tool(s) missing: ${MISSING_TOOLS[*]}${RESET}"
    echo -e "    The lab includes built-in Python fallbacks, but for full functionality install:"
    echo -e "    ${BOLD}sudo apt update && sudo apt install -y dnsutils whois curl openssl${RESET}"
    echo ""
    read -r -p "Press Enter to continue with available tools or Ctrl+C to cancel..."
fi

# 3. Launch the lab CLI with PYTHONPATH set to project root
export PYTHONPATH="${SCRIPT_DIR}:${PYTHONPATH}"
exec python3 -m ice_recon.cli "$@"
