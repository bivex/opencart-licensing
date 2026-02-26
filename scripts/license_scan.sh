#!/bin/bash
# Trivy License Compliance Scan Script
# Run locally to check for license compliance issues

set -euo pipefail

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Project root
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPORTS_DIR="${PROJECT_ROOT}/reports"

# Create reports directory
mkdir -p "${REPORTS_DIR}"

echo -e "${BLUE}=== Trivy License Compliance Scan ===${NC}"
echo ""

# Check if Trivy is installed
if ! command -v trivy &> /dev/null; then
    echo -e "${RED}Error: Trivy is not installed${NC}"
    echo ""
    echo "Install Trivy:"
    echo "  macOS:   brew install trivy"
    echo "  Linux:   curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin"
    echo "  Docker:  docker run --rm -v /path/to/project:/project aquasec/trivy:latest fs /project"
    echo ""
    exit 1
fi

echo -e "${GREEN}✓${NC} Trivy found: $(trivy --version | head -n1)"
echo ""

# Parse command line arguments
FORMAT="${FORMAT:-table}"
OUTPUT="${OUTPUT:-}"
SCAN_SDK="${SCAN_SDK:-true}"
SCAN_PHP="${SCAN_PHP:-true}"
CHECK_FORBIDDEN="${CHECK_FORBIDDEN:-true}"

while [[ $# -gt 0 ]]; do
    case $1 in
        -f|--format)
            FORMAT="$2"
            shift 2
            ;;
        -o|--output)
            OUTPUT="$2"
            shift 2
            ;;
        --skip-sdk)
            SCAN_SDK="false"
            shift
            ;;
        --skip-php)
            SCAN_PHP="false"
            shift
            ;;
        --no-forbidden-check)
            CHECK_FORBIDDEN="false"
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [OPTIONS]"
            echo ""
            echo "Options:"
            echo "  -f, --format FORMAT      Output format (table, json, sarif, spdx-json, cyclonedx) [default: table]"
            echo "  -o, --output FILE        Output file path"
            echo "  --skip-sdk               Skip C/C++ SDK scan"
            echo "  --skip-php               Skip PHP project scan"
            echo "  --no-forbidden-check     Skip forbidden license check"
            echo "  -h, --help               Show this help message"
            echo ""
            exit 0
            ;;
        *)
            echo -e "${RED}Unknown option: $1${NC}"
            exit 1
            ;;
    esac
done

# Function to run Trivy scan
run_scan() {
    local target_dir="$1"
    local scan_name="$2"
    local output_file="$3"

    echo -e "${BLUE}Scanning ${scan_name}...${NC}"

    local cmd=(trivy fs --scanners license --format "${FORMAT}")

    if [ -n "${output_file}" ]; then
        cmd+=(--output "${output_file}")
    fi

    cmd+=("${target_dir}")

    "${cmd[@]}"

    echo -e "${GREEN}✓${NC} ${scan_name} scan complete"
    echo ""
}

# Scan PHP project
if [ "${SCAN_PHP}" = "true" ]; then
    if [ -n "${OUTPUT}" ]; then
        run_scan "${PROJECT_ROOT}" "PHP Project" "${OUTPUT}"
    else
        run_scan "${PROJECT_ROOT}" "PHP Project" ""
    fi
fi

# Scan C/C++ SDK
if [ "${SCAN_SDK}" = "true" ]; then
    SDK_DIR="${PROJECT_ROOT}/apps/C"

    if [ -d "${SDK_DIR}" ]; then
        if [ -n "${OUTPUT}" ]; then
            run_scan "${SDK_DIR}" "C/C++ SDK" "${REPORTS_DIR}/c-sdk-licenses.${FORMAT}"
        else
            run_scan "${SDK_DIR}" "C/C++ SDK" ""
        fi
    else
        echo -e "${YELLOW}⚠${NC} C/C++ SDK directory not found, skipping"
    fi
fi

# Check for forbidden/problematic licenses
if [ "${CHECK_FORBIDDEN}" = "true" ]; then
    echo -e "${BLUE}Checking for problematic licenses...${NC}"

    FORBIDDEN_FILE="${REPORTS_DIR}/forbidden-licenses.txt"

    # Scan for GPL/AGPL/SSPL licenses
    trivy fs \
        --scanners license \
        --format json \
        . 2>/dev/null | \
    jq -r '
        .Results[]? |
        select(.Licenses != null) |
        {
            file: .Target,
            licenses: [.Licenses[]? | select(.Name | test("GPL|AGPL|LGPL|SSPL|CDDL|EPL|MPL"; "i"))]
        } |
        select(.licenses | length > 0) |
        "\(.file): \([.licenses[].Name] | join(", "))"
    ' > "${FORBIDDEN_FILE}" 2>/dev/null || true

    if [ -s "${FORBIDDEN_FILE}" ]; then
        echo -e "${YELLOW}⚠ Found potentially problematic licenses:${NC}"
        echo ""
        cat "${FORBIDDEN_FILE}"
        echo ""
        echo -e "${YELLOW}These licenses may require attribution or source disclosure:${NC}"
        echo "  - GPL/AGPL: Strong copyleft, requires source disclosure"
        echo "  - LGPL: Weak copyleft, may require library source disclosure"
        echo "  - MPL: File-level copyleft"
        echo "  - CDDL/EPL: Weak copyleft with patent clauses"
        echo "  - SSPL: Server-side Public License (not OSI-approved)"
        echo ""
    else
        echo -e "${GREEN}✓${NC} No problematic licenses found"
        echo ""
    fi
fi

# Generate summary
echo -e "${BLUE}=== Summary ===${NC}"
echo ""

# Count total licenses found
TOTAL_PHP=$(trivy fs --scanners license --format json "${PROJECT_ROOT}" 2>/dev/null | \
    jq '[.Results[]?.Licenses // []] | flatten | length' 2>/dev/null || echo "0")

echo -e "PHP Project Licenses Found: ${BLUE}${TOTAL_PHP}${NC}"

if [ -d "${PROJECT_ROOT}/apps/C" ]; then
    TOTAL_SDK=$(trivy fs --scanners license --format json "${PROJECT_ROOT}/apps/C" 2>/dev/null | \
        jq '[.Results[]?.Licenses // []] | flatten | length' 2>/dev/null || echo "0")
    echo -e "C/C++ SDK Licenses Found: ${BLUE}${TOTAL_SDK}${NC}"
fi

echo ""
echo -e "${GREEN}✓${NC} License scan complete"
echo ""
echo "Reports saved to: ${REPORTS_DIR}"
