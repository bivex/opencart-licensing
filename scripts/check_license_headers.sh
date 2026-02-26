#!/bin/bash
# Check source files for license headers
# Scans PHP, C, C++, Python files for proper copyright and license notices

set -euo pipefail

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Project root
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Expected license header patterns
MIT_PATTERN="MIT License"
GPL_PATTERN="GNU General Public License"
APACHE_PATTERN="Apache License"

# Counters
TOTAL_FILES=0
FILES_WITH_LICENSE=0
FILES_WITHOUT_LICENSE=0
PHP_FILES=0
C_FILES=0
CPP_FILES=0
PYTHON_FILES=0

echo -e "${BLUE}=== License Header Scanner ===${NC}"
echo ""

# Function to check if file has license header
check_license_header() {
    local file="$1"
    local has_license=0

    # Read first 20 lines of file
    local header=$(head -n 20 "$file" 2>/dev/null || echo "")

    # Check for common license indicators
    if echo "$header" | grep -qiE "$MIT_PATTERN|$APACHE_PATTERN|$GPL_PATTERN"; then
        has_license=1
    fi

    # Check for copyright notice
    if echo "$header" | grep -qi "copyright"; then
        has_license=1
    fi

    # Check for SPDX identifier
    if echo "$header" | grep -qiE "SPDX-License-Identifier:"; then
        has_license=1
    fi

    echo $has_license
}

# Find and scan source files
echo -e "${BLUE}Scanning source files...${NC}"
echo ""

# PHP files
echo "PHP files:"
while IFS= read -r -d '' file; do
    ((TOTAL_FILES++))
    ((PHP_FILES++))

    has_license=$(check_license_header "$file")

    if [ "$has_license" -eq 1 ]; then
        ((FILES_WITH_LICENSE++))
        echo -e "  ${GREEN}✓${NC} ${file#$PROJECT_ROOT/}"
    else
        ((FILES_WITHOUT_LICENSE++))
        echo -e "  ${YELLOW}⚠${NC} ${file#$PROJECT_ROOT/} ${RED}(no license header)${NC}"
    fi
done < <(find "$PROJECT_ROOT" -name "*.php" -not -path "*/vendor/*" -not -path "*/build/*" -not -path "*/system/storage/*" -print0)

echo ""

# C files
echo "C files:"
while IFS= read -r -d '' file; do
    ((TOTAL_FILES++))
    ((C_FILES++))

    has_license=$(check_license_header "$file")

    if [ "$has_license" -eq 1 ]; then
        ((FILES_WITH_LICENSE++))
        echo -e "  ${GREEN}✓${NC} ${file#$PROJECT_ROOT/}"
    else
        ((FILES_WITHOUT_LICENSE++))
        echo -e "  ${YELLOW}⚠${NC} ${file#$PROJECT_ROOT/} ${RED}(no license header)${NC}"
    fi
done < <(find "$PROJECT_ROOT" -name "*.c" -not -path "*/vendor/*" -not -path "*/build/*" -print0)

echo ""

# C++ files
echo "C++ files:"
while IFS= read -r -d '' file; do
    ((TOTAL_FILES++))
    ((CPP_FILES++))

    has_license=$(check_license_header "$file")

    if [ "$has_license" -eq 1 ]; then
        ((FILES_WITH_LICENSE++))
        echo -e "  ${GREEN}✓${NC} ${file#$PROJECT_ROOT/}"
    else
        ((FILES_WITHOUT_LICENSE++))
        echo -e "  ${YELLOW}⚠${NC} ${file#$PROJECT_ROOT/} ${RED}(no license header)${NC}"
    fi
done < <(find "$PROJECT_ROOT" -name "*.cpp" -o -name "*.cc" -o -name "*.cxx" -o -name "*.h" -o -name "*.hpp" -not -path "*/vendor/*" -not -path "*/build/*" -print0)

echo ""

# Python files
echo "Python files:"
while IFS= read -r -d '' file; do
    ((TOTAL_FILES++))
    ((PYTHON_FILES++))

    has_license=$(check_license_header "$file")

    if [ "$has_license" -eq 1 ]; then
        ((FILES_WITH_LICENSE++))
        echo -e "  ${GREEN}✓${NC} ${file#$PROJECT_ROOT/}"
    else
        ((FILES_WITHOUT_LICENSE++))
        echo -e "  ${YELLOW}⚠${NC} ${file#$PROJECT_ROOT/} ${RED}(no license header)${NC}"
    fi
done < <(find "$PROJECT_ROOT" -name "*.py" -not -path "*/vendor/*" -not -path "*/build/*" -not -path "*/__pycache__/*" -print0)

echo ""
echo -e "${BLUE}=== Summary ===${NC}"
echo ""
echo "Total files scanned: $TOTAL_FILES"
echo "Files with license headers: ${GREEN}$FILES_WITH_LICENSE${NC}"
echo "Files without license headers: ${RED}$FILES_WITHOUT_LICENSE${NC}"
echo ""
echo "By language:"
echo "  PHP:    $PHP_FILES files"
echo "  C:      $C_FILES files"
echo "  C++:    $CPP_FILES files"
echo "  Python: $PYTHON_FILES files"
echo ""

if [ $FILES_WITHOUT_LICENSE -gt 0 ]; then
    echo -e "${YELLOW}⚠ Warning: $FILES_WITHOUT_LICENSE files are missing license headers${NC}"
    echo ""
    echo "Consider adding license headers to source files:"
    echo ""
    echo "PHP example:"
    echo "  /**"
    echo "   * Copyright (c) 2025"
    echo "   * SPDX-License-Identifier: MIT"
    echo "   */"
    echo ""
    echo "C/C++ example:"
    echo "  /*"
    echo "   * Copyright (c) 2025"
    echo "   * SPDX-License-Identifier: MIT"
    echo "   */"
    echo ""
    echo "Python example:"
    echo "  # Copyright (c) 2025"
    echo "  # SPDX-License-Identifier: MIT"
    echo ""
    exit 1
else
    echo -e "${GREEN}✓ All source files have license headers${NC}"
    exit 0
fi
