# Makefile for OpenCart License Management
# Provides convenient targets for license compliance scanning

.PHONY: help install-trivy scan scan-full scan-php scan-sdk scan-forbidden sbom clean check-headers

# Default target
.DEFAULT_GOAL := help

# Directories
REPORTS_DIR := reports
SCRIPTS_DIR := scripts

help: ## Show this help message
	@echo "OpenCart License Management - License Compliance Targets"
	@echo ""
	@echo "Usage: make [target]"
	@echo ""
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'
	@echo ""
	@echo "Examples:"
	@echo "  make scan              # Quick license scan (table format)"
	@echo "  make scan-full         # Full scan with JSON output"
	@echo "  make sbom              # Generate SBOM in SPDX and CycloneDX formats"
	@echo "  make scan-forbidden    # Check only for problematic licenses"

install-trivy: ## Install Trivy license scanner
	@echo "Installing Trivy..."
	@if command -v brew >/dev/null 2>&1; then \
		brew install trivy; \
	elif command -v apt-get >/dev/null 2>&1; then \
		curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin; \
	else \
		echo "Please install Trivy manually: https://aquasecurity.github.io/trivy/latest/getting-started/installation/"; \
	fi

check-trivy: ## Check if Trivy is installed
	@command -v trivy >/dev/null 2>&1 || (echo "Trivy not found. Run 'make install-trivy' first." && exit 1)

scan: check-trivy ## Run license compliance scan (table format)
	@echo "Running license compliance scan..."
	@$(SCRIPTS_DIR)/license_scan.sh

scan-full: check-trivy ## Run full scan with JSON output to reports/
	@echo "Running full license scan with JSON output..."
	@$(SCRIPTS_DIR)/license_scan.sh -f json -o $(REPORTS_DIR)/trivy-license-report.json

scan-php: check-trivy ## Scan only PHP project
	@echo "Scanning PHP project..."
	@trivy fs --scanners license .

scan-sdk: check-trivy ## Scan only C/C++ SDK
	@echo "Scanning C/C++ SDK..."
	@trivy fs --scanners license apps/C

scan-forbidden: check-trivy ## Check for forbidden/problematic licenses
	@echo "Checking for problematic licenses..."
	@$(SCRIPTS_DIR)/license_scan.sh --skip-sdk --skip-php --no-forbidden-check
	@trivy fs --scanners license --format json . 2>/dev/null | \
		jq -r '.Results[]? | select(.Licenses != null) | {file: .Target, licenses: [.Licenses[]? | select(.Name | test("GPL|AGPL|LGPL|SSPL|CDDL|EPL|MPL"; "i"))]} | select(.licenses | length > 0) | "\(.file): \([.licenses[].Name] | join(", "))"' || echo "No problematic licenses found"

sbom: check-trivy ## Generate SBOM (SPDX and CycloneDX formats)
	@echo "Generating SBOM..."
	@mkdir -p $(REPORTS_DIR)
	@echo "Generating SPDX SBOM..."
	@trivy fs --scanners license --format spdx-json --output $(REPORTS_DIR)/sbom.spdx.json .
	@echo "Generating CycloneDX SBOM..."
	@trivy fs --scanners license --format cyclonedx --output $(REPORTS_DIR)/sbom.cyclonedx.json .
	@echo "SBOM generated:"
	@echo "  - $(REPORTS_DIR)/sbom.spdx.json"
	@echo "  - $(REPORTS_DIR)/sbom.cyclonedx.json"

sbom-spdx: check-trivy ## Generate SPDX SBOM only
	@echo "Generating SPDX SBOM..."
	@mkdir -p $(REPORTS_DIR)
	@trivy fs --scanners license --format spdx-json --output $(REPORTS_DIR)/sbom.spdx.json .
	@echo "SBOM generated: $(REPORTS_DIR)/sbom.spdx.json"

sbom-cyclonedx: check-trivy ## Generate CycloneDX SBOM only
	@echo "Generating CycloneDX SBOM..."
	@mkdir -p $(REPORTS_DIR)
	@trivy fs --scanners license --format cyclonedx --output $(REPORTS_DIR)/sbom.cyclonedx.json .
	@echo "SBOM generated: $(REPORTS_DIR)/sbom.cyclonedx.json"

scan-sarif: check-trivy ## Generate SARIF report for GitHub Security
	@echo "Generating SARIF report..."
	@mkdir -p $(REPORTS_DIR)
	@trivy fs --scanners license --format sarif --output $(REPORTS_DIR)/trivy-license.sarif .
	@echo "SARIF report generated: $(REPORTS_DIR)/trivy-license.sarif"

clean: ## Clean up reports directory
	@echo "Cleaning reports..."
	@rm -rf $(REPORTS_DIR)
	@echo "Cleaned $(REPORTS_DIR)/"

check-headers: ## Check source files for license headers
	@echo "Checking license headers in source files..."
	@$(SCRIPTS_DIR)/check_license_headers.sh

ci-local: check-trivy ## Run CI license scan locally (mimics GitHub Actions)
	@echo "Running CI-style license scan..."
	@mkdir -p $(REPORTS_DIR)
	@echo "Scanning PHP project..."
	@trivy fs --scanners license --format json --output $(REPORTS_DIR)/trivy-php.json . || true
	@echo "Scanning C/C++ SDK..."
	@trivy fs --scanners license --format json --output $(REPORTS_DIR)/trivy-sdk.json apps/C || true
	@echo "Generating SBOMs..."
	@trivy fs --scanners license --format spdx-json --output $(REPORTS_DIR)/sbom.spdx.json . || true
	@trivy fs --scanners license --format cyclonedx --output $(REPORTS_DIR)/sbom.cyclonedx.json . || true
	@echo "Checking for problematic licenses..."
	@$(SCRIPTS_DIR)/license_scan.sh || true
	@echo ""
	@echo "CI scan complete. Reports in $(REPORTS_DIR)/"
	@ls -la $(REPORTS_DIR)/
