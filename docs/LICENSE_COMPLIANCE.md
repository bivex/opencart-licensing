# License Compliance with Trivy

This project uses [Trivy](https://aquasecurity.github.io/trivy/) for automated license compliance scanning. This ensures all dependencies meet licensing requirements and helps identify potential legal issues.

## Overview

The license compliance setup includes:

- **GitHub Actions Workflow** - Automated scanning on push, PR, and weekly schedule
- **Trivy Configuration** - Custom policy for license classification
- **Local Scan Script** - Run license checks manually
- **SBOM Generation** - Software Bill of Materials in SPDX and CycloneDX formats
- **Makefile Targets** - Convenient commands for common operations

## GitHub Actions Workflow

The workflow `.github/workflows/trivy-license-scan.yml` runs:

- On every push to `main` or `develop` branches
- On every pull request to `main` or `develop`
- Weekly on Sundays at 2 AM UTC
- On manual workflow dispatch

### Workflow Jobs

| Job | Description |
|-----|-------------|
| `license-scan` | Scans PHP project for license compliance |
| `license-scan-c-sdk` | Scans C/C++ SDK for license compliance |
| `license-summary` | Generates consolidated summary report |

### Artifacts Generated

Each workflow run produces:

- `trivy-license-results/trivy-license-report.json` - Full license scan results
- `trivy-license-results/trivy-license-sarif.sarif` - SARIF for GitHub Security tab
- `trivy-license-results/sbom.spdx.json` - SPDX format SBOM
- `trivy-license-results/sbom.cyclonedx.json` - CycloneDX format SBOM
- `trivy-c-sdk-licenses/c-sdk-licenses.json` - C SDK specific license results

## Local Usage

### Install Trivy

**macOS:**
```bash
brew install trivy
```

**Linux:**
```bash
curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin
```

**Docker:**
```bash
docker run --rm -v "$(pwd):/project" aquasec/trivy:latest fs /project
```

### Using the Makefile

The Makefile provides convenient targets:

```bash
# Show all available targets
make help

# Quick license scan (table format)
make scan

# Full scan with JSON output
make scan-full

# Scan only PHP project
make scan-php

# Scan only C/C++ SDK
make scan-sdk

# Check for problematic licenses (GPL, AGPL, etc.)
make scan-forbidden

# Generate SBOM (both SPDX and CycloneDX)
make sbom

# Generate only SPDX SBOM
make sbom-spdx

# Generate only CycloneDX SBOM
make sbom-cyclonedx

# Generate SARIF report for GitHub Security
make scan-sarif

# Clean reports directory
make clean

# Run CI-style scan locally
make ci-local
```

### Using the Scan Script

For more control, use the scan script directly:

```bash
# Basic scan (table output to terminal)
./scripts/license_scan.sh

# JSON output
./scripts/license_scan.sh -f json

# JSON output to file
./scripts/license_scan.sh -f json -o reports/my-scan.json

# SARIF format for GitHub
./scripts/license_scan.sh -f sarif -o reports/trivy.sarif

# Skip C SDK scan
./scripts/license_scan.sh --skip-sdk

# Skip PHP scan (SDK only)
./scripts/license_scan.sh --skip-php

# Skip forbidden license check
./scripts/license_scan.sh --no-forbidden-check
```

## Trivy Configuration

The `.trivy.yml` file configures:

### Scanned Paths

Scans entire project excluding:
- `vendor/`, `node_modules/`
- `build/`, `dist/`
- `system/storage/`, `image/cache/`
- Minified JS/CSS files

### License Policy

Licenses are classified by severity:

| Severity | Licenses |
|----------|----------|
| **CRITICAL** | AGPL-1.0, AGPL-3.0, SSPL |
| **HIGH** | GPL-2.0, GPL-3.0 |
| **MEDIUM** | LGPL-2.1, LGPL-3.0, CDDL-1.0, EPL-1.0 |
| **LOW** | MPL-2.0, MIT, Apache-2.0, BSD variants, ISC |

### Forbidden Licenses

The following licenses are flagged as potentially problematic:

- **GPL/AGPL** - Strong copyleft, requires source code disclosure
- **LGPL** - Weak copyleft, may require library source disclosure
- **SSPL** - Server-side Public License (not OSI-approved)
- **MPL** - File-level copyleft
- **CDDL/EPL** - Weak copyleft with patent clauses

## Viewing Results

### GitHub Security Tab

SARIF reports are automatically uploaded to the GitHub Security tab for each run. View at:

```
https://github.com/YOUR_ORG/YOUR_REPO/security
```

### Local Reports

JSON reports can be viewed with `jq`:

```bash
# View all licenses found
jq '.Results[]?.Licenses[]?.Name' reports/trivy-license-report.json | sort -u

# Count licenses by type
jq '.Results[]?.Licenses[]?.Name' reports/trivy-license-report.json | sort | uniq -c | sort -rn

# Find files with GPL licenses
jq '.Results[] | select(.Licenses[]?.Name | contains("GPL")) | .Target' reports/trivy-license-report.json
```

## SBOM Usage

### SPDX Format

```bash
# View all packages in SPDX SBOM
jq '.packages[] | {name: .name, version: .versionInfo, license: .licenseConcluded}' reports/sbom.spdx.json

# Export to CSV
jq -r '.packages[] | [.name, .versionInfo, .licenseConcluded] | @csv' reports/sbom.spdx.json > licenses.csv
```

### CycloneDX Format

```bash
# View components
jq '.components[] | {name: .name, version: .version, licenses: .licenses}' reports/sbom.cyclonedx.json

# Check for vulnerabilities
jq '.components[] | select(.licenses != null)' reports/sbom.cyclonedx.json
```

## CI/CD Integration

### Adding License Check to Pipeline

Add to your existing CI/CD pipeline:

```bash
# Install Trivy
curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin

# Run license scan
trivy fs --scanners license --exit-code 1 --severity CRITICAL,HIGH .
```

### Fail Build on Forbidden Licenses

To enforce strict license compliance:

```yaml
# In your CI config
- name: License Compliance Check
  run: |
    trivy fs --scanners license --format json . > report.json
    # Fail if GPL/AGPL found
    if jq -e '.Results[]?.Licenses[]? | select(.Name | test("GPL|AGPL|SSPL"))' report.json; then
      echo "Forbidden licenses found!"
      exit 1
    fi
```

## License Categories Reference

| Category | Description | Examples |
|----------|-------------|----------|
| **Permissive** | Can use in proprietary software | MIT, Apache-2.0, BSD-2/3-Clause, ISC |
| **Weak Copyleft** | Must disclose modifications to library | LGPL, MPL, EPL, CDDL |
| **Strong Copyleft** | Must disclose entire source code | GPL, AGPL |
| **Patent-Copyleft** | Includes patent grant/retaliation | Apache-2.0, MPL-2.0, CDDL-1.0 |
| **Non-Commercial** | Cannot use in commercial software | CC-BY-NC |
| **Source-Available** | Not OSI-approved | SSPL, BSL, Commons Clause |

## Troubleshooting

### Trivy not found

Install Trivy using `make install-trivy` or follow the installation instructions above.

### False positives

If Trivy incorrectly identifies a license, you can:

1. Update `.trivy.yml` to adjust severity levels
2. Add the file to `skip-files` in `.trivy.yml`

### Large scans taking too long

Use targeted scans:

```bash
# Scan only specific directories
trivy fs --scanners license admin/ catalog/ api/

# Skip dev dependencies
trivy fs --scanners license . --skip-dirs vendor/node_modules
```

## Resources

- [Trivy Documentation](https://aquasecurity.github.io/trivy/latest/)
- [SPDX Specification](https://spdx.dev/)
- [CycloneDX Specification](https://cyclonedx.org/)
- [OSI License Definitions](https://opensource.org/licenses/)
- [TLDRLegal](https://www.tldrlegal.com/) - Plain English license explanations
