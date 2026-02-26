# Third-Party Licenses and Attributions

This project uses third-party libraries and components. Below is a list of all dependencies with their respective licenses.

## PHP Components

### OpenCart v4.1.0.3
- **License**: GNU General Public License v3.0 (GPL-3.0)
- **Source**: https://github.com/opencart/opencart
- **Usage**: Core e-commerce platform that this extension integrates with
- **Notes**:
  - This extension modifies OpenCart core files
  - As a derivative work, this extension may also be subject to GPL-3.0
  - Users should review their obligations under GPL-3.0 when distributing

### PHP Extensions (Runtime Dependencies)

#### ext-curl
- **License**: PHP License v3.01
- **Usage**: HTTP client for API calls

#### ext-json
- **License**: PHP License v3.01
- **Usage**: JSON encoding/decoding

#### ext-openssl
- **License**: Apache License 2.0
- **Usage**: Cryptographic operations, certificate handling

#### ext-pdo
- **License**: PHP License v3.01
- **Usage**: Database abstraction layer

---

## C/C++ SDK Dependencies

### System Libraries

#### libcurl
- **License**: MIT/X derivative license
- **Website**: https://curl.se/
- **Usage**: HTTP client for license API calls
- **SPDX**: curl

#### OpenSSL (libssl, libcrypto)
- **License**: Apache License 2.0
- **Website**: https://www.openssl.org/
- **Usage**: Cryptographic operations, certificate validation
- **SPDX**: Apache-2.0

#### cJSON
- **License**: MIT License
- **Website**: https://github.com/DaveGamble/cJSON
- **Usage**: JSON parsing in C SDK
- **SPDX**: MIT

#### pthreads (POSIX Threads)
- **License**: Various (part of libc)
- **Usage**: Multi-threading support

#### uuid
- **License**: BSD-3-Clause
- **Usage**: UUID generation for device fingerprinting

### macOS Frameworks

#### Security Framework
- **License**: Apple Public Source License (APSL)
- **Usage**: Keychain access for certificate storage

#### IOKit Framework
- **License**: Apple Public Source License (APSL)
- **Usage**: Hardware information gathering

---

## Python Client SDK

### Standard Library
- **License**: Python Software Foundation License (PSFL)
- **Version**: Python 3.7+

### Third-Party Libraries

#### requests
- **License**: Apache License 2.0
- **Usage**: HTTP client

#### cryptography
- **License**: Apache License 2.0 / BSD-3-Clause
- **Usage**: Certificate validation

---

## Third-Party Code Included

### SMBIOS Parser (apps/C/third_party/smbios-parser/)
- **License**: MIT License
- **Source**: Third-party library for parsing SMBIOS tables
- **Usage**: Hardware fingerprinting for device identification

---

## License Summary

### Permissive Licenses (Safe for Commercial Use)
| Component | License | Can distribute? | Must disclose source? |
|-----------|---------|-----------------|----------------------|
| libcurl | MIT | Yes | No |
| OpenSSL | Apache-2.0 | Yes | No |
| cJSON | MIT | Yes | No |
| Python SDK | Apache-2.0 | Yes | No |
| SMBIOS Parser | MIT | Yes | No |
| uuid | BSD-3-Clause | Yes | No |

### Copyleft Licenses (May Require Disclosure)
| Component | License | Can distribute? | Must disclose source? |
|-----------|---------|-----------------|----------------------|
| OpenCart | GPL-3.0 | Yes | Yes (if distributed) |
| PHP Runtime | PHP-3.01 | Yes | No |

### Proprietary / Source-Available
| Component | License | Notes |
|-----------|---------|-------|
| macOS Frameworks | APSL 2.0 | Apple proprietary, Apple ecosystem only |

---

## Compliance Notes

### For Commercial Distribution

If you distribute this software commercially, note that:

1. **OpenCart GPL-3.0**: As this is an OpenCart extension that modifies core files, the combined work may be subject to GPL-3.0. You should:
   - Provide source code of modifications to OpenCart
   - Include GPL-3.0 license and copyright notices
   - Allow recipients to exercise GPL rights

2. **Apache-2.0 Components**: OpenSSL, requests, cryptography require:
   - Attribution notices
   - NOTICE file preservation (if applicable)

3. **MIT Components**: libcurl, cJSON, SMBIOS Parser require:
   - Copyright notice preservation
   - License text inclusion

### For SaaS/Network Use

- **OpenCart**: Using OpenCart in a hosted/SaaS context does NOT trigger GPL distribution requirements (AGPL doesn't apply, only GPL)
- **OpenSSL**: Requires attribution but no source disclosure

### For Internal/Private Use

- No distribution obligations apply
- Consider maintaining attribution for compliance tracking

---

## Generating Updated License List

To update this list with current dependency licenses:

```bash
# Scan PHP dependencies (if composer.json is used)
composer licenses

# Scan Python dependencies
pip-licenses

# Scan C/C++ libraries
# Manual verification required for system libraries

# Run Trivy scan
make scan-full
```

---

## References

- [Open Source Initiative (OSI)](https://opensource.org/licenses/)
- [SPDX License List](https://spdx.org/licenses/)
- [TLDRLegal - License Explanations](https://www.tldrlegal.com/)
- [ChooseALicense.com](https://choosealicense.com/)

---

## Questions?

For questions about licensing or compliance, please review:
1. The specific license text for each component
2. Your organization's legal policies
3. Your intended distribution model

*This document is provided for informational purposes only and does not constitute legal advice.*
