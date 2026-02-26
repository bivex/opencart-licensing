# License Client SDK (Python)

A production-grade Python client for the W-W License Management API.

## Installation

```bash
pip install -r requirements.txt
```

## Quick Start

```python
from license_client import LicenseClient

client = LicenseClient("https://your-domain.com/api")

# Validate a license
info = client.validate("MONTHLY-6592-D2E4-FC40-A1ED")
print(info.status, info.modules)

# Activate on this machine
act = client.activate("MONTHLY-6592-D2E4-FC40-A1ED", version="16.0.1")
print(act.plan, act.modules)

# Check version access
check = client.check("MONTHLY-6592-D2E4-FC40-A1ED", version="17.0.0")
print(check.allowed, check.reason)

# Get available updates
updates = client.get_updates("MONTHLY-6592-D2E4-FC40-A1ED", current_version="16.0.1")
for u in updates.available:
    print(u['version'], u['reason'])

# Certificate lifecycle
client.issue_certificate("MONTHLY-6592-D2E4-FC40-A1ED")
client.start_heartbeat(interval=3600)  # auto-heartbeat in background
```

## Running Tests

```bash
python test_client.py
```
