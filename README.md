# OpenCart License Management Integration

## Version Compatibility

**Designed for OpenCart 4.1.0.3**

## Overview

A powerful license management system that transforms OpenCart into a full-featured software licensing platform. Whether you're selling desktop applications, SaaS products, or digital services, this integration provides everything needed to control, track, and protect your software products.

### Key Features

- **License Lifecycle Management** — Generate, validate, activate, and revoke license keys with full control
- **Flexible Product Tiers** — Create Basic, Pro, Ultimate, or custom tiers with feature-based permissions
- **Device Activation Tracking** — Monitor and limit activations per customer with machine fingerprinting
- **Certificate-Based Security** — Optional mTLS authentication for enterprise-grade protection
- **Anti-Abuse Protection** — Detect trial abuse, disposable emails, VPNs, and rate limiting
- **Version Control** — Restrict software updates by subscription tier and version codes
- **Heartbeat Monitoring** — Track active license usage in real-time

## GUI Demo

![License Management GUI](etc/image.png)

The admin interface provides comprehensive license management capabilities:

- **License Dashboard** — Real-time statistics on active licenses, activations, and revenue
- **License List View** — Search, filter, and manage all license keys
- **License Details** — View activation history, device tracking, and subscription status
- **Certificate Management** — Issue and revoke mTLS certificates for enterprise clients
- **Abuse Monitoring** — Detect and block fraudulent trial signups and license abuse
- **Version Control** — Manage software update restrictions by subscription tier

## Components

### Admin Panel
- **License Management** (`admin/controller/sale/license.php`)
  - Dashboard with licensing statistics
  - License list and details view
  - License certificates management
  - Activation tracking
  - Abuse monitoring
  - Version management

- **Catalog Extensions**
  - License Modules (`admin/controller/catalog/license_module.php`)
  - License Tiers (`admin/controller/catalog/license_tier.php`)

- **Settings**
  - Security configuration (`admin/controller/setting/security_config.php`)

### Storefront
- Product license validation display
- Order integration with license generation
- Subscription management

### API Endpoints
- `api/activate_license.php` - License activation
- `api/validate_license.php` - License validation
- `api/license_modules.php` - Module access checking
- `api/channel_security.php` - Security management

## Installation

1. Upload all files to your OpenCart 4.1.0.3 installation
2. Import the database schema from `db_dump.sql`
3. Run `add_license_tier_permissions.sql` to enable admin menu items
4. Configure security settings in **Admin > Settings > Security Config**
5. Clear cache: `rm -rf system/storage/cache/*`

## Client SDKs & Applications

Integrate your applications with the license API using our production-ready SDKs:

| SDK | Language | Documentation |
|-----|----------|---------------|
| Python SDK | Python 3.7+ | `client/README.md` |
| C SDK | C99/C11 | `apps/C/sdk/c/` |
| WxWidgets Test App | C++ GUI | `apps/C/README.md` |

All SDKs support license validation, activation, heartbeat, and certificate management out of the box.

## Configuration

### Subscription Plans

OpenCart 4.x subscription system is used for recurring billing and license management:

| Plan ID | Type | Description |
|---------|------|-------------|
| 11 | Monthly | Indefinite monthly subscription (`duration=0, frequency=month`) |
| 12 | Annual | Indefinite annual subscription (`duration=0, frequency=year`) |
| 13 | Trial | 7-day trial + 6 months (`trial_duration=7, duration=6, frequency=month`) |
| 14 | Fixed Term | 1-year license without auto-renewal (`duration=1, frequency=year`) |

### Product Settings for License Sales

When creating products for license distribution:

```sql
-- Virtual products require no shipping
UPDATE oc_product SET shipping = 0 WHERE product_id IN (2, 3, 4);

-- CRITICAL: Base price must be 0 for subscription products
-- OpenCart prioritizes base price over subscription prices if not zero
UPDATE oc_product SET price = 0.0000 WHERE product_id IN (2, 3, 4);
```

### Payment Method Configuration

Downloads are only available when order status is **Complete** (ID: 5):

```sql
-- Set payment methods to auto-complete orders
UPDATE oc_setting
SET value = '5'
WHERE `key` IN ('payment_free_checkout_order_status_id', 'payment_cod_order_status_id');
```

### Linking Products to Subscription Plans

```sql
INSERT INTO oc_product_subscription (product_id, subscription_plan_id, customer_group_id, price)
VALUES
  (2, 11, 1, 9.99),   -- Product 2: Monthly @ $9.99
  (2, 12, 1, 99.99),  -- Product 2: Annual @ $99.99
  (3, 11, 1, 54.99),  -- Product 3: Monthly @ $54.99
  (3, 12, 1, 599.99); -- Product 3: Annual @ $599.99
```

### Subscription Tables

| Table | Purpose |
|-------|---------|
| `oc_subscription_plan` | Plan configuration (frequency, duration, trial settings) |
| `oc_subscription_plan_description` | Plan names by language |
| `oc_product_subscription` | Links products to plans with pricing |
| `oc_order_subscription` | Stores `license_key` for each subscription purchase |

### Coupon Restrictions by Subscription Type

Coupons can be restricted to specific product types:

| Coupon Type | Valid Products | Example Codes |
|-------------|----------------|---------------|
| Monthly | Office 365, Adobe CC | MONTHLY100, MONTHLY50, MONTHLYFREE |
| Annual | Antivirus Premium | ANNUAL100, ANNUAL50, ANNUALFREE |

```sql
-- Restrict coupon to specific products
INSERT INTO oc_coupon_product (coupon_id, product_id)
VALUES (1, 2), (1, 3);  -- Monthly coupon: Office 365 + Adobe CC only
```

### License Key Generation

License keys are generated using `LicenseKeyGenerator` class:

```php
// Format: PREFIX-XXXX-XXXX-XXXX-XXXX
$key = LicenseKeyGenerator::generate('WIN11');
// Result: WIN11-MXXD-6DTH-BLM8-KZUN
```

### Download Files (Installation Guides)

**CRITICAL:** File paths in `oc_download` must be WITHOUT the `system/storage/download/` prefix!

```sql
-- CORRECT
INSERT INTO oc_download (download_id, filename, mask)
VALUES (1, 'windows_11_pro_manual.pdf', 'windows_11_pro_manual.pdf');

-- WRONG (causes errors!)
-- filename = 'system/storage/download/windows_11_pro_manual.pdf'
```

Link product to download:
```sql
INSERT INTO oc_product_to_download (product_id, download_id)
VALUES (2, 1);  -- Product 2 -> Download 1
```

## Database Schema

### New Tables

| Table | Purpose |
|-------|---------|
| `oc_license_activation` | Active license records with device tracking, heartbeat monitoring, and subscription details |
| `oc_license_module` | Available features/modules (chat, email, backup, analytics, API, etc.) |
| `oc_license_tier` | Product tiers (Basic, Pro, Ultimate, Trial) with device limits and feature sets |
| `oc_tier_module` | Junction table linking tiers to their allowed modules |
| `oc_client_certificate` | mTLS certificates for enhanced security authentication |
| `oc_trial_fingerprint` | Tracks trial usage to prevent abuse/recycling with fingerprinting |
| `oc_trial_abuse_log` | Abuse detection audit trail with fingerprinting and risk scoring |
| `oc_request_nonce` | API replay protection with nonce tracking |

### Extended OpenCart Tables

| Table | Modifications |
|-------|---------------|
| `oc_order_subscription` | Added `license_key` field for auto-generated license keys |
| `oc_user_group` | Added permissions for license management menus |

---

### Notable Fields

**License Activations** (`oc_license_activation`)
- Tracks machine ID, IP, user agent for each activation
- Version locking: `activated_version_code` vs `max_version_code`
- Heartbeat: `last_heartbeat`, `heartbeat_count`, `heartbeat_failures`
- Subscription bounds: `subscription_start`, `subscription_end`
- Status workflow: active → expired/revoked/suspended/deactivated
- mTLS support: `cert_id`, `cert_fingerprint`, `requires_mtls`

**License Tiers** (`oc_license_tier`)
- Links `product_id` + `subscription_plan_id` to tier configuration
- `max_devices` controls concurrent activation limit
- `features` stores JSON array of available features
- `badge` and `highlight` for UI display (popular, best_value, free_trial)

**Abuse Detection** (`oc_trial_abuse_log`)
- Multiple detection vectors: machine_id, hardware_hash, email, IP, VPN
- Risk scoring with severity levels (warning, blocked, ban)
- `match_type` indicates which rule triggered
- JSON `details` field stores full match context

**Trial Fingerprinting** (`oc_trial_fingerprint`)
- Prevents trial abuse by tracking machine_id, hardware_hash, email_normalized
- Normalizes emails (strips dots/+tags for Gmail)
- Tracks `blocked_attempts` for each fingerprint
- Status workflow: active → expired/converted/blocked
- Links to `license_key`, `order_subscription_id`, `customer_id`

---

### Default License Modules

Available modules that can be assigned to tiers:

| ID | Code | Name | Description |
|----|------|------|-------------|
| 1 | ALL | All Features | Full access to all features |
| 2 | chat | Live Chat | Real-time chat support |
| 3 | email | Email Support | Email and ticketing system |
| 4 | documents | Document Management | Document storage and sharing |
| 5 | backup | Automated Backup | Automatic data backup |
| 6 | analytics | Advanced Analytics | Detailed analytics and reporting |
| 7 | api | API Access | Full REST API access |
| 8 | priority_support | Priority Support | 24/7 priority customer support |
| 9 | custom_branding | Custom Branding | White-label options |
| 10 | lifetime_updates | Lifetime Updates | Free updates for lifetime |

### Default License Tiers

Pre-configured tiers by product:

| Product | Tier | Plan | Devices | Features |
|---------|------|------|---------|----------|
| Antivirus (4) | Basic | 11 | 1 | Virus scanning, Web protection, Email scanning |
| Antivirus (4) | Pro | 14 | 5 | + Ransomware protection, Firewall, VPN |
| Antivirus (4) | Ultimate | 12 | 10 | + Identity theft, Password manager, Dark web |
| Antivirus (4) | Trial | 13 | 3 | 7-day trial, Pro features |
| Office 365 (2) | Standard | 11 | 3 | Word, Excel, PowerPoint, 1TB OneDrive |
| Office 365 (2) | Premium | 12 | 5 | All Microsoft 365 apps, Teams |
| Adobe CC (3) | Single App | 11 | 2 | Any single app, 100GB storage |
| Adobe CC (3) | All Apps | 12 | 5 | 20+ apps, 100GB storage, Portfolio |

---

## Troubleshooting

### Subscription prices not changing on product page
**Symptom:** Price remains same when selecting Monthly/Annual options

**Solution:** Set base product price to 0
```sql
UPDATE oc_product SET price = 0.0000 WHERE product_id IN (2, 3, 4);
rm -rf system/storage/cache/*;
```

### Downloads not available after purchase
**Symptom:** Customer cannot access purchased files

**Solution:** Order status must be "Complete" (ID: 5)
```sql
UPDATE oc_order SET order_status_id = 5 WHERE order_id = X;
```

### Subscription option not showing on product page
**Symptom:** No subscription dropdown appears

**Solution:** Verify product is linked to subscription plans
```sql
SELECT p.model, COUNT(ps.subscription_plan_id) AS plans_count
FROM oc_product p
LEFT JOIN oc_product_subscription ps ON p.product_id = ps.product_id
WHERE p.product_id IN (2, 3, 4)
GROUP BY p.product_id;
```

### Coupon not applying to product
**Symptom:** "Coupon code is either invalid, expired or reached its usage limit"

**Solution:** Check coupon product restrictions
```sql
SELECT c.code, GROUP_CONCAT(p.model) AS allowed_products
FROM oc_coupon c
LEFT JOIN oc_coupon_product cp ON c.coupon_id = cp.coupon_id
LEFT JOIN oc_product p ON cp.product_id = p.product_id
WHERE c.code = 'YOUR_COUPON_CODE'
GROUP BY c.coupon_id;
```

### NULL values in subscription frequency
**Error:** `DB::escape(): Argument #1 ($value) must be of type string, null given`

**Cause:** Plans without trial period have `trial_frequency = NULL`

**Fix:** Add null coalescing in `catalog/model/checkout/order.php` (~line 609):
```php
// BEFORE
'trial_frequency' => '"' . $this->db->escape($data['trial_frequency']) . '"'

// AFTER
'trial_frequency' => '"' . $this->db->escape($data['trial_frequency'] ?? '') . '"'
'frequency' => '"' . $this->db->escape($data['frequency'] ?? '') . '"'
```

---

## Production Checklist

Before going live, verify:

- [ ] All products have `shipping = 0`
- [ ] Base price set to `0.0000` for subscription products
- [ ] Download files paths are WITHOUT `system/storage/download/` prefix
- [ ] Payment methods auto-complete orders (`order_status_id = 5`)
- [ ] `addSubscription()` NULL fix applied
- [ ] Subscription plans linked to products
- [ ] Coupons restricted to correct product types
- [ ] Cache cleared: `rm -rf system/storage/cache/*`
- [ ] SSL certificate installed and valid
- [ ] `.gitignore` excludes config.php and cache

---

## License Compliance

This project includes automated license compliance scanning using [Trivy](https://aquasecurity.github.io/trivy/).

### Third-Party Dependencies

All third-party dependencies and their licenses are documented in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

### Running License Scans

```bash
# Quick license scan
make scan

# Check source files for license headers
make check-headers

# Generate SBOM
make sbom

# Full compliance check
make ci-local
```

### Main Licenses

| Component | License | Notes |
|-----------|---------|-------|
| This Project | MIT | See [LICENSE](LICENSE) |
| OpenCart | GPL-3.0 | Integration may be subject to GPL |
| C SDK Dependencies | MIT/Apache-2.0 | Permissive licenses |
| Python SDK | Apache-2.0 | Permissive license |

**Important**: As this is an OpenCart extension, please review your obligations under GPL-3.0 when distributing modified versions.

### CI/CD

License compliance runs automatically on:
- Every push to `main` or `develop`
- Every pull request
- Weekly on Sundays at 2 AM UTC

See [docs/LICENSE_COMPLIANCE.md](docs/LICENSE_COMPLIANCE.md) for detailed documentation.

---
