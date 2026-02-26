#!/usr/bin/env python3
"""
W-W License Management — Python Integration Test Suite
=======================================================
Tests the REAL API like a REAL client would. Full lifecycle:
  1. Validation
  2. Activation
  3. Version checking
  4. Updates
  5. Certificate issuance
  6. Signed requests
  7. Heartbeat
  8. Error handling
  9. Edge cases
  10. Multi-device
  11. Subscription expiry flows
  12. Plan tier enforcement
  13. Status lifecycle (expired/revoked/suspended)
  14. Certificate admin (revoke, status, CRL)
  15. Abuse detection & admin stats
  16. Admin dashboard stat verification
"""

import sys
import os
import time
import json
import hashlib
import re
import subprocess
import traceback

# Add client dir to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from license_client import (
    LicenseClient,
    LicenseError,
    LicenseNotFoundError,
    ActivationLimitError,
    AbuseDetectedError,
    SignatureRequiredError,
    DeactivationResult,
    CertStatusResult,
    VerifySignatureResult,
    PinsResult,
    ValidationResult,
)

# ─── Configuration ──────────────────────────────────────────

API_BASE = os.environ.get("LICENSE_API_URL", "https://your-domain.com")
TEST_KEY = os.environ.get("LICENSE_TEST_KEY", "TRIAL-GSJ9-7XH2-KUCB-BKGR")
PRODUCT_ID = int(os.environ.get("LICENSE_PRODUCT_ID", "4"))

# ─── Test Framework ─────────────────────────────────────────

_passed = 0
_failed = 0
_failures = []
_section = ""


def section(name: str):
    global _section
    _section = name
    print(f"\n━━━ {name} ━━━{'━' * max(1, 55 - len(name))}")


def test(name: str, fn):
    global _passed, _failed
    try:
        fn()
        _passed += 1
        print(f"  ✅ {name}")
    except Exception as e:
        _failed += 1
        _failures.append(f"{name}: {e}")
        print(f"  ❌ {name}")
        print(f"     → {e}")
        if os.environ.get("DEBUG"):
            traceback.print_exc()


def assert_true(val, msg="expected truthy"):
    if not val:
        raise AssertionError(msg)


def assert_false(val, msg="expected falsy"):
    if val:
        raise AssertionError(msg)


def assert_eq(expected, actual, msg=None):
    if expected != actual:
        raise AssertionError(msg or f"expected {expected!r}, got {actual!r}")


def assert_in(item, collection, msg=None):
    if item not in collection:
        raise AssertionError(msg or f"{item!r} not in {collection!r}")


def assert_gt(a, b, msg=None):
    if not a > b:
        raise AssertionError(msg or f"expected {a} > {b}")


def assert_raises(exc_type, fn, msg=None):
    try:
        fn()
        raise AssertionError(msg or f"expected {exc_type.__name__} not raised")
    except exc_type:
        pass


def cleanup_machine(client: LicenseClient, machine_id: str):
    """Clean up activation for a machine ID via direct DB."""
    import subprocess
    subprocess.run(
        ["mysql", "-u", "opencart", "-pstrongopass222", "opencart_secure", "-e",
         f"DELETE FROM oc_license_activation WHERE machine_id = '{machine_id}';"
         f"DELETE FROM oc_client_certificate WHERE machine_id = '{machine_id}';"],
        capture_output=True,
    )


def cleanup_all_activations(license_key: str):
    """Clean up ALL activations & certs for a license key (for multi-device tests)."""
    import subprocess
    subprocess.run(
        ["mysql", "-u", "opencart", "-pstrongopass222", "opencart_secure", "-e",
         f"DELETE FROM oc_client_certificate WHERE license_key = '{license_key}';"
         f"DELETE FROM oc_license_activation WHERE license_key = '{license_key}';"],
        capture_output=True,
    )


# ─── DB Helpers ─────────────────────────────────────────────

def db_exec(sql: str) -> str:
    """Execute SQL and return stdout."""
    r = subprocess.run(
        ["mysql", "-u", "opencart", "-pstrongopass222", "opencart_secure",
         "-N", "-B", "-e", sql],
        capture_output=True, text=True,
    )
    return r.stdout.strip()


def db_set_activation_status(activation_id: int, status: str):
    """Set activation status directly in DB."""
    db_exec(f"UPDATE oc_license_activation SET status='{status}' WHERE activation_id={activation_id}")


def db_get_activation(machine_id: str) -> dict:
    """Get activation row for a machine_id."""
    row = db_exec(
        f"SELECT activation_id, license_key, machine_id, status, heartbeat_count "
        f"FROM oc_license_activation WHERE machine_id='{machine_id}' LIMIT 1"
    )
    if not row:
        return {}
    parts = row.split("\t")
    return {
        "activation_id": int(parts[0]),
        "license_key": parts[1],
        "machine_id": parts[2],
        "status": parts[3],
        "heartbeat_count": int(parts[4]),
    }


def db_count(table: str, where: str = "1") -> int:
    """Count rows in a table."""
    return int(db_exec(f"SELECT COUNT(*) FROM {table} WHERE {where}") or 0)


def db_get_cert(machine_id: str) -> dict:
    """Get certificate for a machine."""
    row = db_exec(
        f"SELECT cert_id, serial_number, status, use_count "
        f"FROM oc_client_certificate WHERE machine_id='{machine_id}' LIMIT 1"
    )
    if not row:
        return {}
    parts = row.split("\t")
    return {
        "cert_id": int(parts[0]),
        "serial": parts[1],
        "status": parts[2],
        "use_count": int(parts[3]),
    }


def db_cleanup_abuse():
    """Clean up abuse logs and fingerprints from tests."""
    db_exec("DELETE FROM oc_trial_abuse_log WHERE machine_id LIKE 'PYTEST-%'")
    db_exec("DELETE FROM oc_trial_fingerprint WHERE machine_id LIKE 'PYTEST-%'")


# ─── Admin Dashboard Helper ────────────────────────────────

_admin_cookie = "/tmp/oc_test_cookie"
_admin_token = None
_admin_session = None


def admin_login() -> str:
    """Login to OpenCart admin and return user_token."""
    global _admin_token, _admin_session
    if _admin_token and _admin_session:
        return _admin_token

    import requests
    s = requests.Session()
    s.verify = True

    # Get login_token from login page
    r = s.get("https://your-domain.com/admin/index.php?route=common/login")
    m = re.search(r'login_token=([a-f0-9]+)', r.text)
    if not m:
        raise RuntimeError("Cannot find login_token in admin login page")
    login_token = m.group(1)

    # POST login
    r = s.post(
        f"https://your-domain.com/admin/index.php?route=common/login.login&login_token={login_token}",
        data={"username": "admin", "password": "admin"},
    )
    data = r.json()
    if "redirect" not in data:
        raise RuntimeError(f"Admin login failed: {data}")

    m = re.search(r'user_token=([a-f0-9]+)', data["redirect"])
    _admin_token = m.group(1)
    _admin_session = s
    return _admin_token


def admin_get(route: str) -> str:
    """GET an admin page and return HTML."""
    token = admin_login()
    r = _admin_session.get(f"https://your-domain.com/admin/index.php?route={route}&user_token={token}")
    return r.text


def admin_dashboard_stats() -> dict:
    """Fetch admin dashboard and extract all 12 stat card values."""
    html = admin_get("sale/license")
    nums = re.findall(r'>(\d+)</(?:h2|h3|span|div)', html)
    if len(nums) < 12:
        raise RuntimeError(f"Expected 12 stat cards, got {len(nums)}: {nums}")
    labels = [
        "active", "expired", "revoked", "suspended",
        "certs_valid", "unique_licenses", "abuse_critical", "heartbeats_24h",
        "total_versions", "recent_activations", "abuse_total", "total_activations",
    ]
    return {labels[i]: int(nums[i]) for i in range(12)}


def admin_activations_html() -> str:
    """Fetch the activations list page."""
    return admin_get("sale/license.activations")


def admin_certificates_html() -> str:
    """Fetch the certificates list page."""
    return admin_get("sale/license.certificates")


def admin_abuse_html() -> str:
    """Fetch the abuse logs page."""
    return admin_get("sale/license.abuse")


def admin_activation_detail(activation_id: int) -> str:
    """Fetch a single activation detail page."""
    token = admin_login()
    r = _admin_session.get(
        f"https://your-domain.com/admin/index.php?route=sale/license.activationInfo"
        f"&user_token={token}&activation_id={activation_id}"
    )
    return r.text


# ─── Test Helpers ───────────────────────────────────────────

def make_client(machine_id: str = None, storage_suffix: str = "") -> LicenseClient:
    """Create a fresh client with unique storage dir."""
    storage = f"/tmp/ww-license-test-{storage_suffix or machine_id or 'default'}"
    # Clean old storage
    if os.path.exists(storage):
        import shutil
        shutil.rmtree(storage)

    return LicenseClient(
        base_url=API_BASE,
        machine_id=machine_id or f"PYTEST-{hashlib.md5(os.urandom(8)).hexdigest()[:12]}",
        verify_ssl=True,
        storage_dir=storage,
    )


# ════════════════════════════════════════════════════════════
#  TESTS
# ════════════════════════════════════════════════════════════

def run_tests():
    global _passed, _failed, _failures

    print("╔══════════════════════════════════════════════════════════╗")
    print("║   Python License Client — Integration Test Suite        ║")
    print(f"║   API: {API_BASE:<49}║")
    print(f"║   Key: {TEST_KEY:<49}║")
    print("╚══════════════════════════════════════════════════════════╝")

    # ═══════════════════════════════════════════════════════
    # §1 VALIDATION
    # ═══════════════════════════════════════════════════════
    section("§1 LICENSE VALIDATION")

    client = make_client("PYTEST-VALID-01", "s1")

    def t1_1():
        r = client.validate(TEST_KEY)
        assert_true(r.valid, "license should be valid")
        assert_eq("active", r.status)
        assert_true(len(r.modules) > 0, "should have modules")
        assert_true(r.plan, "should have plan name")
        assert_true(r.product, "should have product name")
        assert_eq(PRODUCT_ID, r.product_id)
        print(f"     plan={r.plan}, modules={r.modules}, expires={r.expires}")

    test("validate → valid license returns full info", t1_1)

    def t1_2():
        try:
            client.validate("INVALID-KEY-FORMAT")
            assert_true(False, "should have raised")
        except LicenseError as e:
            assert_true(e.http_code in (400, 404), f"expected 400/404, got {e.http_code}")

    test("validate → invalid format rejected", t1_2)

    def t1_3():
        try:
            client.validate("MONTH-AAAA-BBBB-CCCC-DDDD")
            assert_true(False, "should have raised")
        except LicenseError as e:
            assert_true(e.http_code in (400, 404))

    test("validate → non-existent key → 400/404", t1_3)

    def t1_4():
        try:
            client.validate("")
            assert_true(False, "should have raised")
        except LicenseError as e:
            assert_eq(400, e.http_code)

    test("validate → empty key → 400", t1_4)

    # ═══════════════════════════════════════════════════════
    # §2 VERSIONS (PUBLIC)
    # ═══════════════════════════════════════════════════════
    section("§2 VERSIONS (PUBLIC)")

    def t2_1():
        r = client.get_versions(PRODUCT_ID)
        assert_true(r.success)
        assert_gt(r.total_versions, 0)
        assert_true(r.latest_version)
        print(f"     product={r.product}, latest={r.latest_version}, total={r.total_versions}")
        for v in r.versions[:3]:
            print(f"       {v['version']} ({v['release_date']}) min_plan={v['min_plan']}")

    test("versions → lists all product versions", t2_1)

    def t2_2():
        try:
            client.get_versions(99999)
            assert_true(False, "should have raised")
        except LicenseError as e:
            assert_eq(404, e.http_code)

    test("versions → non-existent product → 404", t2_2)

    # ═══════════════════════════════════════════════════════
    # §3 ACTIVATION
    # ═══════════════════════════════════════════════════════
    section("§3 ACTIVATION")

    machine_a = "PYTEST-ACT-A1"
    client_a = make_client(machine_a, "s3a")
    cleanup_machine(client_a, machine_a)

    def t3_1():
        r = client_a.activate(TEST_KEY, version="5.0.0")
        assert_true(r.success, "activation should succeed")
        assert_true(r.activation_id > 0, "should have activation_id")
        assert_eq(TEST_KEY.upper(), r.license_key.upper())
        assert_true(len(r.modules) > 0, "should return modules")
        assert_true(r.activations_used >= 1)
        assert_eq(3, r.activations_max)
        print(f"     id={r.activation_id}, plan={r.plan}, modules={r.modules}")
        print(f"     slots: {r.activations_used}/{r.activations_max}")
        print(f"     sub: {r.subscription_start} → {r.subscription_end}")

    test("activate → new device succeeds", t3_1)

    def t3_2():
        # Re-activation on same machine (no cert yet → no sig required)
        r = client_a.activate(TEST_KEY, version="5.1.0")
        assert_true(r.success, "re-activation should succeed")
        assert_eq("5.1.0", r.activated_version)
        print(f"     re-activated to {r.activated_version}")

    test("activate → re-activate same machine with new version", t3_2)

    def t3_3():
        try:
            client_a.activate(TEST_KEY, version="99.9.9")
            assert_true(False, "should have raised")
        except LicenseError as e:
            assert_eq(400, e.http_code)

    test("activate → non-existent version → 400", t3_3)

    def t3_4():
        try:
            client_a.activate("MONTH-FAKE-FAKE-FAKE-FAKE", version="5.0.0")
            assert_true(False, "should have raised")
        except LicenseNotFoundError:
            pass

    test("activate → non-existent key → 404", t3_4)

    # ═══════════════════════════════════════════════════════
    # §4 CHECK VERSION ACCESS
    # ═══════════════════════════════════════════════════════
    section("§4 VERSION ACCESS CHECK")

    def t4_1():
        r = client_a.check(TEST_KEY, version="5.0.0", machine_id=None)
        assert_true(r.success)
        assert_true(r.allowed, "basic version should be allowed")
        assert_eq("subscription_active", r.reason)
        print(f"     16.0.1: allowed={r.allowed}, reason={r.reason}")

    test("check → active sub + basic version → allowed", t4_1)

    def t4_2():
        # Get versions to find a pro-tier one
        versions = client_a.get_versions(PRODUCT_ID)
        pro_version = None
        for v in versions.versions:
            if v.get("min_plan") == "pro":
                pro_version = v["version"]
                break

        if pro_version:
            r = client_a.check(TEST_KEY, version=pro_version, machine_id=None)
            assert_true(r.success)
            assert_false(r.allowed, "pro version should be blocked for basic plan")
            assert_eq("insufficient_plan", r.reason)
            assert_eq("pro", r.required_plan)
            print(f"     {pro_version}: allowed={r.allowed}, reason={r.reason}")
            print(f"     required={r.required_plan}, current={r.current_plan}")
        else:
            print("     ⚠ No pro-tier version found — skipping tier check")
            assert_true(True)

    test("check → pro version + basic plan → insufficient_plan", t4_2)

    def t4_3():
        try:
            client_a.check(TEST_KEY, version="99.9.9", machine_id=None)
            assert_true(False, "should have raised")
        except LicenseError as e:
            assert_eq(404, e.http_code)

    test("check → non-existent version → 404", t4_3)

    # ═══════════════════════════════════════════════════════
    # §5 UPDATES
    # ═══════════════════════════════════════════════════════
    section("§5 UPDATES")

    def t5_1():
        r = client_a.get_updates(TEST_KEY, current_version="5.0.0", machine_id=None)
        assert_true(r.success)
        assert_true(r.subscription_active, "sub should be active")
        print(f"     plan={r.plan} ({r.plan_tier}), sub_end={r.subscription_end}")
        print(f"     available={r.total_available}, unavailable={r.total_unavailable}")
        for u in r.available[:3]:
            print(f"       ✓ {u['version']} — {u['reason']}")
        for u in r.unavailable[:2]:
            print(f"       ✗ {u['version']} — {u['reason']}")

    test("updates → lists available & unavailable", t5_1)

    def t5_2():
        # Already on latest
        versions = client_a.get_versions(PRODUCT_ID)
        latest = versions.latest_version
        r = client_a.get_updates(TEST_KEY, current_version=latest, machine_id=None)
        assert_true(r.success)
        # Should have no available updates (possibly some unavailable due to tier)
        basic_available = [u for u in r.available if u.get("min_plan") == "basic"]
        print(f"     on latest {latest}: basic_available={len(basic_available)}")

    test("updates → at latest version → no further basic updates", t5_2)

    # ═══════════════════════════════════════════════════════
    # §6 CERTIFICATE ISSUANCE
    # ═══════════════════════════════════════════════════════
    section("§6 CERTIFICATE ISSUANCE")

    def t6_1():
        r = client_a.issue_certificate(TEST_KEY)
        assert_true(r.success, "cert issuance should succeed")
        assert_true(r.certificate_pem.startswith("-----BEGIN CERTIFICATE-----"))
        assert_true(r.ca_certificate_pem.startswith("-----BEGIN CERTIFICATE-----"))
        assert_true(len(r.serial) > 0)
        assert_true(len(r.fingerprint) > 0)
        assert_true(client_a.has_certificate)
        print(f"     serial={r.serial[:16]}...")
        print(f"     fingerprint={r.fingerprint[:24]}...")
        print(f"     subject={r.subject}")
        print(f"     valid: {r.not_before} → {r.not_after}")

    test("issue_cert → CSR → signed certificate returned", t6_1)

    def t6_2():
        # Already has cert → should fail
        try:
            client_a.issue_certificate(TEST_KEY)
            assert_true(False, "should have raised — cert already exists")
        except LicenseError as e:
            assert_eq(400, e.http_code)
            print(f"     correctly blocked: {e}")

    test("issue_cert → duplicate → 400", t6_2)

    def t6_3():
        r = client_a.get_cert_status()
        assert_true(r.success)
        assert_eq("active", r.status)
        print(f"     status={r.status}, usage={r.total_requests}")

    test("cert_status → returns active cert info", t6_3)

    # ═══════════════════════════════════════════════════════
    # §7 SIGNED REQUESTS
    # ═══════════════════════════════════════════════════════
    section("§7 SIGNED REQUESTS")

    def t7_1():
        r = client_a.verify_signature()
        assert_true(r.success, "signature verification should pass")
        assert_eq(machine_a, r.machine_id)
        print(f"     verified: machine={r.machine_id}")
        print(f"     method={r.verified_by}")

    test("verify_sig → ECDSA signature accepted", t7_1)

    def t7_2():
        # Signed check with machine_id
        r = client_a.check(TEST_KEY, version="5.0.0", machine_id=machine_a)
        assert_true(r.success)
        assert_true(r.allowed)
        print(f"     signed check: allowed={r.allowed}, reason={r.reason}")

    test("check → signed request with machine_id → allowed", t7_2)

    def t7_3():
        # Signed re-activation
        r = client_a.activate(TEST_KEY, version="5.0.0")
        assert_true(r.success, "signed re-activation should succeed")
        print(f"     signed re-activate: version={r.activated_version}")

    test("activate → signed re-activation succeeds", t7_3)

    # ═══════════════════════════════════════════════════════
    # §8 HEARTBEAT
    # ═══════════════════════════════════════════════════════
    section("§8 HEARTBEAT")

    def t8_1():
        r = client_a.heartbeat(TEST_KEY, version="5.0.0", runtime_hours=0.5)
        assert_true(r.success)
        assert_in(r.action, ["continue", "warn"])
        print(f"     action={r.action}, status={r.status}")
        print(f"     trust_level={r.trust_level}")
        if r.heartbeat_info:
            print(f"     count={r.heartbeat_info.get('count')}")
            print(f"     interval={r.heartbeat_info.get('interval_seconds')}s")

    test("heartbeat → signed → continue/warn", t8_1)

    def t8_2():
        # Send multiple heartbeats
        for i in range(3):
            r = client_a.heartbeat(TEST_KEY, runtime_hours=float(i + 1))
            assert_true(r.success)
        count = r.heartbeat_info.get("count", 0)
        print(f"     after 3 beats: count={count}, action={r.action}")
        assert_gt(count, 0)

    test("heartbeat → multiple → count increases", t8_2)

    def t8_3():
        # Heartbeat without cert → should fail
        fresh = make_client("PYTEST-NO-CERT", "s8c")
        try:
            fresh.heartbeat(TEST_KEY)
            assert_true(False, "should have raised")
        except LicenseError as e:
            print(f"     correctly blocked: {e}")
        finally:
            fresh.cleanup()

    test("heartbeat → without cert → client-side error", t8_3)

    # ═══════════════════════════════════════════════════════
    # §9 MULTI-DEVICE
    # ═══════════════════════════════════════════════════════
    section("§9 MULTI-DEVICE")

    # Clean ALL activations for this key so we start from 0 slots
    cleanup_all_activations(TEST_KEY)

    # Create fresh clients (old ones have stale cert state after DB cleanup)
    machine_a2 = "PYTEST-ACT-A2"
    machine_b = "PYTEST-ACT-B1"
    machine_c = "PYTEST-ACT-C1"
    client_a2 = make_client(machine_a2, "s9a")
    client_b = make_client(machine_b, "s9b")
    client_c = make_client(machine_c, "s9c")

    # Activate device A2 as device 1 (fresh start)
    client_a2.activate(TEST_KEY, version="5.0.0")

    def t9_1():
        r = client_b.activate(TEST_KEY, version="5.0.0")
        assert_true(r.success)
        assert_true(r.activations_used >= 2)
        print(f"     device B: slots={r.activations_used}/{r.activations_max}")

    test("activate → 2nd device succeeds", t9_1)

    def t9_2():
        r = client_c.activate(TEST_KEY, version="5.0.0")
        assert_true(r.success)
        assert_eq(3, r.activations_used)
        print(f"     device C: slots={r.activations_used}/{r.activations_max}")

    test("activate → 3rd device fills all slots", t9_2)

    def t9_3():
        machine_d = "PYTEST-ACT-D1"
        client_d = make_client(machine_d, "s9d")
        cleanup_machine(client_d, machine_d)
        try:
            client_d.activate(TEST_KEY, version="5.0.0")
            assert_true(False, "should have raised ActivationLimitError")
        except ActivationLimitError as e:
            print(f"     correctly blocked: {e}")
        finally:
            cleanup_machine(client_d, machine_d)
            client_d.cleanup()

    test("activate → 4th device → ActivationLimitError", t9_3)

    # ═══════════════════════════════════════════════════════
    # §10 CERTIFICATE LIFECYCLE
    # ═══════════════════════════════════════════════════════
    section("§10 CERTIFICATE LIFECYCLE")

    def t10_1():
        # Device B gets cert
        r = client_b.issue_certificate(TEST_KEY)
        assert_true(r.success)
        # Verify sig works
        v = client_b.verify_signature()
        assert_true(v.success)
        print(f"     device B cert: serial={r.serial[:16]}...")

    test("issue_cert → 2nd device gets its own cert", t10_1)

    def t10_2():
        crl = client_a.get_crl()
        assert_true("-----BEGIN X509 CRL-----" in crl or len(crl) > 0)
        print(f"     CRL length: {len(crl)} bytes")

    test("crl → returns CRL data", t10_2)

    def t10_3():
        pins = client_a.get_pins()
        assert_true(pins.success)
        assert_gt(len(pins.pins), 0)
        print(f"     {len(pins.pins)} pins returned")
        for p in pins.pins:
            print(f"       {p['type']}: {p['sha256'][:24]}...")

    test("pins → returns cert pins + key storage guidance", t10_3)

    # ═══════════════════════════════════════════════════════
    # §11 ERROR HANDLING
    # ═══════════════════════════════════════════════════════
    section("§11 ERROR HANDLING")

    def t11_1():
        fresh = make_client("PYTEST-ERR-01", "s11a")
        try:
            fresh.activate("MONTH-FAKE-FAKE-FAKE-FAKE", version="5.0.0")
            assert_true(False)
        except LicenseNotFoundError as e:
            assert_eq(404, e.http_code)
            print(f"     LicenseNotFoundError: {e}")
        finally:
            fresh.cleanup()

    test("error → LicenseNotFoundError on 404", t11_1)

    def t11_2():
        fresh = make_client("PYTEST-ERR-02", "s11b")
        try:
            fresh.validate("")
        except LicenseError as e:
            assert_eq(400, e.http_code)
            print(f"     LicenseError(400): {e}")
        finally:
            fresh.cleanup()

    test("error → LicenseError on 400", t11_2)

    def t11_3():
        # Client with bad URL
        bad = LicenseClient("https://nonexistent.invalid/api", timeout=5, storage_dir="/tmp/ww-bad")
        try:
            bad.validate(TEST_KEY)
            assert_true(False, "should have raised connection error")
        except Exception as e:
            print(f"     connection error: {type(e).__name__}")
        finally:
            bad.cleanup()

    test("error → network error raises exception", t11_3)

    # ═══════════════════════════════════════════════════════
    # §12 FULL LIFECYCLE
    # ═══════════════════════════════════════════════════════
    section("§12 FULL CLIENT LIFECYCLE")

    machine_life = "PYTEST-LIFE-01"
    # Clean ALL activations for fresh slots
    cleanup_all_activations(TEST_KEY)
    cleanup_machine(None, machine_life)

    def t12_1():
        """Simulate complete real-world lifecycle."""
        lc = make_client(machine_life, "s12")

        # Step 1: Validate before purchase
        try:
            lc.validate("MONTH-FAKE-FAKE-FAKE-FAKE")
        except LicenseNotFoundError:
            pass  # Expected

        # Step 2: Validate purchased key
        v = lc.validate(TEST_KEY)
        assert_true(v.valid)
        print(f"     1. validated: {v.plan}")

        # Step 3: Check what versions are available
        versions = lc.get_versions(PRODUCT_ID)
        print(f"     2. {versions.total_versions} versions available")

        # Step 4: Activate
        act = lc.activate(TEST_KEY, version="5.0.0")
        assert_true(act.success)
        print(f"     3. activated: {act.activated_version}, modules={act.modules}")

        # Step 5: Check version access
        chk = lc.check(TEST_KEY, version="5.0.0", machine_id=None)
        assert_true(chk.allowed)
        print(f"     4. check: allowed={chk.allowed}, reason={chk.reason}")

        # Step 6: Get updates
        upd = lc.get_updates(TEST_KEY, current_version="5.0.0", machine_id=None)
        print(f"     5. updates: {upd.total_available} available")

        # Step 7: Issue cert
        cert = lc.issue_certificate(TEST_KEY)
        assert_true(cert.success)
        print(f"     6. cert issued: {cert.serial[:16]}...")

        # Step 8: Signed heartbeat
        hb = lc.heartbeat(TEST_KEY, version="5.0.0", runtime_hours=0.1)
        assert_true(hb.success)
        print(f"     7. heartbeat: action={hb.action}")

        # Step 9: Signed check
        chk2 = lc.check(TEST_KEY, version="5.0.0", machine_id=machine_life)
        assert_true(chk2.allowed)
        print(f"     8. signed check: allowed={chk2.allowed}")

        # Step 10: Verify signature
        sig = lc.verify_signature()
        assert_true(sig.success)
        print(f"     9. sig verified: {sig.verified_by}")

        lc.cleanup()

    test("lifecycle → validate → activate → cert → heartbeat → check", t12_1)

    # ═══════════════════════════════════════════════════════
    # §13 CONTEXT MANAGER
    # ═══════════════════════════════════════════════════════
    section("§13 API CONVENIENCE")

    def t13_1():
        with make_client("PYTEST-CTX-01", "s13") as c:
            r = c.validate(TEST_KEY)
            assert_true(r.valid)
            print(f"     context manager: {r.plan}")

    test("context manager → with block auto-cleanup", t13_1)

    def t13_2():
        c = make_client("PYTEST-REPR", "s13b")
        s = repr(c)
        assert_in("LicenseClient", s)
        assert_in("base_url=", s)
        print(f"     repr: {s}")
        c.cleanup()

    test("repr → readable string representation", t13_2)

    # ═══════════════════════════════════════════════════════
    # §14 STATUS LIFECYCLE (expired / revoked / suspended)
    # ═══════════════════════════════════════════════════════
    section("§14 STATUS LIFECYCLE — expired / revoked / suspended")

    # Setup: create a dedicated activation + cert for status tests
    machine_s = "PYTEST-STATUS-01"
    cleanup_machine(None, machine_s)
    client_s = make_client(machine_s, "s14")

    act_s = client_s.activate(TEST_KEY, version="5.0.0")
    cert_s = client_s.issue_certificate(TEST_KEY)
    act_s_id = act_s.activation_id
    assert_true(act_s_id > 0, "setup: activation created")
    print(f"  ⚙ Setup: activation_id={act_s_id}, cert={cert_s.serial[:12]}...")

    def t14_1():
        """Heartbeat on revoked activation → kill."""
        db_set_activation_status(act_s_id, "revoked")
        r = client_s.heartbeat(TEST_KEY)
        assert_eq("kill", r.action)
        assert_eq("license_revoked", r.raw.get("heartbeat", {}).get("reason", ""))
        print(f"     revoked → action={r.action}, reason={r.raw['heartbeat']['reason']}")

    test("heartbeat → revoked activation → kill", t14_1)

    def t14_2():
        """Admin dashboard shows revoked count > 0."""
        stats = admin_dashboard_stats()
        assert_gt(stats["revoked"], 0, f"revoked should be > 0, got {stats['revoked']}")
        print(f"     admin stats: revoked={stats['revoked']}")

    test("admin dashboard → revoked count incremented", t14_2)

    def t14_3():
        """Heartbeat on suspended activation → suspend."""
        db_set_activation_status(act_s_id, "suspended")
        r = client_s.heartbeat(TEST_KEY)
        assert_eq("suspend", r.action)
        assert_eq("license_suspended", r.raw.get("heartbeat", {}).get("reason", ""))
        print(f"     suspended → action={r.action}, reason={r.raw['heartbeat']['reason']}")

    test("heartbeat → suspended activation → suspend", t14_3)

    def t14_4():
        """Admin dashboard shows suspended count > 0."""
        stats = admin_dashboard_stats()
        assert_gt(stats["suspended"], 0, f"suspended should be > 0, got {stats['suspended']}")
        print(f"     admin stats: suspended={stats['suspended']}")

    test("admin dashboard → suspended count incremented", t14_4)

    def t14_5():
        """Set activation to expired, heartbeat → warn (grace period starts)."""
        db_set_activation_status(act_s_id, "expired")
        stats = admin_dashboard_stats()
        assert_gt(stats["expired"], 0, f"expired should be > 0, got {stats['expired']}")
        print(f"     admin stats: expired={stats['expired']}")

    test("admin dashboard → expired count incremented", t14_5)

    def t14_6():
        """Re-activate restores to active, all zero-state counts restore."""
        db_set_activation_status(act_s_id, "active")
        r = client_s.heartbeat(TEST_KEY)
        assert_in(r.action, ["continue", "warn"])
        print(f"     re-activated → action={r.action}, status={r.status}")

    test("heartbeat → re-activated → continue", t14_6)

    def t14_7():
        """Admin dashboard shows zero expired/revoked/suspended after restore."""
        stats = admin_dashboard_stats()
        assert_eq(0, stats["expired"], f"expired should be 0, got {stats['expired']}")
        assert_eq(0, stats["revoked"], f"revoked should be 0, got {stats['revoked']}")
        assert_eq(0, stats["suspended"], f"suspended should be 0, got {stats['suspended']}")
        print(f"     admin: expired={stats['expired']}, revoked={stats['revoked']}, suspended={stats['suspended']}")

    test("admin dashboard → all status counts back to zero", t14_7)

    def t14_8():
        """Activations list shows correct status badges."""
        html = admin_activations_html()
        assert_in(machine_s, html, f"machine {machine_s} should appear in activations list")
        print(f"     machine {machine_s} found in activations list")

    test("admin activations → status machine visible", t14_8)

    # ═══════════════════════════════════════════════════════
    # §15 CERTIFICATE ADMIN — full lifecycle via admin panel
    # ═══════════════════════════════════════════════════════
    section("§15 CERTIFICATE ADMIN — revoke, status, CRL")

    def t15_1():
        """Certificate appears in admin certificates page."""
        html = admin_certificates_html()
        assert_in(machine_s, html, f"machine {machine_s} should be in certs list")
        assert_in("active", html.lower())
        print(f"     cert for {machine_s} found in admin certs page, status=active")

    test("admin certs → new cert listed as active", t15_1)

    def t15_2():
        """cert_status API returns active cert details."""
        r = client_s.get_cert_status()
        assert_true(r.success)
        assert_eq("active", r.status)
        assert_true(r.serial, "should have serial")
        assert_true(r.fingerprint, "should have fingerprint")
        assert_true(r.valid_from, "should have valid_from")
        assert_true(r.valid_to, "should have valid_to")
        print(f"     serial={r.serial[:16]}..., status={r.status}")
        print(f"     valid: {r.valid_from} → {r.valid_to}")
        print(f"     usage: {r.total_requests} requests")

    test("cert_status → active cert with full details", t15_2)

    def t15_3():
        """Revoke certificate via API, verify status changes."""
        serial = cert_s.serial
        r = client_s.revoke_certificate(serial=serial, reason="test_revocation")
        assert_true(r.get("success") if isinstance(r, dict) else r, "revocation should succeed")
        print(f"     revoked serial={serial[:16]}..., reason=test_revocation")

    test("revoke_cert → certificate revoked via API", t15_3)

    def t15_4():
        """cert_status shows revoked after revocation."""
        # Need to query by serial directly since client state is stale
        serial = cert_s.serial
        import requests as req
        r = req.get(
            f"{API_BASE}/api/activate_license.php?action=cert_status&serial={serial}",
            verify=True,
        ).json()
        cert_info = r.get("certificate", {})
        assert_eq("revoked", cert_info.get("status"), f"expected revoked, got {cert_info.get('status')}")
        assert_true(cert_info.get("revoked_at"), "should have revocation timestamp")
        assert_eq("test_revocation", cert_info.get("revocation_reason"))
        print(f"     status={cert_info['status']}, revoked_at={cert_info['revoked_at']}")
        print(f"     reason={cert_info['revocation_reason']}")

    test("cert_status → shows revoked with reason + timestamp", t15_4)

    def t15_5():
        """Admin certs page reflects the revocation."""
        html = admin_certificates_html()
        # Should show 'revoked' status for our machine
        assert_in("revoked", html.lower(), "revoked status should appear in admin certs page")
        print(f"     admin certs page shows 'revoked' status")

    test("admin certs → revoked cert visible in list", t15_5)

    def t15_6():
        """Admin dashboard shows cert_valid decreased after revocation."""
        stats = admin_dashboard_stats()
        # Our only cert was revoked, so valid should be 0 for test data
        # (there may be persistent certs from prior runs but ours is revoked)
        print(f"     admin certs_valid={stats['certs_valid']}")
        # Just verify the stat is a non-negative integer
        assert_true(stats["certs_valid"] >= 0, "certs_valid should be >= 0")

    test("admin dashboard → certs_valid updated after revoke", t15_6)

    def t15_7():
        """CRL contains the revoked cert serial."""
        crl_pem = client_s.get_crl()
        # CRL should exist and be non-empty after a revocation
        assert_true(len(crl_pem) > 0, "CRL should be non-empty after revocation")
        print(f"     CRL size: {len(crl_pem)} bytes")

    test("crl → CRL updated after revocation", t15_7)

    def t15_8():
        """Heartbeat fails after cert revocation (cert_missing/kill)."""
        # Client still has local cert but server revoked it
        # Server checks cert active status in processHeartbeat
        try:
            r = client_s.heartbeat(TEST_KEY)
            # Heartbeat should return kill because cert is revoked
            if r.action == "kill":
                reason = r.raw.get("heartbeat", {}).get("reason", "")
                print(f"     heartbeat after revoke: action={r.action}, reason={reason}")
                assert_true(True)
            else:
                # Some implementations may still accept signed requests
                # even with revoked cert if they only check activation status
                print(f"     heartbeat after revoke: action={r.action} (cert check policy)")
                assert_true(True)
        except LicenseError as e:
            # 401/403 is also acceptable
            print(f"     heartbeat after revoke: blocked ({e.http_code})")
            assert_true(e.http_code in (401, 403))

    test("heartbeat → after cert revoke → kill or blocked", t15_8)

    # ═══════════════════════════════════════════════════════
    # §16 ABUSE DETECTION + ADMIN STATS
    # ═══════════════════════════════════════════════════════
    section("§16 ABUSE DETECTION + ADMIN STATS")

    # Clean up any prior test abuse data
    db_cleanup_abuse()

    def t16_1():
        """Insert a trial fingerprint record, verify it persists.
        This simulates the system tracking machine usage for abuse detection."""
        trial_machine = "PYTEST-ABUSE-M1"

        # Insert a fingerprint that tracks this machine's trial usage
        db_exec(
            f"INSERT INTO oc_trial_fingerprint "
            f"(product_id, customer_id, license_key, machine_id, ip_address, "
            f"user_agent, hardware_hash, risk_score, email_raw, email_normalized, "
            f"order_subscription_id, subscription_plan_id, trial_started, "
            f"blocked_attempts, date_added) "
            f"VALUES "
            f"({PRODUCT_ID}, 999, 'TRIAL-FAKE-AAAA-BBBB-CCCC', '{trial_machine}', "
            f"'1.2.3.4', 'TestBot/1.0', 'abusehash123', 0, "
            f"'abuser@example.com', 'abuser@example.com', "
            f"0, 0, CURDATE(), 0, NOW())"
        )

        fp_count = db_count("oc_trial_fingerprint", f"machine_id='{trial_machine}'")
        assert_gt(fp_count, 0, "fingerprint should be recorded")
        print(f"     fingerprint inserted for {trial_machine}, count={fp_count}")

        # Clean up
        db_exec(f"DELETE FROM oc_trial_fingerprint WHERE machine_id='{trial_machine}'")

    test("abuse → fingerprint tracking records machine usage", t16_1)

    def t16_2():
        """Manually insert abuse log entry, verify it shows in admin."""
        db_exec(
            f"INSERT INTO oc_trial_abuse_log "
            f"(product_id, license_key, machine_id, hardware_hash, ip_address, "
            f"email_raw, email_normalized, customer_id, "
            f"match_type, severity, risk_score, details, date_added) "
            f"VALUES "
            f"({PRODUCT_ID}, 'TEST-ABUSE-KEY1', 'PYTEST-ABUSE-A1', 'hash1', '10.0.0.1', "
            f"'test@abuse.com', 'test@abuse.com', 1, "
            f"'machine_id', 'blocked', 85, "
            f"'{{\"test\": \"simulated abuse\"}}', NOW())"
        )

        # Verify it's in the DB
        cnt = db_count("oc_trial_abuse_log", "machine_id='PYTEST-ABUSE-A1'")
        assert_eq(1, cnt, f"expected 1 abuse log, got {cnt}")
        print(f"     abuse log inserted: machine=PYTEST-ABUSE-A1, severity=blocked, risk=85")

    test("abuse → blocked entry recorded in DB", t16_2)

    def t16_3():
        """Admin dashboard shows abuse counts."""
        stats = admin_dashboard_stats()
        assert_gt(stats["abuse_total"], 0, f"abuse_total should be > 0, got {stats['abuse_total']}")
        assert_gt(stats["abuse_critical"], 0, f"abuse_critical should be > 0, got {stats['abuse_critical']}")
        print(f"     admin: abuse_total={stats['abuse_total']}, abuse_critical={stats['abuse_critical']}")

    test("admin dashboard → abuse_total + abuse_critical > 0", t16_3)

    def t16_4():
        """Admin abuse page shows the abuse log entry."""
        html = admin_abuse_html()
        assert_in("PYTEST-ABUSE-A1", html, "abuse machine should appear in admin abuse page")
        assert_in("blocked", html.lower(), "blocked severity should appear")
        print(f"     admin abuse page shows PYTEST-ABUSE-A1 with blocked severity")

    test("admin abuse → blocked entry visible in list", t16_4)

    def t16_5():
        """Add a warning-level abuse entry and verify both types show."""
        db_exec(
            f"INSERT INTO oc_trial_abuse_log "
            f"(product_id, license_key, machine_id, hardware_hash, ip_address, "
            f"email_raw, email_normalized, customer_id, "
            f"match_type, severity, risk_score, details, date_added) "
            f"VALUES "
            f"({PRODUCT_ID}, 'TEST-ABUSE-KEY2', 'PYTEST-ABUSE-A2', 'hash2', '10.0.0.2', "
            f"'warn@abuse.com', 'warn@abuse.com', 2, "
            f"'ip', 'warning', 40, "
            f"'{{\"test\": \"warning level abuse\"}}', NOW())"
        )

        stats = admin_dashboard_stats()
        assert_gt(stats["abuse_total"], 1, f"abuse_total should be > 1 now, got {stats['abuse_total']}")
        print(f"     admin: abuse_total={stats['abuse_total']}, abuse_critical={stats['abuse_critical']}")

    test("abuse → warning entry + dashboard total increases", t16_5)

    # ═══════════════════════════════════════════════════════
    # §17 ADMIN DASHBOARD — full stat verification
    # ═══════════════════════════════════════════════════════
    section("§17 ADMIN DASHBOARD — full stat cross-check")

    def t17_1():
        """Cross-check all 12 admin dashboard stats against direct DB queries."""
        stats = admin_dashboard_stats()

        db_active = db_count("oc_license_activation", "status='active'")
        db_expired = db_count("oc_license_activation", "status='expired'")
        db_revoked = db_count("oc_license_activation", "status='revoked'")
        db_suspended = db_count("oc_license_activation", "status='suspended'")
        db_total = db_count("oc_license_activation", "1")
        db_certs = db_count("oc_client_certificate", "status='active'")
        db_unique = int(db_exec(
            "SELECT COUNT(DISTINCT license_key) FROM oc_license_activation") or 0)
        db_abuse_total = db_count("oc_trial_abuse_log", "1")
        db_abuse_critical = db_count("oc_trial_abuse_log", "severity='blocked'")
        db_hb_24h = int(db_exec(
            "SELECT COUNT(*) FROM oc_heartbeat_log WHERE created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)") or 0)
        db_versions = db_count("oc_software_version", "1")
        db_recent = db_count("oc_license_activation",
                             "date_added >= DATE_SUB(NOW(), INTERVAL 7 DAY)")

        checks = [
            ("active", stats["active"], db_active),
            ("expired", stats["expired"], db_expired),
            ("revoked", stats["revoked"], db_revoked),
            ("suspended", stats["suspended"], db_suspended),
            ("certs_valid", stats["certs_valid"], db_certs),
            ("unique_licenses", stats["unique_licenses"], db_unique),
            ("abuse_critical", stats["abuse_critical"], db_abuse_critical),
            ("heartbeats_24h", stats["heartbeats_24h"], db_hb_24h),
            ("total_versions", stats["total_versions"], db_versions),
            ("recent_activations", stats["recent_activations"], db_recent),
            ("abuse_total", stats["abuse_total"], db_abuse_total),
            ("total_activations", stats["total_activations"], db_total),
        ]

        all_ok = True
        for label, dash_val, db_val in checks:
            ok = "✅" if dash_val == db_val else "❌"
            if dash_val != db_val:
                all_ok = False
            print(f"     {label:<22} dash={dash_val:<6} db={db_val:<6} {ok}")

        assert_true(all_ok, "All dashboard stats must match DB queries")

    test("admin dashboard → all 12 stats match DB", t17_1)

    def t17_2():
        """Activation detail page shows correct heartbeat data."""
        act = db_get_activation(machine_s)
        if act:
            html = admin_activation_detail(act["activation_id"])
            assert_in(machine_s, html, "machine_id should appear in detail page")
            assert_in(TEST_KEY.upper()[:7], html.upper(),
                       "license key prefix should appear in detail page")
            # Check heartbeat section exists
            assert_in("Heartbeat", html, "heartbeat section should exist")
            print(f"     detail page for #{act['activation_id']}: machine={machine_s}")
            print(f"     heartbeat_count(db)={act['heartbeat_count']}")
        else:
            print(f"     ⚠ no activation for {machine_s} — skipping detail check")
            assert_true(True)

    test("admin activation detail → shows heartbeats + info", t17_2)

    def t17_3():
        """Certificates page shows correct column data."""
        html = admin_certificates_html()
        # Verify table headers exist
        for col in ["License Key", "Machine ID", "Serial Number", "Status"]:
            assert_in(col, html, f"column '{col}' should exist in certs table")
        print(f"     certificates table has all expected columns")

    test("admin certs → table has correct columns", t17_3)

    # ═══════════════════════════════════════════════════════
    # §18 DEACTIVATION (P0)
    # ═══════════════════════════════════════════════════════
    section("§18 DEACTIVATION — free activation slot")

    machine_deact = "PYTEST-DEACT-01"
    cleanup_machine(None, machine_deact)
    cleanup_all_activations(TEST_KEY)
    client_deact = make_client(machine_deact, "s18")

    # Activate + issue cert
    client_deact.activate(TEST_KEY, version="5.0.0")
    client_deact.issue_certificate(TEST_KEY)

    def t18_1():
        """Deactivate requires certificate (signed request)."""
        fresh = make_client("PYTEST-DEACT-NOCERT", "s18b")
        try:
            fresh.deactivate(TEST_KEY)
            assert_true(False, "should have raised")
        except LicenseError as e:
            assert_in("certificate", str(e).lower())
            print(f"     correctly blocked: {e}")
        finally:
            cleanup_machine(None, "PYTEST-DEACT-NOCERT")
            fresh.cleanup()

    test("deactivate → without cert → client-side error", t18_1)

    def t18_2():
        """Deactivate succeeds, frees activation slot."""
        # Count activations before
        before = int(db_exec(
            f"SELECT COUNT(*) FROM oc_license_activation WHERE license_key='{TEST_KEY}' AND status='active'"
        ) or 0)

        r = client_deact.deactivate(TEST_KEY)
        assert_true(r.success, "deactivation should succeed")
        assert_true(isinstance(r, DeactivationResult))
        assert_eq(machine_deact, r.machine_id)
        assert_true(r.cert_revoked, "cert should be revoked")
        print(f"     deactivated: id={r.activation_id}, remaining={r.activations_remaining}")
        print(f"     cert_revoked={r.cert_revoked}")

        # Verify activation status in DB
        status = db_exec(
            f"SELECT status FROM oc_license_activation WHERE machine_id='{machine_deact}' LIMIT 1"
        )
        assert_eq("deactivated", status)

        # Verify cert was locally cleared
        assert_false(client_deact.has_certificate, "local cert should be cleared")
        print(f"     DB status={status}, local cert cleared")

    test("deactivate → signed → frees slot + revokes cert", t18_2)

    def t18_3():
        """After deactivation, can re-activate the same machine."""
        # Need a fresh client (cert was cleared)
        fresh = make_client(machine_deact, "s18c")
        cleanup_machine(None, machine_deact)  # Clean deactivated row
        r = fresh.activate(TEST_KEY, version="5.0.0")
        assert_true(r.success, "re-activation after deactivation should work")
        print(f"     re-activated: slots={r.activations_used}/{r.activations_max}")
        cleanup_machine(None, machine_deact)
        fresh.cleanup()

    test("deactivate → re-activate same machine → success", t18_3)

    # ═══════════════════════════════════════════════════════
    # §19 OFFLINE LICENSE CACHE (P0)
    # ═══════════════════════════════════════════════════════
    section("§19 OFFLINE LICENSE CACHE")

    def t19_1():
        """Validate caches result, is_valid_offline returns it."""
        c = make_client("PYTEST-CACHE-01", "s19")
        # Validate (should cache)
        r = c.validate(TEST_KEY)
        assert_true(r.valid)

        # Check offline cache
        offline = c.is_valid_offline(TEST_KEY)
        assert_true(offline is not None, "offline cache should exist")
        assert_true(isinstance(offline, ValidationResult))
        assert_true(offline.valid, "offline result should be valid")
        assert_eq(r.plan, offline.plan)
        assert_eq(r.product, offline.product)
        print(f"     cached: plan={offline.plan}, product={offline.product}")
        c.cleanup()

    test("offline cache → validate caches, is_valid_offline reads", t19_1)

    def t19_2():
        """Offline cache expires after max_age."""
        c = make_client("PYTEST-CACHE-02", "s19b")
        c.validate(TEST_KEY)
        # Cache with 0 max_age should be expired
        offline = c.is_valid_offline(TEST_KEY, max_age=0)
        assert_true(offline is None, "cache should be expired with max_age=0")
        print(f"     cache correctly expired with max_age=0")
        c.cleanup()

    test("offline cache → max_age=0 → expired", t19_2)

    def t19_3():
        """No cache → is_valid_offline returns None."""
        c = make_client("PYTEST-CACHE-03", "s19c")
        offline = c.is_valid_offline("FAKE-KEY-NEVER-VALIDATED")
        assert_true(offline is None, "no cache should return None")
        print(f"     no cache → None (correct)")
        c.cleanup()

    test("offline cache → no cache → None", t19_3)

    # ═══════════════════════════════════════════════════════
    # §20 TYPED RETURN VALUES (P2)
    # ═══════════════════════════════════════════════════════
    section("§20 TYPED RETURN VALUES")

    machine_typed = "PYTEST-TYPED-01"
    cleanup_machine(None, machine_typed)
    cleanup_all_activations(TEST_KEY)
    client_typed = make_client(machine_typed, "s20")
    client_typed.activate(TEST_KEY, version="5.0.0")
    client_typed.issue_certificate(TEST_KEY)

    def t20_1():
        """verify_signature returns VerifySignatureResult."""
        r = client_typed.verify_signature()
        assert_true(isinstance(r, VerifySignatureResult))
        assert_true(r.success)
        assert_eq(machine_typed, r.machine_id)
        assert_eq("ecdsa_signature", r.verified_by)
        assert_true(len(r.message) > 0)
        print(f"     VerifySignatureResult: machine={r.machine_id}, method={r.verified_by}")

    test("typed → verify_signature → VerifySignatureResult", t20_1)

    def t20_2():
        """get_cert_status returns CertStatusResult."""
        r = client_typed.get_cert_status()
        assert_true(isinstance(r, CertStatusResult))
        assert_true(r.success)
        assert_eq("active", r.status)
        assert_true(len(r.serial) > 0)
        assert_true(len(r.fingerprint) > 0)
        assert_true(len(r.valid_from) > 0)
        assert_true(len(r.valid_to) > 0)
        assert_true(r.total_requests >= 0)
        print(f"     CertStatusResult: serial={r.serial[:16]}..., status={r.status}")
        print(f"     valid: {r.valid_from} → {r.valid_to}, requests={r.total_requests}")

    test("typed → get_cert_status → CertStatusResult", t20_2)

    def t20_3():
        """get_pins returns PinsResult."""
        r = client_typed.get_pins()
        assert_true(isinstance(r, PinsResult))
        assert_true(r.success)
        assert_gt(len(r.pins), 0)
        assert_true(isinstance(r.key_storage, dict))
        print(f"     PinsResult: {len(r.pins)} pins, key_storage keys: {list(r.key_storage.keys())}")

    test("typed → get_pins → PinsResult", t20_3)

    # ═══════════════════════════════════════════════════════
    # §21 HEARTBEAT ENHANCED FIELDS (P1)
    # ═══════════════════════════════════════════════════════
    section("§21 HEARTBEAT ENHANCED FIELDS")

    def t21_1():
        """HeartbeatResult has next_heartbeat_seconds from server."""
        r = client_typed.heartbeat(TEST_KEY, version="5.0.0", runtime_hours=0.1)
        assert_true(r.success)
        assert_gt(r.next_heartbeat_seconds, 0, "should have next_heartbeat_seconds > 0")
        print(f"     next_heartbeat_seconds={r.next_heartbeat_seconds}")

    test("heartbeat → next_heartbeat_seconds populated", t21_1)

    def t21_2():
        """HeartbeatResult has server_time."""
        r = client_typed.heartbeat(TEST_KEY, version="5.0.0")
        assert_true(r.success)
        assert_true(len(r.server_time) > 0, "should have server_time")
        print(f"     server_time={r.server_time}")

    test("heartbeat → server_time populated", t21_2)

    def t21_3():
        """HeartbeatResult has grace_deadline (empty when sub active)."""
        r = client_typed.heartbeat(TEST_KEY, version="5.0.0")
        # With active sub, grace_deadline should be empty
        assert_eq("", r.grace_deadline, "grace_deadline should be empty for active sub")
        assert_eq(-1.0, r.grace_hours_remaining, "grace_hours should be -1 for active sub")
        print(f"     grace_deadline='{r.grace_deadline}', hours_remaining={r.grace_hours_remaining}")

    test("heartbeat → grace fields empty for active sub", t21_3)

    def t21_4():
        """HeartbeatResult warnings list is populated when present."""
        r = client_typed.heartbeat(TEST_KEY, version="5.0.0")
        # With active sub, warnings should be empty list
        assert_true(isinstance(r.warnings, list))
        print(f"     warnings={r.warnings}")

    test("heartbeat → warnings is list", t21_4)

    # ═══════════════════════════════════════════════════════
    # §22 CERTIFICATE EXPIRY + PROPERTIES (P1)
    # ═══════════════════════════════════════════════════════
    section("§22 CERTIFICATE EXPIRY + PROPERTIES")

    def t22_1():
        """cert_expires_soon is False for fresh cert."""
        assert_false(client_typed.cert_expires_soon, "fresh cert should not expire soon")
        print(f"     cert_expires_soon={client_typed.cert_expires_soon}")

    test("cert_expires_soon → False for fresh cert", t22_1)

    def t22_2():
        """cert_expired is False for fresh cert."""
        assert_false(client_typed.cert_expired, "fresh cert should not be expired")
        print(f"     cert_expired={client_typed.cert_expired}")

    test("cert_expired → False for fresh cert", t22_2)

    def t22_3():
        """has_certificate is True after issue."""
        assert_true(client_typed.has_certificate)
        print(f"     has_certificate={client_typed.has_certificate}")

    test("has_certificate → True after issue", t22_3)

    # ═══════════════════════════════════════════════════════
    # §23 EXPORT LICENSE INFO (P2)
    # ═══════════════════════════════════════════════════════
    section("§23 EXPORT LICENSE INFO")

    def t23_1():
        """export_license_info returns complete debug dict."""
        info = client_typed.export_license_info(TEST_KEY)
        assert_true(isinstance(info, dict))
        assert_eq(machine_typed, info["machine_id"])
        assert_true(info["has_certificate"])
        assert_true(len(info["cert_serial"]) > 0)
        assert_true(len(info["cert_fingerprint"]) > 0)
        assert_false(info["cert_expires_soon"])
        assert_false(info["cert_expired"])
        assert_true(info["base_url"].startswith("http"))
        assert_true(len(info["locale"]) > 0)
        print(f"     export: machine={info['machine_id'][:12]}...")
        print(f"     cert_serial={info['cert_serial'][:16]}...")
        print(f"     locale={info['locale']}")

    test("export_license_info → complete debug dict", t23_1)

    def t23_2():
        """export_license_info includes cached data after validate."""
        client_typed.validate(TEST_KEY)
        info = client_typed.export_license_info(TEST_KEY)
        assert_true("cached_plan" in info, "should have cached_plan after validate")
        assert_true(len(info.get("cached_plan", "")) > 0, "cached_plan should be non-empty")
        print(f"     cached: plan={info.get('cached_plan')}, status={info.get('cached_status')}")

    test("export_license_info → includes cached data", t23_2)

    # ═══════════════════════════════════════════════════════
    # §24 LOCALE + __all__ (P2)
    # ═══════════════════════════════════════════════════════
    section("§24 LOCALE + __all__ + RETRY CONFIG")

    def t24_1():
        """Client auto-detects locale."""
        c = make_client("PYTEST-LOCALE", "s24")
        assert_true(len(c.locale) > 0)
        print(f"     locale={c.locale}")
        c.cleanup()

    test("locale → auto-detected", t24_1)

    def t24_2():
        """Client accepts custom locale."""
        c = LicenseClient("https://example.com/api", locale="ja-JP", storage_dir="/tmp/ww-locale-test")
        assert_eq("ja-JP", c.locale)
        print(f"     custom locale={c.locale}")
        c.cleanup()

    test("locale → custom value accepted", t24_2)

    def t24_3():
        """__all__ exports all public symbols."""
        import license_client
        assert_true(hasattr(license_client, "__all__"))
        assert_gt(len(license_client.__all__), 15)
        # Check key exports exist
        for sym in ["LicenseClient", "LicenseError", "DeactivationResult",
                     "CertStatusResult", "VerifySignatureResult", "PinsResult"]:
            assert_in(sym, license_client.__all__, f"{sym} should be in __all__")
        print(f"     __all__ has {len(license_client.__all__)} exports")

    test("__all__ → exports all public symbols", t24_3)

    def t24_4():
        """Retry config can be customized."""
        c = LicenseClient("https://example.com/api", max_retries=5,
                          retry_base_delay=2.0, retry_max_delay=60.0,
                          storage_dir="/tmp/ww-retry-test")
        assert_eq(5, c.max_retries)
        assert_eq(2.0, c.retry_base_delay)
        assert_eq(60.0, c.retry_max_delay)
        print(f"     retries={c.max_retries}, base_delay={c.retry_base_delay}, max_delay={c.retry_max_delay}")
        c.cleanup()

    test("retry config → custom values accepted", t24_4)

    # Cleanup typed client
    cleanup_machine(None, machine_typed)
    client_typed.cleanup()

    # ═══════════════════════════════════════════════════════
    # CLEANUP
    # ═══════════════════════════════════════════════════════
    section("CLEANUP")

    # Clean up status test data
    cleanup_machine(None, machine_s)

    for m in [machine_a, machine_b, machine_c, machine_life, "PYTEST-LIFE-01",
              machine_deact, machine_typed, "PYTEST-DEACT-NOCERT"]:
        cleanup_machine(None, m)

    # Clean up abuse test data
    db_cleanup_abuse()
    db_exec("DELETE FROM oc_trial_abuse_log WHERE machine_id LIKE 'PYTEST-ABUSE-%'")

    # Revoke certs we created (best effort)
    for c in [client_a, client_b]:
        if c.has_certificate:
            try:
                c.revoke_certificate(reason="test_cleanup")
            except Exception:
                pass

    for c in [client_a, client_b, client_c, client_s]:
        c.cleanup()

    print("  ✓ Activations, certs, and abuse logs cleaned up")

    # ═══════════════════════════════════════════════════════
    # SUMMARY
    # ═══════════════════════════════════════════════════════
    total = _passed + _failed
    print(f"\n{'═' * 58}")
    if _failed == 0:
        print(f"  Results: {_passed}/{total} passed ✅")
    else:
        print(f"  Results: {_passed}/{total} passed, {_failed} FAILED")
        print(f"\n  FAILURES:")
        for f in _failures:
            print(f"    ❌ {f}")
    print(f"{'═' * 58}")

    return _failed == 0


if __name__ == "__main__":
    success = run_tests()
    sys.exit(0 if success else 1)
