"""
Unit Tests for Crypto Functions (Python SDK)
Tests: _ensure_keypair, _load_cert, _sign_data, directory creation
"""

import os
import sys
import tempfile
import shutil
import json
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from license_client import LicenseClient

# Test counters
passed = 0
failed = 0

# ANSI colors
GREEN = "\033[32m"
RED = "\033[31m"
BLUE = "\033[34m"
RESET = "\033[0m"
BOLD = "\033[1m"


def assert_true(test_name, condition):
    global passed, failed
    if condition:
        print(f"  {GREEN}✓{RESET} {test_name}")
        passed += 1
    else:
        print(f"  {RED}✗{RESET} {test_name}")
        failed += 1


def assert_false(test_name, condition):
    assert_true(test_name, not condition)


def assert_not_none(test_name, obj):
    global passed, failed
    if obj is not None:
        print(f"  {GREEN}✓{RESET} {test_name}")
        passed += 1
    else:
        print(f"  {RED}✗{RESET} {test_name} (None object)")
        failed += 1


def assert_none(test_name, obj):
    global passed, failed
    if obj is None:
        print(f"  {GREEN}✓{RESET} {test_name}")
        passed += 1
    else:
        print(f"  {RED}✗{RESET} {test_name} (expected None)")
        failed += 1


def assert_equals(test_name, expected, actual):
    global passed, failed
    if expected == actual:
        print(f"  {GREEN}✓{RESET} {test_name}")
        passed += 1
    else:
        print(f"  {RED}✗{RESET} {test_name} (expected: {expected}, got: {actual})")
        failed += 1


# ============================================================
# Test 1: Directory Creation with Nested Paths
# ============================================================
def test_directory_creation():
    print(f"\n{BOLD}{BLUE}━━━ Test 1: Directory Creation - Nested Paths ━━━{RESET}")
    
    test_dir = tempfile.mkdtemp(prefix="ww_crypto_test_")
    
    try:
        # Test 1.1: Create nested directory structure
        nested_path = os.path.join(test_dir, "level1", "level2", "level3")
        os.makedirs(nested_path, exist_ok=True)
        assert_true("Create nested dir level1/level2/level3", os.path.isdir(nested_path))
        
        # Test 1.2: Verify intermediate directories exist
        assert_true("Intermediate dir level1 exists", 
                    os.path.isdir(os.path.join(test_dir, "level1")))
        assert_true("Intermediate dir level2 exists", 
                    os.path.isdir(os.path.join(test_dir, "level1", "level2")))
        
        # Test 1.3: Call again (idempotent)
        os.makedirs(nested_path, exist_ok=True)
        assert_true("Idempotent: calling makedirs again succeeds", 
                    os.path.isdir(nested_path))
        
    finally:
        shutil.rmtree(test_dir, ignore_errors=True)


# ============================================================
# Test 2: _ensure_keypair - Keypair Generation & Loading
# ============================================================
def test_ensure_keypair():
    print(f"\n{BOLD}{BLUE}━━━ Test 2: _ensure_keypair - Generation & Loading ━━━{RESET}")
    
    test_dir = tempfile.mkdtemp(prefix="ww_crypto_test_")
    
    try:
        # Create client
        client = LicenseClient(
            base_url="https://your-domain.com/api",
            storage_dir=test_dir
        )
        assert_not_none("Create test client", client)
        
        # Test 2.1: Generate new keypair
        keypair1 = client._ensure_keypair()
        assert_not_none("Generate new keypair", keypair1)
        
        # Test 2.2: Verify key file was saved
        key_path = os.path.join(test_dir, "private_key.pem")
        assert_true("Private key file created", os.path.isfile(key_path))
        
        # Test 2.3: Load cached keypair (should return same object)
        keypair2 = client._ensure_keypair()
        assert_true("Return cached keypair", keypair1 is keypair2)
        
        # Test 2.4: Create new client and load existing key
        client2 = LicenseClient(
            base_url="https://your-domain.com/api",
            storage_dir=test_dir
        )
        assert_not_none("Create second client", client2)
        
        keypair3 = client2._ensure_keypair()
        assert_not_none("Load existing keypair from file", keypair3)
        
        # Test 2.5: Verify loaded key has correct curve
        if keypair3:
            from cryptography.hazmat.primitives.asymmetric import ec
            assert_true("Loaded key is ECDSA type", 
                       isinstance(keypair3.curve, ec.SECP256R1))
        
    finally:
        shutil.rmtree(test_dir, ignore_errors=True)


# ============================================================
# Test 3: _sign_request - Request Signing with Different Sizes
# ============================================================
def test_sign_request():
    print(f"\n{BOLD}{BLUE}━━━ Test 3: _sign_request - Signature Generation ━━━{RESET}")
    
    test_dir = tempfile.mkdtemp(prefix="ww_crypto_test_")
    
    try:
        client = LicenseClient(
            base_url="https://your-domain.com/api",
            storage_dir=test_dir
        )
        assert_not_none("Create client for signing", client)
        
        # Ensure keypair exists
        keypair = client._ensure_keypair()
        assert_not_none("Ensure keypair for signing", keypair)
        
        # Need certificate for signing
        # Set dummy cert info to enable signing
        client._cert_fingerprint = "TEST_FINGERPRINT"
        client._certificate_pem = "TEST_CERT"
        
        if not keypair:
            return
        
        # Test 3.1: Sign small request body (10 bytes)
        small_data = "0123456789"
        headers1 = client._sign_request(small_data)
        assert_not_none("Sign 10 bytes of request data", headers1.get("X-Signature"))
        
        # Test 3.2: Sign medium request body (1 KB)
        medium_data = "A" * 1024
        headers2 = client._sign_request(medium_data)
        assert_not_none("Sign 1KB of request data", headers2.get("X-Signature"))
        
        # Test 3.3: Sign large request body (1 MB)
        large_data = "B" * (1024 * 1024)
        headers3 = client._sign_request(large_data)
        assert_not_none("Sign 1MB of request data", headers3.get("X-Signature"))
        
        # Test 3.4: Verify signatures are different for different data
        sig1 = headers1.get("X-Signature")
        sig2 = headers2.get("X-Signature")
        assert_false("Different data produces different signatures", 
                    sig1 == sig2 if (sig1 and sig2) else False)
        
        # Test 3.5: Verify signature headers are present
        assert_not_none("X-Signature header present", headers1.get("X-Signature"))
        assert_not_none("X-Key-ID header present", headers1.get("X-Key-ID"))
        assert_not_none("X-Timestamp header present", headers1.get("X-Timestamp"))
        assert_not_none("X-Nonce header present", headers1.get("X-Nonce"))
        
        # Test 3.6: Sign without certificate (should return empty dict)
        client2 = LicenseClient(
            base_url="https://your-domain.com/api",
            storage_dir=test_dir + "_2"
        )
        client2._ensure_keypair()
        headers_no_cert = client2._sign_request("test")
        assert_equals("Sign without cert returns empty dict", {}, headers_no_cert)
        
    finally:
        shutil.rmtree(test_dir, ignore_errors=True)
        shutil.rmtree(test_dir + "_2", ignore_errors=True)


# ============================================================
# Test 4: _load_cert - Invalid JSON & Missing Files
# ============================================================
def test_load_cert():
    print(f"\n{BOLD}{BLUE}━━━ Test 4: _load_cert - Error Handling ━━━{RESET}")
    
    test_dir = tempfile.mkdtemp(prefix="ww_crypto_test_")
    
    try:
        client = LicenseClient(
            base_url="https://your-domain.com/api",
            storage_dir=test_dir
        )
        assert_not_none("Create client for cert loading", client)
        
        # Test 4.1: Load when no cert exists
        loaded1 = client._load_cert()
        assert_false("Load non-existent certificate", loaded1)
        
        # Test 4.2: Create invalid cert_meta.json (malformed JSON)
        meta_path = os.path.join(test_dir, "cert_meta.json")
        with open(meta_path, "w") as f:
            f.write("{invalid json}")
        loaded2 = client._load_cert()
        assert_false("Load with invalid JSON", loaded2)
        os.unlink(meta_path)
        
        # Test 4.3: Create valid JSON but missing required fields
        with open(meta_path, "w") as f:
            json.dump({"some_field": "value"}, f)
        loaded3 = client._load_cert()
        assert_false("Load with missing required fields", loaded3)
        os.unlink(meta_path)
        
        # Test 4.4: Valid JSON but missing PEM files
        with open(meta_path, "w") as f:
            json.dump({
                "fingerprint": "ABC123",
                "serial": "12345",
                "not_after": "2026-12-31T23:59:59Z"
            }, f)
        loaded4 = client._load_cert()
        assert_false("Load with missing PEM files", loaded4)
        
        # Test 4.5: Create complete cert structure
        cert_path = os.path.join(test_dir, "client_cert.pem")
        ca_path = os.path.join(test_dir, "ca_cert.pem")
        key_path = os.path.join(test_dir, "private_key.pem")
        
        # Create real ECDSA keypair for valid test
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.backends import default_backend
        
        private_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        with open(key_path, "wb") as f:
            f.write(pem)
        
        # Dummy cert files (not used for loading metadata)
        with open(cert_path, "w") as f:
            f.write("-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n")
        with open(ca_path, "w") as f:
            f.write("-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n")
        
        loaded5 = client._load_cert()
        assert_true("Load complete certificate structure", loaded5)
        
        # Test 4.6: Verify loaded metadata
        if loaded5:
            assert_equals("Fingerprint loaded correctly", "ABC123", client._cert_fingerprint)
            assert_equals("Serial loaded correctly", "12345", client._cert_serial)
            assert_not_none("Certificate PEM loaded", client._certificate_pem)
        
    finally:
        shutil.rmtree(test_dir, ignore_errors=True)


# ============================================================
# Test 5: Error Handling & Edge Cases
# ============================================================
def test_error_handling():
    print(f"\n{BOLD}{BLUE}━━━ Test 5: Error Handling & Edge Cases ━━━{RESET}")
    
    test_dir = tempfile.mkdtemp(prefix="ww_crypto_test_")
    
    try:
        client = LicenseClient(
            base_url="https://your-domain.com/api",
            storage_dir=test_dir
        )
        
        # Test 5.1: has_certificate on fresh client
        # Note: has_certificate is a property
        has_cert_result = client.has_certificate
        assert_false("Fresh client has no certificate", has_cert_result)
        
        # Test 5.2: cert_expires_soon without cert
        expires_soon = client.cert_expires_soon
        assert_false("No cert means not expiring soon", expires_soon)
        
        # Test 5.3: cert_expired without cert
        expired = client.cert_expired
        assert_false("No cert means not expired", expired)
        
        # Test 5.4: Multiple keypair generations (should cache)
        kp1 = client._ensure_keypair()
        kp2 = client._ensure_keypair()
        kp3 = client._ensure_keypair()
        assert_true("Multiple calls return same keypair", kp1 is kp2 is kp3)
        
    finally:
        shutil.rmtree(test_dir, ignore_errors=True)


# ============================================================
# Test 6: Concurrent Access Simulation
# ============================================================
def test_concurrent_operations():
    print(f"\n{BOLD}{BLUE}━━━ Test 6: Concurrent Operations ━━━{RESET}")
    
    test_dir = tempfile.mkdtemp(prefix="ww_crypto_test_")
    
    try:
        # Test 6.1: Multiple clients with same storage dir
        clients = []
        for i in range(5):
            client = LicenseClient(
                base_url="https://your-domain.com/api",
                storage_dir=test_dir
            )
            clients.append(client)
        
        assert_true(f"Created {len(clients)} clients", len(clients) == 5)
        
        # Test 6.2: All should load the same keypair
        keypairs = [c._ensure_keypair() for c in clients]
        assert_true("All clients have keypairs", all(kp is not None for kp in keypairs))
        
        # Test 6.3: Sign request with all clients (need certs)
        for c in clients:
            c._cert_fingerprint = "TEST_FP"
        signatures = [c._sign_request("test data") for c in clients]
        assert_true("All clients can sign", all(sig.get("X-Signature") is not None for sig in signatures))
        
    finally:
        shutil.rmtree(test_dir, ignore_errors=True)


# ============================================================
# Main
# ============================================================
def main():
    print(f"\n{BOLD}═══════════════════════════════════════════════{RESET}")
    print(f"{BOLD}  WW License Client - Python Crypto Unit Tests{RESET}")
    print(f"{BOLD}═══════════════════════════════════════════════{RESET}")
    
    test_directory_creation()
    test_ensure_keypair()
    test_sign_request()
    test_load_cert()
    test_error_handling()
    test_concurrent_operations()
    
    print(f"\n{BOLD}═══════════════════════════════════════════════{RESET}")
    print(f"{BOLD}  Test Summary{RESET}")
    print(f"{BOLD}═══════════════════════════════════════════════{RESET}")
    print(f"  Passed:  {GREEN}{passed}{RESET}")
    print(f"  Failed:  {RED if failed > 0 else GREEN}{failed}{RESET}")
    print(f"  Total:   {passed + failed}\n")
    
    if failed == 0:
        print(f"{GREEN}✅ All tests passed!{RESET}")
        return 0
    else:
        print(f"{RED}❌ Some tests failed!{RESET}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
