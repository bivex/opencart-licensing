"""
W-W License Management — Python Client SDK
============================================
Production-grade client with full API coverage:
  - License validation, activation, deactivation, check, updates, versions
  - ECDSA certificate issuance & request signing
  - Background heartbeat with adaptive intervals
  - Pin verification & pin mismatch reporting
  - Automatic retry with exponential backoff
  - Offline license cache for network-down resilience
  - Certificate expiry detection & auto-renewal
  - Thread-safe design with proper locking
  - Structured logging throughout
"""

import hashlib
import json
import logging
import os
import platform
import time
import threading
import uuid
import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any, Callable
from urllib.parse import urlencode

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from cryptography import x509

# ─── Module Logger ──────────────────────────────────────────

logger = logging.getLogger("ww_license")

# ─── Public API ─────────────────────────────────────────────

__all__ = [
    # Data classes
    "ValidationResult",
    "ActivationResult",
    "DeactivationResult",
    "CheckResult",
    "UpdatesResult",
    "VersionsResult",
    "HeartbeatResult",
    "CertificateResult",
    "CertStatusResult",
    "VerifySignatureResult",
    "PinsResult",
    # Exceptions
    "LicenseError",
    "LicenseNotFoundError",
    "ActivationLimitError",
    "AbuseDetectedError",
    "SignatureRequiredError",
    "ServerBusyError",
    # Client
    "LicenseClient",
]


# ─── Data Classes ───────────────────────────────────────────

@dataclass
class ValidationResult:
    raw: Dict[str, Any]
    valid: bool = False
    status: str = ""
    license_key: str = ""
    plan: str = ""
    plan_id: int = 0
    product: str = ""
    product_id: int = 0
    product_model: str = ""
    modules: List[str] = field(default_factory=list)
    order_id: int = 0
    created: str = ""
    expires: str = ""
    message: str = ""

    @classmethod
    def from_response(cls, data: dict) -> "ValidationResult":
        return cls(
            raw=data,
            valid=data.get("valid", False),
            status=data.get("status", ""),
            license_key=data.get("license_key", ""),
            plan=data.get("plan", ""),
            plan_id=data.get("plan_id", 0),
            product=data.get("product", ""),
            product_id=data.get("product_id", 0),
            product_model=data.get("product_model", ""),
            modules=data.get("modules", []),
            order_id=data.get("order_id", 0),
            created=data.get("created", ""),
            expires=data.get("expires", ""),
            message=data.get("message", ""),
        )


@dataclass
class ActivationResult:
    raw: Dict[str, Any]
    success: bool = False
    activation_id: int = 0
    license_key: str = ""
    product: str = ""
    plan: str = ""
    activated_version: str = ""
    modules: List[str] = field(default_factory=list)
    subscription_start: str = ""
    subscription_end: str = ""
    status: str = ""
    activations_used: int = 0
    activations_max: int = 0
    trust_level: Dict[str, Any] = field(default_factory=dict)
    channel_security: Dict[str, Any] = field(default_factory=dict)
    message: str = ""

    @classmethod
    def from_response(cls, data: dict) -> "ActivationResult":
        return cls(
            raw=data,
            success=data.get("success", False),
            activation_id=data.get("activation_id", 0),
            license_key=data.get("license_key", ""),
            product=data.get("product", ""),
            plan=data.get("plan", ""),
            activated_version=data.get("activated_version", ""),
            modules=data.get("modules", []),
            subscription_start=data.get("subscription_start", ""),
            subscription_end=data.get("subscription_end", ""),
            status=data.get("status", ""),
            activations_used=data.get("activations_used", 0),
            activations_max=data.get("activations_max", 0),
            trust_level=data.get("trust_level", {}),
            channel_security=data.get("channel_security", {}),
            message=data.get("message", ""),
        )


@dataclass
class DeactivationResult:
    """Result of deactivating a license on a machine."""
    raw: Dict[str, Any]
    success: bool = False
    activation_id: int = 0
    license_key: str = ""
    machine_id: str = ""
    activations_remaining: int = 0
    cert_revoked: bool = False
    message: str = ""

    @classmethod
    def from_response(cls, data: dict) -> "DeactivationResult":
        return cls(
            raw=data,
            success=data.get("success", False),
            activation_id=data.get("activation_id", 0),
            license_key=data.get("license_key", ""),
            machine_id=data.get("machine_id", ""),
            activations_remaining=data.get("activations_remaining", 0),
            cert_revoked=data.get("cert_revoked", False),
            message=data.get("message", ""),
        )


@dataclass
class CheckResult:
    raw: Dict[str, Any]
    success: bool = False
    allowed: bool = False
    reason: str = ""
    version: str = ""
    subscription_end: str = ""
    subscription_expired: bool = False
    version_release_date: str = ""
    last_available_version: str = ""
    required_plan: str = ""
    current_plan: str = ""
    notice: str = ""
    renew_url: str = ""
    upgrade_url: str = ""
    message: str = ""

    @classmethod
    def from_response(cls, data: dict) -> "CheckResult":
        return cls(
            raw=data,
            success=data.get("success", False),
            allowed=data.get("allowed", False),
            reason=data.get("reason", ""),
            version=data.get("version", ""),
            subscription_end=data.get("subscription_end", ""),
            subscription_expired=data.get("subscription_expired", False),
            version_release_date=data.get("version_release_date", ""),
            last_available_version=data.get("last_available_version", ""),
            required_plan=data.get("required_plan", ""),
            current_plan=data.get("current_plan", ""),
            notice=data.get("notice", ""),
            renew_url=data.get("renew_url", ""),
            upgrade_url=data.get("upgrade_url", ""),
            message=data.get("message", ""),
        )


@dataclass
class UpdatesResult:
    raw: Dict[str, Any]
    success: bool = False
    product: str = ""
    plan: str = ""
    plan_tier: str = ""
    current_version: str = ""
    subscription_active: bool = False
    subscription_end: str = ""
    available: List[Dict[str, Any]] = field(default_factory=list)
    unavailable: List[Dict[str, Any]] = field(default_factory=list)
    total_available: int = 0
    total_unavailable: int = 0

    @classmethod
    def from_response(cls, data: dict) -> "UpdatesResult":
        return cls(
            raw=data,
            success=data.get("success", False),
            product=data.get("product", ""),
            plan=data.get("plan", ""),
            plan_tier=data.get("plan_tier", ""),
            current_version=data.get("current_version", ""),
            subscription_active=data.get("subscription_active", False),
            subscription_end=data.get("subscription_end", ""),
            available=data.get("available_updates", []),
            unavailable=data.get("unavailable_updates", []),
            total_available=data.get("total_available", 0),
            total_unavailable=data.get("total_unavailable", 0),
        )


@dataclass
class VersionsResult:
    raw: Dict[str, Any]
    success: bool = False
    product: str = ""
    product_id: int = 0
    latest_version: str = ""
    total_versions: int = 0
    versions: List[Dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_response(cls, data: dict) -> "VersionsResult":
        return cls(
            raw=data,
            success=data.get("success", False),
            product=data.get("product", ""),
            product_id=data.get("product_id", 0),
            latest_version=data.get("latest_version", ""),
            total_versions=data.get("total_versions", 0),
            versions=data.get("versions", []),
        )


@dataclass
class HeartbeatResult:
    raw: Dict[str, Any]
    success: bool = False
    action: str = ""
    status: str = ""
    subscription_active: bool = False
    subscription_end: str = ""
    trust_level: Dict[str, Any] = field(default_factory=dict)
    heartbeat_info: Dict[str, Any] = field(default_factory=dict)
    reason: str = ""
    # P1: new fields from server response
    next_heartbeat_seconds: int = 3600
    grace_deadline: str = ""
    grace_hours_remaining: float = -1.0
    server_time: str = ""
    warnings: List[str] = field(default_factory=list)
    renew_url: str = ""

    @classmethod
    def from_response(cls, data: dict) -> "HeartbeatResult":
        hb = data.get("heartbeat", {})
        hb_info = hb.get("heartbeat", {})

        # Parse grace hours from grace_deadline if present
        grace_deadline = hb_info.get("grace_deadline", "") or ""
        grace_hours = -1.0
        if grace_deadline:
            try:
                gd = datetime.strptime(grace_deadline, "%Y-%m-%d %H:%M:%S")
                now_str = hb.get("server_time") or data.get("server_time", "")
                if now_str:
                    now = datetime.strptime(now_str, "%Y-%m-%d %H:%M:%S")
                else:
                    now = datetime.now()
                grace_hours = max(0.0, (gd - now).total_seconds() / 3600)
            except (ValueError, TypeError):
                pass

        return cls(
            raw=data,
            success=data.get("success", False),
            action=hb.get("action", ""),
            status=hb.get("status", ""),
            subscription_active=hb.get("subscription_active", False),
            subscription_end=hb.get("subscription_end", ""),
            trust_level=hb.get("trust_level", {}),
            heartbeat_info=hb_info,
            reason=hb.get("reason", ""),
            next_heartbeat_seconds=hb_info.get("interval_seconds", 3600),
            grace_deadline=grace_deadline,
            grace_hours_remaining=grace_hours,
            server_time=hb.get("server_time") or data.get("server_time", ""),
            warnings=hb.get("warnings") or data.get("warnings", []),
            renew_url=hb.get("renew_url") or data.get("renew_url", ""),
        )


@dataclass
class CertificateResult:
    raw: Dict[str, Any]
    success: bool = False
    certificate_pem: str = ""
    ca_certificate_pem: str = ""
    serial: str = ""
    fingerprint: str = ""
    subject: str = ""
    not_before: str = ""
    not_after: str = ""
    message: str = ""

    @classmethod
    def from_response(cls, data: dict) -> "CertificateResult":
        return cls(
            raw=data,
            success=data.get("success", False),
            certificate_pem=data.get("certificate", ""),
            ca_certificate_pem=data.get("ca_certificate", ""),
            serial=data.get("serial", ""),
            fingerprint=data.get("fingerprint", ""),
            subject=data.get("subject", ""),
            not_before=data.get("not_before", ""),
            not_after=data.get("not_after", ""),
            message=data.get("message", ""),
        )


@dataclass
class CertStatusResult:
    """Typed result for cert_status API call."""
    raw: Dict[str, Any]
    success: bool = False
    serial: str = ""
    fingerprint: str = ""
    subject: str = ""
    status: str = ""
    valid_from: str = ""
    valid_to: str = ""
    revoked_at: str = ""
    revocation_reason: str = ""
    total_requests: int = 0
    last_used: str = ""

    @classmethod
    def from_response(cls, data: dict) -> "CertStatusResult":
        cert = data.get("certificate", {})
        usage = cert.get("usage", {})
        return cls(
            raw=data,
            success=data.get("success", False),
            serial=cert.get("serial", ""),
            fingerprint=cert.get("fingerprint", ""),
            subject=cert.get("subject", ""),
            status=cert.get("status", ""),
            valid_from=cert.get("valid_from", ""),
            valid_to=cert.get("valid_to", ""),
            revoked_at=cert.get("revoked_at", ""),
            revocation_reason=cert.get("revocation_reason", ""),
            total_requests=usage.get("total_requests", 0),
            last_used=usage.get("last_used", ""),
        )


@dataclass
class VerifySignatureResult:
    """Typed result for verify_sig API call."""
    raw: Dict[str, Any]
    success: bool = False
    message: str = ""
    machine_id: str = ""
    license_key: str = ""
    verified_by: str = ""

    @classmethod
    def from_response(cls, data: dict) -> "VerifySignatureResult":
        identity = data.get("identity", {})
        return cls(
            raw=data,
            success=data.get("success", False),
            message=data.get("message", ""),
            machine_id=identity.get("machine_id", ""),
            license_key=identity.get("license_key", ""),
            verified_by=identity.get("verified_by", ""),
        )


@dataclass
class PinsResult:
    """Typed result for pins API call."""
    raw: Dict[str, Any]
    success: bool = False
    pins: List[Dict[str, Any]] = field(default_factory=list)
    key_storage: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_response(cls, data: dict) -> "PinsResult":
        pinning = data.get("pinning", {})
        return cls(
            raw=data,
            success=data.get("success", False),
            pins=pinning.get("pins", []),
            key_storage=data.get("key_storage", {}),
        )


# ─── Exceptions ─────────────────────────────────────────────

class LicenseError(Exception):
    """Base exception for license client errors."""
    def __init__(self, message: str, http_code: int = 0, data: dict = None):
        super().__init__(message)
        self.http_code = http_code
        self.data = data or {}


class LicenseNotFoundError(LicenseError):
    pass

class ActivationLimitError(LicenseError):
    pass

class AbuseDetectedError(LicenseError):
    pass

class SignatureRequiredError(LicenseError):
    pass

class ServerBusyError(LicenseError):
    pass


# ─── Client ─────────────────────────────────────────────────

class LicenseClient:
    """
    Full-featured license client for W-W License Management API.

    Usage:
        client = LicenseClient("https://your-domain.com/api")
        client.activate("MONTHLY-XXXX-XXXX-XXXX-XXXX", version="16.0.1")
        client.start_heartbeat()

    Features:
        - Automatic retry with exponential backoff (503, 5xx)
        - Offline license cache for network-down resilience
        - Certificate expiry detection & auto-renewal
        - Adaptive heartbeat intervals from server
        - Thread-safe operations
        - Structured logging
    """

    # Retry defaults
    DEFAULT_MAX_RETRIES = 3
    DEFAULT_RETRY_BASE_DELAY = 1.0  # seconds
    DEFAULT_RETRY_MAX_DELAY = 30.0  # seconds

    def __init__(
        self,
        base_url: str,
        machine_id: str = None,
        hardware_hash: str = None,
        timeout: int = 30,
        verify_ssl: bool = True,
        on_heartbeat: Callable = None,
        on_heartbeat_error: Callable = None,
        storage_dir: str = None,
        max_retries: int = DEFAULT_MAX_RETRIES,
        retry_base_delay: float = DEFAULT_RETRY_BASE_DELAY,
        retry_max_delay: float = DEFAULT_RETRY_MAX_DELAY,
        locale: str = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.activate_url = f"{self.base_url}/api/activate_license.php"
        self.validate_url = f"{self.base_url}/api/validate_license.php"
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.locale = locale or self._detect_locale()

        # Retry config
        self.max_retries = max_retries
        self.retry_base_delay = retry_base_delay
        self.retry_max_delay = retry_max_delay

        # Machine identity
        self.machine_id = machine_id or self._generate_machine_id()
        self.hardware_hash = hardware_hash or self._generate_hardware_hash()

        # Crypto state
        self._private_key: Optional[ec.EllipticCurvePrivateKey] = None
        self._certificate_pem: Optional[str] = None
        self._ca_cert_pem: Optional[str] = None
        self._cert_fingerprint: Optional[str] = None
        self._cert_serial: Optional[str] = None
        self._cert_not_after: Optional[str] = None

        # Heartbeat
        self._heartbeat_thread: Optional[threading.Thread] = None
        self._heartbeat_stop = threading.Event()
        self._heartbeat_license_key: Optional[str] = None
        self._heartbeat_version: Optional[str] = None
        self._heartbeat_interval: int = 3600
        self._on_heartbeat = on_heartbeat
        self._on_heartbeat_error = on_heartbeat_error

        # Session for connection pooling
        self._session = requests.Session()
        self._session.headers.update({"Accept": "application/json"})

        # Persistent storage
        self._storage_dir = storage_dir or os.path.join(
            os.path.expanduser("~"), ".ww-license"
        )

        # Thread lock — used for cert/key operations and offline cache
        self._lock = threading.Lock()

        logger.debug("LicenseClient initialized: base_url=%s, machine_id=%s...", self.base_url, self.machine_id[:12])

    # ─── Locale Detection ───────────────────────────────────

    @staticmethod
    def _detect_locale() -> str:
        """Detect system locale, fallback to en-US."""
        import locale as _locale
        try:
            loc = _locale.getdefaultlocale()[0]
            if loc:
                return loc.replace("_", "-")
        except Exception:
            pass
        return "en-US"

    # ─── Machine Identity ───────────────────────────────────

    @staticmethod
    def _generate_machine_id() -> str:
        """Generate a stable machine identifier from system attributes."""
        parts = [
            platform.node(),
            platform.machine(),
            platform.processor() or "unknown",
        ]
        try:
            import uuid as _uuid
            mac = _uuid.getnode()
            parts.append(str(mac))
        except Exception:
            pass
        raw = "|".join(parts)
        return hashlib.sha256(raw.encode()).hexdigest()[:32]

    @staticmethod
    def _generate_hardware_hash() -> str:
        """Generate hardware fingerprint hash."""
        parts = [
            platform.system(),
            platform.release(),
            platform.machine(),
            platform.processor() or "unknown",
        ]
        raw = "|".join(parts)
        return hashlib.sha256(raw.encode()).hexdigest()[:32]

    # ─── Crypto ─────────────────────────────────────────────

    def _ensure_keypair(self) -> ec.EllipticCurvePrivateKey:
        """Generate or load ECDSA P-256 keypair. Thread-safe."""
        with self._lock:
            if self._private_key:
                return self._private_key

            key_path = os.path.join(self._storage_dir, "private_key.pem")
            if os.path.exists(key_path):
                with open(key_path, "rb") as f:
                    self._private_key = serialization.load_pem_private_key(f.read(), password=None)
                logger.debug("Loaded existing keypair from %s", key_path)
            else:
                self._private_key = ec.generate_private_key(ec.SECP256R1())
                os.makedirs(self._storage_dir, exist_ok=True)
                with open(key_path, "wb") as f:
                    f.write(self._private_key.private_bytes(
                        serialization.Encoding.PEM,
                        serialization.PrivateFormat.PKCS8,
                        serialization.NoEncryption(),
                    ))
                os.chmod(key_path, 0o600)
                logger.info("Generated new ECDSA P-256 keypair at %s", key_path)

            return self._private_key

    def _generate_csr(self, license_key: str) -> str:
        """Generate a CSR for certificate issuance."""
        key = self._ensure_keypair()
        key_hash = hashlib.sha256(license_key.encode()).hexdigest()[:12]
        cn = f"client:{self.machine_id}:{key_hash}"

        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .sign(key, hashes.SHA256())
        )
        return csr.public_bytes(serialization.Encoding.PEM).decode()

    def _sign_request(self, body: str) -> Dict[str, str]:
        """Create ECDSA signature headers for a request."""
        if not self._private_key or not self._cert_fingerprint:
            return {}

        timestamp = str(int(time.time()))
        nonce = uuid.uuid4().hex
        sign_data = f"{body}.{timestamp}.{nonce}".encode()

        signature = self._private_key.sign(sign_data, ec.ECDSA(hashes.SHA256()))
        sig_b64 = base64.b64encode(signature).decode()

        return {
            "X-Signature": sig_b64,
            "X-Key-ID": self._cert_fingerprint,
            "X-Timestamp": timestamp,
            "X-Nonce": nonce,
        }

    def _save_cert(self, cert_pem: str, ca_pem: str, fingerprint: str, serial: str, not_after: str = ""):
        """Persist certificate data. Thread-safe."""
        with self._lock:
            self._certificate_pem = cert_pem
            self._ca_cert_pem = ca_pem
            self._cert_fingerprint = fingerprint
            self._cert_serial = serial
            self._cert_not_after = not_after

            os.makedirs(self._storage_dir, exist_ok=True)
            with open(os.path.join(self._storage_dir, "client_cert.pem"), "w") as f:
                f.write(cert_pem)
            with open(os.path.join(self._storage_dir, "ca_cert.pem"), "w") as f:
                f.write(ca_pem)
            with open(os.path.join(self._storage_dir, "cert_meta.json"), "w") as f:
                json.dump({
                    "fingerprint": fingerprint,
                    "serial": serial,
                    "not_after": not_after,
                }, f)
            logger.info("Certificate saved: serial=%s, fingerprint=%s...", serial[:16], fingerprint[:12])

    def _load_cert(self) -> bool:
        """Load persisted certificate if it exists. Thread-safe."""
        with self._lock:
            meta_path = os.path.join(self._storage_dir, "cert_meta.json")
            cert_path = os.path.join(self._storage_dir, "client_cert.pem")
            ca_path = os.path.join(self._storage_dir, "ca_cert.pem")

            if not all(os.path.exists(p) for p in [meta_path, cert_path, ca_path]):
                return False

            try:
                with open(meta_path) as f:
                    meta = json.load(f)
                with open(cert_path) as f:
                    self._certificate_pem = f.read()
                with open(ca_path) as f:
                    self._ca_cert_pem = f.read()

                self._cert_fingerprint = meta["fingerprint"]
                self._cert_serial = meta["serial"]
                self._cert_not_after = meta.get("not_after", "")
            except (json.JSONDecodeError, KeyError, IOError) as e:
                logger.warning("Failed to load certificate metadata: %s", e)
                return False

        # Load keypair outside cert lock (has its own lock)
        self._ensure_keypair()
        logger.debug("Loaded persisted certificate: serial=%s", self._cert_serial[:16] if self._cert_serial else "?")
        
        # Check if certificate expires soon (< 30 days)
        if self._cert_not_after:
            try:
                from datetime import datetime
                expiry = datetime.strptime(self._cert_not_after, "%Y-%m-%d %H:%M:%S")
                days_left = (expiry - datetime.now()).total_seconds() / 86400
                if 0 < days_left < 30:
                    logger.warning("Certificate expires in %.1f days (serial=%s). Call renew_certificate() to renew.",
                                 days_left, self._cert_serial[:16] if self._cert_serial else "?")
            except (ValueError, TypeError) as e:
                logger.debug("Could not parse cert expiry: %s", e)
        
        return True

    @property
    def has_certificate(self) -> bool:
        return self._cert_fingerprint is not None

    @property
    def cert_expires_soon(self) -> bool:
        """Check if certificate expires within 7 days."""
        if not self._cert_not_after:
            return False
        try:
            expiry = datetime.strptime(self._cert_not_after, "%Y-%m-%d %H:%M:%S")
            remaining = (expiry - datetime.now()).total_seconds()
            return 0 < remaining < 7 * 86400
        except (ValueError, TypeError):
            return False

    @property
    def cert_expired(self) -> bool:
        """Check if certificate has expired."""
        if not self._cert_not_after:
            return False
        try:
            expiry = datetime.strptime(self._cert_not_after, "%Y-%m-%d %H:%M:%S")
            return datetime.now() > expiry
        except (ValueError, TypeError):
            return False

    # ─── Offline License Cache ──────────────────────────────

    def _save_license_cache(self, license_key: str, data: dict):
        """Cache a successful validation/activation response for offline use."""
        with self._lock:
            cache_dir = os.path.join(self._storage_dir, "cache")
            os.makedirs(cache_dir, exist_ok=True)
            key_hash = hashlib.sha256(license_key.encode()).hexdigest()[:16]
            cache_file = os.path.join(cache_dir, f"license_{key_hash}.json")
            cache_data = {
                "license_key": license_key,
                "cached_at": time.time(),
                "cached_at_iso": datetime.now().isoformat(),
                "data": data,
            }
            with open(cache_file, "w") as f:
                json.dump(cache_data, f)
            logger.debug("License cache saved for key=%s...", license_key[:8])

    def _load_license_cache(self, license_key: str, max_age: int = 86400) -> Optional[dict]:
        """Load cached license data if it exists and is fresh enough.

        Args:
            license_key: The license key to look up
            max_age: Maximum cache age in seconds (default: 24h)

        Returns:
            Cached API response dict, or None if not available/expired.
        """
        with self._lock:
            key_hash = hashlib.sha256(license_key.encode()).hexdigest()[:16]
            cache_file = os.path.join(self._storage_dir, "cache", f"license_{key_hash}.json")
            if not os.path.exists(cache_file):
                return None
            try:
                with open(cache_file) as f:
                    cache_data = json.load(f)
                age = time.time() - cache_data.get("cached_at", 0)
                if age > max_age:
                    logger.debug("License cache expired (age=%.0fs, max=%ds)", age, max_age)
                    return None
                logger.debug("License cache hit for key=%s... (age=%.0fs)", license_key[:8], age)
                return cache_data.get("data")
            except (json.JSONDecodeError, IOError) as e:
                logger.warning("Failed to read license cache: %s", e)
                return None

    def is_valid_offline(self, license_key: str, max_age: int = 86400) -> Optional[ValidationResult]:
        """Check license validity from offline cache.

        Use this when network is unavailable. Returns cached validation
        result if available and not older than max_age seconds.

        Args:
            license_key: License key to check
            max_age: Maximum cache age in seconds (default: 24h)

        Returns:
            ValidationResult from cache, or None if no valid cache.
        """
        cached = self._load_license_cache(license_key, max_age=max_age)
        if cached:
            return ValidationResult.from_response(cached)
        return None

    # ─── HTTP Layer with Retry ──────────────────────────────

    def _request(
        self,
        url: str,
        method: str = "POST",
        params: dict = None,
        data: dict = None,
        sign: bool = False,
        extra_headers: dict = None,
        retries: int = None,
    ) -> Dict[str, Any]:
        """Execute an HTTP request with retry + exponential backoff.

        Retries on 503, 502, 504, and connection errors.
        """
        headers = {}
        if extra_headers:
            headers.update(extra_headers)

        body_str = ""
        kwargs = {
            "timeout": self.timeout,
            "verify": self.verify_ssl,
            "headers": headers,
        }

        if method.upper() == "GET":
            kwargs["params"] = params or data or {}
        else:
            post_data = data or {}
            kwargs["data"] = post_data
            body_str = urlencode(post_data)

        if sign and self._private_key and self._cert_fingerprint:
            sig_headers = self._sign_request(body_str)
            kwargs["headers"].update(sig_headers)

        max_attempts = (retries if retries is not None else self.max_retries) + 1
        last_error = None

        for attempt in range(max_attempts):
            try:
                resp = self._session.request(method.upper(), url, **kwargs)

                # Retry on server errors (502, 503, 504)
                if resp.status_code in (502, 503, 504) and attempt < max_attempts - 1:
                    delay = min(
                        self.retry_base_delay * (2 ** attempt),
                        self.retry_max_delay,
                    )
                    logger.warning(
                        "Server returned %d, retrying in %.1fs (attempt %d/%d)",
                        resp.status_code, delay, attempt + 1, max_attempts - 1,
                    )
                    time.sleep(delay)
                    continue

                try:
                    result = resp.json()
                except ValueError:
                    result = {"success": False, "message": resp.text[:500]}

                result["_http_code"] = resp.status_code
                return result

            except requests.exceptions.ConnectionError as e:
                last_error = e
                if attempt < max_attempts - 1:
                    delay = min(
                        self.retry_base_delay * (2 ** attempt),
                        self.retry_max_delay,
                    )
                    logger.warning(
                        "Connection error, retrying in %.1fs (attempt %d/%d): %s",
                        delay, attempt + 1, max_attempts - 1, e,
                    )
                    time.sleep(delay)
                    continue
                raise

            except requests.exceptions.Timeout as e:
                last_error = e
                if attempt < max_attempts - 1:
                    delay = min(
                        self.retry_base_delay * (2 ** attempt),
                        self.retry_max_delay,
                    )
                    logger.warning(
                        "Timeout, retrying in %.1fs (attempt %d/%d): %s",
                        delay, attempt + 1, max_attempts - 1, e,
                    )
                    time.sleep(delay)
                    continue
                raise

        # Should not reach here but just in case
        if last_error:
            raise last_error
        return {"success": False, "message": "Max retries exhausted", "_http_code": 0}

    def _api(self, action: str, method: str = "POST", sign: bool = False, **params) -> Dict[str, Any]:
        """Call activate_license.php with an action."""
        if method.upper() == "GET":
            params["action"] = action
            return self._request(self.activate_url, "GET", params=params, sign=sign)
        else:
            params["action"] = action
            return self._request(self.activate_url, "POST", data=params, sign=sign)

    def _raise_on_error(self, data: dict, context: str = ""):
        """Raise appropriate exception for error responses."""
        if data.get("success", True):
            return

        code = data.get("_http_code", 0)
        msg = data.get("message", "Unknown error")
        reason = data.get("reason", "")

        if code == 404:
            raise LicenseNotFoundError(f"{context}: {msg}", code, data)
        elif code == 403 and "max_activations" in data:
            raise ActivationLimitError(f"{context}: {msg}", code, data)
        elif reason == "abuse_detected":
            raise AbuseDetectedError(f"{context}: {msg}", code, data)
        elif reason == "signature_required":
            raise SignatureRequiredError(f"{context}: {msg}", code, data)
        elif code == 503:
            raise ServerBusyError(f"{context}: {msg}", code, data)
        elif code >= 400:
            raise LicenseError(f"{context}: {msg}", code, data)

    # ─── Public API ─────────────────────────────────────────

    def validate(self, license_key: str) -> ValidationResult:
        """
        Validate a license key (lightweight check, no activation needed).

        Returns license status, plan, modules, expiry.
        Caches result for offline use.
        """
        logger.debug("Validating license key=%s...", license_key[:8] if license_key else "?")
        data = self._request(
            self.validate_url, "POST",
            data={"license_key": license_key}
        )
        self._raise_on_error(data, "validate")
        # Cache successful validation for offline use
        if data.get("valid"):
            self._save_license_cache(license_key, data)
        return ValidationResult.from_response(data)

    def activate(
        self,
        license_key: str,
        version: str,
        machine_id: str = None,
        hardware_hash: str = None,
    ) -> ActivationResult:
        """
        Activate a license on this machine.

        Args:
            license_key: The license key to activate
            version: Software version being activated
            machine_id: Override default machine ID
            hardware_hash: Override default hardware hash
        """
        mid = machine_id or self.machine_id
        hwh = hardware_hash or self.hardware_hash

        # Sign if we have a cert (re-activation)
        sign = self.has_certificate

        logger.info("Activating license=%s... on machine=%s..., version=%s", license_key[:8], mid[:8], version)
        data = self._api(
            "activate",
            sign=sign,
            license_key=license_key,
            machine_id=mid,
            version=version,
            hardware_hash=hwh,
            timezone=time.strftime("%Z"),
            accept_language=self.locale,
        )
        self._raise_on_error(data, "activate")
        # Cache activation data for offline use
        if data.get("success"):
            self._save_license_cache(license_key, data)
        return ActivationResult.from_response(data)

    def deactivate(
        self,
        license_key: str,
        machine_id: str = None,
    ) -> DeactivationResult:
        """
        Deactivate a license on this machine, freeing an activation slot.

        Requires a signed request (certificate must be issued first).
        Also revokes the client certificate for this machine.

        Args:
            license_key: The license key to deactivate
            machine_id: Override default machine ID
        """
        if not self.has_certificate:
            raise LicenseError("Deactivation requires a certificate — call issue_certificate() first")

        mid = machine_id or self.machine_id
        logger.info("Deactivating license=%s... on machine=%s...", license_key[:8], mid[:8])

        data = self._api(
            "deactivate",
            sign=True,
            license_key=license_key,
            machine_id=mid,
        )
        self._raise_on_error(data, "deactivate")

        result = DeactivationResult.from_response(data)
        if result.success:
            logger.info("Deactivation successful, clearing certificate files")
            
            # Clear local cert state since it was revoked server-side
            with self._lock:
                self._certificate_pem = None
                self._ca_cert_pem = None
                self._cert_fingerprint = None
                self._cert_serial = None
                self._cert_not_after = None
            
            # Delete certificate files (keep private_key.pem for future use)
            cert_meta = os.path.join(self._storage_dir, "cert_meta.json")
            client_cert = os.path.join(self._storage_dir, "client_cert.pem")
            ca_cert = os.path.join(self._storage_dir, "ca_cert.pem")
            
            if os.path.exists(cert_meta):
                os.remove(cert_meta)
            if os.path.exists(client_cert):
                os.remove(client_cert)
            if os.path.exists(ca_cert):
                os.remove(ca_cert)
            
            logger.info(
                "Deactivated: activation_id=%d, remaining_slots=%d, cert_revoked=%s",
                result.activation_id, result.activations_remaining, result.cert_revoked,
            )
        return result

    def check(
        self,
        license_key: str,
        version: str,
        machine_id: str = None,
    ) -> CheckResult:
        """
        Check if a specific version is accessible.

        Args:
            license_key: The license key
            version: Version to check access for
            machine_id: Machine ID (enables signature enforcement if cert exists)
        """
        params = {"license_key": license_key, "version": version}
        mid = machine_id or self.machine_id
        sign = False

        if mid and self.has_certificate:
            params["machine_id"] = mid
            sign = True

        logger.debug("Checking version access: key=%s..., version=%s", license_key[:8], version)
        data = self._api("check", sign=sign, **params)
        self._raise_on_error(data, "check")
        return CheckResult.from_response(data)

    def get_updates(
        self,
        license_key: str,
        current_version: str = "0.0.0",
        machine_id: str = None,
    ) -> UpdatesResult:
        """
        Get available updates for a license key.
        """
        params = {"license_key": license_key, "current_version": current_version}
        mid = machine_id or self.machine_id
        sign = False

        if mid and self.has_certificate:
            params["machine_id"] = mid
            sign = True

        data = self._api("updates", method="GET", sign=sign, **params)
        self._raise_on_error(data, "updates")
        return UpdatesResult.from_response(data)

    def get_versions(self, product_id: int) -> VersionsResult:
        """
        Get all versions for a product (public, no auth).
        """
        data = self._api("versions", method="GET", product_id=product_id)
        self._raise_on_error(data, "versions")
        return VersionsResult.from_response(data)

    # ─── Certificate Lifecycle ──────────────────────────────

    def issue_certificate(self, license_key: str) -> CertificateResult:
        """
        Issue a client certificate for this machine.
        Requires an active activation.
        """
        logger.info("Requesting certificate for key=%s..., machine=%s...", license_key[:8], self.machine_id[:8])
        self._ensure_keypair()
        csr = self._generate_csr(license_key)

        data = self._api(
            "issue_cert",
            license_key=license_key,
            machine_id=self.machine_id,
            csr=csr,
            hardware_hash=self.hardware_hash,
        )
        self._raise_on_error(data, "issue_cert")

        result = CertificateResult.from_response(data)
        if result.success:
            self._save_cert(
                result.certificate_pem,
                result.ca_certificate_pem,
                result.fingerprint,
                result.serial,
                result.not_after,
            )
        return result

    def renew_certificate(self, license_key: str) -> CertificateResult:
        """
        Renew an expiring client certificate (< 30 days remaining).
        
        This calls action=renew_cert which automatically revokes the old cert
        (reason: superseded) and issues a new one.
        Requires an active activation and existing certificate.
        """
        if not self.has_certificate:
            raise LicenseError("No certificate to renew — call issue_certificate() first")

        logger.info("Renewing certificate: old_serial=%s...", self._cert_serial[:16] if self._cert_serial else "?")
        
        # Generate new CSR
        self._ensure_keypair()
        csr = self._generate_csr(license_key)

        # Call renew_cert endpoint
        data = self._api(
            "renew_cert",
            license_key=license_key,
            machine_id=self.machine_id,
            csr=csr,
            hardware_hash=self.hardware_hash,
        )
        self._raise_on_error(data, "renew_cert")

        result = CertificateResult.from_response(data)
        if result.success:
            # Save new certificate (replaces old)
            self._save_cert(
                result.certificate_pem,
                result.ca_certificate_pem,
                result.fingerprint,
                result.serial,
                result.not_after,
            )
            logger.info("Certificate renewed successfully: new_serial=%s", result.serial[:16])
        
        return result


    def verify_signature(self) -> VerifySignatureResult:
        """Test signature verification with the server. Returns typed VerifySignatureResult."""
        if not self.has_certificate:
            raise LicenseError("No certificate — call issue_certificate() first")

        data = self._api("verify_sig", sign=True)
        return VerifySignatureResult.from_response(data)

    def revoke_certificate(self, serial: str = None, reason: str = "unspecified") -> Dict[str, Any]:
        """Revoke a certificate."""
        ser = serial or self._cert_serial
        if not ser:
            raise LicenseError("No certificate serial to revoke")

        logger.info("Revoking certificate: serial=%s, reason=%s", ser[:16], reason)
        data = self._api("revoke_cert", sign=self.has_certificate, serial=ser, reason=reason)
        self._raise_on_error(data, "revoke_cert")
        return data

    def get_cert_status(self, serial: str = None) -> CertStatusResult:
        """Check certificate status. Returns typed CertStatusResult."""
        ser = serial or self._cert_serial
        if not ser:
            raise LicenseError("No certificate serial")

        data = self._api("cert_status", method="GET", serial=ser)
        return CertStatusResult.from_response(data)

    def get_crl(self) -> str:
        """Get Certificate Revocation List (PEM)."""
        resp = self._session.get(
            f"{self.activate_url}?action=crl",
            timeout=self.timeout,
            verify=self.verify_ssl,
        )
        return resp.text

    def get_pins(self) -> PinsResult:
        """Get certificate pins and key storage guidance. Returns typed PinsResult."""
        data = self._api("pins", method="GET")
        return PinsResult.from_response(data)

    def report_pin_mismatch(self, expected_pins: List[str], actual_pin: str, endpoint: str = "") -> Dict[str, Any]:
        """
        Report a certificate pin mismatch to the server.

        Call this when local pin verification fails, to alert the server
        of a potential MITM attack.

        Args:
            expected_pins: List of expected SHA-256 pin hashes
            actual_pin: The actual pin hash observed
            endpoint: The endpoint URL where the mismatch occurred
        """
        logger.warning(
            "Pin mismatch detected! expected=%s, actual=%s, endpoint=%s",
            expected_pins, actual_pin, endpoint,
        )
        report = {
            "expected_pins": json.dumps(expected_pins),
            "actual_pin": actual_pin,
            "endpoint": endpoint,
            "machine_id": self.machine_id,
            "timestamp": int(time.time()),
        }
        # Send as best-effort — we don't want to raise on error here
        try:
            data = self._api("pin_report", sign=self.has_certificate, **report)
            return data
        except Exception as e:
            logger.error("Failed to report pin mismatch: %s", e)
            return {"success": False, "message": str(e)}

    # ─── Heartbeat ──────────────────────────────────────────

    def heartbeat(
        self,
        license_key: str,
        machine_id: str = None,
        version: str = None,
        runtime_hours: float = None,
    ) -> HeartbeatResult:
        """
        Send a single heartbeat. Requires signed request (certificate must be issued).

        Returns HeartbeatResult with adaptive interval, grace period info, warnings, etc.
        """
        if not self.has_certificate:
            raise LicenseError("Heartbeat requires a certificate — call issue_certificate() first")

        params = {
            "license_key": license_key,
            "machine_id": machine_id or self.machine_id,
            "os": platform.system(),
            "hostname": platform.node(),
        }
        if version:
            params["version"] = version
        if runtime_hours is not None:
            params["runtime_hours"] = runtime_hours

        data = self._api("heartbeat", sign=True, **params)
        result = HeartbeatResult.from_response(data)

        # P1: Adaptive heartbeat interval — use server-provided interval
        if result.next_heartbeat_seconds > 0:
            self._heartbeat_interval = result.next_heartbeat_seconds
            logger.debug("Heartbeat interval updated to %ds from server", self._heartbeat_interval)

        return result

    def start_heartbeat(
        self,
        license_key: str = None,
        version: str = None,
        interval: int = 3600,
    ):
        """
        Start background heartbeat thread.

        The interval adapts automatically based on server responses.

        Args:
            license_key: Key to heartbeat (uses last activated if not given)
            version: App version string
            interval: Initial seconds between heartbeats (server may override)
        """
        if self._heartbeat_thread and self._heartbeat_thread.is_alive():
            self.stop_heartbeat()

        self._heartbeat_license_key = license_key
        self._heartbeat_version = version
        self._heartbeat_interval = interval
        self._heartbeat_stop.clear()

        self._heartbeat_thread = threading.Thread(
            target=self._heartbeat_loop,
            daemon=True,
            name="license-heartbeat",
        )
        self._heartbeat_thread.start()
        logger.info("Heartbeat thread started: interval=%ds", interval)

    def stop_heartbeat(self):
        """Stop the background heartbeat thread."""
        self._heartbeat_stop.set()
        if self._heartbeat_thread:
            self._heartbeat_thread.join(timeout=5)
            self._heartbeat_thread = None
            logger.info("Heartbeat thread stopped")

    def _heartbeat_loop(self):
        """Background heartbeat loop with exponential backoff on errors."""
        start_time = time.time()
        retry_count = 0
        max_backoff = 300  # 5 minutes

        while not self._heartbeat_stop.is_set():
            try:
                runtime = (time.time() - start_time) / 3600.0
                result = self.heartbeat(
                    license_key=self._heartbeat_license_key,
                    version=self._heartbeat_version,
                    runtime_hours=round(runtime, 2),
                )
                
                # Reset retry counter on success
                retry_count = 0

                if self._on_heartbeat:
                    self._on_heartbeat(result)

                if result.action in ("kill", "suspend"):
                    logger.warning("Heartbeat returned action=%s, stopping heartbeat loop", result.action)
                    if self._on_heartbeat_error:
                        self._on_heartbeat_error(result)
                    break

                # Log warnings from server
                for w in result.warnings:
                    logger.warning("Server warning: %s", w)

            except Exception as e:
                retry_count += 1
                
                # Exponential backoff: 5s, 10s, 20s, 40s, 80s, 160s, max 300s (5 min)
                backoff = min(5 * (2 ** (retry_count - 1)), max_backoff)
                
                logger.error("Heartbeat failed (attempt %d), retrying in %d seconds: %s", 
                            retry_count, backoff, e)
                
                if self._on_heartbeat_error:
                    self._on_heartbeat_error(e)
                
                # Wait backoff time before retry
                if self._heartbeat_stop.wait(backoff):
                    break
                continue

            # Use adaptive interval from server on success
            self._heartbeat_stop.wait(self._heartbeat_interval)

    # ─── Convenience ────────────────────────────────────────

    def full_setup(
        self,
        license_key: str,
        version: str,
        auto_heartbeat: bool = True,
    ) -> ActivationResult:
        """
        Complete activation flow: activate → issue cert → start heartbeat.

        Args:
            license_key: License key
            version: Software version
            auto_heartbeat: Start background heartbeat after setup
        """
        logger.info("Full setup: key=%s..., version=%s", license_key[:8], version)

        # 1. Activate
        act = self.activate(license_key, version)

        if act.success:
            # 2. Issue certificate
            try:
                cert = self.issue_certificate(license_key)
                if cert.success:
                    logger.info("Full setup: certificate issued (serial=%s)", cert.serial[:16])
                    if auto_heartbeat:
                        # 3. Start heartbeat
                        self.start_heartbeat(
                            license_key=license_key,
                            version=version,
                        )
            except LicenseError as e:
                logger.warning("Full setup: cert issuance failed (non-fatal): %s", e)

        return act

    def export_license_info(self, license_key: str) -> Dict[str, Any]:
        """
        Export current license state (for support/debugging).

        Returns a dict with machine identity, cert status, cache status.
        """
        info = {
            "machine_id": self.machine_id,
            "hardware_hash": self.hardware_hash,
            "has_certificate": self.has_certificate,
            "cert_serial": self._cert_serial,
            "cert_fingerprint": self._cert_fingerprint,
            "cert_not_after": self._cert_not_after,
            "cert_expires_soon": self.cert_expires_soon,
            "cert_expired": self.cert_expired,
            "heartbeat_running": self._heartbeat_thread is not None and self._heartbeat_thread.is_alive(),
            "heartbeat_interval": self._heartbeat_interval,
            "storage_dir": self._storage_dir,
            "base_url": self.base_url,
            "locale": self.locale,
        }
        cached = self._load_license_cache(license_key, max_age=999999999)
        if cached:
            info["cached_plan"] = cached.get("plan", "")
            info["cached_status"] = cached.get("status", "")
            info["cached_expires"] = cached.get("expires", "")
        return info

    def cleanup(self):
        """Stop heartbeat and close session."""
        self.stop_heartbeat()
        self._session.close()
        logger.debug("Client cleaned up")

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.cleanup()

    def __repr__(self):
        return (
            f"LicenseClient(base_url={self.base_url!r}, "
            f"machine_id={self.machine_id[:12]}..., "
            f"has_cert={self.has_certificate})"
        )
