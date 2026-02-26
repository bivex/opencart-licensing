<?php
/**
 * Channel Integrity Protection — 4-Level Security Architecture
 * 
 * Level 1: Certificate Pinning (client-side, server provides pins)
 * Level 2: mTLS — mutual TLS with client certificates
 * Level 3: Application-level request signing (ECDSA + nonce)
 * Level 4: Key storage guidance (client-side, TPM/Keychain/DPAPI)
 * 
 * API Endpoints (added to activate_license.php):
 *   POST ?action=issue_cert    — Issue client certificate from CSR
 *   POST ?action=verify_sig    — Verify request signature (internal)
 *   GET  ?action=pins          — Get certificate pins for pinning
 *   POST ?action=revoke_cert   — Revoke a client certificate
 *   GET  ?action=crl           — Get current CRL
 */

require_once(__DIR__ . '/security_config.php');

// ═══════════════════════════════════════════════════════
// Constants
// ═══════════════════════════════════════════════════════

define('PKI_DIR',       '/var/www/secure/pki');
define('CA_CERT',       PKI_DIR . '/ca/ca.crt');
define('CA_KEY',        PKI_DIR . '/ca/ca.key');
define('CA_CONFIG',     PKI_DIR . '/ca/openssl.cnf');
define('CA_SERIAL',     PKI_DIR . '/ca/serial');
define('CA_INDEX',      PKI_DIR . '/ca/index.txt');
define('CRL_FILE',      PKI_DIR . '/crl/crl.pem');
define('CLIENT_DIR',    PKI_DIR . '/clients');

// Dynamic constants loaded from config
function CERT_VALIDITY_DAYS() { return getCertValidityDays(); }
function NONCE_WINDOW_SECONDS() { return getNonceWindowSeconds(); }
function NONCE_CLEANUP_PROBABILITY() { return getNonceCleanupProbability(); }
function HEARTBEAT_INTERVAL_SECONDS() { return getHeartbeatIntervalSeconds(); }
function HEARTBEAT_GRACE_HOURS() { return getHeartbeatGraceHours(); }
function HEARTBEAT_WARN_AFTER_MISSED() { return getHeartbeatWarnAfterMissed(); }
function HEARTBEAT_SUSPEND_AFTER_MISSED() { return getHeartbeatSuspendAfterMissed(); }
function HEARTBEAT_KILL_AFTER_MISSED() { return getHeartbeatKillAfterMissed(); }

// ═══════════════════════════════════════════════════════
// Level 1: Certificate Pinning
// ═══════════════════════════════════════════════════════

/**
 * Get all active certificate pins for client pinning.
 * Client stores these SHA-256 SPKI hashes and verifies TLS certs against them.
 * 
 * @return array ['pins' => [...], 'max_age' => int]
 */
function getCertificatePins(): array {
    $db = db();
    $result = $db->query("
        SELECT pin_type, pin_sha256, description 
        FROM oc_cert_pin 
        WHERE active = 1 
        ORDER BY pin_type, pin_id
    ");
    
    $pins = [];
    while ($row = $result->fetch_assoc()) {
        $pins[] = [
            'type' => $row['pin_type'],
            'sha256' => $row['pin_sha256'],
            'description' => $row['description'],
        ];
    }
    
    return [
        'pins' => $pins,
        'max_age' => 2592000,  // 30 days
        'include_subdomains' => false,
        'emergency_disable' => false,
        'report_uri' => 'https://your-domain.com/api/activate_license.php?action=pin_report',
    ];
}

/**
 * Calculate SPKI pin from a certificate file.
 */
function calculateSPKIPin(string $certPath): string {
    $cert = openssl_x509_read(file_get_contents($certPath));
    $pubkey = openssl_pkey_get_details(openssl_pkey_get_public($cert));
    return base64_encode(hash('sha256', $pubkey['key'], true));
}


// ═══════════════════════════════════════════════════════
// Level 2: mTLS — Client Certificate Issuance
// ═══════════════════════════════════════════════════════

/**
 * Issue a client certificate from a CSR.
 * Called during first activation — client sends CSR + license_key.
 * Server signs with CA, stores cert record in DB, returns cert PEM.
 *
 * @param string $csrPem     PEM-encoded CSR from client
 * @param string $licenseKey License key for validation
 * @param string $machineId  Machine identifier
 * @param string $hwHash     Hardware hash (optional)
 * @param string $ip         Client IP
 * @return array ['cert_pem' => string, 'ca_pem' => string, 'serial' => string, 'expires' => string]
 */
function issueClientCertificate(string $csrPem, string $licenseKey, string $machineId, string $hwHash, string $ip): array {
    $db = db();

    // 0. Normalize CSR - handle various encodings from HTTP transport
    // Replace literal \n with actual newlines, handle URL encoding, trim whitespace
    $csrPem = str_replace('\\n', "\n", $csrPem);
    $csrPem = str_replace('%0A', "\n", $csrPem);
    $csrPem = str_replace('%0a', "\n", $csrPem);
    $csrPem = trim($csrPem);

    // 1. Validate CSR
    $csr = openssl_csr_get_subject($csrPem);
    if ($csr === false) {
        throw new RuntimeException('Invalid CSR format');
    }
    
    // 2. Check for existing active cert for this machine+license
    $stmt = $db->prepare("
        SELECT cert_id, serial_number, status 
        FROM oc_client_certificate 
        WHERE license_key = ? AND machine_id = ? AND status = 'active'
        LIMIT 1
    ");
    $stmt->bind_param('ss', $licenseKey, $machineId);
    $stmt->execute();
    $existing = $stmt->get_result()->fetch_assoc();
    
    if ($existing) {
        throw new RuntimeException('Active certificate already exists for this machine. Serial: ' . $existing['serial_number']);
    }
    
    // 3. Check for hw_hash collision (anti-abuse at cert level)
    if ($hwHash !== '') {
        $stmt = $db->prepare("
            SELECT cert_id, license_key, machine_id 
            FROM oc_client_certificate 
            WHERE hardware_hash = ? AND license_key != ? AND status = 'active'
            LIMIT 1
        ");
        $stmt->bind_param('ss', $hwHash, $licenseKey);
        $stmt->execute();
        $collision = $stmt->get_result()->fetch_assoc();
        
        if ($collision) {
            throw new RuntimeException('Hardware fingerprint already registered with another license');
        }
    }
    
    // 4. Generate serial number
    $serial = strtoupper(bin2hex(random_bytes(16)));
    
    // 5. Build subject CN with machine_id embedded
    $cn = "client:$machineId:" . substr(hash('sha256', $licenseKey), 0, 12);
    
    // 6. Sign the CSR with our CA
    $caCert = file_get_contents(CA_CERT);
    $caKey  = file_get_contents(CA_KEY);
    
    $signedCert = openssl_csr_sign(
        $csrPem,
        $caCert,
        $caKey,
        CERT_VALIDITY_DAYS(),
        [
            'digest_alg' => 'sha256',
            'x509_extensions' => 'client_ext',
            'config' => CA_CONFIG,
        ],
        hexdec(substr($serial, 0, 8)) // serial number
    );
    
    if ($signedCert === false) {
        $err = '';
        while ($msg = openssl_error_string()) $err .= $msg . "\n";
        throw new RuntimeException('Failed to sign certificate: ' . $err);
    }
    
    // 7. Export signed cert to PEM
    $certPem = '';
    openssl_x509_export($signedCert, $certPem);
    
    // 8. Calculate fingerprint
    $certData = openssl_x509_parse($signedCert);
    $fingerprint = openssl_x509_fingerprint($signedCert, 'sha256');
    
    $notBefore = date('Y-m-d H:i:s', $certData['validFrom_time_t']);
    $notAfter  = date('Y-m-d H:i:s', $certData['validTo_time_t']);
    
    // 9. Store cert record in DB
    $stmt = $db->prepare("
        INSERT INTO oc_client_certificate SET
            license_key = ?,
            machine_id = ?,
            hardware_hash = ?,
            serial_number = ?,
            fingerprint_sha256 = ?,
            subject_cn = ?,
            not_before = ?,
            not_after = ?,
            status = 'active',
            issued_ip = ?
    ");
    $hw = $hwHash !== '' ? $hwHash : null;
    $stmt->bind_param('sssssssss',
        $licenseKey, $machineId, $hw,
        $serial, $fingerprint, $cn,
        $notBefore, $notAfter, $ip
    );
    $stmt->execute();
    
    // 10. Save cert file for reference
    $certFile = CLIENT_DIR . "/$serial.pem";
    file_put_contents($certFile, $certPem);
    
    // 11. Update CA index.txt for CRL tracking (format: status, expiry, revoke_date, serial, unknown, subject)
    $expiryDate = date('ymdHis', $certData['validTo_time_t']) . 'Z';
    $indexLine = "V\t$expiryDate\t\t$serial\tunknown\t/CN=$cn\n";
    file_put_contents(CA_INDEX, $indexLine, FILE_APPEND);
    
    return [
        'cert_pem'   => $certPem,
        'ca_pem'     => $caCert,
        'serial'     => $serial,
        'fingerprint' => $fingerprint,
        'subject'    => $cn,
        'not_before' => $notBefore,
        'not_after'  => $notAfter,
    ];
}

/**
 * Validate a client certificate from the TLS connection.
 * Called by nginx via ssl_client_certificate → PHP gets cert in $_SERVER.
 *
 * FIX #3: Added CRL/revocation checking
 *
 * @return array|null ['machine_id' => string, 'license_key' => string, 'cert_id' => int] or null
 */
function validateClientCertificate(): ?array {
    // Nginx passes client cert info in these vars when ssl_verify_client is on
    $verified = $_SERVER['SSL_CLIENT_VERIFY'] ?? 'NONE';
    $certDN   = $_SERVER['SSL_CLIENT_S_DN'] ?? '';
    $certSerial = $_SERVER['SSL_CLIENT_SERIAL'] ?? '';
    $certFingerprint = $_SERVER['SSL_CLIENT_FINGERPRINT'] ?? '';
    if ($verified !== 'SUCCESS') {
        return null;
    }

    $rawCert = $_SERVER['SSL_CLIENT_CERT'] ?? '';
    // If nginx provided SHA1 (40 chars) but we need SHA256 (64 chars)
    if (strlen($certFingerprint) < 64 && !empty($rawCert)) {
        $cleanCert = str_replace(['-----BEGIN CERTIFICATE-----', '-----END CERTIFICATE-----', "\n", "\r", " "], '', $rawCert);
        $binCert = base64_decode($cleanCert);
        if ($binCert) {
            $certFingerprint = hash('sha256', $binCert);
        }
    }
    
    // Extract machine_id from CN=client:{machine_id}:{key_hash}
    if (preg_match('/CN=client:([^:]+):([a-f0-9]+)/i', $certDN, $m)) {
        $machineId = $m[1];
        $keyHash   = $m[2];
    } else {
        return null;
    }
    
    // Verify cert is in our DB
    // FIX #3: Check status including revoked
    $db = db();
    $stmt = $db->prepare("
        SELECT cert_id, license_key, machine_id, status, revoked_at
        FROM oc_client_certificate
        WHERE fingerprint_sha256 = ?
        LIMIT 1
    ");
    $stmt->bind_param('s', $certFingerprint);
    $stmt->execute();
    $cert = $stmt->get_result()->fetch_assoc();

    if (!$cert) {
        error_log("CERT_VALIDATE: Unknown certificate fingerprint=$certFingerprint");
        return null;
    }

    // FIX #3: Check if certificate is revoked
    if ($cert['status'] === 'revoked' || $cert['revoked_at'] !== null) {
        error_log("CERT_VALIDATE: Revoked certificate rejected fingerprint=$certFingerprint revoked_at={$cert['revoked_at']}");
        return null;
    }

    // FIX #3: Double-check against CRL file (if exists)
    if (file_exists(CRL_FILE)) {
        $crlData = file_get_contents(CRL_FILE);
        if ($crlData && strpos($crlData, $certSerial) !== false) {
            // Certificate found in CRL - mark as revoked in DB
            $stmt = $db->prepare("UPDATE oc_client_certificate SET status = 'revoked', revoked_at = NOW(), revocation_reason = 'crl_check' WHERE cert_id = ?");
            $stmt->bind_param('i', $cert['cert_id']);
            $stmt->execute();

            error_log("CERT_VALIDATE: Certificate in CRL, marked revoked fingerprint=$certFingerprint serial=$certSerial");
            return null;
        }
    }
    
    // Update usage stats
    $ip = getClientIP();
    $db->query("UPDATE oc_client_certificate SET 
        use_count = use_count + 1, 
        last_used_at = NOW(), 
        last_used_ip = '" . $db->real_escape_string($ip) . "' 
        WHERE cert_id = " . (int)$cert['cert_id']);
    
    return [
        'cert_id' => (int)$cert['cert_id'],
        'machine_id' => $cert['machine_id'],
        'license_key' => $cert['license_key'],
        'verified_by' => 'mtls',
        'crl_checked' => true, // FIX #3: Indicate CRL was checked
    ];
}

/**
 * FIX #2: Validate certificate ↔ activation binding.
 * Ensures that a certificate is properly bound to an activation record.
 *
 * @param int    $certId       Certificate ID
 * @param string $licenseKey   License key
 * @param string $machineId    Machine ID
 * @return array ['valid' => bool, 'activation_id' => int|null, 'error' => string|null]
 */
function validateCertActivationBinding(int $certId, string $licenseKey, string $machineId): array {
    $db = db();

    // Check if activation exists and is bound to this certificate
    $stmt = $db->prepare("
        SELECT activation_id, status, cert_id, cert_fingerprint, requires_mtls
        FROM oc_license_activation
        WHERE license_key = ? AND machine_id = ?
        LIMIT 1
    ");
    $stmt->bind_param('ss', $licenseKey, $machineId);
    $stmt->execute();
    $activation = $stmt->get_result()->fetch_assoc();

    if (!$activation) {
        return [
            'valid' => false,
            'activation_id' => null,
            'error' => 'No activation found for this license_key + machine_id',
        ];
    }

    if ($activation['status'] !== 'active') {
        return [
            'valid' => false,
            'activation_id' => (int)$activation['activation_id'],
            'error' => 'Activation is not active (status: ' . $activation['status'] . ')',
        ];
    }

    // If activation has cert_id, verify it matches
    if ($activation['cert_id'] !== null && (int)$activation['cert_id'] !== $certId) {
        // Get certificate info for error message
        $stmt = $db->prepare("SELECT serial_number FROM oc_client_certificate WHERE cert_id = ?");
        $stmt->bind_param('i', $activation['cert_id']);
        $stmt->execute();
        $boundCert = $stmt->get_result()->fetch_assoc();

        error_log("CERT_BINDING: Mismatch - activation_id={$activation['activation_id']} bound_cert_id={$activation['cert_id']} (serial: {$boundCert['serial_number']}) vs request_cert_id=$certId");

        return [
            'valid' => false,
            'activation_id' => (int)$activation['activation_id'],
            'error' => 'Activation is bound to a different certificate',
        ];
    }

    // If activation doesn't have cert_id set, bind it now
    if ($activation['cert_id'] === null) {
        $stmt = $db->prepare("UPDATE oc_license_activation SET cert_id = ?, last_cert_check = NOW() WHERE activation_id = ?");
        $stmt->bind_param('ii', $certId, $activation['activation_id']);
        $stmt->execute();

        error_log("CERT_BINDING: Bound activation_id={$activation['activation_id']} to cert_id=$certId");
    }

    // Update last_cert_check timestamp
    $db->query("UPDATE oc_license_activation SET last_cert_check = NOW() WHERE activation_id = " . (int)$activation['activation_id']);

    return [
        'valid' => true,
        'activation_id' => (int)$activation['activation_id'],
        'requires_mtls' => (bool)$activation['requires_mtls'],
        'error' => null,
    ];
}


// ═══════════════════════════════════════════════════════
// Level 3: Application-Level Request Signing
// ═══════════════════════════════════════════════════════

/**
 * Verify an ECDSA-signed request.
 * The client signs sha256(payload_json + timestamp + nonce) with their private key.
 * 
 * @param string $payloadJson  The JSON payload string
 * @param string $signature    Base64-encoded ECDSA signature
 * @param string $keyId        Certificate fingerprint (identifies which public key to use)
 * @param int    $timestamp    Unix timestamp from the request
 * @param string $nonce        Unique nonce for replay protection
 * @return array ['valid' => bool, 'machine_id' => string|null, 'error' => string|null]
 */
function verifyRequestSignature(string $payloadJson, string $signature, string $keyId, int $timestamp, string $nonce): array {
    $db = db();
    
    // 1. Check timestamp window (±60 seconds)
    $now = time();
    $drift = abs($now - $timestamp);
    if ($drift > NONCE_WINDOW_SECONDS()) {
        return ['valid' => false, 'machine_id' => null, 'error' => "Request expired (drift: {$drift}s, max: " . NONCE_WINDOW_SECONDS() . "s)"];
    }
    
    // 2. Check nonce uniqueness (replay prevention)
    $stmt = $db->prepare("SELECT nonce_id FROM oc_request_nonce WHERE nonce = ? LIMIT 1");
    $stmt->bind_param('s', $nonce);
    $stmt->execute();
    if ($stmt->get_result()->num_rows > 0) {
        return ['valid' => false, 'machine_id' => null, 'error' => 'Nonce already used (replay attack?)'];
    }
    
    // 3. Find the client certificate by fingerprint (key_id)
    $stmt = $db->prepare("
        SELECT cert_id, license_key, machine_id, serial_number 
        FROM oc_client_certificate 
        WHERE fingerprint_sha256 = ? AND status = 'active'
        LIMIT 1
    ");
    $stmt->bind_param('s', $keyId);
    $stmt->execute();
    $cert = $stmt->get_result()->fetch_assoc();
    
    if (!$cert) {
        return ['valid' => false, 'machine_id' => null, 'error' => 'Unknown or revoked certificate'];
    }
    
    // 4. Load the public key from stored cert
    $certFile = CLIENT_DIR . '/' . $cert['serial_number'] . '.pem';
    if (!file_exists($certFile)) {
        return ['valid' => false, 'machine_id' => null, 'error' => 'Certificate file not found'];
    }
    
    $pubKey = openssl_pkey_get_public(file_get_contents($certFile));
    if (!$pubKey) {
        return ['valid' => false, 'machine_id' => null, 'error' => 'Failed to extract public key'];
    }
    
    // 5. Verify ECDSA signature: sign(sha256(payload + timestamp + nonce))
    $signData = $payloadJson . '.' . $timestamp . '.' . $nonce;
    $sigBinary = base64_decode($signature);
    
    $result = openssl_verify($signData, $sigBinary, $pubKey, OPENSSL_ALGO_SHA256);
    
    if ($result !== 1) {
        return ['valid' => false, 'machine_id' => null, 'error' => 'Invalid signature'];
    }
    
    // 6. Store nonce to prevent replay
    $ip = getClientIP();
    $stmt = $db->prepare("INSERT INTO oc_request_nonce (nonce, timestamp_used, ip_address) VALUES (?, ?, ?)");
    $stmt->bind_param('sis', $nonce, $timestamp, $ip);
    $stmt->execute();
    
    // 7. Probabilistic cleanup of old nonces (older than 5 minutes)
    if (random_int(1, 100) <= NONCE_CLEANUP_PROBABILITY()) {
        $cutoff = $now - 300;
        $db->query("DELETE FROM oc_request_nonce WHERE timestamp_used < $cutoff");
    }
    
    return [
        'valid' => true,
        'machine_id' => $cert['machine_id'],
        'license_key' => $cert['license_key'],
        'cert_id' => (int)$cert['cert_id'],
        'error' => null,
    ];
}

/**
 * Extract and verify signature from request headers.
 * Headers: X-Signature, X-Key-ID, X-Timestamp, X-Nonce
 * 
 * @return array|null Verified identity or null if no signature headers present
 */
function checkRequestSignature(): ?array {
    $signature = $_SERVER['HTTP_X_SIGNATURE'] ?? '';
    $keyId     = $_SERVER['HTTP_X_KEY_ID'] ?? '';
    $timestamp = (int)($_SERVER['HTTP_X_TIMESTAMP'] ?? 0);
    $nonce     = $_SERVER['HTTP_X_NONCE'] ?? '';
    
    // If no signature headers → not a signed request (allow fallback to regular auth)
    if ($signature === '' || $keyId === '' || $timestamp === 0 || $nonce === '') {
        return null;
    }

    // Special case: initial activation. Client has a key but no cert yet.
    // We treat this as unsigned. enforceSignatureIfCertified will still block this
    // if the server ALREADY has a certificate for this machine.
    if ($keyId === '(none - initial activation)') {
        return null;
    }
    
    // Get the raw request body for signature verification
    $body = file_get_contents('php://input');
    if ($body === '' || $body === false) {
        // For GET requests, use query string as payload
        $body = $_SERVER['QUERY_STRING'] ?? '';
    }
    
    $result = verifyRequestSignature($body, $signature, $keyId, $timestamp, $nonce);
    
    if (!$result['valid']) {
        respond([
            'success' => false,
            'message' => 'Signature verification failed: ' . $result['error'],
            'reason' => 'invalid_signature',
        ], 401);
    }
    
    return $result;
}


// ═══════════════════════════════════════════════════════
// Enforcement — require signature if machine has a cert
// ═══════════════════════════════════════════════════════

/**
 * Check if a machine has an active client certificate.
 * Used to decide whether signature is mandatory.
 *
 * @param string $machineId  Machine identifier
 * @param string|null $licenseKey  Optional: narrow to specific license
 * @return array|null  Cert record or null
 */
function getMachineCertificate(string $machineId, ?string $licenseKey = null): ?array {
    $db = db();
    
    if ($licenseKey !== null) {
        $stmt = $db->prepare("
            SELECT cert_id, serial_number, fingerprint_sha256, status 
            FROM oc_client_certificate 
            WHERE machine_id = ? AND license_key = ? AND status = 'active'
            LIMIT 1
        ");
        $stmt->bind_param('ss', $machineId, $licenseKey);
    } else {
        $stmt = $db->prepare("
            SELECT cert_id, serial_number, fingerprint_sha256, status 
            FROM oc_client_certificate 
            WHERE machine_id = ? AND status = 'active'
            LIMIT 1
        ");
        $stmt->bind_param('s', $machineId);
    }
    
    $stmt->execute();
    return $stmt->get_result()->fetch_assoc();
}

/**
 * Enforce signature requirement: if machine has an issued certificate,
 * ALL subsequent requests MUST be signed. Unsigned requests are rejected.
 *
 * FIX #2: Added cert↔activation binding validation.
 *
 * Flow:
 *   1. First activation  → no cert → no enforcement (pass)
 *   2. Client calls issue_cert → gets cert
 *   3. Re-activate/check/updates → cert exists → MUST be signed
 *   4. If signed identity machine_id doesn't match → reject (identity mismatch)
 *   5. FIX #2: Verify cert is properly bound to activation
 *
 * @param string $machineId       Machine making the request
 * @param string|null $licenseKey License key (for narrower check)
 * @param array|null $signedIdentity  Result from checkRequestSignature()
 * @param string $action          Current action name (for error message)
 */
function enforceSignatureIfCertified(string $machineId, ?string $licenseKey, ?array $signedIdentity, string $action = ''): void {
    // Skip enforcement for empty machine_id (some actions like 'check' have optional machine_id)
    if ($machineId === '') return;

    $cert = getMachineCertificate($machineId, $licenseKey);

    if (!$cert) {
        // No certificate issued yet → no enforcement
        return;
    }

    // Certificate exists → signature is MANDATORY
    if ($signedIdentity === null) {
        respond([
            'success' => false,
            'message' => 'Signature required. This machine has an issued certificate — all requests must be signed.',
            'reason' => 'signature_required',
            'action' => $action,
            'cert_serial' => $cert['serial_number'],
            'hint' => 'Sign the request body with your private key and include X-Signature, X-Key-ID, X-Timestamp, X-Nonce headers.',
        ], 401);
    }

    // Signed, but verify identity matches the requesting machine
    if ($signedIdentity['machine_id'] !== $machineId) {
        respond([
            'success' => false,
            'message' => 'Identity mismatch: signature machine_id does not match request machine_id',
            'reason' => 'identity_mismatch',
            'signed_machine' => $signedIdentity['machine_id'],
            'request_machine' => $machineId,
        ], 403);
    }

    // FIX #2: Verify cert is properly bound to activation
    $binding = validateCertActivationBinding($signedIdentity['cert_id'], $licenseKey, $machineId);
    if (!$binding['valid']) {
        respond([
            'success' => false,
            'message' => 'Certificate activation binding failed: ' . $binding['error'],
            'reason' => 'cert_activation_binding_failed',
            'cert_id' => $signedIdentity['cert_id'],
            'activation_id' => $binding['activation_id'],
        ], 403);
    }

    // Enforce mTLS if required
    if (!empty($binding['requires_mtls'])) {
        $trustLevel = getTrustLevel($signedIdentity);
        if ($trustLevel['level'] < 3) {
            respond([
                'success' => false,
                'message' => 'mTLS required. This activation is bound to a client certificate and must use the mTLS endpoint.',
                'reason' => 'mtls_required',
                'trust_level' => $trustLevel['name']
            ], 403);
        }
        
        // Strict Binding: Ensure TLS identity matches Signature identity
        $tlsIdentity = validateClientCertificate();
        if (!$tlsIdentity || $tlsIdentity['cert_id'] !== $signedIdentity['cert_id']) {
            respond([
                'success' => false,
                'message' => 'Channel identity mismatch: mTLS certificate does not match the signature certificate.',
                'reason' => 'channel_identity_mismatch',
                'tls_cert_id' => $tlsIdentity ? $tlsIdentity['cert_id'] : null,
                'sig_cert_id' => $signedIdentity['cert_id'],
            ], 403);
        }
    }
}

/**
 * Determine the trust level of the current request.
 * 
 * @param array|null $signedIdentity  Signature check result
 * @return array ['level' => int, 'name' => string, 'description' => string]
 */
function getTrustLevel(?array $signedIdentity): array {
    // Check mTLS first (Level 2 — nginx verified)
    $mtlsVerified = ($_SERVER['SSL_CLIENT_VERIFY'] ?? '') === 'SUCCESS';
    
    if ($signedIdentity && $mtlsVerified) {
        return [
            'level' => 3,
            'name' => 'mtls',
            'description' => 'mTLS + signed request (maximum security)',
        ];
    }
    
    if ($signedIdentity) {
        return [
            'level' => 2,
            'name' => 'signed',
            'description' => 'Request signed with client certificate key',
        ];
    }
    
    if ($mtlsVerified) {
        return [
            'level' => 1,
            'name' => 'mtls',
            'description' => 'mTLS client certificate verified by TLS layer',
        ];
    }
    
    return [
        'level' => 0,
        'name' => 'none',
        'description' => 'No channel protection (unsigned request)',
    ];
}


// ═══════════════════════════════════════════════════════
// Level 5: Certificate Revocation
// ═══════════════════════════════════════════════════════

/**
 * Revoke a client certificate.
 * 
 * @param string $serial        Certificate serial number
 * @param string $reason        Revocation reason
 * @param string $authorizedBy  Who authorized the revocation (admin/system)
 * @return bool
 */
function revokeClientCertificate(string $serial, string $reason = 'unspecified', string $authorizedBy = 'system'): bool {
    $db = db();
    
    // 1. Find cert in DB
    $stmt = $db->prepare("
        SELECT cert_id, status, fingerprint_sha256, not_after, subject_cn 
        FROM oc_client_certificate 
        WHERE serial_number = ? 
        LIMIT 1
    ");
    $stmt->bind_param('s', $serial);
    $stmt->execute();
    $cert = $stmt->get_result()->fetch_assoc();
    
    if (!$cert || $cert['status'] === 'revoked') {
        return false;
    }
    
    // 2. Update DB status
    $stmt = $db->prepare("
        UPDATE oc_client_certificate SET 
            status = 'revoked', 
            revoked_at = NOW(), 
            revocation_reason = ?
        WHERE serial_number = ?
    ");
    $stmt->bind_param('ss', $reason, $serial);
    $stmt->execute();
    
    // 3. Update CA index.txt: change V to R with revocation info
    // Read existing index
    $indexContent = file_exists(CA_INDEX) ? file_get_contents(CA_INDEX) : '';
    $lines = explode("\n", $indexContent);
    $updated = false;
    
    foreach ($lines as $i => $line) {
        if (empty($line)) continue;
        $parts = explode("\t", $line);
        // Format: status, expiry, revoke_date, serial, unknown, subject
        if (count($parts) >= 4 && $parts[3] === $serial && $parts[0] === 'V') {
            // Change V to R and add revocation date/reason
            $revokeDate = date('ymdHis') . 'Z';
            $lines[$i] = "R\t{$parts[1]}\t$revokeDate,$reason\t$serial\tunknown\t{$parts[5]}";
            $updated = true;
            break;
        }
    }
    
    if ($updated) {
        file_put_contents(CA_INDEX, implode("\n", $lines));
    }
    
    // 4. Regenerate CRL using OpenSSL
    regenerateCRL();
    
    error_log("CERT_REVOKED: serial=$serial reason=$reason by=$authorizedBy");
    
    return true;
}

/**
 * Regenerate the CRL from the CA index.
 */
function regenerateCRL(): void {
    $cmd = sprintf(
        'openssl ca -config %s -gencrl -out %s 2>&1',
        escapeshellarg(CA_CONFIG),
        escapeshellarg(CRL_FILE)
    );
    exec($cmd, $output, $exitCode);
    
    if ($exitCode !== 0) {
        error_log("CRL_REGEN_FAILED: " . implode("\n", $output));
    }
}

/**
 * Check if a certificate serial is revoked.
 */
function isCertificateRevoked(string $serial): bool {
    $db = db();
    $stmt = $db->prepare("
        SELECT status FROM oc_client_certificate 
        WHERE serial_number = ? LIMIT 1
    ");
    $stmt->bind_param('s', $serial);
    $stmt->execute();
    $row = $stmt->get_result()->fetch_assoc();
    return $row && $row['status'] === 'revoked';
}


// ═══════════════════════════════════════════════════════
// Utility: Key Storage Guidance (Level 4 — client-side info)
// ═══════════════════════════════════════════════════════

/**
 * Return key storage recommendations per platform.
 * Client uses this to determine where to store the private key.
 */
function getKeyStorageGuidance(): array {
    return [
        'windows' => [
            'primary' => 'DPAPI + CNG Key Storage Provider',
            'fallback' => 'Windows Certificate Store (CurrentUser\\My)',
            'tpm' => 'Microsoft Platform Crypto Provider (TPM 2.0)',
            'api' => 'CryptProtectData / NCryptCreatePersistedKey',
        ],
        'macos' => [
            'primary' => 'Secure Enclave (kSecAttrTokenIDSecureEnclave)',
            'fallback' => 'Keychain Services (kSecClassKey)',
            'api' => 'SecKeyCreateRandomKey / SecKeyCreateSignature',
        ],
        'linux' => [
            'primary' => 'TPM 2.0 via tpm2-tools / PKCS#11',
            'fallback' => 'Encrypted file with PBKDF2 key derivation',
            'api' => 'tpm2_create / tpm2_sign',
        ],
        'android' => [
            'primary' => 'Android Keystore (StrongBox if available)',
            'api' => 'KeyGenParameterSpec.Builder / Signature.sign()',
        ],
        'ios' => [
            'primary' => 'Secure Enclave via Keychain Services',
            'api' => 'SecKeyCreateRandomKey(kSecAttrTokenIDSecureEnclave)',
        ],
        'important' => 'Private key MUST never leave the secure storage. Only sign operations through OS API.',
    ];
}


// ═══════════════════════════════════════════════════════
// Heartbeat — periodic license validation
// ═══════════════════════════════════════════════════════

/**
 * Process a heartbeat from a client machine.
 * 
 * Validates:
 *   1. Signature is valid (enforced at caller level)
 *   2. License key + machine_id have an active activation
 *   3. Subscription not expired (or in grace period)
 *   4. Certificate not revoked
 * 
 * Returns action for the client:
 *   - continue: all good, keep working
 *   - warn: approaching grace deadline, show warning
 *   - suspend: grace expired, disable features but don't kill
 *   - kill: license revoked/invalid, shut down
 * 
 * @param string $licenseKey
 * @param string $machineId
 * @param array  $signedIdentity  From checkRequestSignature()
 * @param string $ip              Client IP
 * @param array  $clientInfo      Optional client-reported data (version, uptime, etc.)
 * @return array  Heartbeat response
 */
function processHeartbeat(
    string $licenseKey,
    string $machineId,
    array $signedIdentity,
    string $ip,
    array $clientInfo = []
): array {
    $db = db();
    
    // 1. Find active activation
    $stmt = $db->prepare("
        SELECT a.activation_id, a.license_key, a.machine_id, a.status,
               a.subscription_start, a.subscription_end, a.product_id,
               a.last_heartbeat, a.heartbeat_count, a.heartbeat_failures,
               a.grace_deadline, a.activated_version, a.requires_mtls, a.sync_token
        FROM oc_license_activation a
        WHERE a.license_key = ? AND a.machine_id = ? 
        LIMIT 1
    ");
    $stmt->bind_param('ss', $licenseKey, $machineId);
    $stmt->execute();
    $activation = $stmt->get_result()->fetch_assoc();
    
    if (!$activation) {
        return [
            'action' => 'kill',
            'reason' => 'no_activation',
            'message' => 'No activation found for this license + machine',
        ];
    }

    // 1.5. Validate Sync Token (Anti-Snapshot Protection)
    // If sync_token exists in DB, it MUST match what client sent
    // Client sends this via optional parameters in $clientInfo
    $clientSyncToken = $clientInfo['sync_token'] ?? '';
    
    // Exception: If sync_token is NULL in DB (e.g. old activation), we initialize it
    if ($activation['sync_token'] !== null && $activation['sync_token'] !== $clientSyncToken) {
        logHeartbeat($activation, $ip, 0, 'failed', 'kill', $clientInfo);
        return [
            'action' => 'kill',
            'reason' => 'sync_error',
            'message' => 'Synchronization out of state. Possible snapshot restore or clone detected.',
            'hint' => 'Re-activate the license to reset synchronization state.',
        ];
    }

    // Generate NEW sync token for the next step
    $nextSyncToken = bin2hex(random_bytes(16));
    
    // 2. Check activation status
    if ($activation['status'] === 'revoked') {
        logHeartbeat($activation, $ip, 0, 'failed', 'kill', $clientInfo);
        return [
            'action' => 'kill',
            'reason' => 'license_revoked',
            'message' => 'License has been revoked',
        ];
    }
    
    if ($activation['status'] === 'suspended') {
        logHeartbeat($activation, $ip, 0, 'suspended', 'suspend', $clientInfo);
        return [
            'action' => 'suspend',
            'reason' => 'license_suspended',
            'message' => 'License is suspended. Contact support.',
        ];
    }
    
    // 3. Check subscription expiry
    $now = new DateTime();
    $subEnd = $activation['subscription_end'] ? new DateTime($activation['subscription_end']) : null;
    $isExpired = $subEnd && $now > $subEnd;
    
    // 4. Verify signed identity matches
    if ($signedIdentity['machine_id'] !== $machineId) {
        logHeartbeat($activation, $ip, 0, 'failed', 'kill', $clientInfo);
        return [
            'action' => 'kill',
            'reason' => 'identity_mismatch',
            'message' => 'Signed identity does not match heartbeat machine',
        ];
    }
    
    // 5. Check certificate still active
    $cert = getMachineCertificate($machineId, $licenseKey);
    if (!$cert) {
        logHeartbeat($activation, $ip, 0, 'failed', 'kill', $clientInfo);
        return [
            'action' => 'kill',
            'reason' => 'cert_missing',
            'message' => 'No active certificate for this machine',
        ];
    }
    
    // 6. Calculate trust level
    $trustLevel = getTrustLevel($signedIdentity);
    
    // Check mTLS requirement and strict binding
    if (!empty($activation['requires_mtls'])) {
        if ($trustLevel['level'] < 3) {
            logHeartbeat($activation, $ip, $trustLevel['level'], 'failed', 'kill', $clientInfo);
            return [
                'action' => 'kill',
                'reason' => 'mtls_required',
                'message' => 'mTLS required. This activation must use the mTLS endpoint.',
            ];
        }

        // Strict Binding: TLS identity MUST match signature identity
        $tlsIdentity = validateClientCertificate();
        if (!$tlsIdentity || $tlsIdentity['cert_id'] !== $signedIdentity['cert_id']) {
            logHeartbeat($activation, $ip, $trustLevel['level'], 'failed', 'kill', $clientInfo);
            return [
                'action' => 'kill',
                'reason' => 'channel_identity_mismatch',
                'message' => 'Channel identity mismatch: mTLS certificate does not match signature certificate.',
            ];
        }
    }
    
    // 7. Determine response action
    $responseAction = 'continue';
    $status = 'ok';
    $warnings = [];
    $graceDeadline = $activation['grace_deadline'];
    
    if ($isExpired) {
        // Subscription expired — start or check grace period
        if (!$graceDeadline) {
            // First heartbeat after expiry → set grace deadline
            $graceDeadline = (clone $now)->modify('+' . HEARTBEAT_GRACE_HOURS() . ' hours')->format('Y-m-d H:i:s');
            $stmt = $db->prepare("UPDATE oc_license_activation SET grace_deadline = ? WHERE activation_id = ?");
            $stmt->bind_param('si', $graceDeadline, $activation['activation_id']);
            $stmt->execute();
        }
        
        $graceEnd = new DateTime($graceDeadline);
        $hoursLeft = max(0, ($graceEnd->getTimestamp() - $now->getTimestamp()) / 3600);
        
        if ($hoursLeft <= 0) {
            // Grace period fully expired → suspend
            $responseAction = 'suspend';
            $status = 'expired';
            $warnings[] = 'Subscription and grace period expired. Renew to continue.';
        } elseif ($hoursLeft <= 24) {
            // Less than 24h of grace left → warn urgently
            $responseAction = 'warn';
            $status = 'grace';
            $warnings[] = sprintf('Grace period expires in %.0f hours. Renew now!', $hoursLeft);
        } else {
            // In grace period but still OK
            $responseAction = 'warn';
            $status = 'grace';
            $warnings[] = sprintf('Subscription expired. Grace period: %.0f hours remaining.', $hoursLeft);
        }
    } else {
        // Subscription active — clear grace deadline if set
        if ($graceDeadline) {
            $db->query("UPDATE oc_license_activation SET grace_deadline = NULL WHERE activation_id = " . (int)$activation['activation_id']);
            $graceDeadline = null;
        }
    }
    
    // 8. Update heartbeat tracking
    $hbCount = (int)$activation['heartbeat_count'] + 1;
    $stmt = $db->prepare("
        UPDATE oc_license_activation SET 
            last_heartbeat = NOW(),
            heartbeat_count = ?,
            heartbeat_failures = 0,
            sync_token = ?,
            last_check = NOW()
        WHERE activation_id = ?
    ");
    $stmt->bind_param('isi', $hbCount, $nextSyncToken, $activation['activation_id']);
    $stmt->execute();
    
    // Update certificate usage tracking
    $stmt = $db->prepare("
        UPDATE oc_client_certificate SET 
            use_count = use_count + 1,
            last_used_at = NOW()
        WHERE machine_id = ? AND license_key = ? AND status = 'active'
    ");
    $stmt->bind_param('ss', $machineId, $licenseKey);
    $stmt->execute();
    
    // 9. Log heartbeat
    logHeartbeat($activation, $ip, $trustLevel['level'], $status, $responseAction, $clientInfo);
    
    // 10. Build response
    $response = [
        'action' => $responseAction,
        'status' => $status,
        'license_key' => $licenseKey,
        'machine_id' => $machineId,
        'product_id' => (int)$activation['product_id'],
        'subscription_end' => $activation['subscription_end'],
        'subscription_active' => !$isExpired,
        'trust_level' => $trustLevel,
        'heartbeat' => [
            'count' => $hbCount,
            'interval_seconds' => HEARTBEAT_INTERVAL_SECONDS(),
            'next_expected' => date('Y-m-d H:i:s', time() + HEARTBEAT_INTERVAL_SECONDS()),
            'grace_deadline' => $graceDeadline,
            'next_sync_token' => $nextSyncToken,
        ],
        'server_time' => date('Y-m-d H:i:s'),
    ];
    
    if (!empty($warnings)) {
        $response['warnings'] = $warnings;
    }
    
    if ($isExpired) {
        $response['renew_url'] = 'https://your-domain.com/index.php?route=product/product&product_id=' . $activation['product_id'];
    }
    
    return $response;
}

/**
 * Log a heartbeat event.
 */
function logHeartbeat(array $activation, string $ip, int $trustLevel, string $status, string $responseAction, array $clientInfo): void {
    $db = db();
    $stmt = $db->prepare("
        INSERT INTO oc_heartbeat_log 
            (activation_id, license_key, machine_id, ip_address, trust_level, status, response_action, runtime_hours, app_version)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ");
    $runtimeHours = isset($clientInfo['runtime_hours']) ? (float)$clientInfo['runtime_hours'] : null;
    // Clamp runtime_hours to decimal(10,2) range to prevent DB overflow
    if ($runtimeHours !== null) {
        $runtimeHours = max(-99999999.99, min(99999999.99, $runtimeHours));
    }
    // Truncate app_version to varchar(20) to prevent DB error
    $appVersion = $clientInfo['version'] ?? null;
    if ($appVersion !== null) {
        $appVersion = mb_substr($appVersion, 0, 20);
    }
    $stmt->bind_param(
        'isssissds',
        $activation['activation_id'],
        $activation['license_key'],
        $activation['machine_id'],
        $ip,
        $trustLevel,
        $status,
        $responseAction,
        $runtimeHours,
        $appVersion
    );
    $stmt->execute();
}
