<?php
/**
 * Security Configuration Loader
 * Loads security settings from database with fallback to defaults
 */

// Cache for config values to avoid multiple DB queries
$SECURITY_CONFIG_CACHE = null;

/**
 * Load all security config from database
 * @return array
 */
function loadSecurityConfig(): array {
    global $SECURITY_CONFIG_CACHE;
    
    if ($SECURITY_CONFIG_CACHE !== null) {
        return $SECURITY_CONFIG_CACHE;
    }
    
    $config = [];
    $db = db();
    
    $result = $db->query("SELECT config_key, config_value, value_type FROM oc_security_config");
    while ($row = $result->fetch_assoc()) {
        $value = $row['config_value'];
        
        // Type casting
        switch ($row['value_type']) {
            case 'int':
                $value = (int)$value;
                break;
            case 'float':
                $value = (float)$value;
                break;
            case 'bool':
                $value = filter_var($value, FILTER_VALIDATE_BOOLEAN);
                break;
            case 'json':
                $value = json_decode($value, true) ?: [];
                break;
        }
        
        $config[$row['config_key']] = $value;
    }
    
    $SECURITY_CONFIG_CACHE = $config;
    return $config;
}

/**
 * Get a security config value with default fallback
 * @param string $key
 * @param mixed $default
 * @return mixed
 */
function getSecurityConfig(string $key, $default = null) {
    static $config = null;
    
    if ($config === null) {
        $config = loadSecurityConfig();
    }
    
    return $config[$key] ?? $default;
}

/**
 * Get trial rate limit max activations per IP
 */
function getTrialMaxActivationsPerIP(): int {
    return getSecurityConfig('trial_max_activations_per_ip', 5);
}

/**
 * Get trial rate limit window in hours
 */
function getTrialRateLimitWindowHours(): int {
    return getSecurityConfig('trial_rate_limit_window_hours', 24);
}

/**
 * Get trial rate limit cleanup hours
 */
function getTrialRateLimitCleanupHours(): int {
    return getSecurityConfig('trial_rate_limit_cleanup_hours', 48);
}

/**
 * Get trial fingerprint IP window in days
 */
function getTrialFingerprintIPWindowDays(): int {
    return getSecurityConfig('trial_fingerprint_ip_window_days', 90);
}

/**
 * Get risk weights array
 */
function getRiskWeights(): array {
    return [
        'machine_id'       => getSecurityConfig('risk_weight_machine_id', 40),
        'hardware_hash'    => getSecurityConfig('risk_weight_hardware_hash', 40),
        'email'            => getSecurityConfig('risk_weight_email', 35),
        'customer_id'      => getSecurityConfig('risk_weight_customer_id', 35),
        'disposable_email' => getSecurityConfig('risk_weight_disposable_email', 30),
        'rate_limit'       => getSecurityConfig('risk_weight_rate_limit', 25),
        'vpn_ip'           => getSecurityConfig('risk_weight_vpn_ip', 20),
        'ip'               => getSecurityConfig('risk_weight_ip', 15),
    ];
}

/**
 * Get risk threshold for blocking
 */
function getRiskThresholdBlock(): int {
    return getSecurityConfig('risk_threshold_block', 30);
}

/**
 * Get risk threshold for warning
 */
function getRiskThresholdWarn(): int {
    return getSecurityConfig('risk_threshold_warn', 15);
}

/**
 * Get certificate validity days
 */
function getCertValidityDays(): int {
    return getSecurityConfig('cert_validity_days', 365);
}

/**
 * Get nonce window seconds
 */
function getNonceWindowSeconds(): int {
    return getSecurityConfig('nonce_window_seconds', 60);
}

/**
 * Get nonce cleanup probability
 */
function getNonceCleanupProbability(): int {
    return getSecurityConfig('nonce_cleanup_probability', 5);
}

/**
 * Get heartbeat interval seconds
 */
function getHeartbeatIntervalSeconds(): int {
    return getSecurityConfig('heartbeat_interval_seconds', 3600);
}

/**
 * Get heartbeat grace hours
 */
function getHeartbeatGraceHours(): int {
    return getSecurityConfig('heartbeat_grace_hours', 72);
}

/**
 * Get heartbeat warn after missed count
 */
function getHeartbeatWarnAfterMissed(): int {
    return getSecurityConfig('heartbeat_warn_after_missed', 3);
}

/**
 * Get heartbeat suspend after missed count
 */
function getHeartbeatSuspendAfterMissed(): int {
    return getSecurityConfig('heartbeat_suspend_after_missed', 24);
}

/**
 * Get heartbeat kill after missed count
 */
function getHeartbeatKillAfterMissed(): int {
    return getSecurityConfig('heartbeat_kill_after_missed', 72);
}
