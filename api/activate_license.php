<?php
/**
 * License Activation & Version Entitlement API
 * 
 * URL: https://your-domain.com/api/activate_license.php
 * 
 * Активирует лицензионный ключ и записывает версию ПО.
 * После истечения подписки пользователь может использовать
 * ТОЛЬКО те версии, которые были выпущены ДО окончания подписки.
 * 
 * Endpoints:
 *   POST ?action=activate   — Активация ключа на устройстве
 *   POST ?action=check      — Проверка доступа к конкретной версии
 *   GET  ?action=updates    — Список доступных обновлений
 *   GET  ?action=versions   — Все версии продукта
 */

error_reporting(E_ALL);
ini_set('display_errors', 0);

header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, X-License-Key, X-Machine-ID, X-Hardware-Hash, X-Timezone, X-Accept-Language, X-Signature, X-Key-ID, X-Timestamp, X-Nonce');
header('Content-Type: application/json; charset=utf-8');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit;
}

require_once(__DIR__ . '/../config.php');
require_once(DIR_SYSTEM . 'storage/download/license_key_generator.php');
require_once(__DIR__ . '/security_config.php');
require_once(__DIR__ . '/channel_security.php');
require_once(__DIR__ . '/license_modules.php');

// ═══════════════════════════════════════════════════════
// Helpers
// ═══════════════════════════════════════════════════════

/**
 * Get the real client IP address (behind Cloudflare / reverse proxy).
 * Priority: CF-Connecting-IP > X-Real-IP > X-Forwarded-For > REMOTE_ADDR
 */
function getClientIP(): string {
    // Cloudflare header (most reliable when behind CF)
    if (!empty($_SERVER['HTTP_CF_CONNECTING_IP'])) {
        return $_SERVER['HTTP_CF_CONNECTING_IP'];
    }
    // Nginx X-Real-IP
    if (!empty($_SERVER['HTTP_X_REAL_IP'])) {
        return $_SERVER['HTTP_X_REAL_IP'];
    }
    // Standard proxy header (take first IP = original client)
    if (!empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        $ips = explode(',', $_SERVER['HTTP_X_FORWARDED_FOR']);
        return trim($ips[0]);
    }
    return $_SERVER['REMOTE_ADDR'] ?? '';
}

function db(): mysqli {
    static $conn;
    if (!$conn) {
        $conn = new mysqli(DB_HOSTNAME, DB_USERNAME, DB_PASSWORD, DB_DATABASE);
        if ($conn->connect_error) {
            respond(['success' => false, 'message' => 'Database error'], 500);
        }
        $conn->set_charset('utf8mb4');
    }
    return $conn;
}

function respond(array $data, int $code = 200): void {
    http_response_code($code);
    echo json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
    exit;
}

/**
 * Sanitize input: strip null bytes (which are ignorable in utf8mb4_unicode_ci
 * collation and can bypass string matching), reject non-string types.
 */
function sanitize_input($val): string {
    if (is_array($val) || is_object($val)) {
        respond(['success' => false, 'message' => 'Invalid parameter type'], 400);
    }
    // Strip null bytes — they are collation-ignorable and can bypass key matching
    return str_replace("\x00", '', (string)$val);
}

function required(string $key): string {
    $raw = $_REQUEST[$key] ?? $_SERVER['HTTP_X_' . strtoupper(str_replace('-', '_', $key))] ?? '';
    $val = sanitize_input($raw);
    if ($val === '') {
        respond(['success' => false, 'message' => "Missing required parameter: $key"], 400);
    }
    return trim($val);
}

function optional(string $key, string $default = ''): string {
    $raw = $_REQUEST[$key] ?? $_SERVER['HTTP_X_' . strtoupper(str_replace('-', '_', $key))] ?? $default;
    return trim(sanitize_input($raw));
}

/**
 * Получить данные подписки по лицензионному ключу
 */
function getSubscriptionByKey(string $license_key): ?array {
    $db = db();
    $stmt = $db->prepare("
        SELECT 
            os.order_subscription_id,
            os.order_id,
            os.product_id,
            os.subscription_plan_id,
            os.license_key,
            os.frequency,
            os.duration,
            os.trial_frequency,
            os.trial_duration,
            os.trial_status,
            os.price,
            spd.name AS plan_name,
            pd.name AS product_name,
            p.model AS product_model,
            o.date_added AS order_date,
            o.customer_id,
            o.email AS customer_email,
            o.telephone AS customer_phone
        FROM oc_order_subscription os
        JOIN oc_order o ON os.order_id = o.order_id
        JOIN oc_product p ON os.product_id = p.product_id
        JOIN oc_product_description pd ON p.product_id = pd.product_id AND pd.language_id = 1
        LEFT JOIN oc_subscription_plan_description spd 
            ON os.subscription_plan_id = spd.subscription_plan_id AND spd.language_id = 1
        LEFT JOIN oc_customer c ON o.customer_id = c.customer_id
        WHERE os.license_key = ?
        LIMIT 1
    ");
    $stmt->bind_param('s', $license_key);
    $stmt->execute();
    $result = $stmt->get_result();
    return $result->num_rows ? $result->fetch_assoc() : null;
}

/**
 * Рассчитать дату окончания подписки
 */
function calculateExpiryDate(array $sub): ?string {
    $start = new DateTime($sub['order_date']);
    
    // Учитываем trial период
    if ($sub['trial_status'] && $sub['trial_duration'] > 0 && $sub['trial_frequency']) {
        $trial_interval = getInterval($sub['trial_frequency'], $sub['trial_duration']);
        if ($trial_interval) {
            $start->add($trial_interval);
        }
    }
    
    // Основной период
    $duration = (int)$sub['duration'];
    $frequency = $sub['frequency'];
    
    if ($duration === 0) {
        // Бессрочная подписка (пока оплачивается)
        // Для простоты считаем как 1 цикл от заказа
        // В реальности это управляется платежной системой
        $interval = getInterval($frequency, 1);
        if ($interval) {
            $expiry = clone $start;
            $expiry->add($interval);
            return $expiry->format('Y-m-d');
        }
        return null; // бессрочная
    }
    
    $interval = getInterval($frequency, $duration);
    if ($interval) {
        $expiry = clone $start;
        $expiry->add($interval);
        return $expiry->format('Y-m-d');
    }
    
    return null;
}

function getInterval(string $frequency, int $duration): ?DateInterval {
    switch ($frequency) {
        case 'day': return new DateInterval("P{$duration}D");
        case 'week': return new DateInterval("P" . ($duration * 7) . "D");
        case 'month': return new DateInterval("P{$duration}M");
        case 'year': return new DateInterval("P{$duration}Y");
        default: return null;
    }
}

/**
 * Get max_devices from license tier table
 * Returns device limit based on product_id and subscription_plan_id
 */
function getMaxDevicesFromTier(int $product_id, int $subscription_plan_id): int {
    $db = db();
    $stmt = $db->prepare("
        SELECT max_devices FROM oc_license_tier 
        WHERE product_id = ? AND subscription_plan_id = ? 
        LIMIT 1
    ");
    $stmt->bind_param('ii', $product_id, $subscription_plan_id);
    $stmt->execute();
    $result = $stmt->get_result()->fetch_assoc();
    
    // Default to 3 if no tier found
    return $result ? (int)$result['max_devices'] : 3;
}

/**
 * Определить план-тир из имени плана
 */
function getPlanTier(string $plan_name): string {
    $plan_name = strtolower($plan_name);
    if (strpos($plan_name, 'ultimate') !== false) return 'ultimate';
    if (strpos($plan_name, 'pro') !== false) return 'pro';
    return 'basic';
}

/**
 * Получить числовой тир для сравнения
 */
function tierLevel(string $tier): int {
    return match($tier) {
        'ultimate' => 3,
        'pro' => 2,
        'basic' => 1,
        default => 0,
    };
}

// ═══════════════════════════════════════════════════════
// Trial Abuse Prevention
// ═══════════════════════════════════════════════════════

/**
 * Определить, является ли ключ/подписка триальной
 */
function isTrial(string $license_key, array $sub): bool {
    // 1. Ключ начинается с TRIAL-
    if (str_starts_with(strtoupper($license_key), 'TRIAL-')) return true;
    // 2. План подписки имеет trial_status=1
    if (!empty($sub['trial_status']) && $sub['trial_status'] > 0) return true;
    // 3. Имя плана содержит 'trial'
    if (stripos($sub['plan_name'] ?? '', 'trial') !== false) return true;
    return false;
}

function isFreeLicense(array $sub): bool {
    // Free license if price is 0 (coupon made it free)
    return (float)($sub['price'] ?? 0) == 0.0;
}

/**
 * Нормализовать email для сравнения
 * - lowercase
 * - Gmail: убираем точки из local part, убираем +tag
 * - Остальные: убираем +tag
 * - Нормализуем известные alias-домены (googlemail.com → gmail.com)
 */
function normalizeEmail(string $email): string {
    $email = strtolower(trim($email));
    if (!$email || strpos($email, '@') === false) return $email;
    
    [$local, $domain] = explode('@', $email, 2);
    
    // Нормализуем alias-домены
    $domain_aliases = [
        'googlemail.com' => 'gmail.com',
        'google.com'     => 'gmail.com',
        'ya.ru'          => 'yandex.ru',
        'yandex.com'     => 'yandex.ru',
        'yandex.by'      => 'yandex.ru',
        'yandex.kz'      => 'yandex.ru',
        'yandex.ua'      => 'yandex.ru',
        'outlook.com'    => 'hotmail.com',
        'live.com'       => 'hotmail.com',
    ];
    $domain = $domain_aliases[$domain] ?? $domain;
    
    // Убираем +tag (user+promo@domain → user@domain)
    if (($plus = strpos($local, '+')) !== false) {
        $local = substr($local, 0, $plus);
    }
    
    // Gmail/Yandex: убираем точки из local part (u.s.e.r → user)
    $dotless_domains = ['gmail.com', 'yandex.ru'];
    if (in_array($domain, $dotless_domains)) {
        $local = str_replace('.', '', $local);
    }
    
    return $local . '@' . $domain;
}

// ═══════════════════════════════════════════════════════
// Enhanced Trial Abuse Prevention (Levels 6-8)
// ═══════════════════════════════════════════════════════

/**
 * Список одноразовых email-доменов (disposable email services)
 * Блокирует регистрации с throwaway-адресов
 */
const DISPOSABLE_DOMAINS = [
    // === Tier 1: Most popular (>1M users) ===
    'mailinator.com', 'mailinator.net', 'mailinator2.com',
    'guerrillamail.com', 'guerrillamail.net', 'guerrillamail.org', 'guerrillamail.info', 'guerrillamail.de',
    'sharklasers.com', 'guerrillamailblock.com', 'grr.la', 'pokemail.net',
    'tempmail.com', 'temp-mail.org', 'temp-mail.io', 'temp-mail.ru',
    '10minutemail.com', '10minutemail.net', '10minutemail.org',
    'yopmail.com', 'yopmail.fr', 'yopmail.net', 'yopmail.gq',
    'throwaway.email', 'throwawaymail.com', 'throwawayemailaddress.com',
    'trashmail.com', 'trashmail.me', 'trashmail.net', 'trashmail.org', 'trashmail.io', 'trashmail.at', 'trashmail.de',
    'maildrop.cc', 'mailnesia.com', 'mailnator.com',
    'dispostable.com', 'discard.email',
    'getnada.com', 'nada.email', 'nada.ltd',
    // === Tier 2: Well-known services ===
    'mohmal.com', 'mohmal.im', 'mohmal.in',
    'emailondeck.com', 'tempail.com', 'tempr.email',
    'burnermail.io', 'mailcatch.com',
    'jetable.org', 'jetable.com', 'jetable.fr.nf', 'jetable.net',
    'mytemp.email', 'spamgourmet.com', 'spambox.us',
    'harakirimail.com', 'mailsac.com',
    'inboxkitten.com', 'anonbox.net',
    'trash-mail.com', 'trash-mail.at', 'trash-mail.cf', 'trash-mail.ga', 'trash-mail.gq', 'trash-mail.ml', 'trash-mail.tk',
    'fakeinbox.com', 'fakemail.net',
    'mailforspam.com', 'spamfree24.org',
    'tempinbox.com', 'tempmailaddress.com',
    'mailtemporal.com', 'tempomail.fr',
    'tmpmail.org', 'tmpmail.net',
    'mintemail.com', 'tempmailer.com',
    'crazymailing.com', 'mailexpire.com',
    // === Tier 3: Less known but active ===
    'mailzilla.com', 'mailzilla.org',
    'nomail.xl.cx', 'onewaymail.com',
    'sogetthis.com', 'speedpost.net', 'superrito.com',
    'tmail.ws', 'tmails.net',
    'trashymail.com', 'trashymail.net',
    'wegwerfmail.de', 'wegwerfmail.net', 'wegwerfmail.info', 'wegwerfmail.org',
    'wetrash.com', 'wh4f.org',
    'meltmail.com', 'sneakemail.com',
    'pookmail.com', 'spamcero.com',
    'spamex.com', 'spamhole.com',
    'spamify.com', 'spammotel.com',
    'selfdestructingmail.com', 'willselfdestruct.com',
    'rhyta.com', 'armyspy.com', 'cuvox.de', 'dayrep.com', 'einrot.com',
    'fleckens.hu', 'gustr.com', 'jourrapide.com', 'superrito.com', 'teleworm.us',
    // === Tier 4: Russian/regional ===
    'odnorazovoe.ru', 'tempmail.it', 'tempmaildemo.com',
    'temporaryemail.net', 'temporaryemail.us', 'temporaryinbox.com',
    'emailisvalid.com', 'trialmail.de', 'trickmail.net',
    // === Tier 5: Pattern-matching catches the rest ===
];

/**
 * Проверить, является ли email одноразовым (disposable)
 */
function isDisposableEmail(string $email): bool {
    if (empty($email) || strpos($email, '@') === false) return false;
    $domain = strtolower(substr(strrchr($email, '@'), 1));
    
    // 1. Exact match against known domains
    if (in_array($domain, DISPOSABLE_DOMAINS, true)) return true;
    
    // 2. Pattern-based detection for unknown domains
    $suspicious_patterns = [
        'tempmail', 'temp-mail', 'tmpmail', 'tempemail',
        'trashmail', 'trash-mail', 'trashymail',
        'throwaway', 'throwmail',
        'disposable', 'dispos',
        'fakeinbox', 'fakemail', 'fakeemail',
        'spammail', 'spam4', 'spambox', 'spamfree', 'spamhole',
        'guerrillamail', 'guerrilla',
        'mailinator', 'mailnator',
        'minutemail', '10minute', '10min',
        'burnermail', 'burner',
        'wegwerf',  // German "throwaway"
        'jednorazov', 'odnorazov',  // Russian "one-time"
    ];
    foreach ($suspicious_patterns as $pattern) {
        if (strpos($domain, $pattern) !== false) return true;
    }
    
    return false;
}

/**
 * Получить репутацию IP через ip-api.com (с кэшированием на 24ч)
 * Определяет VPN, proxy, datacenter/hosting
 * Fail-open: если API недоступен, пропускаем проверку
 */
/**
 * Check if IP belongs to Cloudflare's network ranges.
 * These are our reverse proxy IPs, NOT client IPs.
 * Source: https://www.cloudflare.com/ips-v4/
 */
function isCloudflareIP(string $ip): bool {
    $cf_ranges = [
        '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22',
        '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18',
        '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22',
        '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
        '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
    ];
    
    $ip_long = ip2long($ip);
    if ($ip_long === false) return false;
    
    foreach ($cf_ranges as $range) {
        [$subnet, $bits] = explode('/', $range);
        $subnet_long = ip2long($subnet);
        $mask = -1 << (32 - (int)$bits);
        if (($ip_long & $mask) === ($subnet_long & $mask)) {
            return true;
        }
    }
    return false;
}

function getIPReputation(string $ip): array {
    $default = [
        'is_vpn' => false, 'is_proxy' => false, 'is_datacenter' => false,
        'is_tor' => false, 'isp' => '', 'org' => '',
        'as_name' => '', 'country_code' => '', 'cached' => false,
    ];
    
    // Skip private/local IPs
    if (empty($ip) || $ip === '127.0.0.1' 
        || str_starts_with($ip, '192.168.') 
        || str_starts_with($ip, '10.') 
        || str_starts_with($ip, '172.16.')
        || str_starts_with($ip, '172.17.')
        || str_starts_with($ip, '172.18.')
    ) {
        return $default;
    }
    
    // Skip Cloudflare IPs — they're our own CDN, not client VPN/proxy
    if (isCloudflareIP($ip)) {
        return $default;
    }
    
    // Skip our own server IP (datacenter hosting, not a customer VPN)
    $server_ip = gethostbyname(gethostname());
    if ($ip === $server_ip) {
        return $default;
    }
    
    $db = db();
    
    // Check cache (24h TTL)
    $stmt = $db->prepare("
        SELECT * FROM oc_ip_reputation_cache 
        WHERE ip_address = ? AND date_expires > NOW() LIMIT 1
    ");
    $stmt->bind_param('s', $ip);
    $stmt->execute();
    $cached = $stmt->get_result()->fetch_assoc();
    
    if ($cached) {
        return [
            'is_vpn' => (bool)$cached['is_vpn'],
            'is_proxy' => (bool)$cached['is_proxy'],
            'is_datacenter' => (bool)$cached['is_datacenter'],
            'is_tor' => (bool)$cached['is_tor'],
            'isp' => $cached['isp'],
            'org' => $cached['org'],
            'as_name' => $cached['as_name'],
            'country_code' => $cached['country_code'],
            'cached' => true,
        ];
    }
    
    // Call ip-api.com (free tier: HTTP only, 45 req/min)
    $ctx = stream_context_create(['http' => ['timeout' => 3, 'ignore_errors' => true]]);
    $url = "http://ip-api.com/json/" . urlencode($ip) . "?fields=status,message,countryCode,isp,org,as,proxy,hosting";
    $raw = @file_get_contents($url, false, $ctx);
    
    if (!$raw) return $default; // API failure → fail open
    
    $data = json_decode($raw, true);
    if (!$data || ($data['status'] ?? '') !== 'success') return $default;
    
    $result = [
        'is_vpn' => !empty($data['proxy']),
        'is_proxy' => !empty($data['proxy']),
        'is_datacenter' => !empty($data['hosting']),
        'is_tor' => false, // ip-api free doesn't distinguish Tor
        'isp' => $data['isp'] ?? '',
        'org' => $data['org'] ?? '',
        'as_name' => $data['as'] ?? '',
        'country_code' => $data['countryCode'] ?? '',
        'cached' => false,
    ];
    
    // Cache for 24 hours
    $expires = (new DateTime('+24 hours'))->format('Y-m-d H:i:s');
    $is_vpn = (int)$result['is_vpn'];
    $is_proxy = (int)$result['is_proxy'];
    $is_dc = (int)$result['is_datacenter'];
    $is_tor = (int)$result['is_tor'];
    
    $stmt = $db->prepare("
        REPLACE INTO oc_ip_reputation_cache SET
            ip_address = ?, is_vpn = ?, is_proxy = ?, is_datacenter = ?, is_tor = ?,
            country_code = ?, isp = ?, org = ?, as_name = ?, raw_response = ?, date_expires = ?
    ");
    $stmt->bind_param(
        'siiiissssss',
        $ip, $is_vpn, $is_proxy, $is_dc, $is_tor,
        $result['country_code'], $result['isp'], $result['org'], $result['as_name'], $raw, $expires
    );
    // Suppress errors on cache write failure
    @$stmt->execute();
    
    return $result;
}

/**
 * Rate limiting: configurable max trial activations per IP
 * Returns null if OK, match array if rate limited
 */
function checkTrialRateLimit(string $ip, int $product_id): ?array {
    if (empty($ip) || $ip === '127.0.0.1') return null;
    
    $db = db();
    
    $cleanup_hours = getTrialRateLimitCleanupHours();
    // Clean old entries
    $db->query("DELETE FROM oc_trial_rate_limit WHERE date_added < DATE_SUB(NOW(), INTERVAL {$cleanup_hours} HOUR)");
    
    // Record this attempt
    $stmt = $db->prepare("INSERT INTO oc_trial_rate_limit (ip_address, product_id) VALUES (?, ?)");
    $stmt->bind_param('si', $ip, $product_id);
    $stmt->execute();
    
    $window_hours = getTrialRateLimitWindowHours();
    $max_activations = getTrialMaxActivationsPerIP();
    
    // Check: max activations from same IP per window
    $stmt = $db->prepare("
        SELECT COUNT(*) AS cnt FROM oc_trial_rate_limit 
        WHERE ip_address = ? AND date_added > DATE_SUB(NOW(), INTERVAL {$window_hours} HOUR)
    ");
    $stmt->bind_param('s', $ip);
    $stmt->execute();
    $cnt = (int)$stmt->get_result()->fetch_assoc()['cnt'];
    
    if ($cnt > $max_activations) {
        return [
            'type' => 'rate_limit',
            'severity' => 'blocked',
            'fingerprint_id' => null,
            'original_customer' => null,
            'original_key' => null,
            'count' => $cnt,
            'message' => "Too many trial activations from this IP ($cnt in {$window_hours}h)"
        ];
    }
    
    return null;
}

/**
 * Risk Score: weighted combination from config
 * 
 * Score ≥ threshold_block → BLOCK
 * Score threshold_warn - threshold_block → WARNING
 * Score < threshold_warn → ALLOW
 */
function calculateRiskScore(array $matches): int {
    $weights = getRiskWeights();
    $score = 0;
    $seen_types = [];
    foreach ($matches as $m) {
        $type = $m['type'] ?? '';
        if (!isset($seen_types[$type])) {
            $score += $weights[$type] ?? 10;
            $seen_types[$type] = true;
        }
    }
    return $score;
}

/**
 * Проверить trial abuse по всем fingerprints.
 * 8-уровневая система обнаружения + risk scoring.
 * Возвращает null если OK, или массив с деталями если обнаружен абьюз.
 */
function checkTrialAbuse(array $sub, string $machine_id, string $ip, string $hardware_hash = ''): ?array {
    $db = db();
    $product_id = (int)$sub['product_id'];
    $customer_id = (int)$sub['customer_id'];
    $email_normalized = normalizeEmail($sub['customer_email'] ?? '');
    
    $matches = [];
    
    // ── CHECK 1: Same machine_id + same product (different key) ──
    $current_key = strtoupper($sub['license_key'] ?? '');
    $stmt = $db->prepare("
        SELECT fingerprint_id, customer_id, email_raw, license_key, trial_started
        FROM oc_trial_fingerprint 
        WHERE machine_id = ? AND product_id = ? AND license_key != ?
        LIMIT 1
    ");
    $stmt->bind_param('sis', $machine_id, $product_id, $current_key);
    $stmt->execute();
    $match = $stmt->get_result()->fetch_assoc();
    if ($match) {
        $matches[] = [
            'type' => 'machine_id',
            'severity' => 'blocked',
            'fingerprint_id' => $match['fingerprint_id'],
            'original_customer' => $match['customer_id'],
            'original_key' => $match['license_key'],
            'message' => 'Trial already used on this device'
        ];
    }
    
    // ── CHECK 2: Same hardware_hash + same product ──
    if ($hardware_hash !== '') {
        $stmt = $db->prepare("
            SELECT fingerprint_id, customer_id, email_raw, license_key
            FROM oc_trial_fingerprint 
            WHERE hardware_hash = ? AND product_id = ? AND license_key != ?
            LIMIT 1
        ");
        $stmt->bind_param('sis', $hardware_hash, $product_id, $current_key);
        $stmt->execute();
        $match = $stmt->get_result()->fetch_assoc();
        if ($match) {
            $matches[] = [
                'type' => 'hardware_hash',
                'severity' => 'blocked',
                'fingerprint_id' => $match['fingerprint_id'],
                'original_customer' => $match['customer_id'],
                'original_key' => $match['license_key'],
                'message' => 'Trial already used on this hardware'
            ];
        }
    }
    
    // ── CHECK 3: Same normalized email + same product ──
    if ($email_normalized !== '') {
        $stmt = $db->prepare("
            SELECT fingerprint_id, customer_id, email_raw, license_key
            FROM oc_trial_fingerprint 
            WHERE email_normalized = ? AND product_id = ? AND license_key != ?
            LIMIT 1
        ");
        $stmt->bind_param('sis', $email_normalized, $product_id, $current_key);
        $stmt->execute();
        $match = $stmt->get_result()->fetch_assoc();
        if ($match) {
            $matches[] = [
                'type' => 'email',
                'severity' => 'blocked',
                'fingerprint_id' => $match['fingerprint_id'],
                'original_customer' => $match['customer_id'],
                'original_email' => $match['email_raw'],
                'original_key' => $match['license_key'],
                'message' => 'Trial already used with this email'
            ];
        }
    }
    
    // ── CHECK 4: Same IP + same product (configurable window) ──
    if ($ip !== '' && $ip !== '127.0.0.1') {
        $ip_window_days = getTrialFingerprintIPWindowDays();
        $stmt = $db->prepare("
            SELECT fingerprint_id, customer_id, email_raw, license_key, trial_started
            FROM oc_trial_fingerprint 
            WHERE ip_address = ? AND product_id = ? AND license_key != ?
              AND trial_started >= DATE_SUB(NOW(), INTERVAL {$ip_window_days} DAY)
            LIMIT 1
        ");
        $stmt->bind_param('sis', $ip, $product_id, $current_key);
        $stmt->execute();
        $match = $stmt->get_result()->fetch_assoc();
        if ($match) {
            $matches[] = [
                'type' => 'ip',
                'severity' => 'warning',  // IP может быть shared, поэтому только warning
                'fingerprint_id' => $match['fingerprint_id'],
                'original_customer' => $match['customer_id'],
                'original_key' => $match['license_key'],
                'message' => 'Trial recently used from this IP address'
            ];
        }
    }
    
    // ── CHECK 5: Same customer_id already had a DIFFERENT trial for this product ──
    $stmt = $db->prepare("
        SELECT fingerprint_id, license_key, trial_started
        FROM oc_trial_fingerprint 
        WHERE customer_id = ? AND product_id = ? AND license_key != ?
        LIMIT 1
    ");
    $license_key_upper = strtoupper($sub['license_key'] ?? '');
    $stmt->bind_param('iis', $customer_id, $product_id, $license_key_upper);
    $stmt->execute();
    $match = $stmt->get_result()->fetch_assoc();
    if ($match) {
        $matches[] = [
            'type' => 'customer_id',
            'severity' => 'blocked',
            'fingerprint_id' => $match['fingerprint_id'],
            'original_key' => $match['license_key'],
            'message' => 'This account already used a trial for this product'
        ];
    }
    
    // ── CHECK 6: Disposable email domain ──
    $email_raw = $sub['customer_email'] ?? '';
    if ($email_raw !== '' && isDisposableEmail($email_raw)) {
        $matches[] = [
            'type' => 'disposable_email',
            'severity' => 'blocked',
            'fingerprint_id' => null,
            'original_customer' => null,
            'original_key' => null,
            'message' => 'Disposable/throwaway email not allowed for trials'
        ];
    }
    
    // ── CHECK 7: VPN / Proxy / Datacenter IP ──
    // VPN/Proxy = hiding identity → full vpn_ip weight (20 points)
    // Datacenter-only = hosting/cloud provider → lower weight (informational, 5 points)
    // Many legitimate businesses run on AWS/Azure/cloud — datacenter alone ≠ abuse
    if ($ip !== '' && $ip !== '127.0.0.1') {
        $ip_rep = getIPReputation($ip);
        $is_anonymizing = $ip_rep['is_proxy'] || $ip_rep['is_vpn'];
        $is_dc_only = $ip_rep['is_datacenter'] && !$is_anonymizing;
        
        if ($is_anonymizing) {
            $ip_flags = ['VPN/Proxy'];
            if ($ip_rep['is_datacenter']) $ip_flags[] = 'Datacenter';
            $matches[] = [
                'type' => 'vpn_ip',
                'severity' => 'warning',
                'fingerprint_id' => null,
                'original_customer' => null,
                'original_key' => null,
                'message' => implode(' + ', $ip_flags) . ' IP detected',
                'isp' => $ip_rep['isp'],
                'org' => $ip_rep['org'],
            ];
        } elseif ($is_dc_only) {
            // Datacenter without VPN/proxy — log but don't add vpn_ip risk
            // This avoids blocking legitimate cloud-hosted businesses
            error_log(date('[Y-m-d H:i:s]') . " ABUSE_INFO: Datacenter IP detected (not VPN): $ip ISP={$ip_rep['isp']}\n", 3, '/var/log/license-api.log');
        }
    }
    
    // ── CHECK 8: Rate limiting (too many trials from same IP) ──
    $rate_check = checkTrialRateLimit($ip, $product_id);
    if ($rate_check) {
        $matches[] = $rate_check;
    }
    
    if (empty($matches)) return null;
    
    // ── RISK SCORING ──
    // Взвешенная комбинация: каждый сигнал добавляет баллы.
    // Один VPN (20) = warning, VPN + IP match (20+15=35) = block.
    // Один disposable email (30) = block.
    $risk_score = calculateRiskScore($matches);
    $is_blocked = $risk_score >= getRiskThresholdBlock();
    
    return [
        'blocked' => $is_blocked,
        'risk_score' => $risk_score,
        'risk_threshold' => getRiskThresholdBlock(),
        'match_count' => count($matches),
        'match_type' => count($matches) > 1 ? 'multi' : $matches[0]['type'],
        'matches' => $matches,
        'primary_message' => $matches[0]['message'],
    ];
}

/**
 * Записать trial fingerprint при успешной активации trial ключа
 */
function recordTrialFingerprint(array $sub, string $license_key, string $machine_id, string $ip, string $ua, string $hardware_hash = '', int $risk_score = 0): void {
    $db = db();
    $email_raw = $sub['customer_email'] ?? '';
    $email_normalized = normalizeEmail($email_raw);
    $phone_hash = !empty($sub['customer_phone']) ? hash('sha256', preg_replace('/\D/', '', $sub['customer_phone'])) : null;
    $sub_start = (new DateTime($sub['order_date']))->format('Y-m-d');
    $expiry = calculateExpiryDate($sub);
    $hw = $hardware_hash !== '' ? $hardware_hash : null;
    $timezone = optional('timezone');
    $accept_lang = $_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? optional('accept_language');
    $tz = $timezone !== '' ? $timezone : null;
    $al = $accept_lang !== '' ? substr($accept_lang, 0, 100) : null;
    
    // Проверяем нет ли уже записи для этого ключа + machine
    $stmt = $db->prepare("
        SELECT fingerprint_id FROM oc_trial_fingerprint 
        WHERE license_key = ? AND machine_id = ? LIMIT 1
    ");
    $stmt->bind_param('ss', $license_key, $machine_id);
    $stmt->execute();
    if ($stmt->get_result()->num_rows > 0) return; // Уже записано
    
    $stmt = $db->prepare("
        INSERT INTO oc_trial_fingerprint SET
            product_id = ?,
            machine_id = ?,
            hardware_hash = ?,
            ip_address = ?,
            user_agent = ?,
            accept_language = ?,
            timezone = ?,
            customer_id = ?,
            email_raw = ?,
            email_normalized = ?,
            phone_hash = ?,
            license_key = ?,
            order_subscription_id = ?,
            subscription_plan_id = ?,
            trial_started = ?,
            trial_ended = ?,
            risk_score = ?
    ");
    $stmt->bind_param(
        'issssssissssiissi',
        $sub['product_id'],
        $machine_id,
        $hw,
        $ip,
        $ua,
        $al,
        $tz,
        $sub['customer_id'],
        $email_raw,
        $email_normalized,
        $phone_hash,
        $license_key,
        $sub['order_subscription_id'],
        $sub['subscription_plan_id'],
        $sub_start,
        $expiry,
        $risk_score
    );
    $stmt->execute();
}

/**
 * Записать попытку абьюза в лог
 */
function logTrialAbuse(array $sub, string $license_key, string $machine_id, string $ip, string $hardware_hash, array $abuse_result): void {
    $db = db();
    $email_raw = $sub['customer_email'] ?? '';
    $email_normalized = normalizeEmail($email_raw);
    $hw = $hardware_hash !== '' ? $hardware_hash : null;
    $severity = $abuse_result['blocked'] ? 'blocked' : 'warning';
    $match_type = $abuse_result['match_type'];
    $fp_id = $abuse_result['matches'][0]['fingerprint_id'] ?? null;
    $orig_customer = $abuse_result['matches'][0]['original_customer'] ?? null;
    $orig_key = $abuse_result['matches'][0]['original_key'] ?? null;
    $details = json_encode($abuse_result['matches'], JSON_UNESCAPED_UNICODE);
    $risk_score = $abuse_result['risk_score'] ?? 0;
    
    $stmt = $db->prepare("
        INSERT INTO oc_trial_abuse_log SET
            product_id = ?,
            license_key = ?,
            machine_id = ?,
            hardware_hash = ?,
            ip_address = ?,
            email_raw = ?,
            email_normalized = ?,
            customer_id = ?,
            match_type = ?,
            matched_fingerprint_id = ?,
            original_customer_id = ?,
            original_license_key = ?,
            severity = ?,
            details = ?,
            risk_score = ?
    ");
    $stmt->bind_param(
        'issssssisiisssi',
        $sub['product_id'],
        $license_key,
        $machine_id,
        $hw,
        $ip,
        $email_raw,
        $email_normalized,
        $sub['customer_id'],
        $match_type,
        $fp_id,
        $orig_customer,
        $orig_key,
        $severity,
        $details,
        $risk_score
    );
    $stmt->execute();
    
    // Обновить blocked_attempts в fingerprint
    if ($fp_id) {
        $db->query("UPDATE oc_trial_fingerprint SET 
            blocked_attempts = blocked_attempts + 1, 
            last_blocked_at = NOW(),
            last_blocked_ip = '" . $db->real_escape_string($ip) . "',
            last_blocked_machine = '" . $db->real_escape_string($machine_id) . "',
            last_blocked_email = '" . $db->real_escape_string($email_raw) . "'
            WHERE fingerprint_id = $fp_id");
    }
}

// ═══════════════════════════════════════════════════════
// Channel Security — check request signature if present
// ═══════════════════════════════════════════════════════

$signedIdentity = checkRequestSignature(); // null if not signed, identity if valid, 401 if invalid

// ═══════════════════════════════════════════════════════
// Actions
// ═══════════════════════════════════════════════════════

$action = $_REQUEST['action'] ?? 'check';
if (is_array($action) || is_object($action)) {
    respond(['success' => false, 'message' => 'Invalid action parameter'], 400);
}
$action = sanitize_input($action);

switch ($action) {

    // ─────────────────────────────────────────────────
    // АКТИВАЦИЯ КЛЮЧА НА УСТРОЙСТВЕ
    // ─────────────────────────────────────────────────
    case 'activate':
        $license_key = strtoupper(required('license_key'));
        $machine_id  = required('machine_id');
        $version     = required('version');
        $csr_pem     = optional('csr', '');  // Optional CSR for certificate issuance
        $ip          = getClientIP();
        $ua          = $_SERVER['HTTP_USER_AGENT'] ?? '';
        
        // 1. Найти подписку
        $sub = getSubscriptionByKey($license_key);
        if (!$sub) {
            respond(['success' => false, 'message' => 'License key not found'], 404);
        }
        
        // 2. Проверить версию в базе
        $db = db();
        $stmt = $db->prepare("
            SELECT version_code FROM oc_software_version 
            WHERE product_id = ? AND version = ? LIMIT 1
        ");
        $stmt->bind_param('is', $sub['product_id'], $version);
        $stmt->execute();
        $ver = $stmt->get_result()->fetch_assoc();
        
        if (!$ver) {
            respond(['success' => false, 'message' => "Unknown version: $version for this product"], 400);
        }
        
        $version_code = $ver['version_code'];
        $hardware_hash = optional('hardware_hash');
        
        // 3. Проверить существующую активацию на этом устройстве
        //    Если это ре-активация (тот же ключ + то же устройство) — пропускаем abuse check
        $stmt = $db->prepare("
            SELECT activation_id, status, subscription_end FROM oc_license_activation 
            WHERE license_key = ? AND machine_id = ? LIMIT 1
        ");
        $stmt->bind_param('ss', $license_key, $machine_id);
        $stmt->execute();
        $existing = $stmt->get_result()->fetch_assoc();
        $is_reactivation = $existing !== null;

        // 3.5. CERTIFICATE RECOVERY — if client lost certificate, allow CSR-based recovery
        // Check if machine has an existing certificate and client is providing CSR without signature
        $existingCert = null;
        if ($csr_pem !== '' && $signedIdentity === null) {
            $existingCert = getMachineCertificate($machine_id, $license_key);
            if ($existingCert) {
                // Client has certificate but lost it - provide recovery
                error_log(date('[Y-m-d H:i:s]') . " CERT_RECOVERY: machine_id=$machine_id has cert={$existingCert['serial_number']}, providing recovery\n", 3, '/var/log/license-api.log');

                $certFile = CLIENT_DIR . '/' . $existingCert['serial_number'] . '.pem';
                $certPem = file_exists($certFile) ? file_get_contents($certFile) : null;

                if ($certPem) {
                    respond([
                        'success' => true,
                        'action' => 'certificate_recovery',
                        'activation_id' => (int)$existing['activation_id'],
                        'license_key' => $license_key,
                        'machine_id' => $machine_id,
                        'message' => 'Certificate recovered. You already have an active certificate on this machine.',
                        'certificate' => base64_encode($certPem),
                        'certificate_fingerprint' => $existingCert['fingerprint_sha256'],
                        'certificate_serial' => $existingCert['serial_number'],
                        'subscription_end' => $existing['subscription_end'],
                        'status' => 'active',
                        'trust_level' => ['level' => 0, 'name' => 'none', 'description' => 'Certificate recovered'],
                        'channel_security' => [
                            'cert_issued' => true,
                            'signature_required' => true,
                            'recovery' => true,
                            'next_step' => 'Save the certificate and use it to sign all subsequent requests',
                        ],
                    ]);
                } else {
                    respond([
                        'success' => false,
                        'message' => 'Certificate file not found on server. Please contact support.',
                        'reason' => 'cert_file_missing',
                        'cert_serial' => $existingCert['serial_number'],
                    ], 500);
                }
            }
        }

        // 3.6. CHANNEL ENFORCEMENT — re-activation requires signature if cert exists
        if ($is_reactivation) {
            enforceSignatureIfCertified($machine_id, $license_key, $signedIdentity, 'activate');
        }
        
        // 4. ABUSE CHECK — для trials И бесплатных лицензий (не ре-активаций)
        if (!$is_reactivation && (isTrial($license_key, $sub) || isFreeLicense($sub))) {
            $abuse = checkTrialAbuse($sub, $machine_id, $ip, $hardware_hash);
            if ($abuse && $abuse['blocked']) {
                // Логируем попытку
                logTrialAbuse($sub, $license_key, $machine_id, $ip, $hardware_hash, $abuse);
                
                respond([
                    'success' => false,
                    'message' => 'Activation blocked: ' . $abuse['primary_message'],
                    'reason' => 'abuse_detected',
                    'match_type' => $abuse['match_type'],
                    'match_count' => $abuse['match_count'],
                    'risk_score' => $abuse['risk_score'],
                    'risk_threshold' => getRiskThresholdBlock(),
                    'details' => 'This license cannot be activated due to abuse prevention. Please purchase a subscription.',
                    'purchase_url' => 'https://your-domain.com/index.php?route=product/product&product_id=' . $sub['product_id']
                ], 403);
            } elseif ($abuse && !$abuse['blocked']) {
                // Только warning (IP match) — логируем но не блокируем
                logTrialAbuse($sub, $license_key, $machine_id, $ip, $hardware_hash, $abuse);
            }
        }
        
        // 5. Проверить лимит активаций (с блокировкой от race condition)
        // Get max_devices from license tier table
        $max_activations = getMaxDevicesFromTier($sub['product_id'], $sub['subscription_plan_id']);
        $expiry = calculateExpiryDate($sub);
        $sub_start = (new DateTime($sub['order_date']))->format('Y-m-d');
        
        if ($existing) {
            // Повторная активация — обновляем версию
            $sync_token = bin2hex(random_bytes(16));
            $stmt = $db->prepare("
                UPDATE oc_license_activation SET 
                    activated_version = ?,
                    activated_version_code = ?,
                    ip_address = ?,
                    user_agent = ?,
                    status = 'active',
                    activations_count = activations_count + 1,
                    sync_token = ?,
                    last_check = NOW()
                WHERE activation_id = ?
            ");
            $stmt->bind_param('sisssi', $version, $version_code, $ip, $ua, $sync_token, $existing['activation_id']);
            $stmt->execute();
            
            $activation_id = $existing['activation_id'];
        } else {
            // Новая активация — используем advisory lock для предотвращения race condition
            $lockName = 'lic_activate_' . md5($license_key);
            $lockResult = $db->query("SELECT GET_LOCK('$lockName', 5) AS got_lock")->fetch_assoc();
            if (!$lockResult || !$lockResult['got_lock']) {
                respond(['success' => false, 'message' => 'Server busy, please retry'], 503);
            }
            
            try {
                // Re-check count under lock
                $stmt = $db->prepare("
                    SELECT COUNT(*) AS cnt FROM oc_license_activation 
                    WHERE license_key = ? AND status = 'active'
                ");
                $stmt->bind_param('s', $license_key);
                $stmt->execute();
                $cnt = $stmt->get_result()->fetch_assoc()['cnt'];
                
                if ($cnt >= $max_activations) {
                    $db->query("SELECT RELEASE_LOCK('$lockName')");
                    respond([
                        'success' => false,
                        'message' => "Maximum activations reached ($max_activations devices)",
                        'max_activations' => $max_activations,
                        'current_activations' => $cnt
                    ], 403);
                }
                
                $sync_token = bin2hex(random_bytes(16));
                $stmt = $db->prepare("
                    INSERT INTO oc_license_activation SET
                        license_key = ?,
                        order_subscription_id = ?,
                        product_id = ?,
                        customer_id = ?,
                        subscription_plan_id = ?,
                        activated_version = ?,
                        activated_version_code = ?,
                        machine_id = ?,
                        ip_address = ?,
                        user_agent = ?,
                        subscription_start = ?,
                        subscription_end = ?,
                        max_activations = ?,
                        sync_token = ?,
                        last_check = NOW()
                ");
                $stmt->bind_param(
                    'siiiisisssssis',
                    $license_key,
                    $sub['order_subscription_id'],
                    $sub['product_id'],
                    $sub['customer_id'],
                    $sub['subscription_plan_id'],
                    $version,
                    $version_code,
                    $machine_id,
                    $ip,
                    $ua,
                    $sub_start,
                    $expiry,
                    $max_activations,
                    $sync_token
                );
                $stmt->execute();
                
                $activation_id = $db->insert_id;
            } finally {
                $db->query("SELECT RELEASE_LOCK('$lockName')");
            }
        }
        
        // 6. Записать trial fingerprint (если trial/free и новая активация)
        if ((isTrial($license_key, $sub) || isFreeLicense($sub)) && !$is_reactivation) {
            $fp_risk = isset($abuse) ? ($abuse['risk_score'] ?? 0) : 0;
            recordTrialFingerprint($sub, $license_key, $machine_id, $ip, $ua, $hardware_hash, $fp_risk);
        }

        // 7. ОБРАБОТКА CSR — выдать сертификат если предоставлен
        $certResult = null;
        $hasCertificate = false;
        if ($csr_pem !== '') {
            try {
                // Check if certificate already exists for this machine+license
                $existingCert = getMachineCertificate($machine_id, $license_key);
                if (!$existingCert) {
                    // Issue new certificate
                    $certResult = issueClientCertificate($csr_pem, $license_key, $machine_id, $hardware_hash, $ip);

                    // Mark activation as requiring mtls
                    $stmt = $db->prepare("UPDATE oc_license_activation SET requires_mtls = 1, cert_id = (SELECT cert_id FROM oc_client_certificate WHERE fingerprint_sha256 = ?) WHERE activation_id = ?");
                    $stmt->bind_param('si', $certResult['fingerprint'], $activation_id);
                    $stmt->execute();

                    $hasCertificate = true;
                } else {
                    // Certificate already exists - return existing cert info including PEM
                    $certFile = CLIENT_DIR . '/' . $existingCert['serial_number'] . '.pem';
                    $certPem = file_exists($certFile) ? file_get_contents($certFile) : null;
                    $certResult = [
                        'cert_pem' => $certPem,
                        'fingerprint' => $existingCert['fingerprint_sha256'],
                        'serial' => $existingCert['serial_number'],
                    ];
                    $hasCertificate = true;
                }
            } catch (RuntimeException $e) {
                // Log error but don't fail activation
                error_log("CERT_ISSUE_ERROR: " . $e->getMessage());
            }
        }

        // 8. Получить доступные модули
        $modules = getModulesForTier($sub['product_id'], $sub['subscription_plan_id']);
        
        // Ensure we report current activations count reliably
        $stmt = $db->prepare("SELECT COUNT(*) AS cnt FROM oc_license_activation WHERE license_key = ? AND status = 'active'");
        $stmt->bind_param('s', $license_key);
        $stmt->execute();
        $cnt_row = $stmt->get_result()->fetch_assoc();
        $current_activations = (int)($cnt_row['cnt'] ?? 0);

        // Build response base
        $response = [
            'success' => true,
            'activation_id' => $activation_id,
            'license_key' => $license_key,
            'product' => $sub['product_name'],
            'plan' => $sub['plan_name'],
            'activated_version' => $version,
            'modules' => $modules,
            'subscription_start' => $sub_start,
            'subscription_end' => $expiry,
            'status' => 'active',
            'activations_used' => $current_activations,
            'activations_max' => $max_activations,
            'trust_level' => getTrustLevel($signedIdentity),
            // Return sync token client must include in next heartbeat
            'next_sync_token' => $sync_token,
            'message' => 'License activated successfully'
        ];

        // Add certificate if issued (new or existing)
        if ($hasCertificate && $certResult && !empty($certResult['cert_pem'])) {
            $response['certificate'] = base64_encode($certResult['cert_pem']);
            $response['certificate_fingerprint'] = $certResult['fingerprint'];
            $response['certificate_serial'] = $certResult['serial'];
        }

        // Add channel security info
        $hasCert = getMachineCertificate($machine_id, $license_key) !== null;
        $response['channel_security'] = [
            'cert_issued' => $hasCert,
            'signature_required' => $hasCert,
            'next_step' => $hasCert
                ? 'All subsequent requests must be signed'
                : 'Call action=activate with csr parameter to enable channel protection',
        ];

        respond($response);
        break;

    // ─────────────────────────────────────────────────
    // ДЕАКТИВАЦИЯ ЛИЦЕНЗИИ НА УСТРОЙСТВЕ
    // ─────────────────────────────────────────────────
    case 'deactivate':
        $license_key = strtoupper(required('license_key'));
        $machine_id  = required('machine_id');
        
        // MANDATORY ENFORCEMENT — deactivate ALWAYS requires signature
        if ($signedIdentity === null) {
            respond([
                'success' => false,
                'message' => 'Deactivation requires a signed request.',
                'reason' => 'signature_required',
            ], 401);
        }
        
        // Verify signed identity matches
        if ($signedIdentity['machine_id'] !== $machine_id) {
            respond([
                'success' => false,
                'message' => 'Signed identity does not match deactivation request',
                'reason' => 'identity_mismatch',
            ], 403);
        }
        
        // Find activation
        $db = db();
        $stmt = $db->prepare("
            SELECT activation_id, status FROM oc_license_activation
            WHERE license_key = ? AND machine_id = ? LIMIT 1
        ");
        $stmt->bind_param('ss', $license_key, $machine_id);
        $stmt->execute();
        $activation = $stmt->get_result()->fetch_assoc();
        
        if (!$activation) {
            respond(['success' => false, 'message' => 'No activation found for this license + machine'], 404);
        }
        
        if ($activation['status'] !== 'active') {
            respond([
                'success' => false,
                'message' => 'Activation is not active (current status: ' . $activation['status'] . ')',
            ], 400);
        }
        
        // Soft-delete: set status to 'deactivated'
        $stmt = $db->prepare("
            UPDATE oc_license_activation SET status = 'deactivated', date_modified = NOW()
            WHERE activation_id = ?
        ");
        $stmt->bind_param('i', $activation['activation_id']);
        $stmt->execute();
        
        // Also revoke the certificate if one exists
        $cert = getMachineCertificate($machine_id, $license_key);
        if ($cert) {
            revokeClientCertificate($cert['serial_number'], 'cessationOfOperation', $machine_id);
        }
        
        // Count remaining activations
        $stmt = $db->prepare("
            SELECT COUNT(*) as cnt FROM oc_license_activation
            WHERE license_key = ? AND status = 'active'
        ");
        $stmt->bind_param('s', $license_key);
        $stmt->execute();
        $remaining = $stmt->get_result()->fetch_assoc()['cnt'];
        
        respond([
            'success' => true,
            'message' => 'License deactivated on this machine',
            'activation_id' => (int)$activation['activation_id'],
            'license_key' => $license_key,
            'machine_id' => $machine_id,
            'activations_remaining' => (int)$remaining,
            'cert_revoked' => $cert !== null,
        ]);
        break;

    // ─────────────────────────────────────────────────
    // ПРОВЕРКА ДОСТУПА К КОНКРЕТНОЙ ВЕРСИИ
    // Ключевая логика: подписка истекла → только старые версии
    // ─────────────────────────────────────────────────
    case 'check':
        $license_key = strtoupper(required('license_key'));
        $version     = required('version');
        $machine_id  = optional('machine_id');
        
        // 0. CHANNEL ENFORCEMENT — if machine has cert, require signature
        if ($machine_id) {
            enforceSignatureIfCertified($machine_id, $license_key, $signedIdentity, 'check');
        }
        
        // 1. Найти подписку
        $sub = getSubscriptionByKey($license_key);
        if (!$sub) {
            respond(['success' => false, 'allowed' => false, 'message' => 'License key not found'], 404);
        }
        
        // 2. Найти запрашиваемую версию
        $db = db();
        $stmt = $db->prepare("
            SELECT version_id, version, version_code, release_date, min_plan_tier, is_critical
            FROM oc_software_version 
            WHERE product_id = ? AND version = ? 
            LIMIT 1
        ");
        $stmt->bind_param('is', $sub['product_id'], $version);
        $stmt->execute();
        $ver = $stmt->get_result()->fetch_assoc();
        
        if (!$ver) {
            respond(['success' => false, 'allowed' => false, 'message' => "Version $version not found"], 404);
        }
        
        // 3. Критические патчи безопасности — всегда доступны
        if ($ver['is_critical']) {
            respond([
                'success' => true,
                'allowed' => true,
                'license_key' => $license_key,
                'version' => $version,
                'reason' => 'critical_security_update',
                'message' => 'Critical security update — available to all users'
            ]);
        }
        
        // 4. Рассчитать дату окончания подписки
        $expiry = calculateExpiryDate($sub);
        $now = new DateTime();
        $is_expired = $expiry && $now > new DateTime($expiry);
        
        // 5. Проверить план-тир
        $user_tier = getPlanTier($sub['plan_name']);
        $required_tier = $ver['min_plan_tier'];
        
        if (tierLevel($user_tier) < tierLevel($required_tier)) {
            respond([
                'success' => true,
                'allowed' => false,
                'license_key' => $license_key,
                'version' => $version,
                'reason' => 'insufficient_plan',
                'required_plan' => $required_tier,
                'current_plan' => $user_tier,
                'message' => "This version requires '$required_tier' plan or higher. You have '$user_tier'.",
                'upgrade_url' => 'https://your-domain.com/index.php?route=product/product&product_id=' . $sub['product_id']
            ]);
        }
        
        // 6. КЛЮЧЕВАЯ ЛОГИКА: Подписка истекла → проверяем дату релиза
        if ($is_expired) {
            $release_date = new DateTime($ver['release_date']);
            $expiry_date = new DateTime($expiry);
            
            if ($release_date <= $expiry_date) {
                // Версия вышла ДО окончания подписки → РАЗРЕШЕНО
                respond([
                    'success' => true,
                    'allowed' => true,
                    'license_key' => $license_key,
                    'version' => $version,
                    'reason' => 'version_within_subscription',
                    'subscription_expired' => true,
                    'subscription_end' => $expiry,
                    'version_release_date' => $ver['release_date'],
                    'message' => "Version $version was released during your subscription period. Access granted.",
                    'notice' => 'Your subscription has expired. Newer versions require renewal.',
                    'renew_url' => 'https://your-domain.com/index.php?route=product/product&product_id=' . $sub['product_id']
                ]);
            } else {
                // Версия вышла ПОСЛЕ окончания подписки → ЗАПРЕЩЕНО
                
                // Найти последнюю доступную версию
                $stmt = $db->prepare("
                    SELECT version, version_code, release_date 
                    FROM oc_software_version 
                    WHERE product_id = ? AND release_date <= ? 
                    ORDER BY version_code DESC LIMIT 1
                ");
                $stmt->bind_param('is', $sub['product_id'], $expiry);
                $stmt->execute();
                $last_available = $stmt->get_result()->fetch_assoc();
                
                respond([
                    'success' => true,
                    'allowed' => false,
                    'license_key' => $license_key,
                    'version' => $version,
                    'reason' => 'version_after_subscription',
                    'subscription_expired' => true,
                    'subscription_end' => $expiry,
                    'version_release_date' => $ver['release_date'],
                    'last_available_version' => $last_available ? $last_available['version'] : null,
                    'message' => "Version $version was released after your subscription expired ($expiry). Please renew to access.",
                    'renew_url' => 'https://your-domain.com/index.php?route=product/product&product_id=' . $sub['product_id']
                ]);
            }
        }
        
        // 7. Подписка активна → РАЗРЕШЕНО
        respond([
            'success' => true,
            'allowed' => true,
            'license_key' => $license_key,
            'version' => $version,
            'reason' => 'subscription_active',
            'subscription_end' => $expiry,
            'message' => "Access granted. Subscription is active."
        ]);
        break;

    // ─────────────────────────────────────────────────
    // СПИСОК ДОСТУПНЫХ ОБНОВЛЕНИЙ ДЛЯ КЛЮЧА
    // ─────────────────────────────────────────────────
    case 'updates':
        $license_key = strtoupper(required('license_key'));
        $current_version = optional('current_version', '0.0.0');
        $machine_id  = optional('machine_id');
        
        // CHANNEL ENFORCEMENT — if machine has cert, require signature
        if ($machine_id) {
            enforceSignatureIfCertified($machine_id, $license_key, $signedIdentity, 'updates');
        }
        
        $sub = getSubscriptionByKey($license_key);
        if (!$sub) {
            respond(['success' => false, 'message' => 'License key not found'], 404);
        }
        
        $expiry = calculateExpiryDate($sub);
        $now = new DateTime();
        $is_expired = $expiry && $now > new DateTime($expiry);
        
        $user_tier = getPlanTier($sub['plan_name']);
        
        // Получить все версии продукта
        $db = db();
        $stmt = $db->prepare("
            SELECT version, version_code, release_date, changelog, min_plan_tier, is_critical
            FROM oc_software_version 
            WHERE product_id = ? AND status = 1
            ORDER BY version_code ASC
        ");
        $stmt->bind_param('i', $sub['product_id']);
        $stmt->execute();
        $all_versions = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
        
        // Текущая версия — код
        $current_code = 0;
        foreach ($all_versions as $v) {
            if ($v['version'] === $current_version) {
                $current_code = $v['version_code'];
                break;
            }
        }
        
        $available = [];
        $unavailable = [];
        
        foreach ($all_versions as $v) {
            if ($v['version_code'] <= $current_code) continue; // Только новее
            
            $entry = [
                'version' => $v['version'],
                'release_date' => $v['release_date'],
                'changelog' => $v['changelog'],
                'min_plan' => $v['min_plan_tier'],
                'is_critical' => (bool)$v['is_critical'],
            ];
            
            // Критические обновления — всегда доступны
            if ($v['is_critical']) {
                $entry['allowed'] = true;
                $entry['reason'] = 'critical_security_update';
                $available[] = $entry;
                continue;
            }
            
            // Проверка тира плана
            if (tierLevel($user_tier) < tierLevel($v['min_plan_tier'])) {
                $entry['allowed'] = false;
                $entry['reason'] = 'insufficient_plan';
                $unavailable[] = $entry;
                continue;
            }
            
            // Проверка даты если подписка истекла
            if ($is_expired) {
                $release = new DateTime($v['release_date']);
                $exp = new DateTime($expiry);
                
                if ($release <= $exp) {
                    $entry['allowed'] = true;
                    $entry['reason'] = 'within_subscription_period';
                    $available[] = $entry;
                } else {
                    $entry['allowed'] = false;
                    $entry['reason'] = 'released_after_subscription';
                    $unavailable[] = $entry;
                }
            } else {
                $entry['allowed'] = true;
                $entry['reason'] = 'subscription_active';
                $available[] = $entry;
            }
        }
        
        respond([
            'success' => true,
            'license_key' => $license_key,
            'product' => $sub['product_name'],
            'plan' => $sub['plan_name'],
            'plan_tier' => $user_tier,
            'current_version' => $current_version,
            'subscription_active' => !$is_expired,
            'subscription_end' => $expiry,
            'available_updates' => $available,
            'unavailable_updates' => $unavailable,
            'total_available' => count($available),
            'total_unavailable' => count($unavailable),
            'renew_url' => $is_expired 
                ? 'https://your-domain.com/index.php?route=product/product&product_id=' . $sub['product_id']
                : null
        ]);
        break;

    // ─────────────────────────────────────────────────
    // ВСЕ ВЕРСИИ ПРОДУКТА (публичный)
    // ─────────────────────────────────────────────────
    case 'versions':
        $product_id = (int)required('product_id');
        
        $db = db();
        $stmt = $db->prepare("
            SELECT v.version, v.version_code, v.release_date, v.changelog, 
                   v.min_plan_tier, v.is_critical,
                   pd.name AS product_name
            FROM oc_software_version v
            JOIN oc_product_description pd ON v.product_id = pd.product_id AND pd.language_id = 1
            WHERE v.product_id = ? AND v.status = 1
            ORDER BY v.version_code DESC
        ");
        $stmt->bind_param('i', $product_id);
        $stmt->execute();
        $versions = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
        
        if (empty($versions)) {
            respond(['success' => false, 'message' => 'No versions found for this product'], 404);
        }
        
        respond([
            'success' => true,
            'product' => $versions[0]['product_name'],
            'product_id' => $product_id,
            'latest_version' => $versions[0]['version'],
            'total_versions' => count($versions),
            'versions' => array_map(fn($v) => [
                'version' => $v['version'],
                'release_date' => $v['release_date'],
                'changelog' => $v['changelog'],
                'min_plan' => $v['min_plan_tier'],
                'is_critical' => (bool)$v['is_critical'],
            ], $versions)
        ]);
        break;

    // ─────────────────────────────────────────────────
    // LEVEL 1: CERTIFICATE PINNING — возвращает пины
    // ─────────────────────────────────────────────────
    case 'pins':
        $pins = getCertificatePins();
        respond([
            'success' => true,
            'pinning' => $pins,
            'key_storage' => getKeyStorageGuidance(),
        ]);
        break;

    // ─────────────────────────────────────────────────
    // LEVEL 2: mTLS — выдача клиентского сертификата
    // ─────────────────────────────────────────────────
    case 'issue_cert':
        $license_key = strtoupper(required('license_key'));
        $machine_id  = required('machine_id');
        $csr_pem     = required('csr');
        $hardware_hash = optional('hardware_hash');
        $ip          = getClientIP();
        
        // Validate license key exists
        $sub = getSubscriptionByKey($license_key);
        if (!$sub) {
            respond(['success' => false, 'message' => 'License key not found'], 404);
        }
        
        // Check license is active (has valid activation)
        $db = db();
        $stmt = $db->prepare("
            SELECT activation_id FROM oc_license_activation 
            WHERE license_key = ? AND machine_id = ? AND status = 'active'
            LIMIT 1
        ");
        $stmt->bind_param('ss', $license_key, $machine_id);
        $stmt->execute();
        $activation = $stmt->get_result()->fetch_assoc();
        
        if (!$activation) {
            respond([
                'success' => false, 
                'message' => 'License must be activated before requesting a certificate. Activate first via action=activate'
            ], 403);
        }
        
        // Issue certificate
        try {
            $certResult = issueClientCertificate($csr_pem, $license_key, $machine_id, $hardware_hash, $ip);
            
            // Set requires_mtls = 1 for this activation
            $stmt = $db->prepare("UPDATE oc_license_activation SET requires_mtls = 1 WHERE license_key = ? AND machine_id = ? AND status = 'active'");
            $stmt->bind_param('ss', $license_key, $machine_id);
            $stmt->execute();
            
            respond([
                'success' => true,
                'message' => 'Client certificate issued successfully',
                'certificate' => $certResult['cert_pem'],
                'ca_certificate' => $certResult['ca_pem'],
                'serial' => $certResult['serial'],
                'fingerprint' => $certResult['fingerprint'],
                'subject' => $certResult['subject'],
                'not_before' => $certResult['not_before'],
                'not_after' => $certResult['not_after'],
                'mtls_endpoint' => 'https://api.your-domain.com',
                'next_steps' => [
                    '1. Store private key in TPM/Keychain/DPAPI (see action=pins for guidance)',
                    '2. Use this cert for all future API requests (mTLS)',
                    '3. Sign request payloads with your private key (Level 3)',
                ],
            ]);
        } catch (RuntimeException $e) {
            respond(['success' => false, 'message' => $e->getMessage()], 400);
        }
        break;

    // ─────────────────────────────────────────────────
    // RENEW CERTIFICATE — обновление истекающего сертификата
    // ─────────────────────────────────────────────────
    case 'renew_cert':
        $license_key = strtoupper(required('license_key'));
        $machine_id  = required('machine_id');
        $csr_pem     = required('csr');
        $hardware_hash = optional('hardware_hash');
        $ip          = getClientIP();
        
        // Get existing certificate
        $db = db();
        $stmt = $db->prepare("
            SELECT serial_number, fingerprint_sha256, not_after, status 
            FROM oc_client_certificate 
            WHERE license_key = ? AND machine_id = ? AND status = 'active'
            ORDER BY issued_at DESC
            LIMIT 1
        ");
        $stmt->bind_param('ss', $license_key, $machine_id);
        $stmt->execute();
        $existingCert = $stmt->get_result()->fetch_assoc();
        
        if (!$existingCert) {
            respond([
                'success' => false, 
                'message' => 'No active certificate found to renew. Issue a new certificate first via action=issue_cert'
            ], 404);
        }
        
        // Check if eligible for renewal (< 30 days remaining)
        $expiresAt = strtotime($existingCert['not_after']);
        $daysLeft = ($expiresAt - time()) / 86400;
        
        if ($daysLeft > 30) {
            respond([
                'success' => false, 
                'message' => sprintf('Certificate not eligible for renewal. Expires in %.1f days (renewal available at 30 days)', $daysLeft),
                'expires_at' => $existingCert['not_after'],
                'days_remaining' => round($daysLeft, 1),
            ], 400);
        }
        
        // Revoke old certificate (reason: superseded)
        revokeClientCertificate($existingCert['serial_number'], 'superseded', 'renewal');
        
        // Issue new certificate
        try {
            $certResult = issueClientCertificate($csr_pem, $license_key, $machine_id, $hardware_hash, $ip);
            
            // Ensure requires_mtls = 1 for this activation
            $stmt = $db->prepare("UPDATE oc_license_activation SET requires_mtls = 1 WHERE license_key = ? AND machine_id = ? AND status = 'active'");
            $stmt->bind_param('ss', $license_key, $machine_id);
            $stmt->execute();

            respond([
                'success' => true,
                'message' => 'Certificate renewed successfully',
                'old_serial' => $existingCert['serial_number'],
                'old_expires' => $existingCert['not_after'],
                'certificate' => $certResult['cert_pem'],
                'ca_certificate' => $certResult['ca_pem'],
                'serial' => $certResult['serial'],
                'fingerprint' => $certResult['fingerprint'],
                'subject' => $certResult['subject'],
                'not_before' => $certResult['not_before'],
                'not_after' => $certResult['not_after'],
            ]);
        } catch (RuntimeException $e) {
            error_log("CERT_RENEW_ERROR: " . $e->getMessage());
            respond([
                'success' => false,
                'message' => 'Certificate renewal failed: ' . $e->getMessage(),
                'reason' => 'cert_renew_failed'
            ], 403);
        }
        break;

    // ─────────────────────────────────────────────────
    // LEVEL 3: VERIFY SIGNATURE — тест подписи
    // ─────────────────────────────────────────────────
    case 'verify_sig':
        if ($signedIdentity) {
            respond([
                'success' => true,
                'message' => 'Signature verified successfully',
                'identity' => [
                    'machine_id' => $signedIdentity['machine_id'],
                    'license_key' => $signedIdentity['license_key'],
                    'verified_by' => 'ecdsa_signature',
                ],
            ]);
        } else {
            respond([
                'success' => false,
                'message' => 'No signature headers found. Required: X-Signature, X-Key-ID, X-Timestamp, X-Nonce',
                'example' => [
                    'X-Signature' => 'base64(ECDSA_sign(sha256(body + "." + timestamp + "." + nonce), private_key))',
                    'X-Key-ID' => 'certificate_sha256_fingerprint',
                    'X-Timestamp' => (string)time(),
                    'X-Nonce' => bin2hex(random_bytes(16)),
                ],
            ], 400);
        }
        break;

    // ─────────────────────────────────────────────────
    // REVOKE CERTIFICATE
    // ─────────────────────────────────────────────────
    case 'revoke_cert':
        $serial = required('serial');
        $reason = optional('reason', 'unspecified');
        
        $isAuthorized = $signedIdentity !== null || 
                        in_array(getClientIP(), ['127.0.0.1', '::1', gethostbyname(gethostname())]);
        
        if (!$isAuthorized) {
            respond(['success' => false, 'message' => 'Revocation requires signed request or localhost access'], 403);
        }
        
        $revokeResult = revokeClientCertificate($serial, $reason, $signedIdentity ? $signedIdentity['machine_id'] : 'admin');
        
        if ($revokeResult) {
            respond(['success' => true, 'message' => "Certificate $serial revoked", 'reason' => $reason]);
        } else {
            respond(['success' => false, 'message' => 'Certificate not found or already revoked'], 404);
        }
        break;

    // ─────────────────────────────────────────────────
    // CRL — Certificate Revocation List
    // ─────────────────────────────────────────────────
    case 'crl':
        if (file_exists(CRL_FILE)) {
            header('Content-Type: application/x-pem-file');
            header('Content-Disposition: inline; filename="crl.pem"');
            echo file_get_contents(CRL_FILE);
            exit;
        }
        respond(['success' => false, 'message' => 'CRL not available'], 404);
        break;

    // ─────────────────────────────────────────────────
    // CERT STATUS — Check certificate status
    // ─────────────────────────────────────────────────
    case 'cert_status':
        $certSerial = required('serial');
        $db = db();
        $stmt = $db->prepare("
            SELECT serial_number, fingerprint_sha256, subject_cn, 
                   status, not_before, not_after, 
                   revoked_at, revocation_reason,
                   use_count, last_used_at
            FROM oc_client_certificate 
            WHERE serial_number = ? LIMIT 1
        ");
        $stmt->bind_param('s', $certSerial);
        $stmt->execute();
        $certInfo = $stmt->get_result()->fetch_assoc();
        
        if (!$certInfo) {
            respond(['success' => false, 'message' => 'Certificate not found'], 404);
        }
        
        respond([
            'success' => true,
            'certificate' => [
                'serial' => $certInfo['serial_number'],
                'fingerprint' => $certInfo['fingerprint_sha256'],
                'subject' => $certInfo['subject_cn'],
                'status' => $certInfo['status'],
                'valid_from' => $certInfo['not_before'],
                'valid_to' => $certInfo['not_after'],
                'revoked_at' => $certInfo['revoked_at'],
                'revocation_reason' => $certInfo['revocation_reason'],
                'usage' => [
                    'total_requests' => (int)$certInfo['use_count'],
                    'last_used' => $certInfo['last_used_at'],
                ],
            ],
        ]);
        break;

    // ─────────────────────────────────────────────────
    // HEARTBEAT — periodic license validation
    // Requires: signed request (enforcement mandatory)
    // Client calls every HEARTBEAT_INTERVAL_SECONDS
    // ─────────────────────────────────────────────────
    case 'heartbeat':
        $license_key = strtoupper(required('license_key'));
        $machine_id  = required('machine_id');
        $ip          = getClientIP();
        
        // MANDATORY ENFORCEMENT — heartbeat ALWAYS requires signature
        if ($signedIdentity === null) {
            respond([
                'success' => false,
                'message' => 'Heartbeat requires a signed request. Include X-Signature, X-Key-ID, X-Timestamp, X-Nonce headers.',
                'reason' => 'signature_required',
                'action' => 'heartbeat',
            ], 401);
        }
        
        // Collect optional client info
        $clientInfo = [
            'version' => optional('version'),
            'runtime_hours' => optional('runtime_hours'),
            'os' => optional('os'),
            'hostname' => optional('hostname'),
            'sync_token' => optional('sync_token'),
        ];
        
        $result = processHeartbeat($license_key, $machine_id, $signedIdentity, $ip, $clientInfo);
        
        $httpCode = 200;
        if ($result['action'] === 'kill') $httpCode = 403;
        if ($result['action'] === 'suspend') $httpCode = 403;
        
        respond([
            'success' => in_array($result['action'], ['continue', 'warn']),
            'heartbeat' => $result,
        ], $httpCode);
        break;

    default:
        respond([
            'success' => false,
            'message' => "Unknown action: $action",
            'available_actions' => ['activate', 'deactivate', 'check', 'updates', 'versions', 'heartbeat', 'pins', 'issue_cert', 'renew_cert', 'verify_sig', 'revoke_cert', 'crl', 'cert_status']
        ], 400);
}
