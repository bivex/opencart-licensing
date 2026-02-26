<?php
/**
 * License Validation API
 * 
 * URL: https://your-domain.com/api/validate_license.php
 * 
 * Validates license keys and returns module access permissions
 * 
 * Request: POST/GET
 * Parameters:
 *   - license_key (required): The license key to validate
 *   - format: json|xml (optional, default: json)
 * 
 * Response format:
 * {
 *   "success": true/false,
 *   "valid": true/false,
 *   "license_key": "XXXX-XXXX-XXXX-XXXX",
 *   "plan": "Plan Name",
 *   "modules": ["module1", "module2"],
 *   "product": "Product Name",
 *   "order_id": 123,
 *   "created": "2026-02-15",
 *   "expires": "2027-02-15",
 *   "status": "active|expired|cancelled",
 *   "message": "Success message or error description"
 * }
 */

// Enable error reporting for debugging (disable in production)
error_reporting(E_ALL);
ini_set('display_errors', 0);

// CORS headers for API access
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');

// Handle preflight OPTIONS request
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit;
}

// Set response content type
header('Content-Type: application/json; charset=utf-8');

// Include OpenCart configuration
require_once('../config.php');
require_once(DIR_SYSTEM . 'storage/download/license_key_generator.php');
require_once(__DIR__ . '/license_modules.php');

/**
 * Send JSON response
 */
function sendResponse($data, $status_code = 200) {
    http_response_code($status_code);
    echo json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
    exit;
}

/**
 * Validate input
 */
function validateInput() {
    $license_key = $_REQUEST['license_key'] ?? '';
    
    // Reject arrays/objects
    if (is_array($license_key) || is_object($license_key)) {
        sendResponse([
            'success' => false,
            'valid' => false,
            'message' => 'Invalid parameter type'
        ], 400);
    }
    
    // Strip null bytes (ignorable in utf8mb4_unicode_ci — collision attack)
    $license_key = str_replace("\x00", '', (string)$license_key);
    
    if (empty($license_key)) {
        sendResponse([
            'success' => false,
            'valid' => false,
            'message' => 'License key is required'
        ], 400);
    }
    
    $license_key = trim($license_key);
    $license_key = strtoupper($license_key);
    
    // Basic format validation
    if (!LicenseKeyGenerator::validate($license_key)) {
        sendResponse([
            'success' => false,
            'valid' => false,
            'license_key' => $license_key,
            'message' => 'Invalid license key format'
        ], 400);
    }
    
    return $license_key;
}

/**
 * Get subscription status
 */
function getSubscriptionStatus($subscription_data) {
    // Check if subscription has duration limit
    if ($subscription_data['duration'] > 0) {
        // Calculate expiration date
        $created = new DateTime($subscription_data['date_added']);
        $now = new DateTime();
        
        $interval_map = [
            'day' => 'days',
            'week' => 'weeks',
            'month' => 'months',
            'year' => 'years'
        ];
        
        $frequency = $subscription_data['frequency'];
        $duration = $subscription_data['duration'];
        
        if (isset($interval_map[$frequency])) {
            $interval = $interval_map[$frequency];
            $expires = clone $created;
            
            // Add duration based on frequency
            if ($frequency === 'day') {
                $expires->add(new DateInterval('P' . $duration . 'D'));
            } elseif ($frequency === 'week') {
                $expires->add(new DateInterval('P' . ($duration * 7) . 'D'));
            } elseif ($frequency === 'month') {
                $expires->add(new DateInterval('P' . $duration . 'M'));
            } elseif ($frequency === 'year') {
                $expires->add(new DateInterval('P' . $duration . 'Y'));
            }
            
            if ($now > $expires) {
                return [
                    'status' => 'expired',
                    'expires' => $expires->format('Y-m-d H:i:s')
                ];
            }
            
            return [
                'status' => 'active',
                'expires' => $expires->format('Y-m-d H:i:s')
            ];
        }
    }
    
    // Unlimited subscription
    return [
        'status' => 'active',
        'expires' => null
    ];
}

// Main execution
try {
    // Validate input
    $license_key = validateInput();
    
    // Connect to database
    $db = new mysqli(DB_HOSTNAME, DB_USERNAME, DB_PASSWORD, DB_DATABASE);
    
    if ($db->connect_error) {
        sendResponse([
            'success' => false,
            'valid' => false,
            'message' => 'Database connection failed'
        ], 500);
    }
    
    $db->set_charset('utf8');
    
    // Query subscription by license key
    $query = "
        SELECT 
            os.order_subscription_id,
            os.order_id,
            os.product_id,
            os.license_key,
            os.frequency,
            os.duration,
            sp.subscription_plan_id,
            spd.name as plan_name,
            p.model as product_model,
            pd.name as product_name,
            o.date_added
        FROM oc_order_subscription os
        LEFT JOIN oc_subscription_plan sp ON os.subscription_plan_id = sp.subscription_plan_id
        LEFT JOIN oc_subscription_plan_description spd ON sp.subscription_plan_id = spd.subscription_plan_id AND spd.language_id = 1
        LEFT JOIN oc_product p ON os.product_id = p.product_id
        LEFT JOIN oc_product_description pd ON p.product_id = pd.product_id AND pd.language_id = 1
        LEFT JOIN oc_order o ON os.order_id = o.order_id
        WHERE os.license_key = ?
        LIMIT 1
    ";
    
    $stmt = $db->prepare($query);
    $stmt->bind_param('s', $license_key);
    $stmt->execute();
    $result = $stmt->get_result();
    
    if ($result->num_rows === 0) {
        sendResponse([
            'success' => false,
            'valid' => false,
            'license_key' => $license_key,
            'message' => 'License key not found'
        ], 404);
    }
    
    $subscription = $result->fetch_assoc();
    
    // Get subscription status
    $status_info = getSubscriptionStatus($subscription);
    
    // Get modules for plan
    $modules = getModulesForTier($subscription['product_id'], $subscription['subscription_plan_id']);
    
    // Prepare response
    $response = [
        'success' => true,
        'valid' => $status_info['status'] === 'active',
        'license_key' => $license_key,
        'plan' => $subscription['plan_name'],
        'plan_id' => (int)$subscription['subscription_plan_id'],
        'product' => $subscription['product_name'],
        'product_id' => (int)$subscription['product_id'],
        'product_model' => $subscription['product_model'],
        'modules' => $modules,
        'order_id' => (int)$subscription['order_id'],
        'created' => $subscription['date_added'],
        'status' => $status_info['status'],
        'message' => $status_info['status'] === 'active' ? 'License is valid and active' : 'License has expired'
    ];
    
    // Add expiration date if exists
    if ($status_info['expires']) {
        $response['expires'] = $status_info['expires'];
    }
    
    sendResponse($response, 200);
    
} catch (Exception $e) {
    sendResponse([
        'success' => false,
        'valid' => false,
        'message' => 'Internal server error: ' . $e->getMessage()
    ], 500);
} finally {
    if (isset($db)) {
        $db->close();
    }
}
