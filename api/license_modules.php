<?php
/**
 * License Modules Helper
 * 
 * Replaces hardcoded module logic from LicenseKeyGenerator::getModulesForPlan()
 * with database-driven module assignment
 */

/**
 * Get database connection
 */
function getModuleDB() {
    static $db = null;
    if ($db === null) {
        $db = new mysqli(DB_HOSTNAME, DB_USERNAME, DB_PASSWORD, DB_DATABASE);
        if ($db->connect_error) {
            throw new Exception('Database connection failed: ' . $db->connect_error);
        }
        $db->set_charset('utf8mb4');
    }
    return $db;
}

/**
 * Get modules for a tier based on product_id and subscription_plan_id
 *
 * @param int $product_id
 * @param int $subscription_plan_id
 * @return array Array of module codes (e.g., ['chat', 'email', 'documents'])
 */
function getModulesForTier(int $product_id, int $subscription_plan_id): array {
    $db = getModuleDB();
    
    $stmt = $db->prepare("
        SELECT lm.module_code, lm.module_name
        FROM oc_tier_module tm
        JOIN oc_license_module lm ON tm.license_module_id = lm.license_module_id
        JOIN oc_license_tier lt ON tm.license_tier_id = lt.license_tier_id
        WHERE lt.product_id = ? 
          AND lt.subscription_plan_id = ?
          AND lm.status = 1
        ORDER BY lm.sort_order ASC
    ");
    
    $stmt->bind_param('ii', $product_id, $subscription_plan_id);
    $stmt->execute();
    $result = $stmt->get_result();
    
    $modules = [];
    $has_all = false;
    
    while ($row = $result->fetch_assoc()) {
        if ($row['module_code'] === 'ALL') {
            $has_all = true;
            break;
        }
        $modules[] = $row['module_code'];
    }
    
    // If 'ALL' module is assigned, return all available module codes
    if ($has_all) {
        $all_modules_stmt = $db->query("
            SELECT module_code 
            FROM oc_license_module 
            WHERE status = 1 AND module_code != 'ALL'
            ORDER BY sort_order ASC
        ");
        
        $modules = ['ALL'];
        while ($row = $all_modules_stmt->fetch_assoc()) {
            $modules[] = $row['module_code'];
        }
    }
    
    // Fallback to legacy logic if no modules found
    if (empty($modules)) {
        return getModulesForPlan_Legacy($product_id, $subscription_plan_id);
    }
    
    return $modules;
}

/**
 * Legacy fallback - uses plan name pattern matching
 * This is kept for backward compatibility with plans that don't have tier assigned yet
 *
 * @param int $product_id
 * @param int $subscription_plan_id
 * @return array
 */
function getModulesForPlan_Legacy(int $product_id, int $subscription_plan_id): array {
    $db = getModuleDB();
    
    // Get plan name
    $stmt = $db->prepare("
        SELECT spd.name 
        FROM oc_subscription_plan sp
        JOIN oc_subscription_plan_description spd ON sp.subscription_plan_id = spd.subscription_plan_id
        WHERE sp.subscription_plan_id = ?
        LIMIT 1
    ");
    
    $stmt->bind_param('i', $subscription_plan_id);
    $stmt->execute();
    $result = $stmt->get_result();
    
    if ($row = $result->fetch_assoc()) {
        $plan_name = strtolower($row['name']);
        
        // Ultimate plans - full access
        if (stripos($plan_name, 'ultimate') !== false) {
            if (stripos($plan_name, 'annual') !== false || stripos($plan_name, 'year') !== false) {
                return ['ALL', 'lifetime_updates', 'priority_support', 'custom_branding'];
            }
            return ['ALL', 'priority_support'];
        }
        
        // Pro plans - advanced features
        if (stripos($plan_name, 'pro') !== false) {
            if (stripos($plan_name, 'annual') !== false || stripos($plan_name, 'year') !== false) {
                return ['chat', 'email', 'documents', 'backup', 'analytics', 'api', 'priority_support'];
            }
            return ['chat', 'email', 'documents', 'backup', 'analytics', 'api'];
        }
        
        // Basic plans - essential features
        if (stripos($plan_name, 'basic') !== false) {
            if (stripos($plan_name, 'annual') !== false || stripos($plan_name, 'year') !== false) {
                return ['chat', 'email', 'documents', 'backup'];
            }
            return ['chat', 'email', 'documents'];
        }
        
        // Trial plans - limited features
        if (stripos($plan_name, 'trial') !== false) {
            return ['chat', 'email'];
        }
        
        // Monthly/Annual subscription (no tier specified) - basic access
        if (stripos($plan_name, 'monthly') !== false || stripos($plan_name, 'annual') !== false) {
            if (stripos($plan_name, 'annual') !== false || stripos($plan_name, 'year') !== false) {
                return ['chat', 'email', 'documents', 'backup'];
            }
            return ['chat', 'email', 'documents'];
        }
    }
    
    // Default - basic access
    return ['chat', 'documents'];
}

/**
 * Get module details for display
 *
 * @param array $module_codes Array of module codes
 * @return array Array of module details with name, description, icon
 */
function getModuleDetails(array $module_codes): array {
    if (empty($module_codes)) {
        return [];
    }
    
    $db = getModuleDB();
    $placeholders = implode(',', array_fill(0, count($module_codes), '?'));
    
    $stmt = $db->prepare("
        SELECT module_code, module_name, description, icon
        FROM oc_license_module
        WHERE module_code IN ($placeholders) AND status = 1
        ORDER BY sort_order ASC
    ");
    
    $types = str_repeat('s', count($module_codes));
    $stmt->bind_param($types, ...$module_codes);
    $stmt->execute();
    
    $result = $stmt->get_result();
    $details = [];
    
    while ($row = $result->fetch_assoc()) {
        $details[] = $row;
    }
    
    return $details;
}
