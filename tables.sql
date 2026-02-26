-- ═══════════════════════════════════════════════════════════════════════════════
-- OpenCart License Management Integration - Database Schema
-- Version: 4.1.0.3
-- Description: Tables for license key management, activation tracking, and abuse prevention
-- ═══════════════════════════════════════════════════════════════════════════════

-- ═══════════════════════════════════════════════════════════════════════════════
-- LICENSE ACTIVATIONS
-- ═══════════════════════════════════════════════════════════════════════════════
DROP TABLE IF EXISTS `oc_license_activation`;
CREATE TABLE `oc_license_activation` (
  `activation_id` int(11) NOT NULL AUTO_INCREMENT,
  `license_key` varchar(255) NOT NULL,
  `order_subscription_id` int(11) DEFAULT NULL,
  `product_id` int(11) NOT NULL,
  `customer_id` int(11) DEFAULT NULL,
  `subscription_plan_id` int(11) DEFAULT NULL,
  `machine_id` varchar(255) DEFAULT NULL COMMENT 'Hardware ID from client app',
  `ip_address` varchar(45) DEFAULT NULL,
  `user_agent` text DEFAULT NULL,
  `activated_version` varchar(20) DEFAULT NULL,
  `activated_version_code` int(11) DEFAULT NULL COMMENT 'For version locking',
  `max_version_code` int(11) DEFAULT NULL COMMENT 'Maximum allowed version',
  `subscription_start` date DEFAULT NULL,
  `subscription_end` date DEFAULT NULL,
  `status` enum('active','expired','revoked','suspended','deactivated') NOT NULL DEFAULT 'active',
  `activations_count` int(11) NOT NULL DEFAULT 1,
  `max_activations` int(11) NOT NULL DEFAULT 1,
  `last_check` datetime DEFAULT NULL,
  `last_heartbeat` datetime DEFAULT NULL,
  `heartbeat_count` int(11) NOT NULL DEFAULT 0,
  `heartbeat_failures` int(11) NOT NULL DEFAULT 0,
  `cert_id` int(11) DEFAULT NULL,
  `cert_fingerprint` varchar(64) DEFAULT NULL,
  `cert_revoked` tinyint(1) NOT NULL DEFAULT 0,
  `requires_mtls` tinyint(1) NOT NULL DEFAULT 0,
  `sync_token` varchar(255) DEFAULT NULL COMMENT 'Stateful sync token for anti-snapshot',
  `grace_deadline` datetime DEFAULT NULL,
  `date_added` datetime NOT NULL DEFAULT current_timestamp(),
  `date_modified` datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`activation_id`),
  UNIQUE KEY `license_key` (`license_key`),
  KEY `idx_machine` (`machine_id`),
  KEY `idx_customer` (`customer_id`),
  KEY `idx_product` (`product_id`),
  KEY `idx_status` (`status`),
  KEY `idx_subscription` (`subscription_plan_id`),
  KEY `idx_cert` (`cert_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='License activation records with device tracking';

-- ═══════════════════════════════════════════════════════════════════════════════
-- LICENSE MODULES (Features)
-- ═══════════════════════════════════════════════════════════════════════════════
DROP TABLE IF EXISTS `oc_license_module`;
CREATE TABLE `oc_license_module` (
  `license_module_id` int(11) NOT NULL AUTO_INCREMENT,
  `module_code` varchar(100) NOT NULL,
  `module_name` varchar(255) NOT NULL,
  `description` text DEFAULT NULL,
  `icon` varchar(100) DEFAULT NULL,
  `sort_order` int(3) NOT NULL DEFAULT 0,
  `status` tinyint(1) NOT NULL DEFAULT 1,
  `date_added` datetime NOT NULL DEFAULT current_timestamp(),
  `date_modified` datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`license_module_id`),
  UNIQUE KEY `module_code` (`module_code`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Available license modules/features';

-- Default modules
INSERT INTO `oc_license_module` (`license_module_id`, `module_code`, `module_name`, `description`, `icon`, `sort_order`, `status`) VALUES
(1, 'ALL', 'All Features', 'Full access to all features', 'fa-star', 0, 1),
(2, 'chat', 'Live Chat', 'Real-time chat support', 'fa-comments', 1, 1),
(3, 'email', 'Email Support', 'Email and ticketing system', 'fa-envelope', 2, 1),
(4, 'documents', 'Document Management', 'Document storage and sharing', 'fa-folder', 3, 1),
(5, 'backup', 'Automated Backup', 'Automatic data backup', 'fa-cloud-download-alt', 4, 1),
(6, 'analytics', 'Advanced Analytics', 'Detailed analytics and reporting', 'fa-chart-line', 5, 1),
(7, 'api', 'API Access', 'Full REST API access', 'fa-code', 6, 1),
(8, 'priority_support', 'Priority Support', '24/7 priority customer support', 'fa-headset', 7, 1),
(9, 'custom_branding', 'Custom Branding', 'White-label options', 'fa-paint-brush', 8, 1),
(10, 'lifetime_updates', 'Lifetime Updates', 'Free updates for lifetime', 'fa-sync-alt', 9, 1);

-- ═══════════════════════════════════════════════════════════════════════════════
-- LICENSE TIERS
-- ═══════════════════════════════════════════════════════════════════════════════
DROP TABLE IF EXISTS `oc_license_tier`;
CREATE TABLE `oc_license_tier` (
  `license_tier_id` int(11) NOT NULL AUTO_INCREMENT,
  `product_id` int(11) NOT NULL,
  `subscription_plan_id` int(11) NOT NULL,
  `tier_name` varchar(50) NOT NULL,
  `tier_label` varchar(100) NOT NULL,
  `max_devices` int(11) NOT NULL DEFAULT 1,
  `features` text DEFAULT NULL COMMENT 'JSON array of available features',
  `badge` varchar(50) DEFAULT NULL COMMENT 'popular, best_value, free_trial',
  `highlight` tinyint(1) NOT NULL DEFAULT 0,
  `sort_order` int(3) NOT NULL DEFAULT 0,
  PRIMARY KEY (`license_tier_id`),
  KEY `idx_product` (`product_id`),
  KEY `idx_subscription` (`subscription_plan_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Product license tiers with device limits';

-- ═══════════════════════════════════════════════════════════════════════════════
-- TIER MODULE MAPPING (Junction Table)
-- ═══════════════════════════════════════════════════════════════════════════════
DROP TABLE IF EXISTS `oc_tier_module`;
CREATE TABLE `oc_tier_module` (
  `tier_module_id` int(11) NOT NULL AUTO_INCREMENT,
  `license_tier_id` int(11) NOT NULL,
  `license_module_id` int(11) NOT NULL,
  PRIMARY KEY (`tier_module_id`),
  UNIQUE KEY `tier_module` (`license_tier_id`,`license_module_id`),
  KEY `license_tier_id` (`license_tier_id`),
  KEY `license_module_id` (`license_module_id`),
  CONSTRAINT `fk_tier_module_module` FOREIGN KEY (`license_module_id`) REFERENCES `oc_license_module` (`license_module_id`) ON DELETE CASCADE,
  CONSTRAINT `fk_tier_module_tier` FOREIGN KEY (`license_tier_id`) REFERENCES `oc_license_tier` (`license_tier_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='Junction table linking tiers to modules';

-- ═══════════════════════════════════════════════════════════════════════════════
-- CLIENT CERTIFICATES (mTLS)
-- ═══════════════════════════════════════════════════════════════════════════════
DROP TABLE IF EXISTS `oc_client_certificate`;
CREATE TABLE `oc_client_certificate` (
  `cert_id` int(11) NOT NULL AUTO_INCREMENT,
  `license_key` varchar(255) NOT NULL,
  `machine_id` varchar(255) DEFAULT NULL,
  `hardware_hash` varchar(64) DEFAULT NULL,
  `serial_number` varchar(255) NOT NULL,
  `fingerprint_sha256` varchar(64) NOT NULL,
  `subject_cn` varchar(255) NOT NULL,
  `not_before` datetime NOT NULL,
  `not_after` datetime NOT NULL,
  `status` enum('active','revoked','expired') NOT NULL DEFAULT 'active',
  `revoked_at` datetime DEFAULT NULL,
  `revocation_reason` varchar(255) DEFAULT NULL,
  `issued_ip` varchar(45) DEFAULT NULL,
  `last_used_at` datetime DEFAULT NULL,
  `last_used_ip` varchar(45) DEFAULT NULL,
  `use_count` int(11) NOT NULL DEFAULT 0,
  `date_added` datetime NOT NULL DEFAULT current_timestamp(),
  `date_modified` datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`cert_id`),
  UNIQUE KEY `serial_number` (`serial_number`),
  UNIQUE KEY `fingerprint_sha256` (`fingerprint_sha256`),
  KEY `idx_license` (`license_key`),
  KEY `idx_machine` (`machine_id`),
  KEY `idx_status` (`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='mTLS client certificates for license authentication';

-- ═══════════════════════════════════════════════════════════════════════════════
-- TRIAL FINGERPRINTS (Abuse Prevention)
-- ═══════════════════════════════════════════════════════════════════════════════
DROP TABLE IF EXISTS `oc_trial_fingerprint`;
CREATE TABLE `oc_trial_fingerprint` (
  `fingerprint_id` int(11) NOT NULL AUTO_INCREMENT,
  `product_id` int(11) NOT NULL,
  `machine_id` varchar(255) NOT NULL COMMENT 'Hardware ID from client app',
  `hardware_hash` varchar(64) DEFAULT NULL COMMENT 'SHA256 of CPU+Motherboard+HDD serial',
  `ip_address` varchar(45) NOT NULL,
  `user_agent` text DEFAULT NULL,
  `accept_language` varchar(100) DEFAULT NULL,
  `timezone` varchar(50) DEFAULT NULL,
  `customer_id` int(11) NOT NULL COMMENT 'Original customer who used trial',
  `email_raw` varchar(96) NOT NULL COMMENT 'Original email as entered',
  `email_normalized` varchar(96) NOT NULL COMMENT 'Normalized: lowered, stripped dots/+tags for gmail',
  `phone_hash` varchar(64) DEFAULT NULL COMMENT 'SHA256 of phone number if available',
  `license_key` varchar(255) NOT NULL COMMENT 'Trial license key used',
  `order_subscription_id` int(11) NOT NULL,
  `subscription_plan_id` int(11) NOT NULL,
  `trial_started` date NOT NULL,
  `trial_ended` date DEFAULT NULL,
  `blocked_attempts` int(11) NOT NULL DEFAULT 0 COMMENT 'Number of blocked re-trial attempts',
  `last_blocked_at` datetime DEFAULT NULL,
  `last_blocked_ip` varchar(45) DEFAULT NULL,
  `last_blocked_machine` varchar(255) DEFAULT NULL,
  `last_blocked_email` varchar(96) DEFAULT NULL,
  `status` enum('active','expired','converted','blocked') NOT NULL DEFAULT 'active',
  `risk_score` int(11) NOT NULL DEFAULT 0,
  `date_added` datetime NOT NULL DEFAULT current_timestamp(),
  `date_modified` datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`fingerprint_id`),
  KEY `idx_machine_product` (`machine_id`,`product_id`),
  KEY `idx_hardware_hash` (`hardware_hash`),
  KEY `idx_email_normalized_product` (`email_normalized`,`product_id`),
  KEY `idx_ip_product` (`ip_address`,`product_id`),
  KEY `idx_customer` (`customer_id`),
  KEY `idx_license_key` (`license_key`),
  KEY `idx_status` (`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Tracks trial usage fingerprints to prevent abuse/recycling';

-- ═══════════════════════════════════════════════════════════════════════════════
-- TRIAL ABUSE LOG
-- ═══════════════════════════════════════════════════════════════════════════════
DROP TABLE IF EXISTS `oc_trial_abuse_log`;
CREATE TABLE `oc_trial_abuse_log` (
  `log_id` int(11) NOT NULL AUTO_INCREMENT,
  `product_id` int(11) NOT NULL,
  `license_key` varchar(255) DEFAULT NULL COMMENT 'New trial key being attempted',
  `machine_id` varchar(255) DEFAULT NULL,
  `hardware_hash` varchar(64) DEFAULT NULL,
  `ip_address` varchar(45) DEFAULT NULL,
  `email_raw` varchar(96) DEFAULT NULL,
  `email_normalized` varchar(96) DEFAULT NULL,
  `customer_id` int(11) DEFAULT NULL COMMENT 'New customer attempting',
  `match_type` enum('machine_id','hardware_hash','email','ip','customer_id','disposable_email','vpn_ip','rate_limit','multi') NOT NULL,
  `matched_fingerprint_id` int(11) DEFAULT NULL COMMENT 'Original fingerprint that matched',
  `original_customer_id` int(11) DEFAULT NULL COMMENT 'Original trial customer',
  `original_license_key` varchar(255) DEFAULT NULL,
  `severity` enum('warning','blocked','ban') NOT NULL DEFAULT 'blocked',
  `details` text DEFAULT NULL COMMENT 'JSON with match details',
  `risk_score` int(11) NOT NULL DEFAULT 0,
  `date_added` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`log_id`),
  KEY `idx_ip` (`ip_address`),
  KEY `idx_machine` (`machine_id`),
  KEY `idx_date` (`date_added`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Audit log of trial abuse attempts';

-- ═══════════════════════════════════════════════════════════════════════════════
-- REQUEST NONCE (API Replay Protection)
-- ═══════════════════════════════════════════════════════════════════════════════
DROP TABLE IF EXISTS `oc_request_nonce`;
CREATE TABLE `oc_request_nonce` (
  `nonce_id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  `nonce` varchar(64) NOT NULL,
  `timestamp_used` int(10) unsigned NOT NULL,
  `ip_address` varchar(45) DEFAULT NULL,
  `date_added` datetime DEFAULT current_timestamp(),
  PRIMARY KEY (`nonce_id`),
  UNIQUE KEY `nonce` (`nonce`),
  KEY `idx_timestamp` (`timestamp_used`),
  KEY `idx_nonce` (`nonce`),
  KEY `idx_date_added` (`date_added`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='API replay protection with nonce tracking';

-- ═══════════════════════════════════════════════════════════════════════════════
-- EXTEND EXISTING OPENCART TABLES
-- ═══════════════════════════════════════════════════════════════════════════════

-- Add license_key to order subscriptions (if not exists)
ALTER TABLE `oc_order_subscription`
ADD COLUMN IF NOT EXISTS `license_key` varchar(255) DEFAULT NULL COMMENT 'Auto-generated license key' AFTER `order_subscription_id`,
ADD INDEX IF NOT EXISTS `idx_license_key` (`license_key`);

-- ═══════════════════════════════════════════════════════════════════════════════
-- USER GROUP PERMISSIONS
-- ═══════════════════════════════════════════════════════════════════════════════

-- Add license management permissions to Administrator group (user_group_id = 1)
UPDATE `oc_user_group`
SET `permission` = JSON_SET(
    COALESCE(`permission`, '{}'),
    '$.access[999]', 'catalog/license_tier',
    '$.modify[999]', 'catalog/license_tier'
)
WHERE `user_group_id` = 1;

-- ═══════════════════════════════════════════════════════════════════════════════
-- INDEX NOTES
-- ═══════════════════════════════════════════════════════════════════════════════
-- All indexes are optimized for common query patterns:
-- - License lookups by key, machine_id, customer_id
-- - Trial abuse detection by machine_id, hardware_hash, email, IP
-- - Certificate lookups by fingerprint, serial number
-- - Status-based filtering for dashboard queries
-- ═══════════════════════════════════════════════════════════════════════════════
