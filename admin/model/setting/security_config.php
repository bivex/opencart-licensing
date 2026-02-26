<?php
namespace Opencart\Admin\Model\Setting;

class SecurityConfig extends \Opencart\System\Engine\Model {
	/**
	 * Get all security configs grouped by group
	 */
	public function getSecurityConfigs(): array {
		$query = $this->db->query("
			SELECT * FROM `" . DB_PREFIX . "security_config` 
			ORDER BY config_group, config_key
		");
		
		$grouped = [];
		foreach ($query->rows as $row) {
			$group = $row['config_group'];
			if (!isset($grouped[$group])) {
				$grouped[$group] = [];
			}
			$grouped[$group][] = $row;
		}
		
		return $grouped;
	}
	
	/**
	 * Get single config value
	 */
	public function getSecurityConfig(string $key): ?array {
		$query = $this->db->query("
			SELECT * FROM `" . DB_PREFIX . "security_config` 
			WHERE config_key = '" . $this->db->escape($key) . "'
		");
		
		return $query->num_rows ? $query->row : null;
	}
	
	/**
	 * Update config value
	 */
	public function updateSecurityConfig(string $key, string $value): void {
		$this->db->query("
			UPDATE `" . DB_PREFIX . "security_config` 
			SET config_value = '" . $this->db->escape($value) . "',
			    date_modified = NOW()
			WHERE config_key = '" . $this->db->escape($key) . "'
		");
	}
	
	/**
	 * Update multiple configs at once
	 */
	public function updateMultipleConfigs(array $configs): void {
		foreach ($configs as $key => $value) {
			$this->updateSecurityConfig($key, (string)$value);
		}
	}
	
	/**
	 * Reset to defaults
	 */
	public function resetToDefaults(): void {
		$defaults = [
			'trial_max_activations_per_ip' => 5,
			'trial_rate_limit_window_hours' => 24,
			'trial_rate_limit_cleanup_hours' => 48,
			'trial_fingerprint_ip_window_days' => 90,
			'risk_threshold_block' => 30,
			'risk_threshold_warn' => 15,
			'risk_weight_machine_id' => 40,
			'risk_weight_hardware_hash' => 40,
			'risk_weight_email' => 35,
			'risk_weight_customer_id' => 35,
			'risk_weight_disposable_email' => 30,
			'risk_weight_rate_limit' => 25,
			'risk_weight_vpn_ip' => 20,
			'risk_weight_ip' => 15,
			'cert_validity_days' => 365,
			'nonce_window_seconds' => 60,
			'nonce_cleanup_probability' => 5,
			'heartbeat_interval_seconds' => 3600,
			'heartbeat_grace_hours' => 72,
			'heartbeat_warn_after_missed' => 3,
			'heartbeat_suspend_after_missed' => 24,
			'heartbeat_kill_after_missed' => 72,
		];
		
		$this->updateMultipleConfigs($defaults);
	}
}
