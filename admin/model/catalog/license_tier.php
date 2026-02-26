<?php
namespace Opencart\Admin\Model\Catalog;
/**
 * Class License Tier
 *
 * Can be loaded using $this->load->model('catalog/license_tier');
 *
 * @package Opencart\Admin\Model\Catalog
 */
class LicenseTier extends \Opencart\System\Engine\Model {
	/**
	 * Add License Tier
	 *
	 * @param array<string, mixed> $data
	 * @return int license_tier_id
	 */
	public function addLicenseTier(array $data): int {
		$this->db->query("INSERT INTO `" . DB_PREFIX . "license_tier` SET 
			`product_id` = '" . (int)$data['product_id'] . "',
			`subscription_plan_id` = '" . (int)$data['subscription_plan_id'] . "',
			`tier_name` = '" . $this->db->escape($data['tier_name']) . "',
			`tier_label` = '" . $this->db->escape($data['tier_label']) . "',
			`max_devices` = '" . (int)$data['max_devices'] . "',
			`features` = '" . $this->db->escape(isset($data['features']) ? json_encode($data['features']) : '[]') . "',
			`badge` = '" . $this->db->escape($data['badge'] ?? '') . "',
			`highlight` = '" . (int)($data['highlight'] ?? 0) . "',
			`sort_order` = '" . (int)($data['sort_order'] ?? 0) . "'");

		$license_tier_id = $this->db->getLastId();
		
		// Add tier modules if provided
		if (!empty($data['modules']) && is_array($data['modules'])) {
			$this->setTierModules($license_tier_id, $data['modules']);
		}
		
		return $license_tier_id;
	}

	/**
	 * Edit License Tier
	 *
	 * @param int $license_tier_id
	 * @param array<string, mixed> $data
	 * @return void
	 */
	public function editLicenseTier(int $license_tier_id, array $data): void {
		$this->db->query("UPDATE `" . DB_PREFIX . "license_tier` SET 
			`product_id` = '" . (int)$data['product_id'] . "',
			`subscription_plan_id` = '" . (int)$data['subscription_plan_id'] . "',
			`tier_name` = '" . $this->db->escape($data['tier_name']) . "',
			`tier_label` = '" . $this->db->escape($data['tier_label']) . "',
			`max_devices` = '" . (int)$data['max_devices'] . "',
			`features` = '" . $this->db->escape(isset($data['features']) ? json_encode($data['features']) : '[]') . "',
			`badge` = '" . $this->db->escape($data['badge'] ?? '') . "',
			`highlight` = '" . (int)($data['highlight'] ?? 0) . "',
			`sort_order` = '" . (int)($data['sort_order'] ?? 0) . "'
		WHERE `license_tier_id` = '" . (int)$license_tier_id . "'");
		
		// Update tier modules if provided
		if (isset($data['modules']) && is_array($data['modules'])) {
			$this->setTierModules($license_tier_id, $data['modules']);
		}
	}

	/**
	 * Delete License Tier
	 *
	 * @param int $license_tier_id
	 * @return void
	 */
	public function deleteLicenseTier(int $license_tier_id): void {
		$this->db->query("DELETE FROM `" . DB_PREFIX . "license_tier` WHERE `license_tier_id` = '" . (int)$license_tier_id . "'");
	}

	/**
	 * Get License Tier
	 *
	 * @param int $license_tier_id
	 * @return array<string, mixed>
	 */
	public function getLicenseTier(int $license_tier_id): array {
		$query = $this->db->query("SELECT * FROM `" . DB_PREFIX . "license_tier` WHERE `license_tier_id` = '" . (int)$license_tier_id . "'");

		if ($query->num_rows) {
			$tier = $query->row;
			$tier['features'] = json_decode($tier['features'], true) ?: [];
			$tier['modules'] = $this->getTierModules($license_tier_id);
			return $tier;
		}

		return [];
	}

	/**
	 * Get License Tiers
	 *
	 * @param array<string, mixed> $data
	 * @return array<int, array<string, mixed>>
	 */
	public function getLicenseTiers(array $data = []): array {
		$sql = "SELECT lt.*, 
			pd.name AS product_name, 
			spd.name AS subscription_plan_name,
			sp.frequency,
			sp.cycle
		FROM `" . DB_PREFIX . "license_tier` lt
		LEFT JOIN `" . DB_PREFIX . "product_description` pd ON (lt.product_id = pd.product_id AND pd.language_id = '" . (int)$this->config->get('config_language_id') . "')
		LEFT JOIN `" . DB_PREFIX . "subscription_plan_description` spd ON (lt.subscription_plan_id = spd.subscription_plan_id AND spd.language_id = '" . (int)$this->config->get('config_language_id') . "')
		LEFT JOIN `" . DB_PREFIX . "subscription_plan` sp ON (lt.subscription_plan_id = sp.subscription_plan_id)
		WHERE 1=1";

		if (!empty($data['filter_product_id'])) {
			$sql .= " AND lt.product_id = '" . (int)$data['filter_product_id'] . "'";
		}

		if (!empty($data['filter_tier_name'])) {
			$sql .= " AND lt.tier_name LIKE '%" . $this->db->escape($data['filter_tier_name']) . "%'";
		}

		$sort_data = [
			'lt.license_tier_id',
			'lt.product_id',
			'pd.name',
			'lt.tier_label',
			'lt.sort_order'
		];

		if (isset($data['sort']) && in_array($data['sort'], $sort_data)) {
			$sql .= " ORDER BY " . $data['sort'];
		} else {
			$sql .= " ORDER BY pd.name, lt.sort_order";
		}

		if (isset($data['order']) && ($data['order'] == 'DESC')) {
			$sql .= " DESC";
		} else {
			$sql .= " ASC";
		}

		if (isset($data['start']) || isset($data['limit'])) {
			if ($data['start'] < 0) {
				$data['start'] = 0;
			}

			if ($data['limit'] < 1) {
				$data['limit'] = 20;
			}

			$sql .= " LIMIT " . (int)$data['start'] . "," . (int)$data['limit'];
		}

		$query = $this->db->query($sql);

		$results = [];
		foreach ($query->rows as $row) {
			$row['features'] = json_decode($row['features'], true) ?: [];
			
			// Get related coupons for this product and subscription type
			$row['coupons'] = $this->getCouponsForProduct((int)$row['product_id'], $row['frequency'] ?? '');
			
			$results[] = $row;
		}

		return $results;
	}

	/**
	 * Get Coupons For Product and Subscription Type
	 *
	 * @param int $product_id
	 * @param string $frequency Subscription frequency: 'month' or 'year'
	 * @return array<int, array<string, mixed>>
	 */
	public function getCouponsForProduct(int $product_id, string $frequency = ''): array {
		$sql = "SELECT c.coupon_id, c.code, c.name, c.type, c.discount, c.status
		FROM `" . DB_PREFIX . "coupon_product` cp
		JOIN `" . DB_PREFIX . "coupon` c ON cp.coupon_id = c.coupon_id
		WHERE cp.product_id = '" . (int)$product_id . "' AND c.status = 1";

		// Filter coupons by subscription type
		if ($frequency == 'month') {
			$sql .= " AND c.code LIKE 'MONTHLY%'";
		} elseif ($frequency == 'year') {
			$sql .= " AND c.code LIKE 'ANNUAL%'";
		}

		$sql .= " ORDER BY c.code ASC";

		$query = $this->db->query($sql);

		return $query->rows;
	}

	/**
	 * Get Total License Tiers
	 *
	 * @param array<string, mixed> $data
	 * @return int
	 */
	public function getTotalLicenseTiers(array $data = []): int {
		$sql = "SELECT COUNT(*) AS total FROM `" . DB_PREFIX . "license_tier` lt";

		if (!empty($data['filter_product_id'])) {
			$sql .= " WHERE lt.product_id = '" . (int)$data['filter_product_id'] . "'";
		}

		$query = $this->db->query($sql);

		return (int)$query->row['total'];
	}

	/**
	 * Get License Tiers By Product
	 *
	 * @param int $product_id
	 * @return array<int, array<string, mixed>>
	 */
	public function getLicenseTiersByProduct(int $product_id): array {
		$query = $this->db->query("SELECT lt.*, 
			spd.name AS subscription_plan_name,
			sp.frequency,
			sp.cycle
		FROM `" . DB_PREFIX . "license_tier` lt
		LEFT JOIN `" . DB_PREFIX . "subscription_plan_description` spd ON (lt.subscription_plan_id = spd.subscription_plan_id AND spd.language_id = '" . (int)$this->config->get('config_language_id') . "')
		LEFT JOIN `" . DB_PREFIX . "subscription_plan` sp ON (lt.subscription_plan_id = sp.subscription_plan_id)
		WHERE lt.product_id = '" . (int)$product_id . "'
		ORDER BY lt.sort_order ASC");

		$results = [];
		foreach ($query->rows as $row) {
			$row['features'] = json_decode($row['features'], true) ?: [];
			
			// Get related coupons for this product and subscription type
			$row['coupons'] = $this->getCouponsForProduct((int)$product_id, $row['frequency'] ?? '');
			
			$results[] = $row;
		}

		return $results;
	}
	
	// ========== MODULE MANAGEMENT ==========
	
	/**
	 * Get all available license modules
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public function getAllModules(): array {
		$query = $this->db->query("SELECT * FROM `" . DB_PREFIX . "license_module` 
			WHERE status = 1 
			ORDER BY sort_order ASC, module_name ASC");
		
		return $query->rows;
	}
	
	/**
	 * Get modules assigned to a tier
	 *
	 * @param int $license_tier_id
	 * @return array<int, int> Array of license_module_id values
	 */
	public function getTierModules(int $license_tier_id): array {
		$query = $this->db->query("SELECT license_module_id FROM `" . DB_PREFIX . "tier_module` 
			WHERE license_tier_id = '" . (int)$license_tier_id . "'");
		
		$modules = [];
		foreach ($query->rows as $row) {
			$modules[] = (int)$row['license_module_id'];
		}
		
		return $modules;
	}
	
	/**
	 * Get module details for a tier (with names, codes, etc.)
	 *
	 * @param int $license_tier_id
	 * @return array<int, array<string, mixed>>
	 */
	public function getTierModuleDetails(int $license_tier_id): array {
		$query = $this->db->query("SELECT lm.* 
			FROM `" . DB_PREFIX . "tier_module` tm
			JOIN `" . DB_PREFIX . "license_module` lm ON tm.license_module_id = lm.license_module_id
			WHERE tm.license_tier_id = '" . (int)$license_tier_id . "'
			ORDER BY lm.sort_order ASC");
		
		return $query->rows;
	}
	
	/**
	 * Set modules for a tier (replaces existing)
	 *
	 * @param int $license_tier_id
	 * @param array<int, int> $module_ids Array of license_module_id values
	 * @return void
	 */
	public function setTierModules(int $license_tier_id, array $module_ids): void {
		// Delete existing modules
		$this->db->query("DELETE FROM `" . DB_PREFIX . "tier_module` 
			WHERE license_tier_id = '" . (int)$license_tier_id . "'");
		
		// Insert new modules
		foreach ($module_ids as $module_id) {
			$this->db->query("INSERT INTO `" . DB_PREFIX . "tier_module` SET 
				license_tier_id = '" . (int)$license_tier_id . "',
				license_module_id = '" . (int)$module_id . "'");
		}
	}
}
