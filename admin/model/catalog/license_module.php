<?php
namespace Opencart\Admin\Model\Catalog;

class LicenseModule extends \Opencart\System\Engine\Model {
	public function addLicenseModule(array $data): int {
		$this->db->query("INSERT INTO `" . DB_PREFIX . "license_module` SET 
			`module_code` = '" . $this->db->escape($data['module_code']) . "',
			`module_name` = '" . $this->db->escape($data['module_name']) . "',
			`description` = '" . $this->db->escape($data['description'] ?? '') . "',
			`icon` = '" . $this->db->escape($data['icon'] ?? '') . "',
			`sort_order` = '" . (int)($data['sort_order'] ?? 0) . "',
			`status` = '" . (int)($data['status'] ?? 1) . "'");

		return $this->db->getLastId();
	}

	public function editLicenseModule(int $license_module_id, array $data): void {
		$this->db->query("UPDATE `" . DB_PREFIX . "license_module` SET 
			`module_code` = '" . $this->db->escape($data['module_code']) . "',
			`module_name` = '" . $this->db->escape($data['module_name']) . "',
			`description` = '" . $this->db->escape($data['description'] ?? '') . "',
			`icon` = '" . $this->db->escape($data['icon'] ?? '') . "',
			`sort_order` = '" . (int)($data['sort_order'] ?? 0) . "',
			`status` = '" . (int)($data['status'] ?? 1) . "'
		WHERE `license_module_id` = '" . (int)$license_module_id . "'");
	}

	public function deleteLicenseModule(int $license_module_id): void {
		$this->db->query("DELETE FROM `" . DB_PREFIX . "license_module` WHERE `license_module_id` = '" . (int)$license_module_id . "'");
	}

	public function getLicenseModule(int $license_module_id): array {
		$query = $this->db->query("SELECT * FROM `" . DB_PREFIX . "license_module` WHERE `license_module_id` = '" . (int)$license_module_id . "'");

		return $query->num_rows ? $query->row : [];
	}

	public function getLicenseModules(array $data = []): array {
		$sql = "SELECT * FROM `" . DB_PREFIX . "license_module` WHERE 1=1";

		$sort_data = [
			'module_code',
			'module_name',
			'sort_order'
		];

		if (isset($data['sort']) && in_array($data['sort'], $sort_data)) {
			$sql .= " ORDER BY " . $data['sort'];
		} else {
			$sql .= " ORDER BY sort_order";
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

		return $query->rows;
	}

	public function getTotalLicenseModules(): int {
		$query = $this->db->query("SELECT COUNT(*) AS total FROM `" . DB_PREFIX . "license_module`");

		return (int)$query->row['total'];
	}
}
