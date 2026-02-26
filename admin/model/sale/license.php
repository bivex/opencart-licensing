<?php
namespace Opencart\Admin\Model\Sale;
/**
 * Class License
 *
 * License Management model — activations, certificates, versions, abuse logs.
 *
 * @package Opencart\Admin\Model\Sale
 */
class License extends \Opencart\System\Engine\Model {

	// ─── Activations ───────────────────────────────────────

	public function getActivations(array $data = []): array {
		$sql = "SELECT la.*, os.license_key, pd.name AS product_name, CONCAT(o.firstname, ' ', o.lastname) AS customer_name, o.email,
			spd.name AS plan_name
			FROM `" . DB_PREFIX . "license_activation` la
			LEFT JOIN `" . DB_PREFIX . "order_subscription` os ON (la.license_key = os.license_key)
			LEFT JOIN `" . DB_PREFIX . "order` o ON (os.order_id = o.order_id)
			LEFT JOIN `" . DB_PREFIX . "product_description` pd ON (la.product_id = pd.product_id AND pd.language_id = '" . (int)$this->config->get('config_language_id') . "')
			LEFT JOIN `" . DB_PREFIX . "subscription_plan_description` spd ON (la.subscription_plan_id = spd.subscription_plan_id AND spd.language_id = '" . (int)$this->config->get('config_language_id') . "')
			WHERE 1";

		if (!empty($data['filter_license_key'])) {
			$sql .= " AND la.license_key LIKE '%" . $this->db->escape((string)$data['filter_license_key']) . "%'";
		}

		if (!empty($data['filter_machine_id'])) {
			$sql .= " AND la.machine_id LIKE '%" . $this->db->escape((string)$data['filter_machine_id']) . "%'";
		}

		if (!empty($data['filter_status'])) {
			$sql .= " AND la.status = '" . $this->db->escape((string)$data['filter_status']) . "'";
		}

		if (!empty($data['filter_product_id'])) {
			$sql .= " AND la.product_id = '" . (int)$data['filter_product_id'] . "'";
		}

		if (!empty($data['filter_customer'])) {
			$sql .= " AND (o.firstname LIKE '%" . $this->db->escape((string)$data['filter_customer']) . "%' OR o.lastname LIKE '%" . $this->db->escape((string)$data['filter_customer']) . "%' OR o.email LIKE '%" . $this->db->escape((string)$data['filter_customer']) . "%')";
		}

		$sql .= " GROUP BY la.activation_id";

		$sort_data = ['la.activation_id', 'la.license_key', 'la.machine_id', 'la.status', 'la.activated_version', 'la.last_heartbeat', 'la.date_added'];

		if (isset($data['sort']) && in_array($data['sort'], $sort_data)) {
			$sql .= " ORDER BY " . $data['sort'];
		} else {
			$sql .= " ORDER BY la.activation_id";
		}

		if (isset($data['order']) && ($data['order'] == 'ASC')) {
			$sql .= " ASC";
		} else {
			$sql .= " DESC";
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

	public function getTotalActivations(array $data = []): int {
		$sql = "SELECT COUNT(DISTINCT la.activation_id) AS total
			FROM `" . DB_PREFIX . "license_activation` la
			LEFT JOIN `" . DB_PREFIX . "order_subscription` os ON (la.license_key = os.license_key)
			LEFT JOIN `" . DB_PREFIX . "order` o ON (os.order_id = o.order_id)
			WHERE 1";

		if (!empty($data['filter_license_key'])) {
			$sql .= " AND la.license_key LIKE '%" . $this->db->escape((string)$data['filter_license_key']) . "%'";
		}
		if (!empty($data['filter_machine_id'])) {
			$sql .= " AND la.machine_id LIKE '%" . $this->db->escape((string)$data['filter_machine_id']) . "%'";
		}
		if (!empty($data['filter_status'])) {
			$sql .= " AND la.status = '" . $this->db->escape((string)$data['filter_status']) . "'";
		}
		if (!empty($data['filter_product_id'])) {
			$sql .= " AND la.product_id = '" . (int)$data['filter_product_id'] . "'";
		}
		if (!empty($data['filter_customer'])) {
			$sql .= " AND (o.firstname LIKE '%" . $this->db->escape((string)$data['filter_customer']) . "%' OR o.lastname LIKE '%" . $this->db->escape((string)$data['filter_customer']) . "%' OR o.email LIKE '%" . $this->db->escape((string)$data['filter_customer']) . "%')";
		}

		$query = $this->db->query($sql);
		return (int)$query->row['total'];
	}

	public function getActivation(int $activation_id): array {
		$query = $this->db->query("SELECT la.*, os.license_key, os.order_id, os.frequency, os.duration,
			pd.name AS product_name, CONCAT(o.firstname, ' ', o.lastname) AS customer_name, o.email,
			spd.name AS plan_name, o.date_added AS order_date
			FROM `" . DB_PREFIX . "license_activation` la
			LEFT JOIN `" . DB_PREFIX . "order_subscription` os ON (la.license_key = os.license_key)
			LEFT JOIN `" . DB_PREFIX . "order` o ON (os.order_id = o.order_id)
			LEFT JOIN `" . DB_PREFIX . "product_description` pd ON (la.product_id = pd.product_id AND pd.language_id = '" . (int)$this->config->get('config_language_id') . "')
			LEFT JOIN `" . DB_PREFIX . "subscription_plan_description` spd ON (la.subscription_plan_id = spd.subscription_plan_id AND spd.language_id = '" . (int)$this->config->get('config_language_id') . "')
			WHERE la.activation_id = '" . (int)$activation_id . "'");

		return $query->row;
	}

	public function editActivationStatus(int $activation_id, string $status): void {
		$this->db->query("UPDATE `" . DB_PREFIX . "license_activation` SET `status` = '" . $this->db->escape($status) . "' WHERE `activation_id` = '" . (int)$activation_id . "'");
	}

	public function deleteActivation(int $activation_id): void {
		$this->db->query("DELETE FROM `" . DB_PREFIX . "license_activation` WHERE `activation_id` = '" . (int)$activation_id . "'");
	}

	// ─── Certificates ──────────────────────────────────────

	public function getCertificates(array $data = []): array {
		$sql = "SELECT cc.*,
			(SELECT trust_level FROM `" . DB_PREFIX . "heartbeat_log` 
			 WHERE machine_id = cc.machine_id 
			 ORDER BY log_id DESC LIMIT 1) as trust_level
			FROM `" . DB_PREFIX . "client_certificate` cc
			WHERE 1";

		if (!empty($data['filter_license_key'])) {
			$sql .= " AND cc.license_key LIKE '%" . $this->db->escape((string)$data['filter_license_key']) . "%'";
		}
		if (!empty($data['filter_machine_id'])) {
			$sql .= " AND cc.machine_id LIKE '%" . $this->db->escape((string)$data['filter_machine_id']) . "%'";
		}
		if (!empty($data['filter_status'])) {
			$sql .= " AND cc.status = '" . $this->db->escape((string)$data['filter_status']) . "'";
		}

		$sql .= " ORDER BY cc.cert_id DESC";

		if (isset($data['start']) || isset($data['limit'])) {
			if ($data['start'] < 0) $data['start'] = 0;
			if ($data['limit'] < 1) $data['limit'] = 20;
			$sql .= " LIMIT " . (int)$data['start'] . "," . (int)$data['limit'];
		}

		return $this->db->query($sql)->rows;
	}

	public function getTotalCertificates(array $data = []): int {
		$sql = "SELECT COUNT(*) AS total FROM `" . DB_PREFIX . "client_certificate` cc WHERE 1";

		if (!empty($data['filter_license_key'])) {
			$sql .= " AND cc.license_key LIKE '%" . $this->db->escape((string)$data['filter_license_key']) . "%'";
		}
		if (!empty($data['filter_machine_id'])) {
			$sql .= " AND cc.machine_id LIKE '%" . $this->db->escape((string)$data['filter_machine_id']) . "%'";
		}
		if (!empty($data['filter_status'])) {
			$sql .= " AND cc.status = '" . $this->db->escape((string)$data['filter_status']) . "'";
		}

		return (int)$this->db->query($sql)->row['total'];
	}

	public function revokeCertificate(int $cert_id, string $reason = 'admin_revocation'): void {
		$this->db->query("UPDATE `" . DB_PREFIX . "client_certificate` SET `status` = 'revoked', `revoked_at` = NOW(), `revocation_reason` = '" . $this->db->escape($reason) . "' WHERE `cert_id` = '" . (int)$cert_id . "'");
	}

	public function deleteAllCertificates(): void {
		$this->db->query("TRUNCATE TABLE `" . DB_PREFIX . "client_certificate` ");
        // Also reset requires_mtls flag in activations since certs are gone
        $this->db->query("UPDATE `" . DB_PREFIX . "license_activation` SET `requires_mtls` = 0, `cert_id` = NULL, `cert_fingerprint` = NULL");
	}

	// ─── Software Versions ─────────────────────────────────

	public function getVersions(array $data = []): array {
		$sql = "SELECT sv.*, pd.name AS product_name
			FROM `" . DB_PREFIX . "software_version` sv
			LEFT JOIN `" . DB_PREFIX . "product_description` pd ON (sv.product_id = pd.product_id AND pd.language_id = '" . (int)$this->config->get('config_language_id') . "')
			WHERE 1";

		if (!empty($data['filter_product_id'])) {
			$sql .= " AND sv.product_id = '" . (int)$data['filter_product_id'] . "'";
		}
		if (!empty($data['filter_version'])) {
			$sql .= " AND sv.version LIKE '%" . $this->db->escape((string)$data['filter_version']) . "%'";
		}

		$sort_data = ['sv.version_id', 'sv.version', 'sv.version_code', 'sv.release_date', 'sv.min_plan_tier', 'sv.product_id'];
		if (isset($data['sort']) && in_array($data['sort'], $sort_data)) {
			$sql .= " ORDER BY " . $data['sort'];
		} else {
			$sql .= " ORDER BY sv.version_code";
		}

		$sql .= (isset($data['order']) && $data['order'] == 'ASC') ? " ASC" : " DESC";

		if (isset($data['start']) || isset($data['limit'])) {
			if ($data['start'] < 0) $data['start'] = 0;
			if ($data['limit'] < 1) $data['limit'] = 20;
			$sql .= " LIMIT " . (int)$data['start'] . "," . (int)$data['limit'];
		}

		return $this->db->query($sql)->rows;
	}

	public function getTotalVersions(array $data = []): int {
		$sql = "SELECT COUNT(*) AS total FROM `" . DB_PREFIX . "software_version` sv WHERE 1";
		if (!empty($data['filter_product_id'])) {
			$sql .= " AND sv.product_id = '" . (int)$data['filter_product_id'] . "'";
		}
		if (!empty($data['filter_version'])) {
			$sql .= " AND sv.version LIKE '%" . $this->db->escape((string)$data['filter_version']) . "%'";
		}
		return (int)$this->db->query($sql)->row['total'];
	}

	public function getVersion(int $version_id): array {
		return $this->db->query("SELECT sv.*, pd.name AS product_name FROM `" . DB_PREFIX . "software_version` sv LEFT JOIN `" . DB_PREFIX . "product_description` pd ON (sv.product_id = pd.product_id AND pd.language_id = '" . (int)$this->config->get('config_language_id') . "') WHERE sv.version_id = '" . (int)$version_id . "'")->row;
	}

	public function addVersion(array $data): int {
		$this->db->query("INSERT INTO `" . DB_PREFIX . "software_version` SET
			`product_id` = '" . (int)$data['product_id'] . "',
			`version` = '" . $this->db->escape((string)$data['version']) . "',
			`version_code` = '" . (int)$data['version_code'] . "',
			`release_date` = '" . $this->db->escape((string)$data['release_date']) . "',
			`changelog` = '" . $this->db->escape((string)$data['changelog']) . "',
			`min_plan_tier` = '" . $this->db->escape((string)$data['min_plan_tier']) . "',
			`is_critical` = '" . (int)($data['is_critical'] ?? 0) . "',
			`status` = '" . (int)($data['status'] ?? 1) . "'");

		return $this->db->getLastId();
	}

	public function editVersion(int $version_id, array $data): void {
		$this->db->query("UPDATE `" . DB_PREFIX . "software_version` SET
			`product_id` = '" . (int)$data['product_id'] . "',
			`version` = '" . $this->db->escape((string)$data['version']) . "',
			`version_code` = '" . (int)$data['version_code'] . "',
			`release_date` = '" . $this->db->escape((string)$data['release_date']) . "',
			`changelog` = '" . $this->db->escape((string)$data['changelog']) . "',
			`min_plan_tier` = '" . $this->db->escape((string)$data['min_plan_tier']) . "',
			`is_critical` = '" . (int)($data['is_critical'] ?? 0) . "',
			`status` = '" . (int)($data['status'] ?? 1) . "'
			WHERE `version_id` = '" . (int)$version_id . "'");
	}

	public function deleteVersion(int $version_id): void {
		$this->db->query("DELETE FROM `" . DB_PREFIX . "software_version` WHERE `version_id` = '" . (int)$version_id . "'");
	}

	// ─── Abuse Logs ────────────────────────────────────────

	public function getAbuseLogs(array $data = []): array {
		$sql = "SELECT al.*
			FROM `" . DB_PREFIX . "trial_abuse_log` al
			WHERE 1";

		if (!empty($data['filter_severity'])) {
			$sql .= " AND al.severity = '" . $this->db->escape((string)$data['filter_severity']) . "'";
		}
		if (!empty($data['filter_match_type'])) {
			$sql .= " AND al.match_type = '" . $this->db->escape((string)$data['filter_match_type']) . "'";
		}

		$sql .= " ORDER BY al.log_id DESC";

		if (isset($data['start']) || isset($data['limit'])) {
			if ($data['start'] < 0) $data['start'] = 0;
			if ($data['limit'] < 1) $data['limit'] = 20;
			$sql .= " LIMIT " . (int)$data['start'] . "," . (int)$data['limit'];
		}

		return $this->db->query($sql)->rows;
	}

	public function getTotalAbuseLogs(array $data = []): int {
		$sql = "SELECT COUNT(*) AS total FROM `" . DB_PREFIX . "trial_abuse_log` al WHERE 1";
		if (!empty($data['filter_severity'])) {
			$sql .= " AND al.severity = '" . $this->db->escape((string)$data['filter_severity']) . "'";
		}
		if (!empty($data['filter_match_type'])) {
			$sql .= " AND al.match_type = '" . $this->db->escape((string)$data['filter_match_type']) . "'";
		}
		return (int)$this->db->query($sql)->row['total'];
	}

	// ─── Heartbeat Logs ────────────────────────────────────

	public function getHeartbeatLogs(int $activation_id, int $limit = 50): array {
		return $this->db->query("SELECT * FROM `" . DB_PREFIX . "heartbeat_log` WHERE `activation_id` = '" . (int)$activation_id . "' ORDER BY `log_id` DESC LIMIT " . (int)$limit)->rows;
	}

	// ─── Dashboard Stats ───────────────────────────────────

	public function getDashboardStats(): array {
		$stats = [];

		// Total activations by status → flat top-level scalars for Twig
		$query = $this->db->query("SELECT status, COUNT(*) AS cnt FROM `" . DB_PREFIX . "license_activation` GROUP BY status");
		$by_status = [];
		foreach ($query->rows as $row) {
			$by_status[$row['status']] = (int)$row['cnt'];
		}
		$stats['active']    = $by_status['active']    ?? 0;
		$stats['expired']   = $by_status['expired']   ?? 0;
		$stats['revoked']   = $by_status['revoked']   ?? 0;
		$stats['suspended'] = $by_status['suspended'] ?? 0;
		$stats['total_activations'] = array_sum($by_status);

		// Valid (active) certificates
		$stats['certs_valid'] = (int)$this->db->query("SELECT COUNT(*) AS total FROM `" . DB_PREFIX . "client_certificate` WHERE `status` = 'active'")->row['total'];

		// Unique license keys with activations
		$stats['unique_licenses'] = (int)$this->db->query("SELECT COUNT(DISTINCT license_key) AS total FROM `" . DB_PREFIX . "license_activation`")->row['total'];

		// Abuse stats
		$stats['abuse_total'] = (int)$this->db->query("SELECT COUNT(*) AS total FROM `" . DB_PREFIX . "trial_abuse_log`")->row['total'];
		$stats['abuse_critical'] = (int)$this->db->query("SELECT COUNT(*) AS total FROM `" . DB_PREFIX . "trial_abuse_log` WHERE severity = 'blocked'")->row['total'];

		// Recent heartbeats (last 24h)
		$stats['heartbeats_24h'] = (int)$this->db->query("SELECT COUNT(*) AS total FROM `" . DB_PREFIX . "heartbeat_log` WHERE `created_at` >= DATE_SUB(NOW(), INTERVAL 24 HOUR)")->row['total'];

		// Software versions
		$stats['total_versions'] = (int)$this->db->query("SELECT COUNT(*) AS total FROM `" . DB_PREFIX . "software_version`")->row['total'];

		// Recent activations count (last 7 days) — scalar, not array
		$stats['recent_activations'] = (int)$this->db->query("SELECT COUNT(*) AS total FROM `" . DB_PREFIX . "license_activation` WHERE date_added >= DATE_SUB(NOW(), INTERVAL 7 DAY)")->row['total'];

		return $stats;
	}

	// ─── Licenses (order_subscription keys) ────────────────

	public function getLicenses(array $data = []): array {
		$sql = "SELECT os.order_subscription_id, os.license_key, os.order_id, os.product_id,
			os.subscription_plan_id, os.frequency, os.duration,
			pd.name AS product_name,
			CONCAT(o.firstname, ' ', o.lastname) AS customer_name, o.email,
			spd.name AS plan_name,
			(SELECT COUNT(*) FROM `" . DB_PREFIX . "license_activation` la WHERE la.license_key = os.license_key) AS activation_count,
			(SELECT COUNT(*) FROM `" . DB_PREFIX . "license_activation` la WHERE la.license_key = os.license_key AND la.status = 'active') AS active_count,
			(SELECT COUNT(*) FROM `" . DB_PREFIX . "license_activation` la WHERE la.license_key = os.license_key AND la.status = 'expired') AS expired_count,
			(SELECT COUNT(*) FROM `" . DB_PREFIX . "license_activation` la WHERE la.license_key = os.license_key AND la.status = 'revoked') AS revoked_count,
			(SELECT COUNT(*) FROM `" . DB_PREFIX . "license_activation` la WHERE la.license_key = os.license_key AND la.status = 'suspended') AS suspended_count
			FROM `" . DB_PREFIX . "order_subscription` os
			LEFT JOIN `" . DB_PREFIX . "order` o ON (os.order_id = o.order_id)
			LEFT JOIN `" . DB_PREFIX . "product_description` pd ON (os.product_id = pd.product_id AND pd.language_id = '" . (int)$this->config->get('config_language_id') . "')
			LEFT JOIN `" . DB_PREFIX . "subscription_plan_description` spd ON (os.subscription_plan_id = spd.subscription_plan_id AND spd.language_id = '" . (int)$this->config->get('config_language_id') . "')
			WHERE os.license_key IS NOT NULL AND os.license_key != ''";

		if (!empty($data['filter_license_key'])) {
			$sql .= " AND os.license_key LIKE '%" . $this->db->escape((string)$data['filter_license_key']) . "%'";
		}
		if (!empty($data['filter_product_id'])) {
			$sql .= " AND os.product_id = '" . (int)$data['filter_product_id'] . "'";
		}
		if (!empty($data['filter_customer'])) {
			$sql .= " AND (o.firstname LIKE '%" . $this->db->escape((string)$data['filter_customer']) . "%' OR o.lastname LIKE '%" . $this->db->escape((string)$data['filter_customer']) . "%' OR o.email LIKE '%" . $this->db->escape((string)$data['filter_customer']) . "%')";
		}

		$sort_data = ['os.order_subscription_id', 'os.license_key', 'os.order_id', 'os.product_id'];
		if (isset($data['sort']) && in_array($data['sort'], $sort_data)) {
			$sql .= " ORDER BY " . $data['sort'];
		} else {
			$sql .= " ORDER BY os.order_subscription_id";
		}

		$sql .= (isset($data['order']) && $data['order'] == 'ASC') ? " ASC" : " DESC";

		if (isset($data['start']) || isset($data['limit'])) {
			if ($data['start'] < 0) $data['start'] = 0;
			if ($data['limit'] < 1) $data['limit'] = 20;
			$sql .= " LIMIT " . (int)$data['start'] . "," . (int)$data['limit'];
		}

		return $this->db->query($sql)->rows;
	}

	public function getTotalLicenses(array $data = []): int {
		$sql = "SELECT COUNT(*) AS total
			FROM `" . DB_PREFIX . "order_subscription` os
			LEFT JOIN `" . DB_PREFIX . "order` o ON (os.order_id = o.order_id)
			WHERE os.license_key IS NOT NULL AND os.license_key != ''";

		if (!empty($data['filter_license_key'])) {
			$sql .= " AND os.license_key LIKE '%" . $this->db->escape((string)$data['filter_license_key']) . "%'";
		}
		if (!empty($data['filter_product_id'])) {
			$sql .= " AND os.product_id = '" . (int)$data['filter_product_id'] . "'";
		}
		if (!empty($data['filter_customer'])) {
			$sql .= " AND (o.firstname LIKE '%" . $this->db->escape((string)$data['filter_customer']) . "%' OR o.lastname LIKE '%" . $this->db->escape((string)$data['filter_customer']) . "%' OR o.email LIKE '%" . $this->db->escape((string)$data['filter_customer']) . "%')";
		}

		return (int)$this->db->query($sql)->row['total'];
	}

	public function setLicenseActivationsStatus(string $license_key, string $status): int {
		$this->db->query("UPDATE `" . DB_PREFIX . "license_activation` SET `status` = '" . $this->db->escape($status) . "' WHERE `license_key` = '" . $this->db->escape($license_key) . "'");
		return $this->db->countAffected();
	}

	// ─── Products helper ───────────────────────────────────

	public function getProducts(): array {
		return $this->db->query("SELECT DISTINCT sv.product_id, pd.name
			FROM `" . DB_PREFIX . "software_version` sv
			LEFT JOIN `" . DB_PREFIX . "product_description` pd ON (sv.product_id = pd.product_id AND pd.language_id = '" . (int)$this->config->get('config_language_id') . "')
			ORDER BY pd.name")->rows;
	}
}
