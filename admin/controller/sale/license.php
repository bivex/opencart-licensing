<?php
namespace Opencart\Admin\Controller\Sale;
/**
 * Class License
 *
 * License Management admin controller — dashboard, activations, versions, certificates, abuse logs.
 *
 * @package Opencart\Admin\Controller\Sale
 */
class License extends \Opencart\System\Engine\Controller {

	// ═══════════════════════════════════════════════════════
	//  DASHBOARD (index)
	// ═══════════════════════════════════════════════════════

	public function index(): void {
		$this->load->language('sale/license');
		$this->document->setTitle($this->language->get('heading_title'));

		$data['breadcrumbs'] = [];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('text_home'),
			'href' => $this->url->link('common/dashboard', 'user_token=' . $this->session->data['user_token'])
		];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('heading_title'),
			'href' => $this->url->link('sale/license', 'user_token=' . $this->session->data['user_token'])
		];

		$this->load->model('sale/license');
		$data['stats'] = $this->model_sale_license->getDashboardStats();

		// Tab URLs (href_* so they don't overwrite language tab_* labels)
		$data['href_licenses'] = $this->url->link('sale/license.licenses', 'user_token=' . $this->session->data['user_token']);
		$data['href_activations'] = $this->url->link('sale/license.activations', 'user_token=' . $this->session->data['user_token']);
		$data['href_versions'] = $this->url->link('sale/license.versions', 'user_token=' . $this->session->data['user_token']);
		$data['href_certificates'] = $this->url->link('sale/license.certificates', 'user_token=' . $this->session->data['user_token']);
		$data['href_abuse'] = $this->url->link('sale/license.abuse', 'user_token=' . $this->session->data['user_token']);

		$data['user_token'] = $this->session->data['user_token'];

		$data['header'] = $this->load->controller('common/header');
		$data['column_left'] = $this->load->controller('common/column_left');
		$data['footer'] = $this->load->controller('common/footer');

		$this->response->setOutput($this->load->view('sale/license_dashboard', $data));
	}

	// ═══════════════════════════════════════════════════════
	//  ACTIVATIONS
	// ═══════════════════════════════════════════════════════

	public function activations(): void {
		$this->load->language('sale/license');
		$this->document->setTitle($this->language->get('heading_title') . ' — ' . $this->language->get('tab_activations'));

		$data['breadcrumbs'] = [];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('text_home'),
			'href' => $this->url->link('common/dashboard', 'user_token=' . $this->session->data['user_token'])
		];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('heading_title'),
			'href' => $this->url->link('sale/license', 'user_token=' . $this->session->data['user_token'])
		];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('tab_activations'),
			'href' => $this->url->link('sale/license.activations', 'user_token=' . $this->session->data['user_token'])
		];

		$data['list'] = $this->getActivationList();

		$data['dashboard_url'] = $this->url->link('sale/license', 'user_token=' . $this->session->data['user_token']);
		$data['delete'] = $this->url->link('sale/license.deleteActivation', 'user_token=' . $this->session->data['user_token']);
		$data['filter_url'] = $this->url->link('sale/license.activationList', 'user_token=' . $this->session->data['user_token'], true);
		$data['user_token'] = $this->session->data['user_token'];

		$data['header'] = $this->load->controller('common/header');
		$data['column_left'] = $this->load->controller('common/column_left');
		$data['footer'] = $this->load->controller('common/footer');

		$this->response->setOutput($this->load->view('sale/license_activations', $data));
	}

	public function activationList(): void {
		$this->load->language('sale/license');
		$this->response->setOutput($this->getActivationList());
	}

	protected function getActivationList(): string {
		$filter_license_key = $this->request->get['filter_license_key'] ?? '';
		$filter_machine_id = $this->request->get['filter_machine_id'] ?? '';
		$filter_status = $this->request->get['filter_status'] ?? '';
		$filter_product_id = $this->request->get['filter_product_id'] ?? '';
		$filter_customer = $this->request->get['filter_customer'] ?? '';
		$sort = $this->request->get['sort'] ?? 'la.activation_id';
		$order = $this->request->get['order'] ?? 'DESC';
		$page = isset($this->request->get['page']) ? max(1, (int)$this->request->get['page']) : 1;

		$limit = (int)$this->config->get('config_pagination_admin') ?: 20;

		$filter_data = [
			'filter_license_key' => $filter_license_key,
			'filter_machine_id'  => $filter_machine_id,
			'filter_status'      => $filter_status,
			'filter_product_id'  => $filter_product_id,
			'filter_customer'    => $filter_customer,
			'sort'               => $sort,
			'order'              => $order,
			'start'              => ($page - 1) * $limit,
			'limit'              => $limit,
		];

		$this->load->model('sale/license');

		$activations = $this->model_sale_license->getActivations($filter_data);
		$total = $this->model_sale_license->getTotalActivations($filter_data);

		$data['activations'] = [];
		foreach ($activations as $act) {
			$data['activations'][] = [
				'activation_id'     => $act['activation_id'],
				'license_key'       => $act['license_key'],
				'machine_id'        => $act['machine_id'],
				'product_name'      => $act['product_name'] ?? 'Product #' . $act['product_id'],
				'plan_name'         => $act['plan_name'] ?? '',
				'customer_name'     => $act['customer_name'] ?? '',
				'email'             => $act['email'] ?? '',
				'activated_version' => $act['activated_version'],
				'status'            => $act['status'],
				'heartbeat_count'   => $act['heartbeat_count'],
				'last_heartbeat'    => $act['last_heartbeat'],
				'date_added'        => $act['date_added'] ?? '',
				'view'              => $this->url->link('sale/license.activationInfo', 'user_token=' . $this->session->data['user_token'] . '&activation_id=' . $act['activation_id']),
			];
		}

		$url = '';
		if ($filter_license_key) $url .= '&filter_license_key=' . urlencode($filter_license_key);
		if ($filter_machine_id) $url .= '&filter_machine_id=' . urlencode($filter_machine_id);
		if ($filter_status) $url .= '&filter_status=' . urlencode($filter_status);
		if ($filter_product_id) $url .= '&filter_product_id=' . $filter_product_id;
		if ($filter_customer) $url .= '&filter_customer=' . urlencode($filter_customer);

		$data['sort'] = $sort;
		$data['order'] = $order;

		$data['sort_activation_id'] = $this->url->link('sale/license.activationList', 'user_token=' . $this->session->data['user_token'] . '&sort=la.activation_id' . $url);
		$data['sort_license_key'] = $this->url->link('sale/license.activationList', 'user_token=' . $this->session->data['user_token'] . '&sort=la.license_key' . $url);
		$data['sort_status'] = $this->url->link('sale/license.activationList', 'user_token=' . $this->session->data['user_token'] . '&sort=la.status' . $url);
		$data['sort_last_heartbeat'] = $this->url->link('sale/license.activationList', 'user_token=' . $this->session->data['user_token'] . '&sort=la.last_heartbeat' . $url);

		$data['filter_license_key'] = $filter_license_key;
		$data['filter_machine_id'] = $filter_machine_id;
		$data['filter_status'] = $filter_status;
		$data['filter_product_id'] = $filter_product_id;
		$data['filter_customer'] = $filter_customer;

		$data['pagination'] = $this->load->controller('common/pagination', [
			'total' => $total,
			'page'  => $page,
			'limit' => $limit,
			'url'   => $this->url->link('sale/license.activationList', 'user_token=' . $this->session->data['user_token'] . $url . '&sort=' . $sort . '&order=' . $order . '&page={page}')
		]);

		$data['results'] = sprintf($this->language->get('text_pagination'), ($total) ? (($page - 1) * $limit) + 1 : 0, ((($page - 1) * $limit) > ($total - $limit)) ? $total : ((($page - 1) * $limit) + $limit), $total, ceil($total / $limit));

		$data['action'] = $this->url->link('sale/license.activationList', 'user_token=' . $this->session->data['user_token'] . $url . '&sort=' . $sort . '&order=' . $order);

		return $this->load->view('sale/license_activation_list', $data);
	}

	public function activationInfo(): void {
		$this->load->language('sale/license');
		$this->document->setTitle($this->language->get('heading_title') . ' — Activation');

		$activation_id = (int)($this->request->get['activation_id'] ?? 0);

		$this->load->model('sale/license');
		$activation = $this->model_sale_license->getActivation($activation_id);

		if (!$activation) {
			$this->response->redirect($this->url->link('sale/license.activations', 'user_token=' . $this->session->data['user_token']));
			return;
		}

		$data['breadcrumbs'] = [];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('text_home'),
			'href' => $this->url->link('common/dashboard', 'user_token=' . $this->session->data['user_token'])
		];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('heading_title'),
			'href' => $this->url->link('sale/license', 'user_token=' . $this->session->data['user_token'])
		];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('tab_activations'),
			'href' => $this->url->link('sale/license.activations', 'user_token=' . $this->session->data['user_token'])
		];
		$data['breadcrumbs'][] = [
			'text' => '#' . $activation_id,
			'href' => ''
		];

		$data['activation'] = $activation;
		$data['heartbeats'] = $this->model_sale_license->getHeartbeatLogs($activation_id, 20);

		$data['status_url'] = $this->url->link('sale/license.changeActivationStatus', 'user_token=' . $this->session->data['user_token']);
		$data['back'] = $this->url->link('sale/license.activations', 'user_token=' . $this->session->data['user_token']);
		$data['user_token'] = $this->session->data['user_token'];

		$data['header'] = $this->load->controller('common/header');
		$data['column_left'] = $this->load->controller('common/column_left');
		$data['footer'] = $this->load->controller('common/footer');

		$this->response->setOutput($this->load->view('sale/license_activation_info', $data));
	}

	public function changeActivationStatus(): void {
		$this->load->language('sale/license');
		$json = [];

		if (!$this->user->hasPermission('modify', 'sale/license')) {
			$json['error'] = $this->language->get('error_permission');
		} else {
			$activation_id = (int)($this->request->post['activation_id'] ?? 0);
			$status = (string)($this->request->post['status'] ?? '');

			if (!in_array($status, ['active', 'expired', 'revoked', 'suspended'])) {
				$json['error'] = 'Invalid status value';
			} else {
				$this->load->model('sale/license');
				$this->model_sale_license->editActivationStatus($activation_id, $status);
				$json['success'] = $this->language->get('text_success');
			}
		}

		$this->response->addHeader('Content-Type: application/json');
		$this->response->setOutput(json_encode($json));
	}

	public function deleteActivation(): void {
		$this->load->language('sale/license');
		$json = [];

		if (!$this->user->hasPermission('modify', 'sale/license')) {
			$json['error'] = $this->language->get('error_permission');
		} else {
			$this->load->model('sale/license');

			if (isset($this->request->post['selected'])) {
				foreach ($this->request->post['selected'] as $activation_id) {
					$this->model_sale_license->deleteActivation((int)$activation_id);
				}
			}

			$json['success'] = $this->language->get('text_success');
		}

		$this->response->addHeader('Content-Type: application/json');
		$this->response->setOutput(json_encode($json));
	}

	// ═══════════════════════════════════════════════════════
	//  SOFTWARE VERSIONS
	// ═══════════════════════════════════════════════════════

	public function versions(): void {
		$this->load->language('sale/license');
		$this->document->setTitle($this->language->get('heading_title') . ' — ' . $this->language->get('tab_versions'));

		$data['breadcrumbs'] = [];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('text_home'),
			'href' => $this->url->link('common/dashboard', 'user_token=' . $this->session->data['user_token'])
		];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('heading_title'),
			'href' => $this->url->link('sale/license', 'user_token=' . $this->session->data['user_token'])
		];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('tab_versions'),
			'href' => $this->url->link('sale/license.versions', 'user_token=' . $this->session->data['user_token'])
		];

		$data['list'] = $this->getVersionList();

		$data['add'] = $this->url->link('sale/license.versionForm', 'user_token=' . $this->session->data['user_token']);
		$data['delete'] = $this->url->link('sale/license.deleteVersion', 'user_token=' . $this->session->data['user_token']);
		$data['dashboard_url'] = $this->url->link('sale/license', 'user_token=' . $this->session->data['user_token']);
		$data['user_token'] = $this->session->data['user_token'];

		$data['header'] = $this->load->controller('common/header');
		$data['column_left'] = $this->load->controller('common/column_left');
		$data['footer'] = $this->load->controller('common/footer');

		$this->response->setOutput($this->load->view('sale/license_versions', $data));
	}

	public function versionList(): void {
		$this->load->language('sale/license');
		$this->response->setOutput($this->getVersionList());
	}

	protected function getVersionList(): string {
		$filter_product_id = $this->request->get['filter_product_id'] ?? '';
		$filter_version = $this->request->get['filter_version'] ?? '';
		$sort = $this->request->get['sort'] ?? 'sv.version_code';
		$order = $this->request->get['order'] ?? 'DESC';
		$page = isset($this->request->get['page']) ? max(1, (int)$this->request->get['page']) : 1;
		$limit = (int)$this->config->get('config_pagination_admin') ?: 20;

		$filter_data = [
			'filter_product_id' => $filter_product_id,
			'filter_version'    => $filter_version,
			'sort'              => $sort,
			'order'             => $order,
			'start'             => ($page - 1) * $limit,
			'limit'             => $limit,
		];

		$this->load->model('sale/license');

		$versions = $this->model_sale_license->getVersions($filter_data);
		$total = $this->model_sale_license->getTotalVersions($filter_data);

		$data['versions'] = [];
		foreach ($versions as $v) {
			$data['versions'][] = [
				'version_id'    => $v['version_id'],
				'version'       => $v['version'],
				'product_name'  => $v['product_name'] ?? 'Product #' . $v['product_id'],
				'release_date'  => $v['release_date'],
				'min_plan_tier' => $v['min_plan_tier'],
				'is_critical'   => $v['is_critical'],
				'status'        => $v['status'],
				'edit'          => $this->url->link('sale/license.versionForm', 'user_token=' . $this->session->data['user_token'] . '&version_id=' . $v['version_id']),
			];
		}

		$url = '';
		if ($filter_product_id) $url .= '&filter_product_id=' . $filter_product_id;
		if ($filter_version) $url .= '&filter_version=' . urlencode($filter_version);

		$data['sort'] = $sort;
		$data['order'] = $order;
		$data['filter_product_id'] = $filter_product_id;
		$data['filter_version'] = $filter_version;

		$data['sort_version'] = $this->url->link('sale/license.versionList', 'user_token=' . $this->session->data['user_token'] . '&sort=sv.version' . $url);
		$data['sort_release_date'] = $this->url->link('sale/license.versionList', 'user_token=' . $this->session->data['user_token'] . '&sort=sv.release_date' . $url);

		$data['pagination'] = $this->load->controller('common/pagination', [
			'total' => $total,
			'page'  => $page,
			'limit' => $limit,
			'url'   => $this->url->link('sale/license.versionList', 'user_token=' . $this->session->data['user_token'] . $url . '&sort=' . $sort . '&order=' . $order . '&page={page}')
		]);

		$data['results'] = sprintf($this->language->get('text_pagination'), ($total) ? (($page - 1) * $limit) + 1 : 0, ((($page - 1) * $limit) > ($total - $limit)) ? $total : ((($page - 1) * $limit) + $limit), $total, ceil($total / $limit));

		$data['action'] = $this->url->link('sale/license.versionList', 'user_token=' . $this->session->data['user_token'] . $url . '&sort=' . $sort . '&order=' . $order);

		return $this->load->view('sale/license_version_list', $data);
	}

	public function versionForm(): void {
		$this->load->language('sale/license');
		$this->document->setTitle($this->language->get('heading_title') . ' — ' . $this->language->get('text_version'));

		$version_id = (int)($this->request->get['version_id'] ?? 0);

		$data['breadcrumbs'] = [];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('text_home'),
			'href' => $this->url->link('common/dashboard', 'user_token=' . $this->session->data['user_token'])
		];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('heading_title'),
			'href' => $this->url->link('sale/license', 'user_token=' . $this->session->data['user_token'])
		];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('tab_versions'),
			'href' => $this->url->link('sale/license.versions', 'user_token=' . $this->session->data['user_token'])
		];

		$this->load->model('sale/license');
		$version_info = [];
		if ($version_id) {
			$version_info = $this->model_sale_license->getVersion($version_id);
		}

		$data['version_id'] = $version_id;
		$data['product_id'] = $version_info['product_id'] ?? '';
		$data['version'] = $version_info['version'] ?? '';
		$data['version_code'] = $version_info['version_code'] ?? '';
		$data['release_date'] = !empty($version_info['release_date']) ? substr($version_info['release_date'], 0, 10) : date('Y-m-d');
		$data['changelog'] = $version_info['changelog'] ?? '';
		$data['min_plan_tier'] = $version_info['min_plan_tier'] ?? 'basic';
		$data['is_critical'] = $version_info['is_critical'] ?? 0;
		$data['status'] = $version_info['status'] ?? 1;

		$data['products'] = $this->model_sale_license->getProducts();

		$data['save'] = $this->url->link('sale/license.saveVersion', 'user_token=' . $this->session->data['user_token']);
		$data['back'] = $this->url->link('sale/license.versions', 'user_token=' . $this->session->data['user_token']);
		$data['user_token'] = $this->session->data['user_token'];

		$data['header'] = $this->load->controller('common/header');
		$data['column_left'] = $this->load->controller('common/column_left');
		$data['footer'] = $this->load->controller('common/footer');

		$this->response->setOutput($this->load->view('sale/license_version_form', $data));
	}

	public function saveVersion(): void {
		$this->load->language('sale/license');
		$json = [];

		if (!$this->user->hasPermission('modify', 'sale/license')) {
			$json['error']['warning'] = $this->language->get('error_permission');
		}

		if (empty($this->request->post['version'])) {
			$json['error']['version'] = $this->language->get('error_version_required');
		}

		if (empty($this->request->post['product_id'])) {
			$json['error']['product'] = $this->language->get('error_product_required');
		}

		if (!$json) {
			$this->load->model('sale/license');

			$version_id = (int)($this->request->post['version_id'] ?? 0);

			$post = $this->request->post;

			// Auto-compute version_code if not provided
			if (empty($post['version_code'])) {
				$parts = explode('.', $post['version']);
				$post['version_code'] = ((int)($parts[0] ?? 0)) * 10000 + ((int)($parts[1] ?? 0)) * 100 + ((int)($parts[2] ?? 0));
			}

			if ($version_id) {
				$this->model_sale_license->editVersion($version_id, $post);
			} else {
				$json['version_id'] = $this->model_sale_license->addVersion($post);
			}

			$json['success'] = $this->language->get('text_success');
		}

		$this->response->addHeader('Content-Type: application/json');
		$this->response->setOutput(json_encode($json));
	}

	public function deleteVersion(): void {
		$this->load->language('sale/license');
		$json = [];

		if (!$this->user->hasPermission('modify', 'sale/license')) {
			$json['error'] = $this->language->get('error_permission');
		} else {
			$this->load->model('sale/license');
			if (isset($this->request->post['selected'])) {
				foreach ($this->request->post['selected'] as $version_id) {
					$this->model_sale_license->deleteVersion((int)$version_id);
				}
			}
			$json['success'] = $this->language->get('text_success');
		}

		$this->response->addHeader('Content-Type: application/json');
		$this->response->setOutput(json_encode($json));
	}

	// ═══════════════════════════════════════════════════════
	//  LICENSES (order_subscription keys)
	// ═══════════════════════════════════════════════════════

	public function licenses(): void {
		$this->load->language('sale/license');
		$this->document->setTitle($this->language->get('heading_title') . ' — ' . $this->language->get('tab_licenses'));

		$data['breadcrumbs'] = [];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('text_home'),
			'href' => $this->url->link('common/dashboard', 'user_token=' . $this->session->data['user_token'])
		];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('heading_title'),
			'href' => $this->url->link('sale/license', 'user_token=' . $this->session->data['user_token'])
		];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('tab_licenses'),
			'href' => $this->url->link('sale/license.licenses', 'user_token=' . $this->session->data['user_token'])
		];

		$data['list'] = $this->getLicenseList();

		$data['dashboard_url'] = $this->url->link('sale/license', 'user_token=' . $this->session->data['user_token']);
		$data['filter_url'] = $this->url->link('sale/license.licenseList', 'user_token=' . $this->session->data['user_token'], true);
		$data['change_status_url'] = $this->url->link('sale/license.changeLicenseStatus', 'user_token=' . $this->session->data['user_token'], true);
		$data['user_token'] = $this->session->data['user_token'];

		$data['header'] = $this->load->controller('common/header');
		$data['column_left'] = $this->load->controller('common/column_left');
		$data['footer'] = $this->load->controller('common/footer');

		$this->response->setOutput($this->load->view('sale/license_licenses', $data));
	}

	public function licenseList(): void {
		$this->load->language('sale/license');
		$this->response->setOutput($this->getLicenseList());
	}

	protected function getLicenseList(): string {
		$filter_license_key = $this->request->get['filter_license_key'] ?? '';
		$filter_product_id = $this->request->get['filter_product_id'] ?? '';
		$filter_customer = $this->request->get['filter_customer'] ?? '';
		$sort = $this->request->get['sort'] ?? 'os.order_subscription_id';
		$order = $this->request->get['order'] ?? 'DESC';
		$page = isset($this->request->get['page']) ? max(1, (int)$this->request->get['page']) : 1;
		$limit = (int)$this->config->get('config_pagination_admin') ?: 20;

		$filter_data = [
			'filter_license_key' => $filter_license_key,
			'filter_product_id'  => $filter_product_id,
			'filter_customer'    => $filter_customer,
			'sort'               => $sort,
			'order'              => $order,
			'start'              => ($page - 1) * $limit,
			'limit'              => $limit,
		];

		$this->load->model('sale/license');

		$licenses = $this->model_sale_license->getLicenses($filter_data);
		$total = $this->model_sale_license->getTotalLicenses($filter_data);

		$data['licenses'] = [];
		foreach ($licenses as $lic) {
			$data['licenses'][] = [
				'order_subscription_id' => $lic['order_subscription_id'],
				'license_key'           => $lic['license_key'],
				'order_id'              => $lic['order_id'],
				'product_name'          => $lic['product_name'] ?? 'Product #' . $lic['product_id'],
				'plan_name'             => $lic['plan_name'] ?? '',
				'customer_name'         => $lic['customer_name'] ?? '',
				'email'                 => $lic['email'] ?? '',
				'activation_count'      => (int)$lic['activation_count'],
				'active_count'          => (int)$lic['active_count'],
				'expired_count'         => (int)$lic['expired_count'],
				'revoked_count'         => (int)$lic['revoked_count'],
				'suspended_count'       => (int)$lic['suspended_count'],
			];
		}

		$url = '';
		if ($filter_license_key) $url .= '&filter_license_key=' . urlencode($filter_license_key);
		if ($filter_product_id) $url .= '&filter_product_id=' . $filter_product_id;
		if ($filter_customer) $url .= '&filter_customer=' . urlencode($filter_customer);

		$data['sort'] = $sort;
		$data['order'] = $order;
		$data['filter_license_key'] = $filter_license_key;
		$data['filter_product_id'] = $filter_product_id;
		$data['filter_customer'] = $filter_customer;

		$data['sort_id'] = $this->url->link('sale/license.licenseList', 'user_token=' . $this->session->data['user_token'] . '&sort=os.order_subscription_id' . $url);
		$data['sort_license_key'] = $this->url->link('sale/license.licenseList', 'user_token=' . $this->session->data['user_token'] . '&sort=os.license_key' . $url);
		$data['sort_order_id'] = $this->url->link('sale/license.licenseList', 'user_token=' . $this->session->data['user_token'] . '&sort=os.order_id' . $url);

		$data['change_status_url'] = $this->url->link('sale/license.changeLicenseStatus', 'user_token=' . $this->session->data['user_token'], true);

		$data['pagination'] = $this->load->controller('common/pagination', [
			'total' => $total,
			'page'  => $page,
			'limit' => $limit,
			'url'   => $this->url->link('sale/license.licenseList', 'user_token=' . $this->session->data['user_token'] . $url . '&sort=' . $sort . '&order=' . $order . '&page={page}')
		]);

		$data['results'] = sprintf($this->language->get('text_pagination'), ($total) ? (($page - 1) * $limit) + 1 : 0, ((($page - 1) * $limit) > ($total - $limit)) ? $total : ((($page - 1) * $limit) + $limit), $total, ceil($total / $limit));

		$data['action'] = $this->url->link('sale/license.licenseList', 'user_token=' . $this->session->data['user_token'] . $url . '&sort=' . $sort . '&order=' . $order);

		return $this->load->view('sale/license_license_list', $data);
	}

	public function changeLicenseStatus(): void {
		$this->load->language('sale/license');
		$json = [];

		if (!$this->user->hasPermission('modify', 'sale/license')) {
			$json['error'] = $this->language->get('error_permission');
		} else {
			$license_key = (string)($this->request->post['license_key'] ?? '');
			$status = (string)($this->request->post['status'] ?? '');

			if (!$license_key) {
				$json['error'] = 'License key is required';
			} elseif (!in_array($status, ['active', 'expired', 'revoked', 'suspended'])) {
				$json['error'] = 'Invalid status value';
			} else {
				$this->load->model('sale/license');
				$affected = $this->model_sale_license->setLicenseActivationsStatus($license_key, $status);
				$json['success'] = $this->language->get('text_success');
				$json['affected'] = $affected;
			}
		}

		$this->response->addHeader('Content-Type: application/json');
		$this->response->setOutput(json_encode($json));
	}

	// ═══════════════════════════════════════════════════════
	//  CERTIFICATES
	// ═══════════════════════════════════════════════════════

	public function certificates(): void {
		$this->load->language('sale/license');
		$this->document->setTitle($this->language->get('heading_title') . ' — ' . $this->language->get('tab_certificates'));

		$data['breadcrumbs'] = [];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('text_home'),
			'href' => $this->url->link('common/dashboard', 'user_token=' . $this->session->data['user_token'])
		];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('heading_title'),
			'href' => $this->url->link('sale/license', 'user_token=' . $this->session->data['user_token'])
		];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('tab_certificates'),
			'href' => $this->url->link('sale/license.certificates', 'user_token=' . $this->session->data['user_token'])
		];

		$data['list'] = $this->getCertificateList();

		$data['dashboard_url'] = $this->url->link('sale/license', 'user_token=' . $this->session->data['user_token']);
		$data['revoke_url'] = $this->url->link('sale/license.revokeCert', 'user_token=' . $this->session->data['user_token'], true);
		$data['delete_all_url'] = $this->url->link('sale/license.deleteAllCerts', 'user_token=' . $this->session->data['user_token'], true);
		$data['filter_url'] = $this->url->link('sale/license.certificateList', 'user_token=' . $this->session->data['user_token'], true);
		$data['user_token'] = $this->session->data['user_token'];

		$data['header'] = $this->load->controller('common/header');
		$data['column_left'] = $this->load->controller('common/column_left');
		$data['footer'] = $this->load->controller('common/footer');

		$this->response->setOutput($this->load->view('sale/license_certificates', $data));
	}

	public function certificateList(): void {
		$this->load->language('sale/license');
		$this->response->setOutput($this->getCertificateList());
	}

	protected function getCertificateList(): string {
		$filter_license_key = $this->request->get['filter_license_key'] ?? '';
		$filter_machine_id = $this->request->get['filter_machine_id'] ?? '';
		$filter_status = $this->request->get['filter_status'] ?? '';
		$page = isset($this->request->get['page']) ? max(1, (int)$this->request->get['page']) : 1;
		$limit = (int)$this->config->get('config_pagination_admin') ?: 20;

		$filter_data = [
			'filter_license_key' => $filter_license_key,
			'filter_machine_id'  => $filter_machine_id,
			'filter_status'      => $filter_status,
			'start'              => ($page - 1) * $limit,
			'limit'              => $limit,
		];

		$this->load->model('sale/license');
		$certs = $this->model_sale_license->getCertificates($filter_data);
		$total = $this->model_sale_license->getTotalCertificates($filter_data);

		$data['certificates'] = [];
		foreach ($certs as $c) {
			$data['certificates'][] = [
				'cert_id'          => $c['cert_id'],
				'license_key'      => $c['license_key'],
				'machine_id'       => $c['machine_id'],
				'serial_number'    => $c['serial_number'],
				'fingerprint'      => substr($c['fingerprint_sha256'], 0, 16) . '...',
				'status'           => $c['status'],
				'trust_level'      => $c['trust_level'] ?? null,
				'not_before'       => $c['not_before'],
				'not_after'        => $c['not_after'],
				'use_count'        => $c['use_count'],
				'last_used_at'     => $c['last_used_at'],
				'revoked_at'       => $c['revoked_at'],
				'revocation_reason' => $c['revocation_reason'],
			];
		}

		$url = '';
		if ($filter_license_key) $url .= '&filter_license_key=' . urlencode($filter_license_key);
		if ($filter_machine_id) $url .= '&filter_machine_id=' . urlencode($filter_machine_id);
		if ($filter_status) $url .= '&filter_status=' . urlencode($filter_status);

		$data['filter_license_key'] = $filter_license_key;
		$data['filter_machine_id'] = $filter_machine_id;
		$data['filter_status'] = $filter_status;
		$data['revoke_url'] = $this->url->link('sale/license.revokeCert', 'user_token=' . $this->session->data['user_token'], true);

		$data['pagination'] = $this->load->controller('common/pagination', [
			'total' => $total,
			'page'  => $page,
			'limit' => $limit,
			'url'   => $this->url->link('sale/license.certificateList', 'user_token=' . $this->session->data['user_token'] . $url . '&page={page}')
		]);

		$data['results'] = sprintf($this->language->get('text_pagination'), ($total) ? (($page - 1) * $limit) + 1 : 0, ((($page - 1) * $limit) > ($total - $limit)) ? $total : ((($page - 1) * $limit) + $limit), $total, ceil($total / $limit));

		$data['action'] = $this->url->link('sale/license.certificateList', 'user_token=' . $this->session->data['user_token'] . $url);

		return $this->load->view('sale/license_certificate_list', $data);
	}

	public function revokeCert(): void {
		$this->load->language('sale/license');
		$json = [];

		if (!$this->user->hasPermission('modify', 'sale/license')) {
			$json['error'] = $this->language->get('error_permission');
		} else {
			$cert_id = (int)($this->request->post['cert_id'] ?? 0);
			$reason = (string)($this->request->post['reason'] ?? 'admin_revocation');

			$this->load->model('sale/license');
			$this->model_sale_license->revokeCertificate($cert_id, $reason);
			$json['success'] = $this->language->get('text_success');
		}

		$this->response->addHeader('Content-Type: application/json');
		$this->response->setOutput(json_encode($json));
	}

	public function deleteAllCerts(): void {
		$this->load->language('sale/license');
		$json = [];

		if (!$this->user->hasPermission('modify', 'sale/license')) {
			$json['error'] = $this->language->get('error_permission');
		} else {
			$this->load->model('sale/license');
			$this->model_sale_license->deleteAllCertificates();
			$json['success'] = $this->language->get('text_success');
		}

		$this->response->addHeader('Content-Type: application/json');
		$this->response->setOutput(json_encode($json));
	}

	// ═══════════════════════════════════════════════════════
	//  ABUSE LOGS
	// ═══════════════════════════════════════════════════════

	public function abuse(): void {
		$this->load->language('sale/license');
		$this->document->setTitle($this->language->get('heading_title') . ' — ' . $this->language->get('tab_abuse'));

		$data['breadcrumbs'] = [];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('text_home'),
			'href' => $this->url->link('common/dashboard', 'user_token=' . $this->session->data['user_token'])
		];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('heading_title'),
			'href' => $this->url->link('sale/license', 'user_token=' . $this->session->data['user_token'])
		];
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('tab_abuse'),
			'href' => $this->url->link('sale/license.abuse', 'user_token=' . $this->session->data['user_token'])
		];

		$data['list'] = $this->getAbuseList();

		$data['dashboard_url'] = $this->url->link('sale/license', 'user_token=' . $this->session->data['user_token']);
		$data['filter_url'] = $this->url->link('sale/license.abuseList', 'user_token=' . $this->session->data['user_token'], true);
		$data['user_token'] = $this->session->data['user_token'];

		$data['header'] = $this->load->controller('common/header');
		$data['column_left'] = $this->load->controller('common/column_left');
		$data['footer'] = $this->load->controller('common/footer');

		$this->response->setOutput($this->load->view('sale/license_abuse', $data));
	}

	public function abuseList(): void {
		$this->load->language('sale/license');
		$this->response->setOutput($this->getAbuseList());
	}

	protected function getAbuseList(): string {
		$filter_severity = $this->request->get['filter_severity'] ?? '';
		$filter_match_type = $this->request->get['filter_match_type'] ?? '';
		$page = isset($this->request->get['page']) ? max(1, (int)$this->request->get['page']) : 1;
		$limit = (int)$this->config->get('config_pagination_admin') ?: 20;

		$filter_data = [
			'filter_severity'   => $filter_severity,
			'filter_match_type' => $filter_match_type,
			'start'             => ($page - 1) * $limit,
			'limit'             => $limit,
		];

		$this->load->model('sale/license');
		$logs = $this->model_sale_license->getAbuseLogs($filter_data);
		$total = $this->model_sale_license->getTotalAbuseLogs($filter_data);

		$data['abuse_logs'] = [];
		foreach ($logs as $log) {
			$data['abuse_logs'][] = [
				'log_id'       => $log['log_id'],
				'license_key'  => $log['license_key'],
				'machine_id'   => $log['machine_id'],
				'ip_address'   => $log['ip_address'],
				'email_raw'    => $log['email_raw'],
				'match_type'   => $log['match_type'],
				'severity'     => $log['severity'],
				'risk_score'   => $log['risk_score'],
				'details'      => $log['details'],
				'date_added'   => $log['date_added'] ?? '',
			];
		}

		$url = '';
		if ($filter_severity) $url .= '&filter_severity=' . urlencode($filter_severity);
		if ($filter_match_type) $url .= '&filter_match_type=' . urlencode($filter_match_type);

		$data['filter_severity'] = $filter_severity;
		$data['filter_match_type'] = $filter_match_type;

		$data['pagination'] = $this->load->controller('common/pagination', [
			'total' => $total,
			'page'  => $page,
			'limit' => $limit,
			'url'   => $this->url->link('sale/license.abuseList', 'user_token=' . $this->session->data['user_token'] . $url . '&page={page}')
		]);

		$data['results'] = sprintf($this->language->get('text_pagination'), ($total) ? (($page - 1) * $limit) + 1 : 0, ((($page - 1) * $limit) > ($total - $limit)) ? $total : ((($page - 1) * $limit) + $limit), $total, ceil($total / $limit));

		$data['action'] = $this->url->link('sale/license.abuseList', 'user_token=' . $this->session->data['user_token'] . $url);

		return $this->load->view('sale/license_abuse_list', $data);
	}
}
