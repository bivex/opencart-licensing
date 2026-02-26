<?php
namespace Opencart\Admin\Controller\Catalog;

class LicenseModule extends \Opencart\System\Engine\Controller {
	public function index(): void {
		$this->load->language('catalog/license_module');

		$this->document->setTitle($this->language->get('heading_title'));

		$url = '';

		if (isset($this->request->get['sort'])) {
			$url .= '&sort=' . $this->request->get['sort'];
		}

		if (isset($this->request->get['order'])) {
			$url .= '&order=' . $this->request->get['order'];
		}

		if (isset($this->request->get['page'])) {
			$url .= '&page=' . $this->request->get['page'];
		}

		$data['breadcrumbs'] = [];

		$data['breadcrumbs'][] = [
			'text' => $this->language->get('text_home'),
			'href' => $this->url->link('common/dashboard', 'user_token=' . $this->session->data['user_token'])
		];

		$data['breadcrumbs'][] = [
			'text' => $this->language->get('heading_title'),
			'href' => $this->url->link('catalog/license_module', 'user_token=' . $this->session->data['user_token'] . $url)
		];

		$data['add'] = $this->url->link('catalog/license_module.form', 'user_token=' . $this->session->data['user_token'] . $url);
		$data['delete'] = $this->url->link('catalog/license_module.delete', 'user_token=' . $this->session->data['user_token']);

		$list_data = $this->getListData();
		$data = array_merge($data, $list_data);

		$data['user_token'] = $this->session->data['user_token'];

		$data['header'] = $this->load->controller('common/header');
		$data['column_left'] = $this->load->controller('common/column_left');
		$data['footer'] = $this->load->controller('common/footer');

		$this->response->setOutput($this->load->view('catalog/license_module_list', $data));
	}

	protected function getListData(): array {
		if (isset($this->request->get['sort'])) {
			$sort = (string)$this->request->get['sort'];
		} else {
			$sort = 'sort_order';
		}

		if (isset($this->request->get['order'])) {
			$order = (string)$this->request->get['order'];
		} else {
			$order = 'ASC';
		}

		if (isset($this->request->get['page'])) {
			$page = (int)$this->request->get['page'];
		} else {
			$page = 1;
		}

		$url = '';

		if (isset($this->request->get['sort'])) {
			$url .= '&sort=' . $this->request->get['sort'];
		}

		if (isset($this->request->get['order'])) {
			$url .= '&order=' . $this->request->get['order'];
		}

		if (isset($this->request->get['page'])) {
			$url .= '&page=' . $this->request->get['page'];
		}

		$data['license_modules'] = [];

		$filter_data = [
			'sort'  => $sort,
			'order' => $order,
			'start' => ($page - 1) * $this->config->get('config_pagination_admin'),
			'limit' => $this->config->get('config_pagination_admin')
		];

		$this->load->model('catalog/license_module');

		$module_total = $this->model_catalog_license_module->getTotalLicenseModules();

		$results = $this->model_catalog_license_module->getLicenseModules($filter_data);

		foreach ($results as $result) {
			$data['license_modules'][] = [
				'license_module_id' => $result['license_module_id'],
				'module_code'       => $result['module_code'],
				'module_name'       => $result['module_name'],
				'description'       => $result['description'],
				'icon'              => $result['icon'],
				'sort_order'        => $result['sort_order'],
				'status'            => $result['status'] ? $this->language->get('text_enabled') : $this->language->get('text_disabled'),
				'edit'              => $this->url->link('catalog/license_module.form', 'user_token=' . $this->session->data['user_token'] . '&license_module_id=' . $result['license_module_id'] . $url)
			];
		}

		if (isset($this->request->get['sort'])) {
			$url .= '&sort=' . $this->request->get['sort'];
		}

		if (isset($this->request->get['order'])) {
			$url .= '&order=' . $this->request->get['order'];
		}

		$data['sort'] = $sort;
		$data['order'] = $order;

	$data['pagination'] = $this->load->controller('common/pagination', [
		'total' => $module_total,
		'page'  => $page,
		'limit' => $this->config->get('config_pagination_admin'),
		'url'   => $this->url->link('catalog/license_module', 'user_token=' . $this->session->data['user_token'] . $url . '&page={page}')
	]);

		$data['sort_name'] = $this->url->link('catalog/license_module', 'user_token=' . $this->session->data['user_token'] . '&sort=module_name' . ($order == 'ASC' ? '&order=DESC' : ''));
		$data['sort_sort_order'] = $this->url->link('catalog/license_module', 'user_token=' . $this->session->data['user_token'] . '&sort=sort_order' . ($order == 'ASC' ? '&order=DESC' : ''));

		return $data;
	}

	public function form(): void {
		$this->load->language('catalog/license_module');

		$this->document->setTitle($this->language->get('heading_title'));

		$data['text_form'] = !isset($this->request->get['license_module_id']) ? $this->language->get('text_add') : $this->language->get('text_edit');

		$url = '';

		if (isset($this->request->get['sort'])) {
			$url .= '&sort=' . $this->request->get['sort'];
		}

		if (isset($this->request->get['order'])) {
			$url .= '&order=' . $this->request->get['order'];
		}

		if (isset($this->request->get['page'])) {
			$url .= '&page=' . $this->request->get['page'];
		}

		$data['breadcrumbs'] = [];

		$data['breadcrumbs'][] = [
			'text' => $this->language->get('text_home'),
			'href' => $this->url->link('common/dashboard', 'user_token=' . $this->session->data['user_token'])
		];

		$data['breadcrumbs'][] = [
			'text' => $this->language->get('heading_title'),
			'href' => $this->url->link('catalog/license_module', 'user_token=' . $this->session->data['user_token'] . $url)
		];

		$data['save'] = $this->url->link('catalog/license_module.save', 'user_token=' . $this->session->data['user_token']);
		$data['back'] = $this->url->link('catalog/license_module', 'user_token=' . $this->session->data['user_token'] . $url);

		if (isset($this->request->get['license_module_id'])) {
			$this->load->model('catalog/license_module');

			$module_info = $this->model_catalog_license_module->getLicenseModule((int)$this->request->get['license_module_id']);
		}

		if (isset($this->request->get['license_module_id'])) {
			$data['license_module_id'] = (int)$this->request->get['license_module_id'];
		} else {
			$data['license_module_id'] = 0;
		}

		if (!empty($module_info)) {
			$data['module_code'] = $module_info['module_code'];
		} else {
			$data['module_code'] = '';
		}

		if (!empty($module_info)) {
			$data['module_name'] = $module_info['module_name'];
		} else {
			$data['module_name'] = '';
		}

		if (!empty($module_info)) {
			$data['description'] = $module_info['description'];
		} else {
			$data['description'] = '';
		}

		if (!empty($module_info)) {
			$data['icon'] = $module_info['icon'];
		} else {
			$data['icon'] = 'fa-puzzle-piece';
		}

		if (!empty($module_info)) {
			$data['sort_order'] = $module_info['sort_order'];
		} else {
			$data['sort_order'] = 0;
		}

		if (!empty($module_info)) {
			$data['status'] = $module_info['status'];
		} else {
			$data['status'] = 1;
		}

		$data['user_token'] = $this->session->data['user_token'];

		$data['header'] = $this->load->controller('common/header');
		$data['column_left'] = $this->load->controller('common/column_left');
		$data['footer'] = $this->load->controller('common/footer');

		$this->response->setOutput($this->load->view('catalog/license_module_form', $data));
	}

	public function save(): void {
		$this->load->language('catalog/license_module');

		$json = [];

		if (!$this->user->hasPermission('modify', 'catalog/license_module')) {
			$json['error']['warning'] = $this->language->get('error_permission');
		}

		if ((oc_strlen($this->request->post['module_code']) < 1) || (oc_strlen($this->request->post['module_code']) > 50)) {
			$json['error']['module_code'] = $this->language->get('error_module_code');
		}

		if ((oc_strlen($this->request->post['module_name']) < 1) || (oc_strlen($this->request->post['module_name']) > 100)) {
			$json['error']['module_name'] = $this->language->get('error_module_name');
		}

		if (!$json) {
			$this->load->model('catalog/license_module');

			$data = [
				'module_code'  => $this->request->post['module_code'],
				'module_name'  => $this->request->post['module_name'],
				'description'  => $this->request->post['description'] ?? '',
				'icon'         => $this->request->post['icon'] ?? 'fa-puzzle-piece',
				'sort_order'   => (int)($this->request->post['sort_order'] ?? 0),
				'status'       => (int)($this->request->post['status'] ?? 1)
			];

			if (!$this->request->post['license_module_id']) {
				$this->model_catalog_license_module->addLicenseModule($data);
			} else {
				$this->model_catalog_license_module->editLicenseModule((int)$this->request->post['license_module_id'], $data);
			}

			$json['success'] = $this->language->get('text_success');
		}

		$this->response->addHeader('Content-Type: application/json');
		$this->response->setOutput(json_encode($json));
	}

	public function delete(): void {
		$this->load->language('catalog/license_module');

		$json = [];

		if (isset($this->request->post['selected'])) {
			$selected = $this->request->post['selected'];
		} else {
			$selected = [];
		}

		if (!$this->user->hasPermission('modify', 'catalog/license_module')) {
			$json['error'] = $this->language->get('error_permission');
		}

		if (!$json) {
			$this->load->model('catalog/license_module');

			foreach ($selected as $license_module_id) {
				$this->model_catalog_license_module->deleteLicenseModule((int)$license_module_id);
			}

			$json['success'] = $this->language->get('text_success');
		}

		$this->response->addHeader('Content-Type: application/json');
		$this->response->setOutput(json_encode($json));
	}
}
