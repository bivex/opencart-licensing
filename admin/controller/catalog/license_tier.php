<?php
namespace Opencart\Admin\Controller\Catalog;
/**
 * Class License Tier
 *
 * License tier management controller for admin panel
 *
 * @package Opencart\Admin\Controller\Catalog
 */
class LicenseTier extends \Opencart\System\Engine\Controller {
	/**
	 * Index - List all license tiers
	 */
	public function index(): void {
		$this->load->language('catalog/license_tier');

		$this->document->setTitle($this->language->get('heading_title'));

		$url = '';

		if (isset($this->request->get['filter_product_id'])) {
			$url .= '&filter_product_id=' . (int)$this->request->get['filter_product_id'];
		}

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
			'href' => $this->url->link('catalog/license_tier', 'user_token=' . $this->session->data['user_token'] . $url)
		];

		$data['add'] = $this->url->link('catalog/license_tier.form', 'user_token=' . $this->session->data['user_token'] . $url);
		$data['delete'] = $this->url->link('catalog/license_tier.delete', 'user_token=' . $this->session->data['user_token']);

		// Get all products for filter dropdown
		$this->load->model('catalog/product');
		$data['products'] = $this->model_catalog_product->getProducts();

		$data['filter_product_id'] = $this->request->get['filter_product_id'] ?? '';

		// Get list data
		$list_data = $this->getListData();
		$data = array_merge($data, $list_data);

		$data['user_token'] = $this->session->data['user_token'];

		$data['header'] = $this->load->controller('common/header');
		$data['column_left'] = $this->load->controller('common/column_left');
		$data['footer'] = $this->load->controller('common/footer');

		$this->response->setOutput($this->load->view('catalog/license_tier_list', $data));
	}

	/**
	 * List - AJAX list
	 */
	public function list(): void {
		$this->load->language('catalog/license_tier');

		$data = $this->getListData();

		$this->response->setOutput($this->load->view('catalog/license_tier_list', $data));
	}

	/**
	 * Get List Data
	 */
	protected function getListData(): array {
		if (isset($this->request->get['filter_product_id'])) {
			$filter_product_id = (int)$this->request->get['filter_product_id'];
		} else {
			$filter_product_id = 0;
		}

		if (isset($this->request->get['sort'])) {
			$sort = (string)$this->request->get['sort'];
		} else {
			$sort = 'pd.name';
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

		if (isset($this->request->get['filter_product_id'])) {
			$url .= '&filter_product_id=' . $this->request->get['filter_product_id'];
		}

		if (isset($this->request->get['sort'])) {
			$url .= '&sort=' . $this->request->get['sort'];
		}

		if (isset($this->request->get['order'])) {
			$url .= '&order=' . $this->request->get['order'];
		}

		if (isset($this->request->get['page'])) {
			$url .= '&page=' . $this->request->get['page'];
		}

		$data['action'] = $this->url->link('catalog/license_tier.list', 'user_token=' . $this->session->data['user_token'] . $url);

		$data['license_tiers'] = [];

		$filter_data = [
			'filter_product_id' => $filter_product_id,
			'sort'              => $sort,
			'order'             => $order,
			'start'             => ($page - 1) * $this->config->get('config_pagination_admin'),
			'limit'             => $this->config->get('config_pagination_admin')
		];

		$this->load->model('catalog/license_tier');

		$license_tier_total = $this->model_catalog_license_tier->getTotalLicenseTiers($filter_data);

		$results = $this->model_catalog_license_tier->getLicenseTiers($filter_data);

		foreach ($results as $result) {
			$badge_text = '';
			if ($result['badge'] == 'popular') {
				$badge_text = '<span class="badge bg-warning">Popular</span>';
			} elseif ($result['badge'] == 'best_value') {
				$badge_text = '<span class="badge bg-success">Best Value</span>';
			} elseif ($result['badge'] == 'free_trial') {
				$badge_text = '<span class="badge bg-info">Free Trial</span>';
			}

			$frequency_text = $result['cycle'] . ' ' . $result['frequency'];
			if (!$result['frequency']) {
				$frequency_text = '-';
			}

			// Format coupons for display
			$coupons_text = '';
			if (!empty($result['coupons'])) {
				$coupon_badges = [];
				foreach ($result['coupons'] as $coupon) {
					$discount_text = '';
					if ($coupon['type'] == 'P') {
						$discount_text = $coupon['discount'] . '%';
					} elseif ($coupon['type'] == 'F') {
						$discount_text = '$' . number_format($coupon['discount'], 2);
					}
					$coupon_badges[] = '<span class="badge bg-primary" title="' . htmlspecialchars($coupon['name']) . '">' . 
					                   htmlspecialchars($coupon['code']) . ' (' . $discount_text . ')</span>';
				}
				$coupons_text = implode(' ', $coupon_badges);
			}
			
			// Format modules for display
			$modules_text = '';
			$module_details = $this->model_catalog_license_tier->getTierModuleDetails($result['license_tier_id']);
			if (!empty($module_details)) {
				$module_badges = [];
				$module_count = 0;
				$max_display = 4; // Show first 4 modules
				
				foreach ($module_details as $module) {
					if ($module_count < $max_display) {
						$icon = $module['icon'] ?: 'fa-puzzle-piece';
						$module_badges[] = '<span class="badge bg-secondary" title="' . htmlspecialchars($module['module_name']) . '">' . 
						                   '<i class="fas ' . htmlspecialchars($icon) . '"></i> ' . 
						                   htmlspecialchars($module['module_code']) . '</span>';
					}
					$module_count++;
				}
				
				if ($module_count > $max_display) {
					$remaining = $module_count - $max_display;
					$module_badges[] = '<span class="badge bg-light text-dark">+' . $remaining . ' more</span>';
				}
				
				$modules_text = implode(' ', $module_badges);
			} else {
				$modules_text = '<span class="text-muted">-</span>';
			}

			$data['license_tiers'][] = [
				'license_tier_id'        => $result['license_tier_id'],
				'product_name'           => $result['product_name'] ?: 'N/A',
				'tier_label'             => $result['tier_label'],
				'subscription_plan_name' => $result['subscription_plan_name'] ?: 'N/A',
				'max_devices'            => $result['max_devices'],
				'badge'                  => $badge_text,
				'highlight'              => $result['highlight'] ? '<i class="fa fa-star text-warning"></i>' : '',
				'sort_order'             => $result['sort_order'],
				'frequency'              => $frequency_text,
				'coupons'                => $coupons_text,
				'modules'                => $modules_text,
				'edit'                   => $this->url->link('catalog/license_tier.form', 'user_token=' . $this->session->data['user_token'] . '&license_tier_id=' . $result['license_tier_id'] . $url)
			];
		}

		$url = '';

		if (isset($this->request->get['filter_product_id'])) {
			$url .= '&filter_product_id=' . $this->request->get['filter_product_id'];
		}

		if ($order == 'ASC') {
			$url .= '&order=DESC';
		} else {
			$url .= '&order=ASC';
		}

		$data['sort_product'] = $this->url->link('catalog/license_tier.list', 'user_token=' . $this->session->data['user_token'] . '&sort=pd.name' . $url);
		$data['sort_tier_label'] = $this->url->link('catalog/license_tier.list', 'user_token=' . $this->session->data['user_token'] . '&sort=lt.tier_label' . $url);
		$data['sort_sort_order'] = $this->url->link('catalog/license_tier.list', 'user_token=' . $this->session->data['user_token'] . '&sort=lt.sort_order' . $url);

		$url = '';

		if (isset($this->request->get['filter_product_id'])) {
			$url .= '&filter_product_id=' . $this->request->get['filter_product_id'];
		}

		if (isset($this->request->get['sort'])) {
			$url .= '&sort=' . $this->request->get['sort'];
		}

		if (isset($this->request->get['order'])) {
			$url .= '&order=' . $this->request->get['order'];
		}

		$data['pagination'] = $this->load->controller('common/pagination', [
			'total' => $license_tier_total,
			'page'  => $page,
			'limit' => $this->config->get('config_pagination_admin'),
			'url'   => $this->url->link('catalog/license_tier.list', 'user_token=' . $this->session->data['user_token'] . $url . '&page={page}')
		]);

		$data['results'] = sprintf($this->language->get('text_pagination'), ($license_tier_total) ? (($page - 1) * $this->config->get('config_pagination_admin')) + 1 : 0, ((($page - 1) * $this->config->get('config_pagination_admin')) > ($license_tier_total - $this->config->get('config_pagination_admin'))) ? $license_tier_total : ((($page - 1) * $this->config->get('config_pagination_admin')) + $this->config->get('config_pagination_admin')), $license_tier_total, ceil($license_tier_total / $this->config->get('config_pagination_admin')));

		$data['sort'] = $sort;
		$data['order'] = $order;

		return $data;
	}

	/**
	 * Form - Add/Edit
	 */
	public function form(): void {
		$this->load->language('catalog/license_tier');

		$this->document->setTitle($this->language->get('heading_title'));

		$data['text_form'] = !isset($this->request->get['license_tier_id']) ? $this->language->get('text_add') : $this->language->get('text_edit');

		$url = '';

		if (isset($this->request->get['filter_product_id'])) {
			$url .= '&filter_product_id=' . $this->request->get['filter_product_id'];
		}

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
			'href' => $this->url->link('catalog/license_tier', 'user_token=' . $this->session->data['user_token'] . $url)
		];

		$data['save'] = $this->url->link('catalog/license_tier.save', 'user_token=' . $this->session->data['user_token']);
		$data['back'] = $this->url->link('catalog/license_tier', 'user_token=' . $this->session->data['user_token'] . $url);

		if (isset($this->request->get['license_tier_id'])) {
			$this->load->model('catalog/license_tier');

			$license_tier_info = $this->model_catalog_license_tier->getLicenseTier((int)$this->request->get['license_tier_id']);
		}

		if (isset($this->request->get['license_tier_id'])) {
			$data['license_tier_id'] = (int)$this->request->get['license_tier_id'];
		} else {
			$data['license_tier_id'] = 0;
		}

		if (!empty($license_tier_info)) {
			$data['product_id'] = $license_tier_info['product_id'];
		} else {
			$data['product_id'] = $this->request->get['filter_product_id'] ?? 0;
		}

		if (!empty($license_tier_info)) {
			$data['subscription_plan_id'] = $license_tier_info['subscription_plan_id'];
		} else {
			$data['subscription_plan_id'] = 0;
		}

		if (!empty($license_tier_info)) {
			$data['tier_name'] = $license_tier_info['tier_name'];
		} else {
			$data['tier_name'] = '';
		}

		if (!empty($license_tier_info)) {
			$data['tier_label'] = $license_tier_info['tier_label'];
		} else {
			$data['tier_label'] = '';
		}

		if (!empty($license_tier_info)) {
			$data['max_devices'] = $license_tier_info['max_devices'];
		} else {
			$data['max_devices'] = 1;
		}

		if (!empty($license_tier_info)) {
			$data['features'] = implode("\n", $license_tier_info['features']);
		} else {
			$data['features'] = '';
		}

		if (!empty($license_tier_info)) {
			$data['badge'] = $license_tier_info['badge'];
		} else {
			$data['badge'] = '';
		}

		if (!empty($license_tier_info)) {
			$data['highlight'] = $license_tier_info['highlight'];
		} else {
			$data['highlight'] = 0;
		}

		if (!empty($license_tier_info)) {
			$data['sort_order'] = $license_tier_info['sort_order'];
		} else {
			$data['sort_order'] = 0;
		}

		// Load products
		$this->load->model('catalog/product');
		$data['products'] = $this->model_catalog_product->getProducts();

		// Load subscription plans
		$this->load->model('catalog/subscription_plan');
		$data['subscription_plans'] = $this->model_catalog_subscription_plan->getSubscriptionPlans();

		// Load available modules
		$this->load->model('catalog/license_tier');
		$data['available_modules'] = $this->model_catalog_license_tier->getAllModules();
		
		// Load tier modules if editing
		if (!empty($license_tier_info)) {
			$data['tier_modules'] = $license_tier_info['modules'];
		} else {
			$data['tier_modules'] = [];
		}

		$data['user_token'] = $this->session->data['user_token'];

		$data['header'] = $this->load->controller('common/header');
		$data['column_left'] = $this->load->controller('common/column_left');
		$data['footer'] = $this->load->controller('common/footer');

		$this->response->setOutput($this->load->view('catalog/license_tier_form', $data));
	}

	/**
	 * Save - Handle form submission
	 */
	public function save(): void {
		$this->load->language('catalog/license_tier');

		$json = [];

		if (!$this->user->hasPermission('modify', 'catalog/license_tier')) {
			$json['error']['warning'] = $this->language->get('error_permission');
		}

		if ((oc_strlen($this->request->post['tier_name']) < 1) || (oc_strlen($this->request->post['tier_name']) > 50)) {
			$json['error']['tier_name'] = $this->language->get('error_tier_name');
		}

		if ((oc_strlen($this->request->post['tier_label']) < 1) || (oc_strlen($this->request->post['tier_label']) > 100)) {
			$json['error']['tier_label'] = $this->language->get('error_tier_label');
		}

		if (!$json) {
			$this->load->model('catalog/license_tier');

			// Convert features textarea to array
			$features = [];
			if (!empty($this->request->post['features'])) {
				$features = array_filter(array_map('trim', explode("\n", $this->request->post['features'])));
			}
			
			// Get selected modules
			$modules = [];
			if (!empty($this->request->post['modules']) && is_array($this->request->post['modules'])) {
				$modules = array_map('intval', $this->request->post['modules']);
			}

			$data = [
				'product_id'           => (int)$this->request->post['product_id'],
				'subscription_plan_id' => (int)$this->request->post['subscription_plan_id'],
				'tier_name'            => $this->request->post['tier_name'],
				'tier_label'           => $this->request->post['tier_label'],
				'max_devices'          => (int)$this->request->post['max_devices'],
				'features'             => $features,
				'modules'              => $modules,
				'badge'                => $this->request->post['badge'] ?? '',
				'highlight'            => (int)($this->request->post['highlight'] ?? 0),
				'sort_order'           => (int)($this->request->post['sort_order'] ?? 0)
			];

			if (!$this->request->post['license_tier_id']) {
				$this->model_catalog_license_tier->addLicenseTier($data);
			} else {
				$this->model_catalog_license_tier->editLicenseTier((int)$this->request->post['license_tier_id'], $data);
			}

			$json['success'] = $this->language->get('text_success');
		}

		$this->response->addHeader('Content-Type: application/json');
		$this->response->setOutput(json_encode($json));
	}

	/**
	 * Delete - Handle deletion
	 */
	public function delete(): void {
		$this->load->language('catalog/license_tier');

		$json = [];

		if (isset($this->request->post['selected'])) {
			$selected = $this->request->post['selected'];
		} else {
			$selected = [];
		}

		if (!$this->user->hasPermission('modify', 'catalog/license_tier')) {
			$json['error'] = $this->language->get('error_permission');
		}

		if (!$json) {
			$this->load->model('catalog/license_tier');

			foreach ($selected as $license_tier_id) {
				$this->model_catalog_license_tier->deleteLicenseTier((int)$license_tier_id);
			}

			$json['success'] = $this->language->get('text_success');
		}

		$this->response->addHeader('Content-Type: application/json');
		$this->response->setOutput(json_encode($json));
	}
}
