<?php
namespace Opencart\Admin\Controller\Setting;

class SecurityConfig extends \Opencart\System\Engine\Controller {
	public function index(): void {
		$this->load->language('setting/security_config');
		
		$this->document->setTitle($this->language->get('heading_title'));
		
		$data['breadcrumbs'] = [];
		
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('text_home'),
			'href' => $this->url->link('common/dashboard', 'user_token=' . $this->session->data['user_token'])
		];
		
		$data['breadcrumbs'][] = [
			'text' => $this->language->get('heading_title'),
			'href' => $this->url->link('setting/security_config', 'user_token=' . $this->session->data['user_token'])
		];
		
		$data['save'] = $this->url->link('setting/security_config.save', 'user_token=' . $this->session->data['user_token']);
		$data['reset'] = $this->url->link('setting/security_config.reset', 'user_token=' . $this->session->data['user_token']);
		$data['back'] = $this->url->link('common/dashboard', 'user_token=' . $this->session->data['user_token']);
		
		$this->load->model('setting/security_config');
		
		$data['configs'] = $this->model_setting_security_config->getSecurityConfigs();
		
		// Prepare labels for template
		$data['group_labels'] = [
			'trial' => $this->language->get('text_group_trial'),
			'abuse' => $this->language->get('text_group_abuse'),
			'channel' => $this->language->get('text_group_channel'),
			'heartbeat' => $this->language->get('text_group_heartbeat'),
		];
		
		$data['entry_labels'] = [];
		$data['help_texts'] = [];
		
		// Get all entry and help text keys
		foreach ($data['configs'] as $group_configs) {
			foreach ($group_configs as $config) {
				$key = $config['config_key'];
				$data['entry_labels'][$key] = $this->language->get('entry_' . $key);
				
				// Try to get help text, use empty string if not exists
				$help_text = $this->language->get('help_' . $key);
				if ($help_text !== 'help_' . $key) {
					$data['help_texts'][$key] = $help_text;
				}
			}
		}
		
		$data['user_token'] = $this->session->data['user_token'];
		
		$data['header'] = $this->load->controller('common/header');
		$data['column_left'] = $this->load->controller('common/column_left');
		$data['footer'] = $this->load->controller('common/footer');
		
		$this->response->setOutput($this->load->view('setting/security_config', $data));
	}
	
	public function save(): void {
		$this->load->language('setting/security_config');
		
		$json = [];
		
		if (!$this->user->hasPermission('modify', 'setting/security_config')) {
			$json['error'] = $this->language->get('error_permission');
		}
		
		if (!$json) {
			$this->load->model('setting/security_config');
			
			$configs = $this->request->post;
			unset($configs['user_token']);
			
			$this->model_setting_security_config->updateMultipleConfigs($configs);
			
			$json['success'] = $this->language->get('text_success');
		}
		
		$this->response->addHeader('Content-Type: application/json');
		$this->response->setOutput(json_encode($json));
	}
	
	public function reset(): void {
		$this->load->language('setting/security_config');
		
		$json = [];
		
		if (!$this->user->hasPermission('modify', 'setting/security_config')) {
			$json['error'] = $this->language->get('error_permission');
		}
		
		if (!$json) {
			$this->load->model('setting/security_config');
			
			$this->model_setting_security_config->resetToDefaults();
			
			$json['success'] = $this->language->get('text_reset_success');
		}
		
		$this->response->addHeader('Content-Type: application/json');
		$this->response->setOutput(json_encode($json));
	}
}
