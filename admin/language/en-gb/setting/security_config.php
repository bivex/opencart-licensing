<?php
// Heading
$_['heading_title']    = 'Security Configuration';

// Text
$_['text_home']        = 'Home';
$_['text_success']     = 'Success: Security configuration updated!';
$_['text_reset_success'] = 'Success: Security configuration reset to defaults!';
$_['text_group_trial'] = 'Trial Abuse Prevention Settings';
$_['text_group_abuse'] = 'Risk Scoring & Abuse Detection';
$_['text_group_channel'] = 'Channel Security & Certificates';
$_['text_group_heartbeat'] = 'Heartbeat Monitoring Configuration';

// Entry
$_['entry_trial_max_activations_per_ip'] = 'Max Trial Activations per IP';
$_['entry_trial_rate_limit_window_hours'] = 'Rate Limit Window (hours)';
$_['entry_trial_rate_limit_cleanup_hours'] = 'Cleanup Old Records (hours)';
$_['entry_trial_fingerprint_ip_window_days'] = 'IP Matching Window (days)';

$_['entry_risk_threshold_block'] = 'Block Threshold';
$_['entry_risk_threshold_warn'] = 'Warning Threshold';
$_['entry_risk_weight_machine_id'] = 'Weight: Same Machine ID';
$_['entry_risk_weight_hardware_hash'] = 'Weight: Same Hardware Hash';
$_['entry_risk_weight_email'] = 'Weight: Same Email';
$_['entry_risk_weight_customer_id'] = 'Weight: Same Customer ID';
$_['entry_risk_weight_disposable_email'] = 'Weight: Disposable Email';
$_['entry_risk_weight_rate_limit'] = 'Weight: Rate Limit Exceeded';
$_['entry_risk_weight_vpn_ip'] = 'Weight: VPN/Proxy IP';
$_['entry_risk_weight_ip'] = 'Weight: Same IP Address';

$_['entry_cert_validity_days'] = 'Certificate Validity (days)';
$_['entry_nonce_window_seconds'] = 'Replay Protection Window (seconds)';
$_['entry_nonce_cleanup_probability'] = 'Nonce Cleanup Probability (%)';

$_['entry_heartbeat_interval_seconds'] = 'Expected Interval (seconds)';
$_['entry_heartbeat_grace_hours'] = 'Grace Period (hours)';
$_['entry_heartbeat_warn_after_missed'] = 'Warn After N Missed';
$_['entry_heartbeat_suspend_after_missed'] = 'Suspend After N Missed';
$_['entry_heartbeat_kill_after_missed'] = 'Terminate After N Missed';

// Help
$_['help_trial_max_activations_per_ip'] = 'Maximum number of trial activations allowed from one IP address within the time window';
$_['help_trial_rate_limit_window_hours'] = 'Time window (in hours) for counting trial activations';
$_['help_risk_threshold_block'] = 'Risk score at or above this value will block activation (0-100)';
$_['help_risk_threshold_warn'] = 'Risk score between warn and block threshold will log warning only';

// Button
$_['button_save']      = 'Save';
$_['button_reset']     = 'Reset to Defaults';
$_['button_back']      = 'Back';

// Error
$_['error_permission'] = 'Warning: You do not have permission to modify security configuration!';
