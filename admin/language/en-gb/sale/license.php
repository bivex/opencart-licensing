<?php
// Heading
$_['heading_title']          = 'License Management';

// Text
$_['text_success']           = 'Success: You have modified licenses!';
$_['text_list']              = 'Activations';
$_['text_version']           = 'Version';
$_['text_no_results']        = 'No results!';
$_['text_confirm']           = 'Are you sure?';
$_['text_loading']           = 'Loading...';
$_['text_pagination']        = 'Showing %d to %d of %d (%d Pages)';

// Tabs
$_['tab_licenses']           = 'Licenses';
$_['tab_activations']        = 'Activations';
$_['tab_versions']           = 'Software Versions';
$_['tab_certificates']       = 'Certificates';
$_['tab_abuse']              = 'Abuse Logs';

// Dashboard
$_['text_dashboard']         = 'Dashboard';
$_['text_active_licenses']   = 'Active Licenses';
$_['text_total_activations'] = 'Total Activations';
$_['text_expired']           = 'Expired';
$_['text_revoked']           = 'Revoked';
$_['text_suspended']         = 'Suspended';
$_['text_valid_certs']       = 'Valid Certificates';
$_['text_revoked_certs']     = 'Revoked Certificates';
$_['text_unique_licenses']   = 'Unique License Keys';
$_['text_abuse_total']       = 'Abuse Incidents';
$_['text_abuse_critical']    = 'Critical Abuse';
$_['text_heartbeats_24h']    = 'Heartbeats (24h)';
$_['text_total_versions']    = 'Software Versions';
$_['text_recent_7d']         = 'Activations (7 days)';

// Activation columns
$_['column_activation_id']   = 'ID';
$_['column_license_key']     = 'License Key';
$_['column_machine_id']      = 'Machine ID';
$_['column_product']         = 'Product';
$_['column_plan']            = 'Plan';
$_['column_customer']        = 'Customer';
$_['column_email']           = 'Email';
$_['column_version']         = 'Version';
$_['column_status']          = 'Status';
$_['column_heartbeat']       = 'Heartbeats';
$_['column_last_heartbeat']  = 'Last Heartbeat';
$_['column_date_added']      = 'Date Added';
$_['column_action']          = 'Action';

// Version columns
$_['column_version_id']      = 'ID';
$_['column_version_name']    = 'Version';
$_['column_version_code']    = 'Code';
$_['column_release_date']    = 'Release Date';
$_['column_min_tier']        = 'Min Tier';
$_['column_is_critical']     = 'Critical';

// Certificate columns
$_['column_cert_id']         = 'ID';
$_['column_serial']          = 'Serial Number';
$_['column_fingerprint']     = 'Fingerprint';
$_['column_not_before']      = 'Valid From';
$_['column_not_after']       = 'Valid Until';
$_['column_use_count']       = 'Uses';
$_['column_last_used']       = 'Last Used';
$_['column_revoked_at']      = 'Revoked At';
$_['column_revocation_reason'] = 'Reason';

// Abuse columns
$_['column_log_id']          = 'ID';
$_['column_ip_address']      = 'IP Address';
$_['column_email_raw']       = 'Email';
$_['column_match_type']      = 'Match Type';
$_['column_severity']        = 'Severity';
$_['column_risk_score']      = 'Risk Score';
$_['column_details']         = 'Details';

// Heartbeat columns
$_['column_heartbeat_time']  = 'Time';
$_['column_app_state']       = 'App State';
$_['column_cpu_usage']       = 'CPU';
$_['column_memory_usage']    = 'Memory';

// Entry (form labels)
$_['entry_license_key']      = 'License Key';
$_['entry_machine_id']       = 'Machine ID';
$_['entry_product']          = 'Product';
$_['entry_status']           = 'Status';
$_['entry_customer']         = 'Customer';
$_['entry_version']          = 'Version';
$_['entry_version_code']     = 'Version Code';
$_['entry_release_date']     = 'Release Date';
$_['entry_changelog']        = 'Changelog';
$_['entry_min_tier']         = 'Minimum Plan Tier';
$_['entry_is_critical']      = 'Critical Update';
$_['entry_severity']         = 'Severity';
$_['entry_match_type']       = 'Match Type';
$_['entry_reason']           = 'Reason';

// License columns
$_['column_id']              = 'ID';
$_['column_order_id']        = 'Order';
$_['column_activations']     = 'Activations';
$_['column_status_breakdown'] = 'Status Breakdown';

// License modal / actions
$_['text_change_status_desc'] = 'Change the status of all activations for this license key.';
$_['text_new_status']        = 'New Status';
$_['text_action_revoke_desc']  = 'Permanently revoke all activations';
$_['text_action_expire_desc']  = 'Mark all activations as expired';
$_['text_action_suspend_desc'] = 'Temporarily suspend all activations';
$_['text_action_reactivate_desc'] = 'Re-activate all activations';
$_['button_revoke_all']      = 'Revoke All';
$_['button_expire_all']      = 'Expire All';
$_['button_suspend_all']     = 'Suspend All';
$_['button_confirm']         = 'Confirm';
$_['button_cancel']          = 'Cancel';

// Button
$_['button_filter']          = 'Filter';
$_['button_revoke']          = 'Revoke';
$_['button_view']            = 'View';
$_['button_change_status']   = 'Change Status';
$_['button_dashboard']       = 'Dashboard';

// Status labels
$_['text_status_active']     = 'Active';
$_['text_status_expired']    = 'Expired';
$_['text_status_revoked']    = 'Revoked';
$_['text_status_suspended']  = 'Suspended';

// Tier labels
$_['text_tier_basic']        = 'Basic';
$_['text_tier_pro']          = 'Pro';
$_['text_tier_ultimate']     = 'Ultimate';

// Severity labels
$_['text_severity_low']      = 'Low';
$_['text_severity_medium']   = 'Medium';
$_['text_severity_high']     = 'High';
$_['text_severity_critical'] = 'Critical';

// Error
$_['error_permission']       = 'Warning: You do not have permission to modify licenses!';
$_['error_version_required'] = 'Version is required!';
$_['error_product_required'] = 'Product is required!';
