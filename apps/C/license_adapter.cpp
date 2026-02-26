/**
 * Copyright (c) 2026 Bivex
 *
 * Licensed under the MIT License.
 */

/**
 * License Adapter Implementation
 *
 * C++ wrapper over the C SDK. This is the ONLY .cpp file in the application
 * layer that includes sdk/c/license_client.h (transitively via license_adapter.h).
 * All SDK memory management (ww_*_result_free) is handled here.
 */

#include "license_adapter.h"

// ============================================================================
// Construction / Destruction
// ============================================================================

LicenseAdapter::LicenseAdapter(const wxString &apiUrl, const wxString &licenseKey)
    : m_client(nullptr), m_debug(false) {
    m_client = ww_license_client_create(apiUrl.utf8_str(), licenseKey.utf8_str(), 4);
}

LicenseAdapter::~LicenseAdapter() {
    destroyClient();
}

void LicenseAdapter::recreate(const wxString &apiUrl, const wxString &licenseKey) {
    destroyClient();
    m_client = ww_license_client_create(apiUrl.utf8_str(), licenseKey.utf8_str(), 4);
    if (m_client) {
        configureClient();
    }
}

void LicenseAdapter::destroyClient() {
    if (m_client) {
        ww_license_client_destroy(m_client);
        m_client = nullptr;
    }
}

void LicenseAdapter::configureClient() const {
    if (!m_client) return;
    ww_license_client_set_debug(m_client, m_debug);
    if (!m_version.IsEmpty()) {
        ww_license_client_set_version(m_client, m_version.utf8_str());
    }
}

// ============================================================================
// Configuration
// ============================================================================

void LicenseAdapter::setDebug(bool debug) {
    m_debug = debug;
    if (m_client) ww_license_client_set_debug(m_client, m_debug);
}

void LicenseAdapter::setVersion(const wxString &version) {
    m_version = version;
    if (m_client) ww_license_client_set_version(m_client, m_version.utf8_str());
}

// ============================================================================
// Operations
// ============================================================================

LicenseAdapter::ActivateResult LicenseAdapter::activate(const wxString &machineId) const {
    ActivateResult result = {};
    if (!m_client) {
        result.message = "Client not initialized";
        return result;
    }

    ww_activation_result *const act = ww_license_activate(m_client, machineId.utf8_str());
    if (act) {
        result.success = act->success;
        if (act->success) {
            result.activationId = act->activation_id;
            result.activationsUsed = act->activations_used;
            result.activationsMax = act->activations_max;
            if (act->product) result.product = wxString::FromUTF8(act->product);
            if (act->plan) result.plan = wxString::FromUTF8(act->plan);
            if (act->status) result.status = wxString::FromUTF8(act->status);
            if (act->modules && act->modules_count > 0) {
                for (int i = 0; i < act->modules_count; i++)
                    result.modules.Add(wxString::FromUTF8(act->modules[i]));
            }
            result.message = "License activated successfully";
        } else {
            result.message = act->message ? wxString::FromUTF8(act->message) : "Activation failed";
        }
        ww_activation_result_free(act);
    } else {
        result.message = "Unknown error during activation";
    }
    return result;
}

LicenseAdapter::ValidateResult LicenseAdapter::validate() const {
    ValidateResult result = {};
    if (!m_client) {
        result.message = "Client not initialized";
        return result;
    }

    ww_validation_result *const val = ww_license_validate(m_client);
    if (val) {
        result.success = val->valid;
        if (val->valid) {
            result.status = val->status ? wxString::FromUTF8(val->status) : "valid";
            result.message = "License is VALID";
        } else {
            result.message = val->message ? wxString::FromUTF8(val->message) : "Invalid";
        }
        ww_validation_result_free(val);
    } else {
        result.message = "Unknown error during validation";
    }
    return result;
}

LicenseAdapter::DeactivateResult LicenseAdapter::deactivate(int activationId) const {
    DeactivateResult result = {};
    if (!m_client) {
        result.message = "Client not initialized";
        return result;
    }

    ww_deactivation_result *const deact = ww_license_deactivate(m_client, activationId);
    if (deact) {
        result.success = deact->success;
        result.activationsRemaining = deact->activations_remaining;
        if (deact->success) {
            result.message = wxString::Format("Deactivated. Remaining: %d",
                                              deact->activations_remaining);
        } else {
            result.message = deact->message ? wxString::FromUTF8(deact->message) : "Unknown";
        }
        ww_deactivation_result_free(deact);
    } else {
        result.message = "Unknown error during deactivation";
    }
    return result;
}

LicenseAdapter::HeartbeatResult LicenseAdapter::heartbeat(int activationId) const {
    HeartbeatResult result = {};
    if (!m_client) {
        result.message = "Client not initialized";
        return result;
    }

    ww_heartbeat_result *const hb = ww_license_heartbeat(m_client, activationId);
    if (hb) {
        result.success = hb->success;
        result.trustLevel = hb->trust_level;
        if (hb->success) {
            result.status = hb->status ? wxString::FromUTF8(hb->status) : "ok";
            result.message = wxString::Format("Heartbeat OK (Level: %d)", hb->trust_level);
        } else {
            result.message = hb->message ? wxString::FromUTF8(hb->message) : "Unknown";
        }
        ww_heartbeat_result_free(hb);
    } else {
        result.message = "Unknown error during heartbeat";
    }
    return result;
}

bool LicenseAdapter::requestCertificate() const {
    if (!m_client) return false;
    ww_certificate_result *const cert = ww_license_request_certificate(m_client, NULL);
    const bool ok = cert && cert->success;
    if (cert) ww_certificate_result_free(cert);
    return ok;
}

void LicenseAdapter::startHeartbeat(int activationId) const {
    if (m_client) ww_license_start_heartbeat(m_client, activationId);
}

void LicenseAdapter::stopHeartbeat() const {
    if (m_client) ww_license_stop_heartbeat(m_client);
}

void LicenseAdapter::clearData() const {
    if (m_client) ww_license_client_clear_data(m_client);
}

// ============================================================================
// Queries
// ============================================================================

LicenseAdapter::CheckResult LicenseAdapter::check() const {
    CheckResult result = {};
    if (!m_client) return result;

    ww_check_result *const chk = ww_license_check(m_client);
    if (chk) {
        result.active = chk->active;
        if (chk->active) {
            if (chk->product) result.product = wxString::FromUTF8(chk->product);
            if (chk->plan) result.plan = wxString::FromUTF8(chk->plan);
            if (chk->status) result.status = wxString::FromUTF8(chk->status);
            if (chk->subscription_end) result.subscriptionEnd = wxString::FromUTF8(chk->subscription_end);
            if (chk->modules && chk->modules_count > 0) {
                for (int i = 0; i < chk->modules_count; i++)
                    result.modules.Add(wxString::FromUTF8(chk->modules[i]));
            }
        }
        ww_check_result_free(chk);
    }
    return result;
}

bool LicenseAdapter::hasCertificate() const {
    return m_client && ww_license_client_has_certificate(m_client);
}

wxString LicenseAdapter::getMachineId() const {
    if (!m_client) return wxEmptyString;
    const char *id = ww_license_client_get_machine_id(m_client);
    return id ? wxString::FromUTF8(id) : wxString();
}

int LicenseAdapter::getActivationId() const {
    return m_client ? ww_license_client_get_activation_id(m_client) : 0;
}

wxString LicenseAdapter::getCertFingerprint() const {
    if (!m_client) return wxEmptyString;
    const char *fp = ww_license_client_get_cert_fingerprint(m_client);
    return fp ? wxString::FromUTF8(fp) : wxString();
}

int LicenseAdapter::getActivationsUsed() const {
    return m_client ? ww_license_client_get_activations_used(m_client) : 0;
}

int LicenseAdapter::getActivationsMax() const {
    return m_client ? ww_license_client_get_activations_max(m_client) : 0;
}

int LicenseAdapter::getHeartbeatCount() const {
    return m_client ? ww_license_client_get_heartbeat_count(m_client) : 0;
}