/**
 * Copyright (c) 2026 Bivex
 *
 * Licensed under the MIT License.
 */

/**
 * License Adapter
 *
 * C++ wrapper over the C SDK ww_license_client.
 * This is the ONLY application-layer header that includes sdk/c/license_client.h.
 * All other modules use this adapter's C++ types exclusively.
 */

#ifndef LICENSE_ADAPTER_H
#define LICENSE_ADAPTER_H

#include "sdk/c/license_client.h"
#include <wx/arrstr.h>
#include <wx/string.h>

class LicenseAdapter {
public:
    LicenseAdapter(const wxString &apiUrl, const wxString &licenseKey);

    ~LicenseAdapter();

    // Recreate the underlying client (called before Activate when URL/key may have changed)
    void recreate(const wxString &apiUrl, const wxString &licenseKey);

    // --- C++ result types (no SDK types exposed) ---

    struct ActivateResult {
        bool success;
        int activationId, activationsUsed, activationsMax;
        wxString product, plan, status, message;
        wxArrayString modules;
    };

    struct ValidateResult {
        bool success;
        wxString status, message;
    };

    struct DeactivateResult {
        bool success;
        int activationsRemaining;
        wxString message;
    };

    struct HeartbeatResult {
        bool success;
        int trustLevel;
        wxString status, message;
    };

    struct CheckResult {
        bool active;
        wxString product, plan, status, subscriptionEnd;
        wxArrayString modules;
    };

    // --- Operations (worker-facing) ---
    ActivateResult activate(const wxString &machineId) const;

    ValidateResult validate() const;

    DeactivateResult deactivate(int activationId) const;

    HeartbeatResult heartbeat(int activationId) const;

    bool requestCertificate() const;

    void startHeartbeat(int activationId) const;

    void stopHeartbeat() const;

    void clearData() const;

    // --- Queries (frame-facing) ---
    CheckResult check() const;

    bool hasCertificate() const;

    wxString getMachineId() const;

    int getActivationId() const;

    wxString getCertFingerprint() const;

    int getActivationsUsed() const;

    int getActivationsMax() const;

    int getHeartbeatCount() const;

    void setDebug(bool debug);

    void setVersion(const wxString &version);

private:
    ww_license_client *m_client;
    bool m_debug;
    wxString m_version;

    void destroyClient();

    void configureClient() const;
};

#endif // LICENSE_ADAPTER_H