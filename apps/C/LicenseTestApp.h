/**
 * Copyright (c) 2026 Bivex
 *
 * Licensed under the MIT License.
 */

/**
 * License Test Application - Application Header
 *
 * Declares LicenseTestFrame, LicenseTestApp, and the Operations/Profile
 * namespaces. Include this in files that need the full frame definition
 * (LicenseTestApp.cpp, license_ops.cpp, profile_manager.cpp).
 */

#ifndef LICENSE_TEST_APP_MODULES_H
#define LICENSE_TEST_APP_MODULES_H

#include "license_types.h"
#include "license_worker.h"
#include <memory>
#include <wx/textctrl.h>
#include <wx/thread.h>
#include <wx/wx.h>

// ============================================================================
// Event IDs
// ============================================================================

enum {
    ID_Activate = wxID_HIGHEST + 1,
    ID_Validate,
    ID_Deactivate,
    ID_Heartbeat,
    ID_ClearData
};

// ============================================================================
// Main Frame
// ============================================================================

class LicenseTestFrame : public wxFrame {
public:
    LicenseTestFrame();

    ~LicenseTestFrame();

    // Public accessors
    wxString GetMachineId() const { return m_machineIdText->GetValue(); }
    wxString GetLicenseKey() const { return m_licenseKeyText->GetValue(); }
    wxString GetApiUrl() const { return m_apiUrlText->GetValue(); }
    int GetActivationId() const { return m_activationId; }
    void SetActivationId(int id) { m_activationId = id; }
    void SetTrustLevel(int level) { m_trustLevel = level; }

    // Public UI update methods (used by Operations module)
    void UpdateCertificateDisplay() const;

    void LogMessage(const wxString &message) const;

    void LogError(const wxString &error) const;

    void UpdateStatus(const wxString &status, const wxColour &color);

    void DeleteProfile() const;

private:
    LicenseAdapter *m_adapter;
    int m_activationId;
    int m_trustLevel;

    LicenseWorkerThread *m_workerThread;
    wxCriticalSection m_workerCS;
    bool m_busy;

    wxTextCtrl *m_apiUrlText;
    wxTextCtrl *m_licenseKeyText;
    wxTextCtrl *m_machineIdText;
    wxButton *m_activateBtn;
    wxButton *m_validateBtn;
    wxButton *m_deactivateBtn;
    wxButton *m_heartbeatBtn;
    wxButton *m_clearDataBtn;
    wxStaticText *m_statusLabel;
    wxTextCtrl *m_logText;

    wxStaticText *m_certStatusLabel;
    wxStaticText *m_certFingerprintLabel;
    wxStaticText *m_certExpiryLabel;
    wxStaticText *m_trustLevelLabel;
    wxStaticText *m_securityInfoLabel;
    wxStaticText *m_sdkVersionLabel;
    wxStaticText *m_productLabel;
    wxStaticText *m_planLabel;
    wxStaticText *m_activationsLabel;
    wxStaticText *m_heartbeatCountLabel;
    wxStaticText *m_modulesLabel;

    void OnActivate(wxCommandEvent &event);

    void OnValidate(wxCommandEvent &event);

    void OnDeactivate(wxCommandEvent &event);

    void OnHeartbeat(wxCommandEvent &event);

    void OnQuit(wxCommandEvent &event);

    void OnAbout(wxCommandEvent &event);

    void OnClearData(wxCommandEvent &event);

    void OnOperationComplete(const wxCommandEvent &event);

    void SetBusy(bool busy);

    bool IsBusy() const { return m_busy; }

    void SaveProfile(const wxString &product, const wxString &plan,
                     const wxArrayString &modules) const;

    void LoadProfile() const;

    wxDECLARE_EVENT_TABLE();
};

// ============================================================================
// Application Class
// ============================================================================

class LicenseTestApp : public wxApp {
public:
    virtual bool OnInit();
};

// ============================================================================
// Operation Complete Handlers (license_ops.cpp)
// ============================================================================

namespace Operations {
    void HandleOperationComplete(LicenseTestFrame * frame, const OperationResult * result);
    void HandleActivateComplete(LicenseTestFrame * frame, const OperationResult * result);
    void HandleValidateComplete(LicenseTestFrame * frame, const OperationResult * result);
    void HandleDeactivateComplete(LicenseTestFrame * frame, const OperationResult * result);
    void HandleHeartbeatComplete(LicenseTestFrame * frame, const OperationResult * result);
    void HandleClearDataComplete(LicenseTestFrame * frame, const OperationResult * result);
} // namespace Operations

// ============================================================================
// Profile Management Helpers (profile_manager.cpp)
// ============================================================================

namespace Profile {
    constexpr char PROFILE_PATH[] = "/tmp/ww_license_cache/profile.json";

    wxString ExtractJsonStringValue(const wxString &json, const wxString &key);

    wxArrayString ExtractJsonStringArray(const wxString &json, const wxString &key);

    bool SaveProfile(const wxString &licenseKey, const wxString &apiUrl,
                     const wxString &product, const wxString &plan,
                     const wxArrayString &modules, wxTextCtrl *logCtrl);

    bool LoadProfile(wxString & licenseKey, wxString & apiUrl,
                     wxString & product, wxString & plan,
                     wxArrayString & modules, wxTextCtrl * logCtrl);

    void DeleteProfile(wxTextCtrl * logCtrl);
} // namespace Profile

#endif // LICENSE_TEST_APP_MODULES_H