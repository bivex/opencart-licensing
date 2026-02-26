/**
 * Copyright (c) 2026 Bivex
 *
 * Author: Bivex
 * Available for contact via email: support@b-b.top
 * For up-to-date contact information:
 * https://github.com/bivex
 *
 * Created: 2026-02-17 08:46
 * Last Updated: 2026-02-27 00:20
 *
 * Licensed under the MIT License.
 * Commercial licensing available upon request.
 */

/**
 * WxWidgets License Test Application
 *
 * GUI приложение для тестирования активации и валидации лицензий
 * с использованием C SDK лицензионной системы.
 * Все операции лицензирования выполняются в фоновых потоках (не блокируют UI).
 *
 * Refactored: Complex functions extracted into:
 * - license_adapter.cpp: C++ adapter over the C SDK (sole SDK consumer)
 * - license_worker.cpp: Worker thread operation execution
 * - license_ops.cpp: Operation result handlers
 * - profile_manager.cpp: Profile save/load functionality
 */

#include "LicenseTestApp.h"
#include "license_adapter.h"
#include <wx/button.h>
#include <wx/msgdlg.h>
#include <wx/panel.h>
#include <wx/sizer.h>
#include <wx/statline.h>
#include <wx/stattext.h>
#include <wx/textctrl.h>
#include <wx/wx.h>
#include <wx/thread.h>
#include <wx/filename.h>
#include <memory>

// ============================================================================
// Custom Event Definition
// ============================================================================

wxDEFINE_EVENT(wxEVT_LICENSE_OPERATION_COMPLETE, wxCommandEvent);

// ============================================================================
// Event Table
// ============================================================================

wxBEGIN_EVENT_TABLE(LicenseTestFrame, wxFrame)
EVT_BUTTON(ID_Activate, LicenseTestFrame::OnActivate)
EVT_BUTTON(ID_Validate, LicenseTestFrame::OnValidate)
EVT_BUTTON(ID_Deactivate, LicenseTestFrame::OnDeactivate)
EVT_BUTTON(ID_Heartbeat, LicenseTestFrame::OnHeartbeat)
EVT_BUTTON(ID_ClearData, LicenseTestFrame::OnClearData)
EVT_MENU(wxID_EXIT, LicenseTestFrame::OnQuit)
EVT_MENU(wxID_ABOUT, LicenseTestFrame::OnAbout)

wxEND_EVENT_TABLE()

wxIMPLEMENT_APP (LicenseTestApp);

#ifdef __WXOSX__
#include <objc/objc-runtime.h>
#endif

// ============================================================================
// Application Implementation
// ============================================================================

bool LicenseTestApp::OnInit() {
#ifdef __WXOSX__
    const SEL utf8Sel = sel_registerName("stringWithUTF8String:");
    const id appName = ((id(*)(id, SEL, const char *)) objc_msgSend)(
        (id) objc_getClass("NSString"), utf8Sel, "NSAppearanceNameAqua");
    const id appearance = ((id(*)(id, SEL, id)) objc_msgSend)(
        (id) objc_getClass("NSAppearance"), sel_registerName("appearanceNamed:"), appName);
    const id app = ((id(*)(id, SEL)) objc_msgSend)((id) objc_getClass("NSApplication"),
                                             sel_registerName("sharedApplication"));
    if (app) {
        ((void (*)(id, SEL, id)) objc_msgSend)(app, sel_registerName("setAppearance:"), appearance);
    }
#endif

    auto frame = new LicenseTestFrame();
    frame->Show(true);
    return true;
}

// ============================================================================
// OperationResult Implementation
// ============================================================================

OperationResult::OperationResult()
    : type(OP_Activate), success(false), activationId(0),
      trustLevel(0), activationsUsed(0), activationsMax(0) {
}

// ============================================================================
// Frame Constructor
// ============================================================================

LicenseTestFrame::LicenseTestFrame()
    : wxFrame(nullptr, wxID_ANY, "License Test Application", wxDefaultPosition,
              wxSize(800, 700)),
      m_adapter(nullptr), m_activationId(0), m_trustLevel(0),
      m_workerThread(nullptr), m_busy(false),
      m_apiUrlText(nullptr), m_licenseKeyText(nullptr), m_machineIdText(nullptr),
      m_activateBtn(nullptr), m_validateBtn(nullptr), m_deactivateBtn(nullptr),
      m_heartbeatBtn(nullptr), m_clearDataBtn(nullptr), m_statusLabel(nullptr),
      m_logText(nullptr), m_certStatusLabel(nullptr), m_certFingerprintLabel(nullptr),
      m_certExpiryLabel(nullptr), m_trustLevelLabel(nullptr), m_securityInfoLabel(nullptr),
      m_sdkVersionLabel(nullptr), m_productLabel(nullptr), m_planLabel(nullptr),
      m_activationsLabel(nullptr), m_heartbeatCountLabel(nullptr), m_modulesLabel(nullptr) {
    // Create Menu Bar
    auto menuFile = new wxMenu;
    menuFile->Append(wxID_EXIT, "E&xit\tAlt-X", "Quit this program");
    auto menuHelp = new wxMenu;
    menuHelp->Append(wxID_ABOUT, "&About\tF1", "Show about dialog");
    auto menuBar = new wxMenuBar();
    menuBar->Append(menuFile, "&File");
    menuBar->Append(menuHelp, "&Help");
    wxFrameBase::SetMenuBar(menuBar);

    // Create Status Bar
    wxFrameBase::CreateStatusBar(2);
    wxFrameBase::SetStatusText("Ready", 0);

    // Bind custom event
    Bind(wxEVT_LICENSE_OPERATION_COMPLETE, &LicenseTestFrame::OnOperationComplete, this);

    // Main Panel
    auto panel = new wxPanel(this);
    auto mainSizer = new wxBoxSizer(wxVERTICAL);

    // Configuration Section
    auto configBox = new wxStaticBoxSizer(wxVERTICAL, panel, "Configuration");
    auto configGrid = new wxFlexGridSizer(3, 2, 5, 10);
    configGrid->AddGrowableCol(1);

    configGrid->Add(new wxStaticText(panel, wxID_ANY, "API URL:"), 0, wxALIGN_CENTER_VERTICAL);
    m_apiUrlText = new wxTextCtrl(panel, wxID_ANY, "https://apiyour-domain.com");
    configGrid->Add(m_apiUrlText, 1, wxEXPAND);

    configGrid->Add(new wxStaticText(panel, wxID_ANY, "License Key:"), 0, wxALIGN_CENTER_VERTICAL);
    m_licenseKeyText = new wxTextCtrl(panel, wxID_ANY, "ANNUAL-26DD-BCF0-CEFD-E7B7");
    configGrid->Add(m_licenseKeyText, 1, wxEXPAND);

    configGrid->Add(new wxStaticText(panel, wxID_ANY, "Machine ID:"), 0, wxALIGN_CENTER_VERTICAL);
    m_machineIdText = new wxTextCtrl(panel, wxID_ANY, "");
    m_machineIdText->SetEditable(false);
    configGrid->Add(m_machineIdText, 1, wxEXPAND);

    configBox->Add(configGrid, 0, wxEXPAND | wxALL, 10);
    mainSizer->Add(configBox, 0, wxEXPAND | wxALL, 10);

    // Actions Section
    auto actionsBox = new wxStaticBoxSizer(wxHORIZONTAL, panel, "Actions");

    m_activateBtn = new wxButton(panel, ID_Activate, "Activate");
    m_validateBtn = new wxButton(panel, ID_Validate, "Validate");
    m_deactivateBtn = new wxButton(panel, ID_Deactivate, "Deactivate");
    m_heartbeatBtn = new wxButton(panel, ID_Heartbeat, "Heartbeat");
    m_clearDataBtn = new wxButton(panel, ID_ClearData, "Clear License Data");
    m_clearDataBtn->SetForegroundColour(*wxRED);

    actionsBox->Add(m_activateBtn, 1, wxALL, 5);
    actionsBox->Add(m_validateBtn, 1, wxALL, 5);
    actionsBox->Add(m_deactivateBtn, 1, wxALL, 5);
    actionsBox->Add(m_heartbeatBtn, 1, wxALL, 5);
    actionsBox->Add(m_clearDataBtn, 1, wxALL, 5);

    mainSizer->Add(actionsBox, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 10);

    // Status Section
    auto statusBox = new wxStaticBoxSizer(wxVERTICAL, panel, "Status");

    m_statusLabel = new wxStaticText(panel, wxID_ANY, "Not initialized");
    m_statusLabel->SetFont(wxFont(10, wxFONTFAMILY_DEFAULT, wxFONTSTYLE_NORMAL, wxFONTWEIGHT_BOLD));
    statusBox->Add(m_statusLabel, 0, wxALL, 10);

    mainSizer->Add(statusBox, 0, wxEXPAND | wxALL, 10);

    // Security & SDK Info Section
    auto securityBox = new wxStaticBoxSizer(wxVERTICAL, panel, "Security & License Details");
    auto securityGrid = new wxFlexGridSizer(11, 2, 5, 10);
    securityGrid->AddGrowableCol(1);

    securityGrid->Add(new wxStaticText(panel, wxID_ANY, "Product Name:"), 0, wxALIGN_CENTER_VERTICAL);
    m_productLabel = new wxStaticText(panel, wxID_ANY, "N/A");
    m_productLabel->SetFont(m_productLabel->GetFont().Bold());
    securityGrid->Add(m_productLabel, 1, wxEXPAND);

    securityGrid->Add(new wxStaticText(panel, wxID_ANY, "License Tier/Plan:"), 0, wxALIGN_CENTER_VERTICAL);
    m_planLabel = new wxStaticText(panel, wxID_ANY, "N/A");
    securityGrid->Add(m_planLabel, 1, wxEXPAND);

    securityGrid->Add(new wxStaticText(panel, wxID_ANY, "Available Modules:"), 0, wxALIGN_CENTER_VERTICAL);
    m_modulesLabel = new wxStaticText(panel, wxID_ANY, "None");
    m_modulesLabel->SetForegroundColour(wxColour(0, 0, 150));
    securityGrid->Add(m_modulesLabel, 1, wxEXPAND);

    securityGrid->Add(new wxStaticText(panel, wxID_ANY, "Activations:"), 0, wxALIGN_CENTER_VERTICAL);
    m_activationsLabel = new wxStaticText(panel, wxID_ANY, "0 / 0");
    securityGrid->Add(m_activationsLabel, 1, wxEXPAND);

    securityGrid->Add(new wxStaticText(panel, wxID_ANY, "Heartbeats (Session):"), 0, wxALIGN_CENTER_VERTICAL);
    m_heartbeatCountLabel = new wxStaticText(panel, wxID_ANY, "0");
    m_heartbeatCountLabel->SetForegroundColour(wxColour(0, 100, 0));
    securityGrid->Add(m_heartbeatCountLabel, 1, wxEXPAND);

    securityGrid->Add(new wxStaticText(panel, wxID_ANY, "mTLS Trust Level:"), 0, wxALIGN_CENTER_VERTICAL);
    m_trustLevelLabel = new wxStaticText(panel, wxID_ANY, "Initializing...");
    m_trustLevelLabel->SetFont(m_trustLevelLabel->GetFont().Bold());
    securityGrid->Add(m_trustLevelLabel, 1, wxEXPAND);

    securityGrid->Add(new wxStaticText(panel, wxID_ANY, "Security Mode:"), 0, wxALIGN_CENTER_VERTICAL);
    m_securityInfoLabel = new wxStaticText(panel, wxID_ANY, "Waiting for activation...");
    securityGrid->Add(m_securityInfoLabel, 1, wxEXPAND);

    securityGrid->Add(new wxStaticText(panel, wxID_ANY, "Certificate Status:"), 0, wxALIGN_CENTER_VERTICAL);
    m_certStatusLabel = new wxStaticText(panel, wxID_ANY, "Not active");
    securityGrid->Add(m_certStatusLabel, 1, wxEXPAND);

    securityGrid->Add(new wxStaticText(panel, wxID_ANY, "Fingerprint:"), 0, wxALIGN_CENTER_VERTICAL);
    m_certFingerprintLabel = new wxStaticText(panel, wxID_ANY, "N/A");
    securityGrid->Add(m_certFingerprintLabel, 1, wxEXPAND);

    securityGrid->Add(new wxStaticText(panel, wxID_ANY, "Expires:"), 0, wxALIGN_CENTER_VERTICAL);
    m_certExpiryLabel = new wxStaticText(panel, wxID_ANY, "N/A");
    securityGrid->Add(m_certExpiryLabel, 1, wxEXPAND);

    securityGrid->Add(new wxStaticText(panel, wxID_ANY, "SDK Version:"), 0, wxALIGN_CENTER_VERTICAL);
    m_sdkVersionLabel = new wxStaticText(panel, wxID_ANY, "1.0.0-mTLS (Build " __DATE__ ")");
    securityGrid->Add(m_sdkVersionLabel, 1, wxEXPAND);

    securityBox->Add(securityGrid, 0, wxEXPAND | wxALL, 10);
    mainSizer->Add(securityBox, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 10);

    // Log Section
    auto logBox = new wxStaticBoxSizer(wxVERTICAL, panel, "Activity Log");
    m_logText = new wxTextCtrl(panel, wxID_ANY, "", wxDefaultPosition, wxDefaultSize,
                               wxTE_MULTILINE | wxTE_READONLY | wxTE_RICH2);
    m_logText->SetFont(wxFont(9, wxFONTFAMILY_TELETYPE, wxFONTSTYLE_NORMAL, wxFONTWEIGHT_NORMAL));

    logBox->Add(m_logText, 1, wxEXPAND | wxALL, 5);
    mainSizer->Add(logBox, 1, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 10);

    panel->SetSizer(mainSizer);

    // Load saved profile (if exists)
    LoadProfile();

    // Initialize License Adapter
    const wxString apiUrl = m_apiUrlText->GetValue();
    const wxString licenseKey = m_licenseKeyText->GetValue();

    m_adapter = new LicenseAdapter(apiUrl, licenseKey);
    m_adapter->setDebug(true);
    m_adapter->setVersion("5.3.1");

    const wxString machineId = m_adapter->getMachineId();
    if (!machineId.IsEmpty()) {
        m_machineIdText->SetValue(machineId);

        LogMessage("License client initialized successfully");
        LogMessage(wxString::Format("Machine fingerprint: %s", machineId));

        UpdateStatus("Initialized", *wxBLUE);

        m_activationId = m_adapter->getActivationId();
        if (m_activationId > 0) {
            LogMessage(wxString::Format("[Start] Restored existing session (ID: %d)", m_activationId));
            m_adapter->startHeartbeat(m_activationId);
            LogMessage("Heartbeat resumed for existing session");
        }

        UpdateCertificateDisplay();
    } else {
        LogError("Failed to initialize license client");
        UpdateStatus("Initialization failed", *wxRED);
    }
}

LicenseTestFrame::~LicenseTestFrame() {
    {
        wxCriticalSectionLocker lock(m_workerCS);
        if (m_workerThread &&m_workerThread
        ->
        IsRunning()
        )
        {
            m_workerThread->Delete();
        }
        delete m_workerThread;
        m_workerThread = nullptr;
    }
    delete m_adapter;
}

// ============================================================================
// Event Handlers - Simple orchestration only (low complexity)
// ============================================================================

void LicenseTestFrame::SetBusy(bool busy) {
    m_busy = busy;
    m_activateBtn->Enable(!busy);
    m_validateBtn->Enable(!busy);
    m_deactivateBtn->Enable(!busy);
    m_heartbeatBtn->Enable(!busy);
    m_clearDataBtn->Enable(!busy);
}

void LicenseTestFrame::OnActivate(wxCommandEvent & WXUNUSED(event)) {
    if (IsBusy()) return;

    const wxString licenseKey = m_licenseKeyText->GetValue();
    if (licenseKey.IsEmpty()) {
        wxMessageBox("Please enter a license key", "Error", wxOK | wxICON_ERROR);
        return;
    }

    if (m_adapter &&m_adapter
    ->
    hasCertificate()
    )
    {
        wxMessageBox("License is already activated on this machine.\n\n"
                     "Please deactivate first before re-activating.",
                     "Already Activated", wxOK | wxICON_INFORMATION);
        return;
    }

    LogMessage("Activating license...");
    UpdateStatus("Activating...", *wxBLUE);
    SetBusy(true);

    if (m_adapter) m_adapter->stopHeartbeat();

    wxCriticalSectionLocker lock(m_workerCS);
    if (m_workerThread &&m_workerThread
    ->
    IsRunning()
    )
    {
        m_workerThread->Wait();
    }
    delete m_workerThread;

    {
        LicenseWorkerContext ctx;
        ctx.handler = this;
        ctx.adapter = m_adapter;
        ctx.apiUrl = m_apiUrlText->GetValue();
        ctx.licenseKey = m_licenseKeyText->GetValue();
        ctx.machineId = m_machineIdText->GetValue();
        ctx.activationId = m_activationId;
        m_workerThread = new LicenseWorkerThread(ctx, OP_THREAD_Activate);
    }
    if (m_workerThread->Run() != wxTHREAD_NO_ERROR) {
        LogError("Failed to start worker thread");
        SetBusy(false);
        delete m_workerThread;
        m_workerThread = nullptr;
    }
}

void LicenseTestFrame::OnValidate(wxCommandEvent & WXUNUSED(event)) {
    if (IsBusy()) return;

    LogMessage("Validating license...");
    UpdateStatus("Validating...", *wxBLUE);
    SetBusy(true);

    wxCriticalSectionLocker lock(m_workerCS);
    if (m_workerThread &&m_workerThread
    ->
    IsRunning()
    )
    {
        m_workerThread->Wait();
    }
    delete m_workerThread;

    {
        LicenseWorkerContext ctx;
        ctx.handler = this;
        ctx.adapter = m_adapter;
        ctx.apiUrl = m_apiUrlText->GetValue();
        ctx.licenseKey = m_licenseKeyText->GetValue();
        ctx.machineId = m_machineIdText->GetValue();
        ctx.activationId = m_activationId;
        m_workerThread = new LicenseWorkerThread(ctx, OP_THREAD_Validate);
    }
    if (m_workerThread->Run() != wxTHREAD_NO_ERROR) {
        LogError("Failed to start worker thread");
        SetBusy(false);
        delete m_workerThread;
        m_workerThread = nullptr;
    }
}

void LicenseTestFrame::OnDeactivate(wxCommandEvent & WXUNUSED(event)) {
    if (IsBusy()) return;

    const int answer = wxMessageBox("Are you sure you want to deactivate this license?",
                              "Confirm Deactivation", wxYES_NO | wxICON_QUESTION);
    if (answer != wxYES) return;

    LogMessage("Deactivating license...");
    UpdateStatus("Deactivating...", *wxBLUE);
    SetBusy(true);

    wxCriticalSectionLocker lock(m_workerCS);
    if (m_workerThread &&m_workerThread
    ->
    IsRunning()
    )
    {
        m_workerThread->Wait();
    }
    delete m_workerThread;

    {
        LicenseWorkerContext ctx;
        ctx.handler = this;
        ctx.adapter = m_adapter;
        ctx.apiUrl = m_apiUrlText->GetValue();
        ctx.licenseKey = m_licenseKeyText->GetValue();
        ctx.machineId = m_machineIdText->GetValue();
        ctx.activationId = m_activationId;
        m_workerThread = new LicenseWorkerThread(ctx, OP_THREAD_Deactivate);
    }
    if (m_workerThread->Run() != wxTHREAD_NO_ERROR) {
        LogError("Failed to start worker thread");
        SetBusy(false);
        delete m_workerThread;
        m_workerThread = nullptr;
    }
}

void LicenseTestFrame::OnHeartbeat(wxCommandEvent & WXUNUSED(event)) {
    if (IsBusy()) return;

    if (m_activationId == 0) {
        LogError("No activation ID cached. Please activate first.");
        UpdateStatus("No activation", *wxRED);
        return;
    }

    LogMessage(wxString::Format("Sending heartbeat for activation_id=%d...", m_activationId));
    UpdateStatus("Heartbeat...", *wxBLUE);
    SetBusy(true);

    wxCriticalSectionLocker lock(m_workerCS);
    if (m_workerThread &&m_workerThread
    ->
    IsRunning()
    )
    {
        m_workerThread->Wait();
    }
    delete m_workerThread;

    {
        LicenseWorkerContext ctx;
        ctx.handler = this;
        ctx.adapter = m_adapter;
        ctx.apiUrl = m_apiUrlText->GetValue();
        ctx.licenseKey = m_licenseKeyText->GetValue();
        ctx.machineId = m_machineIdText->GetValue();
        ctx.activationId = m_activationId;
        m_workerThread = new LicenseWorkerThread(ctx, OP_THREAD_Heartbeat);
    }
    if (m_workerThread->Run() != wxTHREAD_NO_ERROR) {
        LogError("Failed to start worker thread");
        SetBusy(false);
        delete m_workerThread;
        m_workerThread = nullptr;
    }
}

void LicenseTestFrame::OnClearData(wxCommandEvent & WXUNUSED(event)) {
    if (IsBusy()) return;

    if (wxMessageBox("This will delete all local license data and certificates. Continue?",
                     "Confirm Clear Data", wxYES_NO | wxICON_WARNING) != wxYES) {
        return;
    }

    LogMessage("Clearing license data...");
    UpdateStatus("Clearing...", *wxBLUE);
    SetBusy(true);

    wxCriticalSectionLocker lock(m_workerCS);
    if (m_workerThread &&m_workerThread
    ->
    IsRunning()
    )
    {
        m_workerThread->Wait();
    }
    delete m_workerThread;

    {
        LicenseWorkerContext ctx;
        ctx.handler = this;
        ctx.adapter = m_adapter;
        ctx.apiUrl = m_apiUrlText->GetValue();
        ctx.licenseKey = m_licenseKeyText->GetValue();
        ctx.machineId = m_machineIdText->GetValue();
        ctx.activationId = m_activationId;
        m_workerThread = new LicenseWorkerThread(ctx, OP_THREAD_ClearData);
    }
    if (m_workerThread->Run() != wxTHREAD_NO_ERROR) {
        LogError("Failed to start worker thread");
        SetBusy(false);
        delete m_workerThread;
        m_workerThread = nullptr;
    }
}

void LicenseTestFrame::OnOperationComplete(const wxCommandEvent &event) {
    const std::unique_ptr < OperationResult > result(
        dynamic_cast<OperationResult *>(event.GetClientObject()));

    if (!result) {
        SetBusy(false);
        return;
    }

    // Delegate to operations module
    Operations::HandleOperationComplete(this, result.get());
    SetBusy(false);
}

void LicenseTestFrame::OnQuit(wxCommandEvent & WXUNUSED(event)) {
    Close(true);
}

void LicenseTestFrame::OnAbout(wxCommandEvent & WXUNUSED(event)) {
    wxMessageBox("License Test Application\n\n"
                 "Testing tool for license activation system\n"
                 "Using C SDK with certificate-based authentication",
                 "About License Test App", wxOK | wxICON_INFORMATION);
}

// ============================================================================
// UI Update Methods
// ============================================================================

void LicenseTestFrame::UpdateCertificateDisplay() const {
    if (!m_adapter) return;

    auto check = m_adapter->check();

    if (check.active) {
        m_certStatusLabel->SetLabel("ACTIVE");
        m_certStatusLabel->SetForegroundColour(wxColour(0, 150, 0));

        if (!check.product.IsEmpty()) m_productLabel->SetLabel(check.product);
        if (!check.plan.IsEmpty()) m_planLabel->SetLabel(check.plan);

        int used = m_adapter->getActivationsUsed();
        int max = m_adapter->getActivationsMax();
        if (max > 0)
            m_activationsLabel->SetLabel(wxString::Format("%d / %d", used, max));

        m_heartbeatCountLabel->SetLabel(
            wxString::Format("%d", m_adapter->getHeartbeatCount()));

        if (!check.modules.IsEmpty()) {
            wxString modulesList;
            for (size_t i = 0; i < check.modules.GetCount(); i++) {
                if (i > 0) modulesList += ", ";
                modulesList += check.modules[i];
            }
            m_modulesLabel->SetLabel(modulesList);
        }

        const wxString fingerprint = m_adapter->getCertFingerprint();
        m_certFingerprintLabel->SetLabel(fingerprint.IsEmpty() ? "N/A" : fingerprint);

        // Update trust level display
        wxString trustLabel, securityLabel;
        wxColour trustColour, securityColour;
        switch (m_trustLevel) {
            case 3:
                trustLabel = "Level 3 (mTLS + Signed)";
                trustColour = wxColour(0, 150, 0);
                securityLabel = "Encrypted & Authenticated (mTLS)";
                securityColour = wxColour(0, 100, 200);
                break;
            case 2:
                trustLabel = "Level 2 (Signed Request)";
                trustColour = wxColour(0, 120, 0);
                securityLabel = "Signed (No mTLS)";
                securityColour = wxColour(100, 100, 0);
                break;
            case 1:
                trustLabel = "Level 1 (Unsigned)";
                trustColour = wxColour(200, 150, 0);
                securityLabel = "Unsigned Channel";
                securityColour = wxColour(200, 0, 0);
                break;
            default:
                trustLabel = "Unknown (No Heartbeat Yet)";
                trustColour = wxColour(128, 128, 128);
                securityLabel = fingerprint.IsEmpty() ? "No Certificate" : "Cert Present, Heartbeat Pending";
                securityColour = wxColour(128, 128, 128);
                break;
        }
        m_trustLevelLabel->SetLabel(trustLabel);
        m_trustLevelLabel->SetForegroundColour(trustColour);
        m_securityInfoLabel->SetLabel(securityLabel);
        m_securityInfoLabel->SetForegroundColour(securityColour);

        if (!check.subscriptionEnd.IsEmpty())
            m_certExpiryLabel->SetLabel(check.subscriptionEnd);
    } else {
        int used = m_adapter->getActivationsUsed();
        int max = m_adapter->getActivationsMax();
        if (max > 0) {
            m_activationsLabel->SetLabel(wxString::Format("%d / %d", used, max));
        } else {
            m_productLabel->SetLabel("N/A");
            m_planLabel->SetLabel("N/A");
            m_activationsLabel->SetLabel("0 / 0");
            m_modulesLabel->SetLabel("None");
        }
        m_certStatusLabel->SetLabel("NOT ACTIVE");
        m_certStatusLabel->SetForegroundColour(wxColour(128, 128, 128));
        m_certFingerprintLabel->SetLabel("N/A");
        m_certExpiryLabel->SetLabel("N/A");
        m_trustLevelLabel->SetLabel("N/A");
        m_securityInfoLabel->SetLabel("No active session");
        m_securityInfoLabel->SetForegroundColour(wxColour(128, 128, 128));
    }
}

void LicenseTestFrame::LogMessage(const wxString &message) const {
    const wxDateTime now = wxDateTime::Now();
    const wxString timeStamp = now.Format("%H:%M:%S");

    m_logText->SetDefaultStyle(wxTextAttr(*wxBLACK));
    m_logText->AppendText(wxString::Format("[%s] %s\n", timeStamp, message));
}

void LicenseTestFrame::LogError(const wxString &error) const {
    const wxDateTime now = wxDateTime::Now();
    const wxString timeStamp = now.Format("%H:%M:%S");

    m_logText->SetDefaultStyle(wxTextAttr(*wxRED));
    m_logText->AppendText(wxString::Format("[%s] ERROR: %s\n", timeStamp, error));
    m_logText->SetDefaultStyle(wxTextAttr(*wxBLACK));
}

void LicenseTestFrame::UpdateStatus(const wxString &status, const wxColour &color) {
    m_statusLabel->SetLabel(status);
    m_statusLabel->SetForegroundColour(color);
    SetStatusText(status, 0);
}

// ============================================================================
// Profile Management
// ============================================================================

void LicenseTestFrame::SaveProfile(const wxString &product, const wxString &plan,
                                   const wxArrayString &modules) const {
    const wxString licenseKey = m_licenseKeyText->GetValue();
    const wxString apiUrl = m_apiUrlText->GetValue();

    if (licenseKey.IsEmpty() || apiUrl.IsEmpty()) {
        return;
    }

    Profile::SaveProfile(licenseKey, apiUrl, product, plan, modules, m_logText);
}

void LicenseTestFrame::LoadProfile() const {
    wxString licenseKey, apiUrl, product, plan;
    wxArrayString modules;

    if (Profile::LoadProfile(licenseKey, apiUrl, product, plan, modules, m_logText)) {
        if (!licenseKey.IsEmpty()) {
            m_licenseKeyText->SetValue(licenseKey);
        }
        if (!apiUrl.IsEmpty()) {
            m_apiUrlText->SetValue(apiUrl);
        }
        if (!product.IsEmpty()) {
            m_productLabel->SetLabel(product);
        }
        if (!plan.IsEmpty()) {
            m_planLabel->SetLabel(plan);
        }
        if (!modules.IsEmpty()) {
            m_modulesLabel->SetLabel(modules[0]);
            for (size_t i = 1; i < modules.GetCount(); i++) {
                m_modulesLabel->SetLabel(m_modulesLabel->GetLabel() + ", " + modules[i]);
            }
        }
    }
}

void LicenseTestFrame::DeleteProfile() const {
    Profile::DeleteProfile(m_logText);
}
