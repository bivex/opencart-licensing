/**
 * Copyright (c) 2026 Bivex
 *
 * Licensed under the MIT License.
 */

/**
 * License Test Application - Shared Types
 *
 * Enums, OperationResult, and LicenseWorkerContext.
 * No dependency on LicenseTestFrame, wxWidgets GUI classes, or the C SDK.
 */

#ifndef LICENSE_TYPES_H
#define LICENSE_TYPES_H

#include <wx/arrstr.h>
#include <wx/clntdata.h>
#include <wx/event.h>
#include <wx/string.h>

// Forward declaration — full definition in license_adapter.h
class LicenseAdapter;

// ============================================================================
// Enums
// ============================================================================

enum OperationType {
    OP_Activate,
    OP_Validate,
    OP_Deactivate,
    OP_Heartbeat,
    OP_ClearData
};

enum Operation {
    OP_THREAD_Activate,
    OP_THREAD_Validate,
    OP_THREAD_Deactivate,
    OP_THREAD_Heartbeat,
    OP_THREAD_ClearData
};

// ============================================================================
// Operation Result
// ============================================================================

class OperationResult : public wxClientData {
public:
    OperationResult();

    OperationType type;
    bool success;
    wxString message;
    int activationId;
    int trustLevel;
    wxString status;
    wxString product;
    wxString plan;
    int activationsUsed;
    int activationsMax;
    wxArrayString modules;
};

// ============================================================================
// Worker Context
//
// Snapshot of frame data passed to the background thread.
// No pointer to LicenseTestFrame; no GUI widget dependencies; no SDK types.
//
// adapter    — non-owning pointer to the frame's LicenseAdapter.
//              Frame serialises access via m_workerCS before spawning the
//              thread, so there is no concurrent access to the adapter.
// ============================================================================

struct LicenseWorkerContext {
    wxEvtHandler *handler; // event target for posting completion event
    LicenseAdapter *adapter; // non-owning; frame owns the adapter
    wxString apiUrl; // snapshot for recreate() during Activate
    wxString licenseKey;
    wxString machineId;
    int activationId;
};

#endif // LICENSE_TYPES_H