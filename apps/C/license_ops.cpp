/**
 * Copyright (c) 2026 Bivex
 *
 * Licensed under the MIT License.
 */

/**
 * License Operations Module
 *
 * Handles operation result processing in the UI thread.
 * Extracted from LicenseTestApp.cpp to reduce complexity.
 */

#include "LicenseTestApp.h"

// Note: UI functions (LogMessage, LogError, UpdateStatus, UpdateCertificateDisplay)
// are implemented as methods of LicenseTestFrame in LicenseTestApp.cpp

// ============================================================================
// Operation Complete Handlers
// ============================================================================

namespace Operations {
    void HandleOperationComplete(LicenseTestFrame *frame, const OperationResult *result) {
        if (!result) return;

        switch (result->type) {
            case OP_Activate:
                HandleActivateComplete(frame, result);
                break;
            case OP_Validate:
                HandleValidateComplete(frame, result);
                break;
            case OP_Deactivate:
                HandleDeactivateComplete(frame, result);
                break;
            case OP_Heartbeat:
                HandleHeartbeatComplete(frame, result);
                break;
            case OP_ClearData:
                HandleClearDataComplete(frame, result);
                break;
        }
    }

    void HandleActivateComplete(LicenseTestFrame *frame, const OperationResult *result) {
        if (result->success) {
            frame->SetActivationId(result->activationId);
            frame->SetTrustLevel(result->trustLevel);
            frame->LogMessage("✓ License activated successfully");
            frame->LogMessage(wxString::Format("  Activation ID: %d", result->activationId));
            frame->LogMessage(wxString::Format("  Activations: %d/%d",
                                               result->activationsUsed, result->activationsMax));
            frame->UpdateStatus("Activated", wxColour(0, 128, 0));
        } else {
            frame->LogError(result->message);
            frame->UpdateStatus("Activation failed", *wxRED);
        }
        frame->UpdateCertificateDisplay();
    }

    void HandleValidateComplete(LicenseTestFrame *frame, const OperationResult *result) {
        if (result->success) {
            frame->LogMessage("✓ License is VALID");
            frame->LogMessage("  Status: " + result->status);
            frame->UpdateStatus("Valid", wxColour(0, 128, 0));
        } else {
            frame->LogError(result->message);
            frame->UpdateStatus("Invalid", *wxRED);
        }
        frame->UpdateCertificateDisplay();
    }

    void HandleDeactivateComplete(LicenseTestFrame *frame, const OperationResult *result) {
        if (result->success) {
            frame->SetActivationId(result->activationId);
            frame->LogMessage("✓ " + result->message);
            frame->UpdateStatus("Deactivated", wxColour(128, 128, 128));
        } else {
            frame->LogError(result->message);
            frame->UpdateStatus("Deactivation failed", *wxRED);
        }
        frame->UpdateCertificateDisplay();
    }

    void HandleHeartbeatComplete(LicenseTestFrame *frame, const OperationResult *result) {
        if (result->success) {
            frame->SetTrustLevel(result->trustLevel);
            frame->LogMessage("✓ " + result->message);
            frame->LogMessage("  Status: " + result->status);
            frame->UpdateStatus("Heartbeat OK", wxColour(0, 128, 0));
        } else {
            frame->LogError(result->message);
            frame->UpdateStatus("Heartbeat failed", *wxRED);
        }
        frame->UpdateCertificateDisplay();
    }

    void HandleClearDataComplete(LicenseTestFrame *frame, const OperationResult *result) {
        if (result->success) {
            frame->SetActivationId(result->activationId);
            frame->LogMessage("✓ " + result->message);
            frame->DeleteProfile();
            frame->UpdateStatus("Reset", *wxBLACK);
            frame->UpdateCertificateDisplay();
        }
    }
} // namespace Operations