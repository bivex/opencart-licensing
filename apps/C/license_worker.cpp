/**
 * Copyright (c) 2026 Bivex
 *
 * Licensed under the MIT License.
 */

/**
 * License Worker Thread Implementation
 *
 * Executes license operations in a background thread via LicenseAdapter.
 * Has no direct knowledge of SDK types — all SDK interaction is encapsulated
 * in LicenseAdapter.
 *
 * Activation ID write-back (SetActivationId) is intentionally absent here:
 * the result->activationId field carries the new value (0 on deactivate/clear),
 * and license_ops.cpp applies it to the frame on the UI thread after the event.
 */

#include "license_worker.h"
#include "license_adapter.h"

// ============================================================================
// LicenseWorkerThread Implementation
// ============================================================================

LicenseWorkerThread::LicenseWorkerThread(const LicenseWorkerContext &ctx, Operation op)
    : wxThread(wxTHREAD_JOINABLE), m_ctx(ctx), m_op(op) {
}

wxThread::ExitCode LicenseWorkerThread::Entry() {
    auto result = new OperationResult();
    result->type = (m_op == OP_THREAD_Activate)
                       ? OP_Activate
                       : (m_op == OP_THREAD_Validate)
                             ? OP_Validate
                             : (m_op == OP_THREAD_Deactivate)
                                   ? OP_Deactivate
                                   : (m_op == OP_THREAD_Heartbeat)
                                         ? OP_Heartbeat
                                         : OP_ClearData;
    result->success = false;

    if (!m_ctx.adapter) {
        result->message = "Adapter not initialized";
        goto done;
    }

    switch (m_op) {
        case OP_THREAD_Activate: ExecuteActivate(result);
            break;
        case OP_THREAD_Validate: ExecuteValidate(result);
            break;
        case OP_THREAD_Deactivate: ExecuteDeactivate(result);
            break;
        case OP_THREAD_Heartbeat: ExecuteHeartbeat(result);
            break;
        case OP_THREAD_ClearData: ExecuteClearData(result);
            break;
    }

done:
    wxCommandEvent evt(wxEVT_LICENSE_OPERATION_COMPLETE);
    evt.SetClientObject(result);
    wxPostEvent(m_ctx.handler, evt);
    return (ExitCode) 0;
}

void LicenseWorkerThread::ExecuteActivate(OperationResult *result) const {
    m_ctx.adapter->recreate(m_ctx.apiUrl, m_ctx.licenseKey);

    const auto act = m_ctx.adapter->activate(m_ctx.machineId);
    if (act.success) {
        result->success = true;
        result->activationId = act.activationId;
        result->activationsUsed = act.activationsUsed;
        result->activationsMax = act.activationsMax;
        result->product = act.product;
        result->plan = act.plan;
        result->status = act.status;
        result->modules = act.modules;
        result->message = act.message;

        if (m_ctx.adapter->requestCertificate()) {
            const auto hb = m_ctx.adapter->heartbeat(act.activationId);
            result->trustLevel = hb.trustLevel;
            m_ctx.adapter->startHeartbeat(act.activationId);
        }
    } else {
        result->message = act.message;
    }
}

void LicenseWorkerThread::ExecuteValidate(OperationResult *result) const {
    const auto val = m_ctx.adapter->validate();
    result->success = val.success;
    result->status = val.status;
    result->message = val.message;
}

void LicenseWorkerThread::ExecuteDeactivate(OperationResult *result) const {
    const auto d = m_ctx.adapter->deactivate(m_ctx.activationId);
    result->success = d.success;
    result->activationsUsed = d.activationsRemaining;
    result->message = d.message;
}

void LicenseWorkerThread::ExecuteHeartbeat(OperationResult *result) const {
    const auto hb = m_ctx.adapter->heartbeat(m_ctx.activationId);
    result->success = hb.success;
    result->trustLevel = hb.trustLevel;
    result->status = hb.status;
    result->message = hb.message;
}

void LicenseWorkerThread::ExecuteClearData(OperationResult *result) const {
    m_ctx.adapter->stopHeartbeat();
    if (m_ctx.activationId > 0) {
        const auto d = m_ctx.adapter->deactivate(m_ctx.activationId);
        if (d.success) result->activationsUsed = d.activationsRemaining;
    }
    m_ctx.adapter->clearData();
    result->success = true;
    result->message = "License deactivated and data cleared";
}
