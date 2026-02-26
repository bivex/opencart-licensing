/**
 * Copyright (c) 2026 Bivex
 *
 * Licensed under the MIT License.
 */

/**
 * License Worker Thread Declaration
 *
 * Background thread that executes SDK license operations via LicenseAdapter.
 * Depends only on license_types.h — no LicenseTestFrame, no GUI widgets,
 * no direct SDK types.
 */

#ifndef LICENSE_WORKER_H
#define LICENSE_WORKER_H

#include "license_types.h"
#include <wx/thread.h>

wxDECLARE_EVENT(wxEVT_LICENSE_OPERATION_COMPLETE, wxCommandEvent);

class LicenseWorkerThread : public wxThread {
public:
    LicenseWorkerThread(const LicenseWorkerContext &ctx, Operation op);

    virtual ExitCode Entry() override;

private:
    LicenseWorkerContext m_ctx;
    Operation m_op;

    void ExecuteActivate(OperationResult *result) const;

    void ExecuteValidate(OperationResult *result) const;

    void ExecuteDeactivate(OperationResult *result) const;

    void ExecuteHeartbeat(OperationResult *result) const;

    void ExecuteClearData(OperationResult *result) const;
};

#endif // LICENSE_WORKER_H
