/**
 * Copyright (c) 2026 Bivex
 *
 * Licensed under the MIT License.
 */

/**
 * Profile Management Module
 * 
 * Handles profile save/load functionality with JSON parsing.
 * Extracted from LicenseTestApp.cpp to reduce complexity.
 */

#include "LicenseTestApp.h"
#include <fstream>
#include <wx/filename.h>
#include <wx/filefn.h>

// ============================================================================
// JSON Parsing Helpers
// ============================================================================

namespace Profile {
    wxString ExtractJsonStringValue(const wxString &json, const wxString &key) {
        const wxString searchKey = "\"" + key + "\":";
        const int keyPos = json.Find(searchKey);
        if (keyPos == wxNOT_FOUND) {
            return wxString();
        }

        size_t valuePos = static_cast<size_t>(keyPos) + searchKey.length();

        // Skip whitespace and colon
        while (valuePos < json.length() &&
               (json[valuePos] == ' ' || json[valuePos] == '\t' ||
                json[valuePos] == '\n' || json[valuePos] == ':')) {
            valuePos++;
        }

        // Check for opening quote
        if (valuePos >= json.length() || json[valuePos] != '"') {
            return wxString();
        }
        valuePos++;

        // Find closing quote
        const size_t valueEnd = json.find('"', valuePos);
        if (valueEnd == wxString::npos) {
            return wxString();
        }

        return json.substr(valuePos, valueEnd - valuePos);
    }

    wxArrayString ExtractJsonStringArray(const wxString &json, const wxString &key) {
        wxArrayString result;

        const wxString searchKey = "\"" + key + "\":";
        const int keyPos = json.Find(searchKey);
        if (keyPos == wxNOT_FOUND) {
            return result;
        }

        size_t arrayStart = static_cast<size_t>(keyPos) + searchKey.length();

        // Skip whitespace
        while (arrayStart < json.length() &&
               (json[arrayStart] == ' ' || json[arrayStart] == '\t' ||
                json[arrayStart] == '\n')) {
            arrayStart++;
        }

        // Check for opening bracket
        if (arrayStart >= json.length() || json[arrayStart] != '[') {
            return result;
        }
        arrayStart++;

        // Parse array elements
        while (arrayStart < json.length()) {
            // Skip whitespace
            while (arrayStart < json.length() &&
                   (json[arrayStart] == ' ' || json[arrayStart] == '\t' ||
                    json[arrayStart] == '\n')) {
                arrayStart++;
            }

            if (arrayStart >= json.length() || json[arrayStart] == ']') {
                break;
            }

            if (json[arrayStart] == '"') {
                arrayStart++;
                const size_t moduleEnd = json.find('"', arrayStart);
                if (moduleEnd != wxString::npos) {
                    result.Add(json.substr(arrayStart, moduleEnd - arrayStart));
                    arrayStart = moduleEnd + 1;
                } else {
                    break;
                }
            }

            // Skip comma and whitespace
            while (arrayStart < json.length() &&
                   (json[arrayStart] == ' ' || json[arrayStart] == '\t' ||
                    json[arrayStart] == '\n' || json[arrayStart] == ',')) {
                arrayStart++;
            }
        }

        return result;
    }

    // ============================================================================
    // Profile Operations
    // ============================================================================

    bool SaveProfile(const wxString &licenseKey, const wxString &apiUrl,
                     const wxString &product, const wxString &plan,
                     const wxArrayString &modules, wxTextCtrl *logCtrl) {
        if (licenseKey.IsEmpty() || apiUrl.IsEmpty()) {
            return false;
        }

        wxFileName::Mkdir("/tmp/ww_license_cache", wxS_DIR_DEFAULT, wxPATH_MKDIR_FULL);

        std::ofstream outFile(PROFILE_PATH);
        if (!outFile.is_open()) {
            if (logCtrl) {
                logCtrl->SetDefaultStyle(wxTextAttr(*wxRED));
                logCtrl->AppendText(wxString::Format("[ERROR] Failed to save profile to %s\n", PROFILE_PATH));
                logCtrl->SetDefaultStyle(wxTextAttr(*wxBLACK));
            }
            return false;
        }

        outFile << "{\n";
        outFile << "  \"license_key\": \"" << licenseKey.utf8_str() << "\",\n";
        outFile << "  \"api_url\": \"" << apiUrl.utf8_str() << "\",\n";

        if (!product.IsEmpty()) {
            outFile << "  \"product\": \"" << product.utf8_str() << "\",\n";
        }
        if (!plan.IsEmpty()) {
            outFile << "  \"plan\": \"" << plan.utf8_str() << "\",\n";
        }
        if (!modules.IsEmpty()) {
            outFile << "  \"modules\": [";
            for (size_t i = 0; i < modules.GetCount(); i++) {
                if (i > 0) outFile << ", ";
                outFile << "\"" << modules[i].utf8_str() << "\"";
            }
            outFile << "],\n";
        }

        outFile << "  \"modules_count\": " << modules.GetCount() << "\n";
        outFile << "}\n";
        outFile.close();

        if (logCtrl) {
            logCtrl->SetDefaultStyle(wxTextAttr(wxColour(0, 100, 0)));
            logCtrl->AppendText(wxString::Format("[INFO] Profile saved to %s\n", PROFILE_PATH));
            logCtrl->SetDefaultStyle(wxTextAttr(*wxBLACK));
        }
        return true;
    }

    bool LoadProfile(wxString &licenseKey, wxString &apiUrl,
                     wxString &product, wxString &plan,
                     wxArrayString &modules, wxTextCtrl *logCtrl) {
        std::ifstream inFile(PROFILE_PATH);
        if (!inFile.is_open()) {
            return false;
        }

        std::string line;
        std::string content;
        while (std::getline(inFile, line)) {
            content += line;
        }
        inFile.close();

        wxString json = wxString::FromUTF8(content);

        // Extract values using helper functions
        licenseKey = ExtractJsonStringValue(json, "license_key");
        apiUrl = ExtractJsonStringValue(json, "api_url");
        product = ExtractJsonStringValue(json, "product");
        plan = ExtractJsonStringValue(json, "plan");
        modules = ExtractJsonStringArray(json, "modules");

        if (logCtrl && (!licenseKey.IsEmpty() || !apiUrl.IsEmpty())) {
            logCtrl->SetDefaultStyle(wxTextAttr(wxColour(0, 100, 0)));
            logCtrl->AppendText(wxString::Format("[INFO] Profile loaded from %s\n", PROFILE_PATH));
            logCtrl->SetDefaultStyle(wxTextAttr(*wxBLACK));
        }

        return !licenseKey.IsEmpty();
    }

    void DeleteProfile(wxTextCtrl *logCtrl) {
        if (wxFileExists(wxString::FromUTF8(PROFILE_PATH))) {
            wxRemoveFile(wxString::FromUTF8(PROFILE_PATH));
            if (logCtrl) {
                logCtrl->SetDefaultStyle(wxTextAttr(wxColour(0, 100, 0)));
                logCtrl->AppendText(wxString::Format("[INFO] Profile deleted from %s\n", PROFILE_PATH));
                logCtrl->SetDefaultStyle(wxTextAttr(*wxBLACK));
            }
        }
    }
} // namespace Profile