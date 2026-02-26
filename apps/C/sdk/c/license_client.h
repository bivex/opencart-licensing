/**
 * Copyright (c) 2026 Bivex
 *
 * Author: Bivex
 * Available for contact via email: support@b-b.top
 * For up-to-date contact information:
 * https://github.com/bivex
 *
 * Created: 2026-02-18 08:50
 * Last Updated: 2026-02-27 00:18
 *
 * Licensed under the MIT License.
 * Commercial licensing available upon request.
 */

/**
 * W-W License Management — C Client SDK
 * ======================================
 * Production-grade client with full API coverage:
 *   - License validation, activation, deactivation, check
 *   - Updates and versions checking
 *   - Certificate issuance & request signing
 *   - Background heartbeat with adaptive intervals
 *   - Pin verification & pin mismatch reporting
 *   - Automatic retry with exponential backoff
 *   - Offline license cache for network-down resilience
 *   - Thread-safe design with proper locking
 *
 * Usage:
 *   ww_license_client *client = ww_license_client_create(
 *       "https://your-domain.com/api",
 *       "YOUR-LICENSE-KEY",
 *       4  // product_id
 *   );
 *
 *   ww_validation_result *result = ww_license_validate(client);
 *   if (result->valid) {
 *       printf("License is valid! Plan: %s\n", result->plan);
 *   }
 *   ww_validation_result_free(result);
 *   ww_license_client_destroy(client);
 */

#ifndef WW_LICENSE_CLIENT_H
#define WW_LICENSE_CLIENT_H

#include <stdbool.h>
#include <stdint.h>
#include <time.h>
#include <sys/types.h>  /* for mode_t */

#ifdef __cplusplus
extern "C" {
#endif

// ─── Version ────────────────────────────────────────────────

#define WW_LICENSE_SDK_VERSION "1.0.0"  // Note: Kept as macro for API compatibility; may be used by external consumers

// ─── Error Codes ────────────────────────────────────────────

typedef enum {
    WW_OK = 0,
    WW_ERROR_INVALID_PARAM = -1,
    WW_ERROR_NETWORK = -2,
    WW_ERROR_JSON_PARSE = -3,
    WW_ERROR_LICENSE_NOT_FOUND = -4,
    WW_ERROR_ACTIVATION_LIMIT = -5,
    WW_ERROR_ABUSE_DETECTED = -6,
    WW_ERROR_SIGNATURE_REQUIRED = -7,
    WW_ERROR_SERVER_BUSY = -8,
    WW_ERROR_MEMORY = -9,
    WW_ERROR_CRYPTO = -10,
    WW_ERROR_FILE_IO = -11,
    WW_ERROR_THREAD = -12,
} ww_error_code;

// ─── Forward Declarations ───────────────────────────────────

typedef struct ww_license_client ww_license_client;

// ─── Data Structures ────────────────────────────────────────

/**
 * License validation result
 */
typedef struct {
    bool valid;
    char *status;
    char *license_key;
    char *plan;
    int32_t plan_id;
    char *product;
    int32_t product_id;
    char *product_model;
    char **modules;
    int32_t modules_count;
    int32_t order_id;
    char *created;
    char *expires;
    char *message;
    char *raw_json;
} ww_validation_result;

/**
 * License activation result
 */
typedef struct {
    bool success;
    int32_t activation_id;
    char *license_key;
    char *product;
    char *plan;
    char *activated_version;
    char **modules;
    int32_t modules_count;
    char *subscription_start;
    char *subscription_end;
    char *status;
    int32_t activations_used;
    int32_t activations_max;
    char *message;
    char *raw_json;
} ww_activation_result;

/**
 * License deactivation result
 */
typedef struct {
    bool success;
    int32_t activation_id;
    char *license_key;
    int32_t activations_remaining;
    char *message;
    char *raw_json;
} ww_deactivation_result;

/**
 * License check result
 */
typedef struct {
    bool active;
    char *license_key;
    char *product;
    char *plan;
    char *status;
    char *subscription_start;
    char *subscription_end;
    int32_t activations_used;
    int32_t activations_max;
    char **modules;
    int32_t modules_count;
    char *message;
    char *raw_json;
} ww_check_result;

/**
 * Updates check result
 */
typedef struct {
    bool update_available;
    char *latest_version;
    char *current_version;
    char *release_notes;
    char *download_url;
    char *message;
    char *raw_json;
} ww_updates_result;

/**
 * Versions result
 */
typedef struct {
    char *stable;
    char *beta;
    char *latest;
    char *message;
    char *raw_json;
} ww_versions_result;

/**
 * Heartbeat result
 */
typedef struct {
    bool success;
    char *status;
    int32_t interval_seconds;
    int32_t trust_level;
    int32_t heartbeat_count;
    char *grace_deadline;
    char *message;
    char *raw_json;
} ww_heartbeat_result;

/**
 * Certificate issuance result
 */
typedef struct {
    bool success;
    char *certificate_id;
    char *certificate_pem;
    char *expires;
    char *message;
    char *raw_json;
} ww_certificate_result;

/**
 * Certificate status result
 */
typedef struct {
    bool valid;
    char *status;
    char *certificate_id;
    char *issued;
    char *expires;
    char *revoked;
    char *message;
    char *raw_json;
} ww_cert_status_result;

/**
 * Signature verification result
 */
typedef struct {
    bool valid;
    char *message;
    char *raw_json;
} ww_verify_signature_result;

/**
 * Pins check result
 */
typedef struct {
    bool match;
    char **expected_pins;
    int32_t expected_pins_count;
    char **actual_pins;
    int32_t actual_pins_count;
    char *message;
    char *raw_json;
} ww_pins_result;

// ─── Client Configuration ───────────────────────────────────

typedef struct {
    const char *api_base;
    const char *license_key;
    int32_t product_id;
    const char *software_version;
    int32_t timeout_seconds;
    int32_t max_retries;
    const char *cache_dir;
    const char *cert_dir;
    bool enable_heartbeat;
    int32_t heartbeat_interval_seconds;
    bool debug;
} ww_license_config;

// ─── Client Management ──────────────────────────────────────

/**
 * Create a new license client with default configuration
 */
ww_license_client *ww_license_client_create(const char *api_base,
                                            const char *license_key,
                                            int32_t product_id);

/**
 * Create a new license client with custom configuration
 */
ww_license_client *
ww_license_client_create_with_config(const ww_license_config *config);

/**
 * Destroy license client and free resources
 */
void ww_license_client_destroy(ww_license_client *client);

/**
 * Get last error message
 */
const char *ww_license_client_get_error(const ww_license_client *client);

/**
 * Set software version
 */
void ww_license_client_set_version(ww_license_client *client,
                                   const char *version);

/**
 * Enable or disable debug logging
 */
void ww_license_client_set_debug(ww_license_client *client, bool debug);

// ─── License Operations ─────────────────────────────────────

/**
 * Validate license key
 */
ww_validation_result *ww_license_validate(ww_license_client *client);

/**
 * Activate license on current machine
 */
ww_activation_result *ww_license_activate(ww_license_client *client,
                                          const char *machine_fingerprint);

/**
 * Deactivate license from current machine
 */
ww_deactivation_result *ww_license_deactivate(ww_license_client *client,
                                              int32_t activation_id);

/**
 * Check license status
 */
ww_check_result *ww_license_check(ww_license_client *client);

/**
 * Check for software updates
 */
ww_updates_result *ww_license_check_updates(ww_license_client *client,
                                            const char *current_version);

/**
 * Get available versions
 */
ww_versions_result *ww_license_versions(ww_license_client *client);

/**
 * Send heartbeat
 */
ww_heartbeat_result *ww_license_heartbeat(ww_license_client *client,
                                          int32_t activation_id);

/**
 * Request certificate issuance
 */
ww_certificate_result *ww_license_request_certificate(ww_license_client *client,
                                                      const char *csr_pem);

/**
 * Renew expiring certificate (< 30 days)
 */
ww_certificate_result *ww_license_renew_certificate(ww_license_client *client,
                                                    const char *csr_pem);

/**
 * Check certificate status
 */
ww_cert_status_result *ww_license_check_certificate(ww_license_client *client,
                                                    const char *certificate_id);

/**
 * Verify request signature
 */
ww_verify_signature_result *
ww_license_verify_signature(ww_license_client *client, const char *signature,
                            const char *payload);

/**
 * Check certificate pins
 */
ww_pins_result *ww_license_check_pins(ww_license_client *client,
                                      const char **pins, int32_t pins_count);

// ─── Heartbeat Thread ───────────────────────────────────────

/**
 * Start background heartbeat thread
 */
int32_t ww_license_start_heartbeat(ww_license_client *client, int32_t activation_id);

/**
 * Stop background heartbeat thread
 */
void ww_license_stop_heartbeat(ww_license_client *client);

// ─── Utility Functions ──────────────────────────────────────

/**
 * Generate machine fingerprint
 */
char *ww_generate_machine_fingerprint(void);

/**
 * Get SDK version
 */
const char *ww_get_sdk_version(void);

/**
 * Check if client has a valid certificate for signing
 */
bool ww_license_client_has_certificate(const ww_license_client *client);

/**
 * Get the client's cached machine_id
 */
const char *ww_license_client_get_machine_id(const ww_license_client *client);

// ─── Memory Management ──────────────────────────────────────

void ww_validation_result_free(ww_validation_result *result);

void ww_activation_result_free(ww_activation_result *result);

void ww_deactivation_result_free(ww_deactivation_result *result);

void ww_check_result_free(ww_check_result *result);

void ww_updates_result_free(ww_updates_result *result);

void ww_versions_result_free(ww_versions_result *result);

void ww_heartbeat_result_free(ww_heartbeat_result *result);

void ww_certificate_result_free(ww_certificate_result *result);

void ww_cert_status_result_free(ww_cert_status_result *result);

void ww_verify_signature_result_free(ww_verify_signature_result *result);

void ww_pins_result_free(ww_pins_result *result);

const char *ww_license_client_get_cert_fingerprint(const ww_license_client *client);

int32_t ww_license_client_get_activations_used(const ww_license_client *client);

int32_t ww_license_client_get_activations_max(const ww_license_client *client);

int32_t ww_license_client_get_heartbeat_count(const ww_license_client *client);

int32_t ww_license_client_get_activation_id(ww_license_client *client);

void ww_license_client_clear_data(ww_license_client *client);

/* Stateful sync helpers (exposed for testing and management) */
bool ww_stateful_sync_save_token(ww_license_client *client, const char *token);

char *ww_stateful_sync_load_token(ww_license_client *client);

/* Stateful sync metrics - query counters for monitoring/telemetry */
int32_t ww_stateful_sync_get_kill_count(ww_license_client *client);

int32_t ww_stateful_sync_get_rotation_count(ww_license_client *client);

int32_t ww_stateful_sync_get_missing_token_count(ww_license_client *client);

bool ww_stateful_sync_has_token(ww_license_client *client);

// ─── Testing Support (enabled with -DWW_TESTING) ───────────

#ifdef WW_TESTING

#include <openssl/evp.h>  /* for EVP_PKEY */
#include <curl/curl.h>     /* for CURL type used by mtls helpers */

/* Test-only accessors and helpers */
bool ww_test_load_certificate(ww_license_client *client);
int32_t ww_test_setup_mtls_cert(CURL * curl, ww_license_client * client);
const char *ww_license_client_get_certificate_pem(ww_license_client *client);
const char *ww_license_client_get_private_key_pem(ww_license_client *client);

/* Helper to read saved mTLS endpoint (test only) */
const char *ww_license_client_get_mtls_endpoint(ww_license_client *client);

/* Directory creation helper */
void ww_mkdirp(const char *dir, mode_t mode);

/* Keypair management */
EVP_PKEY *ww_ensure_keypair(ww_license_client *client);
char *ww_generate_private_key(ww_license_client *client);

/* Signing */
char *ww_sign_data(ww_license_client *client, const char *data,
                   size_t data_len);

/* Base64 encoding/decoding */
char *ww_base64_encode(const unsigned char *data, size_t len);
unsigned char *ww_base64_decode(const char *b64_str, size_t *out_len);

/* DER to PEM conversion */
char *ww_der_to_pem(const unsigned char *der_data, size_t der_len);

#endif /* WW_TESTING */

#ifdef __cplusplus
}
#endif

#endif // WW_LICENSE_CLIENT_H