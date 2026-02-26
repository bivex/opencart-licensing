/**
 * Copyright (c) 2026 Bivex
 *
 * License Operations Test Suite
 * =============================
 * Tests for activate, validate, heartbeat, deactivate operations
 *
 * Build:
 *   gcc -o test_license_operations test_license_operations.c \
 *       ../sdk/c/license_client.c -lcurl -lcjson -lssl -lcrypto -lpthread \
 *       -I../sdk/c -Wall -Wextra
 *
 * Run:
 *   ./test_license_operations
 */

#include "../sdk/c/license_client.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <curl/curl.h>

// Test configuration
static const char TEST_API_BASE[] = "https://apiyour-domain.com";
static const char TEST_LICENSE_KEY[] = "ANNUAL-26DD-BCF0-CEFD-E7B7";

enum { TEST_PRODUCT_ID = 4 };

static const char TEST_VERSION[] = "5.3.1";

// Test result tracking
static int32_t tests_passed = 0;
static int32_t tests_failed = 0;

// Color codes for output
#define COLOR_GREEN "\033[0;32m"
#define COLOR_RED "\033[0;31m"
#define COLOR_YELLOW "\033[0;33m"
#define COLOR_BLUE "\033[0;34m"
#define COLOR_RESET "\033[0m"

// Test assertion macros
#define TEST_ASSERT(condition, test_name) \
    do { \
        if (condition) { \
            printf(COLOR_GREEN "✓ PASS" COLOR_RESET ": %s\n", test_name); \
            tests_passed++; \
        } else { \
            printf(COLOR_RED "✗ FAIL" COLOR_RESET ": %s\n", test_name); \
            tests_failed++; \
        } \
    } while(0)

#define TEST_ASSERT_NOT_NULL(ptr, test_name) \
    TEST_ASSERT((ptr) != NULL, test_name)

#define TEST_ASSERT_TRUE(condition, test_name) \
    TEST_ASSERT((condition) == true, test_name)

#define TEST_ASSERT_EQUAL(expected, actual, test_name) \
    TEST_ASSERT((expected) == (actual), test_name)

// Print section header
static void print_section(const char *title) {
    printf("\n" COLOR_BLUE "═══════════════════════════════════════════════════" COLOR_RESET "\n");
    printf(COLOR_BLUE "  %s" COLOR_RESET "\n", title);
    printf(COLOR_BLUE "═══════════════════════════════════════════════════" COLOR_RESET "\n");
}

// Print test info
static void print_info(const char *format, ...) {
    va_list args;
    va_start(args, format);
    printf(COLOR_YELLOW "  → " COLOR_RESET);
    vprintf(format, args);
    printf("\n");
    va_end(args);
}

// ============================================================================
// TEST 1: Activate License
// ============================================================================

static int32_t test_activate(ww_license_client *client, const char *machine_fingerprint, int32_t *out_activation_id) {
    print_section("TEST 1: Activate License");

    print_info("License Key: %s", TEST_LICENSE_KEY);
    print_info("Machine Fingerprint: %s", machine_fingerprint);

    ww_activation_result *result = ww_license_activate(client, machine_fingerprint);

    TEST_ASSERT_NOT_NULL(result, "Activation returns non-NULL result");

    if (result) {
        TEST_ASSERT_TRUE(result->success, "Activation successful");
        print_info("Activation ID: %d", result->activation_id);
        print_info("Status: %s", result->status ? result->status : "N/A");
        print_info("Product: %s", result->product ? result->product : "N/A");
        print_info("Plan: %s", result->plan ? result->plan : "N/A");
        print_info("Activations: %d/%d", result->activations_used, result->activations_max);

        // Store activation ID for subsequent tests
        if (result->success) {
            *out_activation_id = result->activation_id;
        }

        // Check for stateful sync token
        print_info("Checking stateful sync token...");
        bool has_token = ww_stateful_sync_has_token(client);
        TEST_ASSERT_TRUE(has_token, "Stateful sync token stored after activation");

        if (has_token) {
            int32_t rotations = ww_stateful_sync_get_rotation_count(client);
            print_info("Token rotations: %d", rotations);
            TEST_ASSERT(rotations > 0, "Token rotated at least once");
        }

        ww_activation_result_free(result);
    }

    return tests_failed == 0 ? 0 : 1;
}

// ============================================================================
// TEST 2: Validate License
// ============================================================================

static int32_t test_validate(ww_license_client *client) {
    print_section("TEST 2: Validate License");

    ww_validation_result *result = ww_license_validate(client);

    TEST_ASSERT_NOT_NULL(result, "Validation returns non-NULL result");

    if (result) {
        TEST_ASSERT_TRUE(result->valid, "License is valid");
        print_info("Status: %s", result->status ? result->status : "N/A");
        print_info("Plan: %s", result->plan ? result->plan : "N/A");
        print_info("Expires: %s", result->expires ? result->expires : "N/A");
        print_info("Product: %s", result->product ? result->product : "N/A");

        if (result->modules && result->modules_count > 0) {
            print_info("Modules (%d):", result->modules_count);
            for (int i = 0; i < result->modules_count; i++) {
                printf("      - %s\n", result->modules[i]);
            }
        }

        ww_validation_result_free(result);
    }

    return tests_failed == 0 ? 0 : 1;
}

// ============================================================================
// TEST 3: Request Certificate (for signed operations)
// ============================================================================

static int32_t test_request_certificate(ww_license_client *client) {
    print_section("TEST 3: Request Certificate");

    ww_certificate_result *result = ww_license_request_certificate(client, NULL);

    TEST_ASSERT_NOT_NULL(result, "Certificate request returns non-NULL result");

    if (result) {
        TEST_ASSERT_TRUE(result->success, "Certificate issued successfully");
        print_info("Certificate ID: %s", result->certificate_id ? result->certificate_id : "N/A");
        print_info("Expires: %s", result->expires ? result->expires : "N/A");

        // Verify certificate is loaded
        TEST_ASSERT_TRUE(ww_license_client_has_certificate(client),
                         "Certificate loaded in client");

        const char *fingerprint = ww_license_client_get_cert_fingerprint(client);
        if (fingerprint) {
            print_info("Certificate Fingerprint: %s", fingerprint);
        }

        ww_certificate_result_free(result);
    }

    return tests_failed == 0 ? 0 : 1;
}

// ============================================================================
// TEST 4: Heartbeat with Stateful Sync
// ============================================================================

static int32_t test_heartbeat(ww_license_client *client, int32_t activation_id) {
    print_section("TEST 4: Heartbeat with Stateful Sync");

    print_info("Activation ID: %d", activation_id);

    // Get initial token rotation count
    int32_t initial_rotations = ww_stateful_sync_get_rotation_count(client);
    int32_t rotations_after_hb1 = initial_rotations;
    int32_t rotations_after_hb2 = initial_rotations;
    print_info("Initial token rotations: %d", initial_rotations);

    // Send first heartbeat
    print_info("Sending heartbeat #1...");
    ww_heartbeat_result *result1 = ww_license_heartbeat(client, activation_id);

    TEST_ASSERT_NOT_NULL(result1, "Heartbeat #1 returns non-NULL result");

    if (result1) {
        TEST_ASSERT_TRUE(result1->success, "Heartbeat #1 successful");
        print_info("Status: %s", result1->status ? result1->status : "N/A");
        print_info("Trust Level: %d", result1->trust_level);
        print_info("Interval: %d seconds", result1->interval_seconds);

        // Check token rotation
        rotations_after_hb1 = ww_stateful_sync_get_rotation_count(client);
        print_info("Token rotations after HB #1: %d", rotations_after_hb1);
        TEST_ASSERT(rotations_after_hb1 > initial_rotations,
                    "Token rotated after heartbeat");

        ww_heartbeat_result_free(result1);
    }

    // Wait a moment then send second heartbeat
    print_info("Waiting 2 seconds before next heartbeat...");
    sleep(2);

    print_info("Sending heartbeat #2...");
    ww_heartbeat_result *result2 = ww_license_heartbeat(client, activation_id);

    TEST_ASSERT_NOT_NULL(result2, "Heartbeat #2 returns non-NULL result");

    if (result2) {
        TEST_ASSERT_TRUE(result2->success, "Heartbeat #2 successful");

        rotations_after_hb2 = ww_stateful_sync_get_rotation_count(client);
        print_info("Token rotations after HB #2: %d", rotations_after_hb2);
        TEST_ASSERT(rotations_after_hb2 > rotations_after_hb1,
                    "Token rotated again after second heartbeat");

        ww_heartbeat_result_free(result2);
    }

    // Verify no kills detected
    int32_t kills = ww_stateful_sync_get_kill_count(client);
    print_info("Kill count: %d", kills);
    TEST_ASSERT(kills == 0, "No kill actions received");

    return tests_failed == 0 ? 0 : 1;
}

// ============================================================================
// TEST 5: Check License Status
// ============================================================================

static int32_t test_check(ww_license_client *client) {
    print_section("TEST 5: Check License Status");

    ww_check_result *result = ww_license_check(client);

    TEST_ASSERT_NOT_NULL(result, "Check returns non-NULL result");

    if (result) {
        TEST_ASSERT_TRUE(result->active, "License is active");
        print_info("Status: %s", result->status ? result->status : "N/A");
        print_info("Plan: %s", result->plan ? result->plan : "N/A");
        print_info("Subscription End: %s",
                   result->subscription_end ? result->subscription_end : "N/A");
        print_info("Activations: %d/%d", result->activations_used, result->activations_max);

        ww_check_result_free(result);
    }

    return tests_failed == 0 ? 0 : 1;
}

// ============================================================================
// TEST 6: Heartbeat Thread (Background)
// ============================================================================

static int32_t test_heartbeat_thread(ww_license_client *client, int32_t activation_id) {
    print_section("TEST 6: Background Heartbeat Thread");

    print_info("Starting heartbeat thread...");

    int32_t ret = ww_license_start_heartbeat(client, activation_id);
    TEST_ASSERT_EQUAL(WW_OK, ret, "Heartbeat thread started successfully");

    if (ret == WW_OK) {
        print_info("Heartbeat thread running, waiting 5 seconds...");
        sleep(5);

        // Check heartbeat count increased
        int32_t hb_count = ww_license_client_get_heartbeat_count(client);
        print_info("Heartbeat count: %d", hb_count);
        TEST_ASSERT(hb_count > 0, "Heartbeat thread sent heartbeats");

        print_info("Stopping heartbeat thread...");
        ww_license_stop_heartbeat(client);
        print_info("Heartbeat thread stopped");
    }

    return tests_failed == 0 ? 0 : 1;
}

// ============================================================================
// TEST 8: Deactivate License
// ============================================================================

static int32_t test_deactivate(ww_license_client *client, int32_t activation_id) {
    print_section("TEST 8: Deactivate License");

    print_info("Deactivating activation ID: %d", activation_id);

    // Stop heartbeat thread first
    ww_license_stop_heartbeat(client);

    ww_deactivation_result *result = ww_license_deactivate(client, activation_id);

    TEST_ASSERT_NOT_NULL(result, "Deactivation returns non-NULL result");

    if (result) {
        TEST_ASSERT_TRUE(result->success, "Deactivation successful");
        print_info("Activations remaining: %d", result->activations_remaining);

        ww_deactivation_result_free(result);
    }

    return tests_failed == 0 ? 0 : 1;
}

// ============================================================================
// TEST 7: Stateful Sync Persistence
// ============================================================================

static int32_t test_stateful_sync_persistence(ww_license_client *client) {
    print_section("TEST 7: Stateful Sync Persistence");

    print_info("Testing token storage persistence...");

    // Load token
    char *token = ww_stateful_sync_load_token(client);
    TEST_ASSERT_NOT_NULL(token, "Token can be loaded from storage");

    if (token) {
        print_info("Token loaded (length: %zu)", strlen(token));
        free(token);
    }

    // Check metrics
    int32_t rotations = ww_stateful_sync_get_rotation_count(client);
    int32_t kills = ww_stateful_sync_get_kill_count(client);
    int missing = ww_stateful_sync_get_missing_token_count(client);

    print_info("Stateful sync metrics:");
    printf("      - Rotations: %d\n", rotations);
    printf("      - Kills: %d\n", kills);
    printf("      - Missing tokens: %d\n", missing);

    TEST_ASSERT(rotations > 0, "Token has been rotated");
    TEST_ASSERT(kills == 0, "No kill events recorded");

    return tests_failed == 0 ? 0 : 1;
}

// ============================================================================
// TEST 9: cert_meta.json edge cases
// ============================================================================
static int32_t test_mtls_failure_fallback(ww_license_client *client) {
    print_section("TEST 7a: mTLS setup failure fallback");

    /* force mTLS setup failure even if we had a cert/key */
    setenv("WW_MTLS_FORCE_FAIL", "1", 1);

    int32_t ret = ww_license_start_heartbeat(client, 0);
    TEST_ASSERT_EQUAL(WW_OK, ret, "Heartbeat thread should start even if mTLS setup fails");

    if (ret == WW_OK) {
        ww_license_stop_heartbeat(client);
    }

    unsetenv("WW_MTLS_FORCE_FAIL");

    return tests_failed == 0 ? 0 : 1;
}

// ============================================================================
// TEST 7b: Certificate loading when bundle incomplete
// ============================================================================
static int32_t test_incomplete_cert_bundle(ww_license_client *client) {
    print_section("TEST 7b: Incomplete cert bundle still loads cert for mTLS");

    /* create temporary cert_dir and client pointing at it */
    char tmpdir[] = "/tmp/wwcertXXXXXX";
    if (!mkdtemp(tmpdir)) {
        perror("mkdtemp");
        return 1;
    }

    ww_license_config cfg = {
        .api_base = TEST_API_BASE,
        .license_key = TEST_LICENSE_KEY,
        .product_id = TEST_PRODUCT_ID,
        .software_version = TEST_VERSION,
        .timeout_seconds = 30,
        .max_retries = 3,
        .cache_dir = NULL,
        .cert_dir = tmpdir,
        .enable_heartbeat = true,
        .heartbeat_interval_seconds = 60,
        .debug = true
    };

    ww_license_client *tmpc =
            ww_license_client_create_with_config(&cfg);
    TEST_ASSERT_NOT_NULL(tmpc, "Temporary client created");
    if (!tmpc) {
        rmdir(tmpdir);
        return 1;
    }

    /* write just cert and key files, omit ca_cert.pem */
    char cert_path[1024], key_path[1024], meta_path[1024];
    snprintf(cert_path, sizeof(cert_path), "%s/client_cert.pem", tmpdir);
    snprintf(key_path, sizeof(key_path), "%s/private_key.pem", tmpdir);
    snprintf(meta_path, sizeof(meta_path), "%s/cert_meta.json", tmpdir);

    FILE *f = fopen(cert_path, "w");
    fprintf(f, "-----BEGIN CERTIFICATE-----\nMIID...dummy...\n-----END CERTIFICATE-----\n");
    fclose(f);
    f = fopen(key_path, "w");
    fprintf(f, "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEE...dummy...\n-----END EC PRIVATE KEY-----\n");
    fclose(f);

    /* minimal metadata so load_certificate can parse fingerprint and mtls_endpoint */
    f = fopen(meta_path, "w");
    fprintf(f, "{\"fingerprint\":\"abcd\",\"serial\":\"1234\",\"mtls_endpoint\":\"https://mtls.example.com\"}");
    fclose(f);

    /* now call load; should return false (incomplete) but cert and key should be loaded */
    bool ok = ww_test_load_certificate(tmpc);
    TEST_ASSERT(!ok, "load_certificate should report incomplete bundle");

    const char *cert_pem = ww_license_client_get_certificate_pem(tmpc);
    TEST_ASSERT(cert_pem != NULL, "certificate_pem should be loaded even when bundle is incomplete");

    const char *key_pem = ww_license_client_get_private_key_pem(tmpc);
    TEST_ASSERT(key_pem != NULL, "private_key_pem should be loaded from file");

    const char *mtls_ep = ww_license_client_get_mtls_endpoint(tmpc);
    TEST_ASSERT(mtls_ep != NULL, "mtls_endpoint should be restored from metadata");
    TEST_ASSERT(strcmp(mtls_ep, "https://mtls.example.com") == 0,
                "mtls_endpoint value matches stored metadata");

    /* mTLS setup on a fresh curl handle should succeed */
    CURL *curl = curl_easy_init();
    TEST_ASSERT_NOT_NULL(curl, "curl_easy_init succeeded");

    int32_t mtls = ww_test_setup_mtls_cert(curl, tmpc);
    TEST_ASSERT(mtls == 1, "mTLS helper should return success when cert/key present");
    curl_easy_cleanup(curl);

    ww_license_client_destroy(tmpc);
    /* cleanup temp dir */
    unlink(cert_path);
    unlink(key_path);
    unlink(meta_path);
    rmdir(tmpdir);

    return tests_failed == 0 ? 0 : 1;
}

static int32_t test_activate_meta_errors(ww_license_client *client) {
    print_section("TEST 9: cert_meta.json edge cases");

    /* create temporary cert_dir and a new client configured to use it */
    char tmpdir[] = "/tmp/wwmetaXXXXXX";
    if (!mkdtemp(tmpdir)) {
        perror("mkdtemp");
        return 1;
    }

    ww_license_config cfg = {
        .api_base = TEST_API_BASE,
        .license_key = TEST_LICENSE_KEY,
        .product_id = TEST_PRODUCT_ID,
        .software_version = TEST_VERSION,
        .timeout_seconds = 30,
        .max_retries = 3,
        .cache_dir = NULL,
        .cert_dir = tmpdir,
        .enable_heartbeat = true,
        .heartbeat_interval_seconds = 60,
        .debug = true
    };

    ww_license_client *tmpc =
            ww_license_client_create_with_config(&cfg);
    TEST_ASSERT_NOT_NULL(tmpc, "Temporary client created");
    if (!tmpc) {
        rmdir(tmpdir);
        return 1;
    }

    char path[1024];
    ww_activation_result *r;

    /* case A: malformed JSON */
    snprintf(path, sizeof(path), "%s/cert_meta.json", tmpdir);
    FILE *f = fopen(path, "w");
    fprintf(f, "{ this is not valid JSON ");
    fclose(f);

    r = ww_license_activate(tmpc, NULL);
    TEST_ASSERT_NOT_NULL(r, "Activation survives malformed cert_meta.json");
    if (r) {
        TEST_ASSERT(r->activation_id != 0,
                    "activation_id came from server, not meta file");
        ww_activation_result_free(r);
    }

    /* case B: valid JSON without activation_id */
    f = fopen(path, "w");
    fprintf(f, "{\"foo\":123}");
    fclose(f);

    r = ww_license_activate(tmpc, NULL);
    TEST_ASSERT_NOT_NULL(r, "Activation works when meta missing activation_id");
    if (r) {
        TEST_ASSERT(r->activation_id != 0,
                    "server activation_id used when meta lacks id");
        ww_activation_result_free(r);
    }

    /* case C: activation_id nonnumeric */
    f = fopen(path, "w");
    fprintf(f, "{\"activation_id\":\"notanumber\"}");
    fclose(f);

    r = ww_license_activate(tmpc, NULL);
    TEST_ASSERT_NOT_NULL(r, "Activation survives non-numeric activation_id");
    if (r) {
        TEST_ASSERT(r->activation_id != 0,
                    "server activation_id used when meta id invalid");
        ww_activation_result_free(r);
    }

    ww_license_client_destroy(tmpc);
    unlink(path);
    rmdir(tmpdir);

    return tests_failed == 0 ? 0 : 1;
}

// ============================================================================
// TEST 10: Cleanup Data
// ============================================================================

static int32_t test_cleanup(ww_license_client *client) {
    print_section("TEST 10: Cleanup Data");

    print_info("Clearing all license data...");

    ww_license_client_clear_data(client);

    // Verify token is cleared
    bool has_token = ww_stateful_sync_has_token(client);
    TEST_ASSERT(!has_token, "Token cleared after clear_data");

    // Verify certificate is cleared
    TEST_ASSERT(!ww_license_client_has_certificate(client),
                "Certificate cleared after clear_data");

    print_info("Data cleared successfully");

    return tests_failed == 0 ? 0 : 1;
}

// ============================================================================
// MAIN
// ============================================================================

int main(int argc, char *argv[]) {
    printf("\n");
    printf("╔══════════════════════════════════════════════════════════════╗\n");
    printf("║  W-W License Client SDK - Operations Test Suite            ║\n");
    printf("║  Version: %s                                        ║\n", WW_LICENSE_SDK_VERSION);
    printf("╚══════════════════════════════════════════════════════════════╝\n");

    // Parse command line arguments
    const char *api_base = TEST_API_BASE;
    const char *license_key = TEST_LICENSE_KEY;

    if (argc > 1) {
        api_base = argv[1];
    }
    if (argc > 2) {
        license_key = argv[2];
    }

    // Create license client
    print_section("Initialize Client");
    print_info("API Base: %s", api_base);
    print_info("License Key: %s", license_key);

    ww_license_config config = {
        .api_base = api_base,
        .license_key = license_key,
        .product_id = TEST_PRODUCT_ID,
        .software_version = TEST_VERSION,
        .timeout_seconds = 30,
        .max_retries = 3,
        .enable_heartbeat = true,
        .heartbeat_interval_seconds = 60,
        .debug = true
    };

    ww_license_client *client = ww_license_client_create_with_config(&config);

    TEST_ASSERT_NOT_NULL(client, "Client created successfully");

    if (!client) {
        printf(COLOR_RED "✗ FATAL: Failed to create client" COLOR_RESET "\n");
        return 1;
    }

    // Enable debug logging
    ww_license_client_set_debug(client, true);

    // Get machine fingerprint
    char *machine_fingerprint = ww_generate_machine_fingerprint();
    print_info("Machine Fingerprint: %s", machine_fingerprint);

    int32_t activation_id = 0;
    int32_t failed_tests = 0;

    // Run tests
    failed_tests += test_activate(client, machine_fingerprint, &activation_id);
    failed_tests += test_validate(client);
    failed_tests += test_request_certificate(client);
    failed_tests += test_heartbeat(client, activation_id);
    failed_tests += test_check(client);
    failed_tests += test_heartbeat_thread(client, activation_id);
    failed_tests += test_stateful_sync_persistence(client);
    failed_tests += test_deactivate(client, activation_id);
    failed_tests += test_activate_meta_errors(client);
    failed_tests += test_mtls_failure_fallback(client);
    failed_tests += test_incomplete_cert_bundle(client);
    failed_tests += test_cleanup(client);

    // Cleanup
    free(machine_fingerprint);
    ww_license_client_destroy(client);

    // Print summary
    print_section("Test Summary");
    printf("  Total:  %d\n", tests_passed + tests_failed);
    printf(COLOR_GREEN "  Passed: %d" COLOR_RESET "\n", tests_passed);
    printf(COLOR_RED "  Failed: %d" COLOR_RESET "\n", tests_failed);

    if (failed_tests == 0) {
        printf("\n" COLOR_GREEN "╔══════════════════════════════════════════════════════════════╗\n");
        printf("║                    ALL TESTS PASSED ✓                       ║\n");
        printf("╚══════════════════════════════════════════════════════════════╝" COLOR_RESET "\n\n");
        return 0;
    } else {
        printf("\n" COLOR_RED "╔══════════════════════════════════════════════════════════════╗\n");
        printf("║                    SOME TESTS FAILED ✗                       ║\n");
        printf("╚══════════════════════════════════════════════════════════════╝" COLOR_RESET "\n\n");
        return 1;
    }
}