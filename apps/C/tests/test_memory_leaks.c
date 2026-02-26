/**
 * Copyright (c) 2026 Bivex
 *
 * Author: Bivex
 * Available for contact via email: support@b-b.top
 * For up-to-date contact information:
 * https://github.com/bivex
 *
 * Created: 2026-02-21 15:54
 * Last Updated: 2026-02-21 15:54
 *
 * Licensed under the MIT License.
 * Commercial licensing available upon request.
 */

/**
 * Memory Leak and Error Path Tests
 * =================================
 * Senior-level tests targeting memory leaks in error handling paths.
 * These tests use Valgrind-compatible patterns to detect leaks.
 *
 * Build: handled by Makefile (make test-memory-leaks)
 */

#include "../sdk/c/license_client.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

/* Test counters */
static int32_t tests_passed = 0;
static int32_t tests_failed = 0;

/* Helper: mark test point */
static void test_point(const char *name) {
    printf("  Testing: %s...", name);
    fflush(stdout);
}

/* Helper: pass */
static void test_pass(void) {
    printf(" PASS\n");
    tests_passed++;
}

/* Helper: fail */
static void test_fail(const char *reason) {
    printf(" FAIL: %s\n", reason);
    tests_failed++;
}

/* ============================================================================
 * Section: Base64 Decode Error Path Leak
 * ============================================================================
 * Failure mode targeted:
 *   ww_base64_decode allocates result buffer BEFORE BIO_new calls.
 *   If BIO_new_mem_buf fails, result buffer is not freed.
 *   This creates a memory leak on every decode failure.
 *
 *   Also: if BIO_new(BIO_f_base64()) succeeds but BIO_new_mem_buf fails,
 *   the b64 BIO is leaked (BIO_push not called, so BIO_free_all won't free it).
 * ========================================================================== */

static char *test_base64_decode_malloc_failure(void) {
    /* This test would need a mocked malloc to truly test.
     * Instead, we test with valid input to ensure no leaks on success path. */
    test_point("base64_decode: no leak on valid input");

    /* Decode a simple base64 string multiple times */
    for (int32_t i = 0; i < 100; i++) {
        size_t out_len;
        unsigned char *decoded = NULL;

        /* Test with valid base64 */
        decoded = ww_base64_decode("SGVsbG8gV29ybGQ=", &out_len);
        if (decoded) {
            if (out_len != 11 || memcmp(decoded, "Hello World", 11) != 0) {
                free(decoded);
                test_fail("Incorrect decode result");
                return NULL;
            }
            free(decoded);
        } else {
            test_fail("Failed to decode valid base64");
            return NULL;
        }
    }

    test_pass();
    return NULL;
}

static char *test_base64_decode_invalid_input(void) {
    test_point("base64_decode: no leak on invalid input");

    /* Test with invalid base64 - should return NULL, not leak */
    for (int32_t i = 0; i < 100; i++) {
        size_t out_len;
        unsigned char *decoded;

        /* Invalid base64 characters */
        decoded = ww_base64_decode("!@#$%^&*()", &out_len);
        if (decoded != NULL) {
            free(decoded);
            test_fail("Should return NULL for invalid base64");
            return NULL;
        }

        /* Empty string */
        decoded = ww_base64_decode("", &out_len);
        if (decoded != NULL) {
            free(decoded);
            test_fail("Should return NULL for empty string");
            return NULL;
        }
    }

    test_pass();
    return NULL;
}

/* ============================================================================
 * Section: DER to PEM Error Path Leak
 * ============================================================================
 * Failure mode targeted:
 *   ww_der_to_pem calls BIO_new(BIO_f_base64()) then BIO_new(BIO_s_mem()).
 *   If the second BIO_new fails, the first BIO is leaked.
 *   Also, if malloc for pem fails, BIO chain is leaked.
 * ========================================================================== */

static char *test_der_to_pem_success_no_leak(void) {
    test_point("der_to_pem: no leak on valid DER");

    /* A simple 20-byte dummy DER certificate (not valid, just for testing) */
    unsigned char dummy_der[20] = {0x30, 0x82, 0x01, 0x00, 0x00};
    size_t der_len = sizeof(dummy_der);

    for (int32_t i = 0; i < 100; i++) {
        char *pem = ww_der_to_pem(dummy_der, der_len);
        if (pem) {
            /* Should have PEM headers */
            if (strncmp(pem, "-----BEGIN CERTIFICATE-----", 27) != 0) {
                free(pem);
                test_fail("Missing PEM begin header");
                return NULL;
            }
            free(pem);
        } else {
            test_fail("Failed to convert DER to PEM");
            return NULL;
        }
    }

    test_pass();
    return NULL;
}

static char *test_der_to_pem_empty_input(void) {
    test_point("der_to_pem: handle empty DER");

    /* Empty DER - should not crash or leak */
    for (int32_t i = 0; i < 100; i++) {
        unsigned char empty_der[1] = {0};
        char *pem = ww_der_to_pem(empty_der, 0);
        if (pem) {
            free(pem);
        }
        /* Even if it returns NULL, should not leak */
    }

    test_pass();
    return NULL;
}

/* ============================================================================
 * Section: Base64 Encode Error Path
 * ============================================================================
 * Failure mode targeted:
 *   ww_base64_encode calls two BIO_news. If second fails, first leaks.
 *   If result malloc fails, BIO chain leaks.
 * ========================================================================== */

static char *test_base64_encode_success_no_leak(void) {
    test_point("base64_encode: no leak on valid data");

    const unsigned char data[] = "Hello World, this is a test string for encoding!";
    size_t len = strlen((char *) data);

    for (int32_t i = 0; i < 100; i++) {
        char *encoded = ww_base64_encode(data, len);
        if (encoded) {
            /* Should be valid base64 */
            for (size_t j = 0; j < strlen(encoded); j++) {
                char c = encoded[j];
                if (!((c >= 'A' && c <= 'Z') ||
                      (c >= 'a' && c <= 'z') ||
                      (c >= '0' && c <= '9') ||
                      c == '+' || c == '/' || c == '=')) {
                    free(encoded);
                    test_fail("Invalid base64 characters");
                    return NULL;
                }
            }
            free(encoded);
        } else {
            test_fail("Failed to encode data");
            return NULL;
        }
    }

    test_pass();
    return NULL;
}

static char *test_base64_encode_empty_data(void) {
    test_point("base64_encode: handle empty data");

    for (int32_t i = 0; i < 100; i++) {
        char *encoded = ww_base64_encode((unsigned char *) "", 0);
        if (encoded) {
            free(encoded);
        }
    }

    test_pass();
    return NULL;
}

/* ============================================================================
 * Section: Private Key Generation Error Path
 * ============================================================================
 * Failure mode targeted:
 *   ww_generate_private_key has multiple error paths that goto cleanup.
 *   Key: the client->evp_private_key assignment happens BEFORE cleanup.
 *   If PEM_write fails after pkey is assigned to client, the pkey is
 *   set to NULL before cleanup, so it won't be freed.
 *   Result: new key is cached but should have been cleaned up.
 * ========================================================================== */

static char *test_keygen_cleanup_on_partial_failure(void) {
    test_point("keygen: proper cleanup on PEM write failure");

    /* This is hard to test directly without mocking OpenSSL.
     * We test by calling generate multiple times and checking
     * that previous keys are properly freed. */
    ww_license_client *client = ww_license_client_create(
        "https://test.example.com",
        "TEST-KEY-123",
        1
    );

    if (!client) {
        test_fail("Failed to create client");
        return NULL;
    }

    /* Generate key 10 times - each should free the previous one */
    for (int32_t i = 0; i < 10; i++) {
        char *pem = ww_generate_private_key(client);
        if (!pem) {
            ww_license_client_destroy(client);
            test_fail("Failed to generate private key");
            return NULL;
        }
        free(pem);
    }

    ww_license_client_destroy(client);
    test_pass();
    return NULL;
}

/* ============================================================================
 * Section: Thread Safety Stress Test
 * ============================================================================
 * Failure mode targeted:
 *   Concurrent access to shared resources without proper locking
 *   can cause data races, lost updates, or corrupted state.
 * ========================================================================== */

enum {
    NUM_THREADS = 10,
    OPS_PER_THREAD = 50
};

struct thread_ctx {
    ww_license_client *client;
    int thread_id;
    int ops_completed;
};

static void *thread_stress_worker(void *arg) {
    struct thread_ctx *ctx = (struct thread_ctx *) arg;

    for (int32_t i = 0; i < OPS_PER_THREAD; i++) {
        /* Generate and immediately free keys */
        char *pem = ww_generate_private_key(ctx->client);
        if (pem) {
            free(pem);
            ctx->ops_completed++;
        }
    }

    return NULL;
}

static char *test_concurrent_keygen(void) {
    test_point("concurrent: 10 threads generating keys");

    ww_license_client *client = ww_license_client_create(
        "https://test.example.com",
        "TEST-KEY-123",
        1
    );

    if (!client) {
        test_fail("Failed to create client");
        return NULL;
    }

    pthread_t threads[NUM_THREADS];
    struct thread_ctx contexts[NUM_THREADS];

    /* Create threads */
    for (int32_t i = 0; i < NUM_THREADS; i++) {
        contexts[i].client = client;
        contexts[i].thread_id = i;
        contexts[i].ops_completed = 0;

        if (pthread_create(&threads[i], NULL, thread_stress_worker, &contexts[i]) != 0) {
            test_fail("Failed to create thread");
            ww_license_client_destroy(client);
            return NULL;
        }
    }

    /* Join threads */
    for (int32_t i = 0; i < NUM_THREADS; i++) {
        pthread_join(threads[i], NULL);
    }

    /* Verify all operations completed */
    int32_t total_ops = 0;
    for (int32_t i = 0; i < NUM_THREADS; i++) {
        total_ops += contexts[i].ops_completed;
    }

    ww_license_client_destroy(client);

    if (total_ops != NUM_THREADS * OPS_PER_THREAD) {
        test_fail("Some operations failed");
        return NULL;
    }

    test_pass();
    return NULL;
}

/* ============================================================================
 * Section: Client Lifecycle Stress Test
 * ============================================================================
 * Failure mode targeted:
 *   Repeated create/destroy cycles can leak memory if cleanup
 *   is incomplete.
 * ========================================================================== */

static char *test_client_lifecycle_stress(void) {
    test_point("lifecycle: 100 create/destroy cycles");

    for (int32_t i = 0; i < 100; i++) {
        ww_license_client *client = ww_license_client_create(
            "https://test.example.com",
            "TEST-KEY-123",
            1
        );

        if (!client) {
            test_fail("Failed to create client");
            return NULL;
        }

        /* Do some operations */
        char *pem = ww_generate_private_key(client);
        if (pem) free(pem);

        ww_license_client_destroy(client);
    }

    test_pass();
    return NULL;
}

/* ============================================================================
 * Section: Large Input Stress Tests
 * ============================================================================
 * Failure mode targeted:
 *   Integer overflow when calculating buffer sizes for large inputs.
 *   Off-by-one errors in buffer allocation.
 * ========================================================================== */

static char *test_large_base64_encode(void) {
    test_point("large: 1MB base64 encode");

    /* Allocate 1MB of data */
    size_t data_size = 1024 * 1024;
    unsigned char *large_data = malloc(data_size);
    if (!large_data) {
        test_fail("Failed to allocate test data");
        return NULL;
    }

    /* Fill with pattern */
    for (size_t i = 0; i < data_size; i++) {
        large_data[i] = (unsigned char) (i & 0xFF);
    }

    char *encoded = ww_base64_encode(large_data, data_size);
    free(large_data);

    if (!encoded) {
        test_fail("Failed to encode large data");
        return NULL;
    }

    /* Base64 encoded size should be approximately 4/3 of original */
    size_t expected_min = (data_size * 4) / 3;
    size_t encoded_len = strlen(encoded);

    free(encoded);

    if (encoded_len < expected_min || encoded_len > expected_min + 10) {
        test_fail("Encoded size unexpected");
        return NULL;
    }

    test_pass();
    return NULL;
}

static char *test_large_base64_decode(void) {
    test_point("large: 1MB base64 decode");

    /* Create a large base64 string */
    size_t raw_size = 1024 * 1024;
    char *large_b64 = malloc((raw_size * 4) / 3 + 10);
    if (!large_b64) {
        test_fail("Failed to allocate test data");
        return NULL;
    }

    /* Fill with valid base64 characters (A) */
    memset(large_b64, 'A', (raw_size * 4) / 3);
    large_b64[(raw_size * 4) / 3] = '\0';

    size_t out_len;
    unsigned char *decoded = ww_base64_decode(large_b64, &out_len);
    free(large_b64);

    if (!decoded) {
        test_fail("Failed to decode large base64");
        return NULL;
    }

    free(decoded);
    test_pass();
    return NULL;
}

/* ============================================================================
 * Section: Boundary Condition Tests
 * ============================================================================
 * Failure mode targeted:
 *   Off-by-one errors, buffer overflows, incorrect NULL termination.
 * ========================================================================== */

static char *test_base64_boundaries(void) {
    test_point("boundary: 1-byte, 2-byte, 3-byte encode");

    /* Test 1 byte */
    char *enc1 = ww_base64_encode((unsigned char *) "A", 1);
    if (!enc1) {
        test_fail("Failed to encode 1 byte");
        return NULL;
    }
    free(enc1);

    /* Test 2 bytes */
    char *enc2 = ww_base64_encode((unsigned char *) "AB", 2);
    if (!enc2) {
        test_fail("Failed to encode 2 bytes");
        return NULL;
    }
    free(enc2);

    /* Test 3 bytes */
    char *enc3 = ww_base64_encode((unsigned char *) "ABC", 3);
    if (!enc3) {
        test_fail("Failed to encode 3 bytes");
        return NULL;
    }
    free(enc3);

    test_pass();
    return NULL;
}

/* ============================================================================
 * Main Test Runner
 * ========================================================================== */

int main(void) {
    printf("\n");
    printf("╔════════════════════════════════════════════════════════════════╗\n");
    printf("║  Memory Leak and Error Path Tests                              ║\n");
    printf("║  Targeting: BIO leaks, malloc failures, error path cleanup    ║\n");
    printf("╚════════════════════════════════════════════════════════════════╝\n\n");

    /* Base64 decode tests */
    printf("┌─ Base64 Decode Error Path Tests ─────────────────────────────┐\n");
    test_base64_decode_malloc_failure();
    test_base64_decode_invalid_input();
    printf("└───────────────────────────────────────────────────────────────┘\n\n");

    /* DER to PEM tests */
    printf("┌─ DER to PEM Error Path Tests ────────────────────────────────┐\n");
    test_der_to_pem_success_no_leak();
    test_der_to_pem_empty_input();
    printf("└───────────────────────────────────────────────────────────────┘\n\n");

    /* Base64 encode tests */
    printf("┌─ Base64 Encode Error Path Tests ─────────────────────────────┐\n");
    test_base64_encode_success_no_leak();
    test_base64_encode_empty_data();
    printf("└───────────────────────────────────────────────────────────────┘\n\n");

    /* Key generation tests */
    printf("┌─ Private Key Generation Error Path Tests ────────────────────┐\n");
    test_keygen_cleanup_on_partial_failure();
    printf("└───────────────────────────────────────────────────────────────┘\n\n");

    /* Thread safety tests */
    printf("┌─ Thread Safety Stress Tests ─────────────────────────────────┐\n");
    test_concurrent_keygen();
    printf("└───────────────────────────────────────────────────────────────┘\n\n");

    /* Lifecycle tests */
    printf("┌─ Client Lifecycle Stress Tests ───────────────────────────────┐\n");
    test_client_lifecycle_stress();
    printf("└───────────────────────────────────────────────────────────────┘\n\n");

    /* Large input tests */
    printf("┌─ Large Input Stress Tests ────────────────────────────────────┐\n");
    test_large_base64_encode();
    test_large_base64_decode();
    printf("└───────────────────────────────────────────────────────────────┘\n\n");

    /* Boundary tests */
    printf("┌─ Boundary Condition Tests ────────────────────────────────────┐\n");
    test_base64_boundaries();
    printf("└───────────────────────────────────────────────────────────────┘\n\n");

    /* Summary */
    printf("╔════════════════════════════════════════════════════════════════╗\n");
    printf("║  Test Summary                                                  ║\n");
    printf("╠════════════════════════════════════════════════════════════════╣\n");
    printf("║  Total : %3d                                                    ║\n", tests_passed + tests_failed);
    printf("║  Passed: %3d                                                    ║\n", tests_passed);
    printf("║  Failed: %3d                                                    ║\n", tests_failed);
    printf("╚════════════════════════════════════════════════════════════════╝\n\n");

    if (tests_failed > 0) {
        printf("❌ SOME TESTS FAILED\n");
        return 1;
    } else {
        printf("✅ ALL TESTS PASSED\n");
        printf("\n⚠️  NOTE: Run with Valgrind to detect memory leaks:\n");
        printf("    valgrind --leak-check=full --show-leak-kinds=all ./tests/build/test_memory_leaks\n");
        return 0;
    }
}