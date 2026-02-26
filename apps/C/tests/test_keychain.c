/**
 * Copyright (c) 2026 Bivex
 *
 * Keychain Storage Unit Tests
 * ===========================
 * Tests for macOS Keychain store/load/delete/update operations.
 * Does not require network access.
 */

#include "../sdk/c/macos_keychain.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ── helpers ── */
#define COLOR_GREEN "\033[0;32m"
#define COLOR_RED   "\033[0;31m"
#define COLOR_BLUE  "\033[0;34m"
#define COLOR_RESET "\033[0m"

static int32_t passed = 0;
static int32_t failed = 0;

static void check(int32_t condition, const char *name) {
    if (condition) {
        printf(COLOR_GREEN "  PASS" COLOR_RESET ": %s\n", name);
        passed++;
    } else {
        printf(COLOR_RED "  FAIL" COLOR_RESET ": %s\n", name);
        failed++;
    }
}

static void section(const char *title) {
    printf("\n" COLOR_BLUE "── %s" COLOR_RESET "\n", title);
}

/* Unique test account so we don't clash with a real entry */
static const char TEST_ACCOUNT[] = "test-unit-00000000-0000-0000-0000-000000000000";

static const char *PEM_A =
        "-----BEGIN PRIVATE KEY-----\n"
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgAAAAAAAAAAAAAAAA\n"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
        "-----END PRIVATE KEY-----\n";

static const char *PEM_B =
        "-----BEGIN PRIVATE KEY-----\n"
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgBBBBBBBBBBBBBBBB\n"
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n"
        "-----END PRIVATE KEY-----\n";

/* ── tests ── */

static void test_invalid_args(void) {
    section("Invalid arguments");

    check(keychain_store_private_key(NULL, PEM_A, strlen(PEM_A)) == -1,
          "store: NULL machine_id returns -1");
    check(keychain_store_private_key(TEST_ACCOUNT, NULL, 10) == -1,
          "store: NULL pem_data returns -1");
    check(keychain_store_private_key(TEST_ACCOUNT, PEM_A, 0) == -1,
          "store: pem_len=0 returns -1");

    check(keychain_load_private_key(NULL, NULL) == NULL,
          "load: NULL machine_id returns NULL");

    check(keychain_delete_private_key(NULL) == -1,
          "delete: NULL machine_id returns -1");

    check(keychain_has_private_key(NULL) == -1,
          "has: NULL machine_id returns -1");
}

static void test_clean_state(void) {
    section("Pre-test cleanup");
    /* Remove any leftover entry from a previous failed run */
    keychain_delete_private_key(TEST_ACCOUNT);

    size_t len = 0;
    char *data = keychain_load_private_key(TEST_ACCOUNT, &len);
    check(data == NULL && len == 0,
          "no entry exists before tests start");
    free(data);

    check(keychain_has_private_key(TEST_ACCOUNT) == 0,
          "has_private_key returns 0 when absent");
}

static void test_store_and_load(void) {
    section("Store and load");

    int32_t rc = keychain_store_private_key(TEST_ACCOUNT, PEM_A, strlen(PEM_A));
    check(rc == 0, "store PEM_A returns 0");

    check(keychain_has_private_key(TEST_ACCOUNT) == 1,
          "has_private_key returns 1 after store");

    size_t len = 0;
    char *loaded = keychain_load_private_key(TEST_ACCOUNT, &len);
    check(loaded != NULL, "load returns non-NULL");
    check(len == strlen(PEM_A), "loaded length matches original");
    check(loaded && strcmp(loaded, PEM_A) == 0, "loaded content matches PEM_A");
    free(loaded);
}

static void test_update(void) {
    section("Update existing entry");

    int32_t rc = keychain_store_private_key(TEST_ACCOUNT, PEM_B, strlen(PEM_B));
    check(rc == 0, "store PEM_B over existing entry returns 0");

    size_t len = 0;
    char *loaded = keychain_load_private_key(TEST_ACCOUNT, &len);
    check(loaded != NULL, "load after update returns non-NULL");
    check(loaded && strcmp(loaded, PEM_B) == 0, "loaded content matches PEM_B after update");
    check(loaded && strcmp(loaded, PEM_A) != 0, "content no longer equals PEM_A");
    free(loaded);
}

static void test_delete(void) {
    section("Delete entry");

    int32_t rc = keychain_delete_private_key(TEST_ACCOUNT);
    check(rc == 0, "delete returns 0");

    check(keychain_has_private_key(TEST_ACCOUNT) == 0,
          "has_private_key returns 0 after delete");

    size_t len = 0;
    char *loaded = keychain_load_private_key(TEST_ACCOUNT, &len);
    check(loaded == NULL, "load returns NULL after delete");
    check(len == 0, "loaded length is 0 after delete");
    free(loaded);
}

static void test_delete_nonexistent(void) {
    section("Delete non-existent entry");

    int32_t rc = keychain_delete_private_key(TEST_ACCOUNT);
    check(rc == 0, "delete non-existent entry returns 0 (idempotent)");
}

static void test_roundtrip_binary_safe(void) {
    section("Round-trip with embedded newlines and special chars");

    /* Key data that contains \n, spaces — typical PEM */
    const char *pem = PEM_A;
    keychain_delete_private_key(TEST_ACCOUNT);
    keychain_store_private_key(TEST_ACCOUNT, pem, strlen(pem));

    size_t len = 0;
    char *loaded = keychain_load_private_key(TEST_ACCOUNT, &len);
    check(loaded && memcmp(loaded, pem, strlen(pem)) == 0,
          "PEM data survives Keychain round-trip byte-for-byte");
    free(loaded);

    keychain_delete_private_key(TEST_ACCOUNT);
}

/* ── edge case: empty-string machine_id ── */

static void test_empty_machine_id(void) {
    section("Empty-string machine_id must be rejected");

    /*
     * BUG TARGET: the NULL-check (!machine_id) does not catch "".
     * strlen("") == 0 → account_len == 0. A Keychain entry keyed on an
     * empty account name is semantically wrong; all three mutating functions
     * should return -1 for this input.
     */
    check(keychain_store_private_key("", PEM_A, strlen(PEM_A)) == -1,
          "store: empty machine_id returns -1");
    check(keychain_has_private_key("") == -1,
          "has: empty machine_id returns -1");
    check(keychain_delete_private_key("") == -1,
          "delete: empty machine_id returns -1");

    size_t len = 0;
    char *data = keychain_load_private_key("", &len);
    check(data == NULL && len == 0,
          "load: empty machine_id returns NULL");
    free(data);
}

/* ── edge case: machine_id isolation ── */

static const char ACCOUNT_A[] = "test-unit-aaaa0000-0000-0000-0000-000000000000";
static const char ACCOUNT_B[] = "test-unit-bbbb0000-0000-0000-0000-000000000000";

static void test_isolation(void) {
    section("Two machine_ids must not interfere with each other");

    /* Clean up both accounts */
    keychain_delete_private_key(ACCOUNT_A);
    keychain_delete_private_key(ACCOUNT_B);

    /* Store PEM_A under A, PEM_B under B */
    check(keychain_store_private_key(ACCOUNT_A, PEM_A, strlen(PEM_A)) == 0,
          "store PEM_A under ACCOUNT_A");
    check(keychain_store_private_key(ACCOUNT_B, PEM_B, strlen(PEM_B)) == 0,
          "store PEM_B under ACCOUNT_B");

    /* Load A — must still be PEM_A */
    size_t la = 0;
    char *da = keychain_load_private_key(ACCOUNT_A, &la);
    check(da && strcmp(da, PEM_A) == 0,
          "ACCOUNT_A still holds PEM_A after storing PEM_B under ACCOUNT_B");
    free(da);

    /* Load B — must be PEM_B */
    size_t lb = 0;
    char *db = keychain_load_private_key(ACCOUNT_B, &lb);
    check(db && strcmp(db, PEM_B) == 0,
          "ACCOUNT_B holds PEM_B independently");
    free(db);

    /* Delete A — B must survive */
    keychain_delete_private_key(ACCOUNT_A);
    check(keychain_has_private_key(ACCOUNT_A) == 0,
          "ACCOUNT_A absent after delete");
    check(keychain_has_private_key(ACCOUNT_B) == 1,
          "ACCOUNT_B survives deletion of ACCOUNT_A");

    keychain_delete_private_key(ACCOUNT_B);
}

/* ── edge case: sequential updates, only latest value survives ── */

static void test_sequential_updates(void) {
    section("Sequential stores — only the last value must survive");

    keychain_delete_private_key(TEST_ACCOUNT);

    const char *values[] = {PEM_A, PEM_B, PEM_A, PEM_B, PEM_A};
    int32_t n = (int32_t)(sizeof(values) / sizeof(values[0]));

    for (int i = 0; i < n; i++) {
        int32_t rc = keychain_store_private_key(TEST_ACCOUNT, values[i], strlen(values[i]));
        check(rc == 0, i == 0
                           ? "sequential store #1 returns 0"
                           : i == 1
                                 ? "sequential store #2 returns 0"
                                 : i == 2
                                       ? "sequential store #3 returns 0"
                                       : i == 3
                                             ? "sequential store #4 returns 0"
                                             : "sequential store #5 returns 0");
    }

    size_t len = 0;
    char *loaded = keychain_load_private_key(TEST_ACCOUNT, &len);
    check(loaded && strcmp(loaded, values[n - 1]) == 0,
          "only the last stored value is returned");
    free(loaded);

    keychain_delete_private_key(TEST_ACCOUNT);
}

/* ── edge case: repeated delete stress ── */

static void test_repeated_delete(void) {
    section("Repeated deletes must all return 0 (idempotent)");

    keychain_delete_private_key(TEST_ACCOUNT); /* ensure clean state */
    keychain_store_private_key(TEST_ACCOUNT, PEM_A, strlen(PEM_A));

    check(keychain_delete_private_key(TEST_ACCOUNT) == 0,
          "first delete returns 0");
    check(keychain_delete_private_key(TEST_ACCOUNT) == 0,
          "second delete (no-op) returns 0");
    check(keychain_delete_private_key(TEST_ACCOUNT) == 0,
          "third delete (no-op) returns 0");
    check(keychain_has_private_key(TEST_ACCOUNT) == 0,
          "has_private_key 0 after repeated deletes");
}

/* ── edge case: load with NULL out_len ── */

static void test_load_null_outlen(void) {
    section("load with valid machine_id but NULL out_len");

    keychain_delete_private_key(TEST_ACCOUNT);
    keychain_store_private_key(TEST_ACCOUNT, PEM_A, strlen(PEM_A));

    /*
     * BUG TARGET: if the implementation does *out_len = ... before checking
     * out_len for NULL, it will segfault.  The contract: NULL out_len → NULL
     * return (do not crash).
     */
    char *data = keychain_load_private_key(TEST_ACCOUNT, NULL);
    check(data == NULL,
          "load with NULL out_len returns NULL (no segfault)");
    free(data);

    keychain_delete_private_key(TEST_ACCOUNT);
}

/* ── edge case: data containing an embedded NUL byte ── */

static void test_embedded_nul(void) {
    section("Binary data with embedded NUL byte survives round-trip");

    /*
     * BUG TARGET: if the implementation uses strlen() internally instead of
     * the supplied length, it would truncate at the first \0.  Use memcmp to
     * verify the full buffer is preserved.
     */
    static const char nul_payload[] =
            "BEFORE_NUL\x00AFTER_NUL_CONTENT_HERE\n";
    const size_t payload_len = sizeof(nul_payload) - 1; /* exclude trailing \0 from sizeof */

    keychain_delete_private_key(TEST_ACCOUNT);
    int32_t rc = keychain_store_private_key(TEST_ACCOUNT, nul_payload, payload_len);
    check(rc == 0, "store binary payload with embedded NUL returns 0");

    size_t loaded_len = 0;
    char *loaded = keychain_load_private_key(TEST_ACCOUNT, &loaded_len);
    check(loaded != NULL, "load binary payload returns non-NULL");
    check(loaded_len == payload_len,
          "loaded length matches original (not strlen-truncated)");
    check(loaded && memcmp(loaded, nul_payload, payload_len) == 0,
          "bytes after embedded NUL are preserved");
    free(loaded);

    keychain_delete_private_key(TEST_ACCOUNT);
}

/* ── edge case: large payload ── */

enum { LARGE_SIZE = 256 * 1024 }; /* 256 KB */

static void test_large_payload(void) {
    section("Large payload (256 KB) round-trip");

    char *big = malloc(LARGE_SIZE + 1);
    if (!big) {
        printf("  SKIP: malloc failed\n");
        return;
    }
    memset(big, 'A', LARGE_SIZE);
    big[LARGE_SIZE] = '\0';

    keychain_delete_private_key(TEST_ACCOUNT);
    int32_t rc = keychain_store_private_key(TEST_ACCOUNT, big, LARGE_SIZE);
    check(rc == 0, "store 256 KB payload returns 0");

    size_t loaded_len = 0;
    char *loaded = keychain_load_private_key(TEST_ACCOUNT, &loaded_len);
    check(loaded != NULL, "load 256 KB payload returns non-NULL");
    check(loaded_len == LARGE_SIZE, "loaded 256 KB length is correct");
    check(loaded && memcmp(loaded, big, LARGE_SIZE) == 0,
          "256 KB payload matches byte-for-byte");

    free(loaded);
    free(big);
    keychain_delete_private_key(TEST_ACCOUNT);
}

/* ── main ── */

int main(void) {
    printf("\n");
    printf("╔══════════════════════════════════════════════════╗\n");
    printf("║       Keychain Storage Unit Tests                ║\n");
    printf("╚══════════════════════════════════════════════════╝\n");

    test_invalid_args();
    test_clean_state();
    test_store_and_load();
    test_update();
    test_delete();
    test_delete_nonexistent();
    test_roundtrip_binary_safe();

    /* Edge-case / bug-finding tests */
    test_empty_machine_id();
    test_isolation();
    test_sequential_updates();
    test_repeated_delete();
    test_load_null_outlen();
    test_embedded_nul();
    test_large_payload();

    printf("\n");
    printf("  Total : %d\n", passed + failed);
    printf(COLOR_GREEN "  Passed: %d" COLOR_RESET "\n", passed);
    printf(COLOR_RED "  Failed: %d" COLOR_RESET "\n", failed);
    printf("\n");

    return failed == 0 ? 0 : 1;
}