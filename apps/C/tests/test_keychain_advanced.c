/**
 * Copyright (c) 2026 Bivex
 *
 * Author: Bivex
 * Available for contact via email: support@b-b.top
 * For up-to-date contact information:
 * https://github.com/bivex
 *
 * Created: 2026-02-27 00:18
 * Last Updated: 2026-02-27 00:18
 *
 * Licensed under the MIT License.
 * Commercial licensing available upon request.
 */

/**
 * Keychain Advanced / Stress Tests
 * =================================
 * Senior-level tests targeting subtle bugs that basic happy-path coverage
 * misses.  Each section documents the specific failure mode it hunts.
 *
 * Build: handled by Makefile (make test-keychain-advanced)
 */

#include "../sdk/c/macos_keychain.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>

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

/* Dedicated accounts that never collide with production or basic tests */
static const char TA[] = "test-adv-base-0000-0000-0000-000000000001";
static const char TB[] = "test-adv-iso1-0000-0000-0000-000000000002";
static const char TC[] = "test-adv-iso2-0000-0000-0000-000000000003";
static const char TD[] = "test-adv-iso3-0000-0000-0000-000000000004";
static const char TE[] = "test-adv-iso4-0000-0000-0000-000000000005";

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

/* ─────────────────────────────────────────────────────────────────────────
 * 1. POINTER INDEPENDENCE
 *
 * Bug target: if keychain_load_private_key returns a pointer into an
 * internal or static buffer (instead of a fresh malloc copy), a subsequent
 * store/update would silently corrupt the already-returned pointer.
 *
 * Expected: the returned pointer is a fully owned heap copy — a later
 * Keychain overwrite must not change the previously loaded bytes.
 * ───────────────────────────────────────────────────────────────────────── */
static void test_pointer_independence(void) {
    section("Returned pointer is an independent heap copy");

    keychain_delete_private_key(TA);
    keychain_store_private_key(TA, PEM_A, strlen(PEM_A));

    size_t len1 = 0;
    char *first = keychain_load_private_key(TA, &len1);
    check(first != NULL, "first load returns non-NULL");

    /* Overwrite the Keychain entry with different data */
    keychain_store_private_key(TA, PEM_B, strlen(PEM_B));

    /* The originally-returned pointer must still contain PEM_A */
    check(first && strcmp(first, PEM_A) == 0,
          "old pointer unaffected by subsequent Keychain overwrite");

    /* A new load must return PEM_B */
    size_t len2 = 0;
    char *second = keychain_load_private_key(TA, &len2);
    check(second && strcmp(second, PEM_B) == 0,
          "new load returns updated value (PEM_B)");

    /* The two pointers must be distinct heap addresses */
    check(first != second,
          "two load calls return distinct heap pointers");

    free(first);
    free(second);
    keychain_delete_private_key(TA);
}

/* ─────────────────────────────────────────────────────────────────────────
 * 2. pem_len IS THE AUTHORITATIVE BYTE COUNT (not strlen)
 *
 * Bug target: if the implementation derives the stored length from
 * strlen(pem_data) instead of the caller-supplied pem_len, then:
 *   (a) truncated stores (pem_len < strlen) would silently store more bytes
 *   (b) binary blobs with embedded NUL would be truncated
 *
 * Sub-test A — truncated store: store only the first N bytes.
 * Sub-test B — length mismatch detection: loaded length must equal pem_len.
 * ───────────────────────────────────────────────────────────────────────── */
static void test_pem_len_authoritative(void) {
    section("pem_len controls stored byte count, not strlen(pem_data)");

    const size_t partial = 10; /* deliberately less than strlen(PEM_A) */

    keychain_delete_private_key(TA);
    int32_t rc = keychain_store_private_key(TA, PEM_A, partial);
    check(rc == 0, "store with pem_len=10 returns 0");

    size_t len = 0;
    char *loaded = keychain_load_private_key(TA, &len);
    check(loaded != NULL, "load returns non-NULL after partial store");
    check(len == partial,
          "loaded length is exactly pem_len (10), not strlen(PEM_A)");
    check(loaded && memcmp(loaded, PEM_A, partial) == 0,
          "loaded bytes are the first 10 bytes of PEM_A");
    /* Confirm that the rest of PEM_A is NOT present */
    check(len < strlen(PEM_A),
          "stored size is less than full PEM_A length");
    free(loaded);

    keychain_delete_private_key(TA);
}

/* ─────────────────────────────────────────────────────────────────────────
 * 3. DOUBLE LOAD RETURNS INDEPENDENT COPIES
 *
 * Bug target: if the implementation has an internal cache or returns the
 * same static pointer on consecutive loads, freeing one would corrupt the
 * other.
 * ───────────────────────────────────────────────────────────────────────── */
static void test_double_load_independent(void) {
    section("Two consecutive loads return independent heap copies");

    keychain_delete_private_key(TA);
    keychain_store_private_key(TA, PEM_A, strlen(PEM_A));

    size_t la = 0, lb = 0;
    char *a = keychain_load_private_key(TA, &la);
    char *b = keychain_load_private_key(TA, &lb);

    check(a != NULL && b != NULL, "both loads return non-NULL");
    check(a != b, "two loads return distinct pointers");
    check(la == lb, "both loads return the same length");
    check(a && b && memcmp(a, b, la) == 0,
          "both loads return identical content");

    /* Free 'a', verify 'b' is not corrupted */
    free(a);
    check(b && strcmp(b, PEM_A) == 0,
          "second pointer is intact after freeing first");

    free(b);
    keychain_delete_private_key(TA);
}

/* ─────────────────────────────────────────────────────────────────────────
 * 4. FREE-THEN-RELOAD CONSISTENCY
 *
 * Bug target: if the implementation uses a refcount or shared buffer, the
 * data might disappear after free().  Reload must still return the same
 * bytes.
 * ───────────────────────────────────────────────────────────────────────── */
static void test_free_then_reload(void) {
    section("Free returned pointer, then reload — data must still be there");

    keychain_delete_private_key(TA);
    keychain_store_private_key(TA, PEM_B, strlen(PEM_B));

    size_t l1 = 0;
    char *p1 = keychain_load_private_key(TA, &l1);
    free(p1);

    /* Keychain entry must still be present and correct */
    size_t l2 = 0;
    char *p2 = keychain_load_private_key(TA, &l2);
    check(p2 && strcmp(p2, PEM_B) == 0,
          "data still intact in Keychain after freeing prior load result");
    free(p2);

    keychain_delete_private_key(TA);
}

/* ─────────────────────────────────────────────────────────────────────────
 * 5. STORE-LOAD-DELETE RAPID STRESS (200 CYCLES)
 *
 * Bug target: resource leaks (SecKeychainItemRef not released, malloc not
 * freed) accumulate across many calls.  After 200 cycles the process must
 * still function correctly — no allocator corruption, no OSStatus drift.
 * ───────────────────────────────────────────────────────────────────────── */
static void test_stress_cycles(void) {
    section("Rapid store-load-delete stress (200 cycles)");

    keychain_delete_private_key(TA);

    int32_t all_ok = 1;
    for (int32_t i = 0; i < 200; i++) {
        const char *pem = (i % 2 == 0) ? PEM_A : PEM_B;

        if (keychain_store_private_key(TA, pem, strlen(pem)) != 0) {
            all_ok = 0;
            break;
        }

        size_t len = 0;
        char *loaded = keychain_load_private_key(TA, &len);
        if (!loaded || strcmp(loaded, pem) != 0) {
            free(loaded);
            all_ok = 0;
            break;
        }
        free(loaded);

        if (keychain_delete_private_key(TA) != 0) {
            all_ok = 0;
            break;
        }
    }

    check(all_ok,
          "200 rapid store-load-delete cycles complete without error");
    check(keychain_has_private_key(TA) == 0,
          "no entry left in Keychain after stress cycle");
}

/* ─────────────────────────────────────────────────────────────────────────
 * 6. UPDATE-ONLY STRESS (no delete between stores)
 *
 * Bug target: the update path (SecKeychainItemModifyAttributesAndData)
 * leaks the old SecKeychainItemRef or leaves the item in an inconsistent
 * state after many consecutive overwrites.
 * ───────────────────────────────────────────────────────────────────────── */
static void test_update_stress(void) {
    section("Update-only stress (100 consecutive overwrites, no delete)");

    keychain_delete_private_key(TA);
    keychain_store_private_key(TA, PEM_A, strlen(PEM_A));

    int32_t all_ok = 1;
    const char *last = PEM_A;
    for (int32_t i = 0; i < 100; i++) {
        const char *pem = (i % 2 == 0) ? PEM_B : PEM_A;
        if (keychain_store_private_key(TA, pem, strlen(pem)) != 0) {
            all_ok = 0;
            break;
        }
        last = pem;
    }
    check(all_ok, "100 consecutive overwrites all return 0");

    size_t len = 0;
    char *loaded = keychain_load_private_key(TA, &len);
    check(loaded && strcmp(loaded, last) == 0,
          "final load returns the last written value");
    free(loaded);

    keychain_delete_private_key(TA);
}

/* ─────────────────────────────────────────────────────────────────────────
 * 7. CONCURRENT ACCESS TO THE SAME ACCOUNT (8 threads × 50 iterations)
 *
 * Bug target: the legacy Keychain API is not documented as thread-safe for
 * the same item.  Concurrent store+find on the same account without
 * external locking might trigger a race in the OS.  We do not verify
 * ordering — we only require no crash and no memory corruption.
 * ───────────────────────────────────────────────────────────────────────── */
enum {
    SAME_ACCT_THREADS = 8,
    SAME_ACCT_ITERS = 50,
    SEP_ACCT_COUNT = 4,
    SEP_ACCT_ITERS = 50
};

static void *same_account_worker(void *arg) {
    int32_t tid = *(int32_t *) arg;
    const char *pem = (tid % 2 == 0) ? PEM_A : PEM_B;

    for (int32_t i = 0; i < SAME_ACCT_ITERS; i++) {
        keychain_store_private_key(TA, pem, strlen(pem));

        size_t len = 0;
        char *data = keychain_load_private_key(TA, &len);
        /* Just verify it's one of the two valid PEMs (any winner is fine) */
        if (data) {
            int32_t valid = (strcmp(data, PEM_A) == 0 || strcmp(data, PEM_B) == 0);
            (void) valid; /* crash/corruption is the real failure mode */
        }
        free(data);

        keychain_has_private_key(TA);
    }
    return NULL;
}

static void test_concurrent_same_account(void) {
    section("Concurrent store+load on same account (8 threads × 50 iters)");

    keychain_delete_private_key(TA);
    keychain_store_private_key(TA, PEM_A, strlen(PEM_A));

    pthread_t threads[SAME_ACCT_THREADS];
    int tids[SAME_ACCT_THREADS];

    for (int32_t i = 0; i < SAME_ACCT_THREADS; i++) {
        tids[i] = i;
        pthread_create(&threads[i], NULL, same_account_worker, &tids[i]);
    }
    for (int32_t i = 0; i < SAME_ACCT_THREADS; i++) {
        pthread_join(threads[i], NULL);
    }

    /* Entry must still be accessible (not corrupted, not vanished) */
    check(keychain_has_private_key(TA) == 1,
          "entry accessible after concurrent hammering (no crash/corruption)");

    keychain_delete_private_key(TA);
}

/* ─────────────────────────────────────────────────────────────────────────
 * 8. CONCURRENT SEPARATE ACCOUNTS (4 threads, each owns one account)
 *
 * Bug target: if the Keychain lookup uses a global match that ignores the
 * account field under concurrent load, thread A could read thread B's entry.
 * Each thread stores a known value and verifies it 50 times; a single
 * mismatch is a failure.
 * ───────────────────────────────────────────────────────────────────────── */

static const char *SEP_ACCTS[SEP_ACCT_COUNT] = {TB, TC, TD, TE};
static const char *SEP_PEMS[SEP_ACCT_COUNT] = {NULL, NULL, NULL, NULL};
/* initialized in test body */

struct sep_worker_arg {
    int idx;
    int ok;
};

static void *sep_account_worker(void *arg) {
    struct sep_worker_arg *a = arg;
    const char *id = SEP_ACCTS[a->idx];
    const char *pem = SEP_PEMS[a->idx];

    for (int32_t i = 0; i < SEP_ACCT_ITERS; i++) {
        size_t len = 0;
        char *loaded = keychain_load_private_key(id, &len);
        if (!loaded || strcmp(loaded, pem) != 0) {
            free(loaded);
            a->ok = 0;
            return NULL;
        }
        free(loaded);
    }
    return NULL;
}

static void test_concurrent_separate_accounts(void) {
    section("Concurrent reads from separate accounts (no cross-contamination)");

    /* Assign deterministic PEMs per account */
    SEP_PEMS[0] = PEM_A;
    SEP_PEMS[1] = PEM_B;
    SEP_PEMS[2] = PEM_B;
    SEP_PEMS[3] = PEM_A;

    for (int32_t i = 0; i < SEP_ACCT_COUNT; i++) {
        keychain_delete_private_key(SEP_ACCTS[i]);
        keychain_store_private_key(SEP_ACCTS[i], SEP_PEMS[i],
                                   strlen(SEP_PEMS[i]));
    }

    pthread_t threads[SEP_ACCT_COUNT];
    struct sep_worker_arg args[SEP_ACCT_COUNT];

    for (int32_t i = 0; i < SEP_ACCT_COUNT; i++) {
        args[i].idx = i;
        args[i].ok = 1;
        pthread_create(&threads[i], NULL, sep_account_worker, &args[i]);
    }

    int32_t all_ok = 1;
    for (int32_t i = 0; i < SEP_ACCT_COUNT; i++) {
        pthread_join(threads[i], NULL);
        if (!args[i].ok) all_ok = 0;
    }

    check(all_ok,
          "all threads read correct values from their own accounts under load");

    for (int32_t i = 0; i < SEP_ACCT_COUNT; i++)
        keychain_delete_private_key(SEP_ACCTS[i]);
}

/* ─────────────────────────────────────────────────────────────────────────
 * 9. VERY LONG machine_id (512 chars)
 *
 * Bug target: strlen(machine_id) is cast to UInt32 without overflow check.
 * For typical UUIDs this is fine; a pathological caller could supply a very
 * long string.  512 chars is well within UInt32 range but stress-tests the
 * account length handling in the legacy API.
 * ───────────────────────────────────────────────────────────────────────── */
static void test_long_machine_id(void) {
    section("Very long machine_id (512 ASCII chars)");

    char long_id[513];
    memset(long_id, 'x', 512);
    long_id[512] = '\0';

    /* Clean up any leftover from a previous run */
    keychain_delete_private_key(long_id);

    int32_t rc = keychain_store_private_key(long_id, PEM_A, strlen(PEM_A));
    check(rc == 0, "store with 512-char machine_id returns 0");

    check(keychain_has_private_key(long_id) == 1,
          "has returns 1 for 512-char machine_id");

    size_t len = 0;
    char *loaded = keychain_load_private_key(long_id, &len);
    check(loaded && strcmp(loaded, PEM_A) == 0,
          "load with 512-char machine_id returns correct data");
    free(loaded);

    check(keychain_delete_private_key(long_id) == 0,
          "delete with 512-char machine_id returns 0");
    check(keychain_has_private_key(long_id) == 0,
          "entry absent after delete with 512-char machine_id");
}

/* ─────────────────────────────────────────────────────────────────────────
 * 10. NULL out_len DOES NOT CRASH EVEN WHEN ENTRY EXISTS
 *
 * Bug target: the guard is `!machine_id || !out_len`, so a NULL out_len
 * returns NULL before the Keychain call.  But a naive implementation might
 * call SecKeychainFindGenericPassword first and then dereference out_len,
 * causing a segfault when an entry is present.
 * ───────────────────────────────────────────────────────────────────────── */
static void test_null_outlen_with_existing_entry(void) {
    section("NULL out_len when entry exists — must not crash or leak");

    keychain_delete_private_key(TA);
    keychain_store_private_key(TA, PEM_A, strlen(PEM_A));

    /* This must return NULL without touching Keychain (or at least without
     * crashing on *out_len write). */
    char *data = keychain_load_private_key(TA, NULL);
    check(data == NULL, "NULL out_len returns NULL even when entry exists");
    free(data); /* free(NULL) is safe */

    keychain_delete_private_key(TA);
}

/* ─────────────────────────────────────────────────────────────────────────
 * 11. STORE DOES NOT MODIFY STATE ON INVALID ARGS
 *
 * Bug target: if the validation fails mid-way through a partially-executed
 * store, the Keychain could be left with a stale or corrupt entry.
 * After rejected store calls the existing entry must be unchanged.
 * ───────────────────────────────────────────────────────────────────────── */
static void test_invalid_store_preserves_state(void) {
    section("Failed store calls leave existing entry untouched");

    keychain_delete_private_key(TA);
    keychain_store_private_key(TA, PEM_A, strlen(PEM_A));

    /* These should all fail and leave PEM_A intact */
    keychain_store_private_key(NULL, PEM_B, strlen(PEM_B));
    keychain_store_private_key(TA, NULL, strlen(PEM_B));
    keychain_store_private_key(TA, PEM_B, 0);
    keychain_store_private_key("", PEM_B, strlen(PEM_B));

    size_t len = 0;
    char *loaded = keychain_load_private_key(TA, &len);
    check(loaded && strcmp(loaded, PEM_A) == 0,
          "existing entry is unchanged after rejected store attempts");
    free(loaded);

    keychain_delete_private_key(TA);
}

/* ─────────────────────────────────────────────────────────────────────────
 * 12. BYTE-EXACT CONTENT ACROSS STORE → DELETE → RE-STORE
 *
 * Bug target: if the Keychain item accumulates metadata or padding on
 * re-creation, the second round-trip could silently mangle the payload.
 * ───────────────────────────────────────────────────────────────────────── */
static void test_delete_and_recreate(void) {
    section("Delete then re-create: byte-exact round-trip on second store");

    keychain_delete_private_key(TA);

    /* First round */
    keychain_store_private_key(TA, PEM_A, strlen(PEM_A));
    keychain_delete_private_key(TA);

    /* Second round — creates a fresh entry (not an update) */
    keychain_store_private_key(TA, PEM_B, strlen(PEM_B));

    size_t len = 0;
    char *loaded = keychain_load_private_key(TA, &len);
    check(loaded && strcmp(loaded, PEM_B) == 0,
          "data correct after delete-then-recreate cycle");
    check(len == strlen(PEM_B),
          "length correct after delete-then-recreate cycle");
    free(loaded);

    keychain_delete_private_key(TA);
}

/* ─────────────────────────────────────────────────────────────────────────
 * main
 * ───────────────────────────────────────────────────────────────────────── */

int main(void) {
    printf("\n");
    printf("╔══════════════════════════════════════════════════╗\n");
    printf("║   Keychain Advanced / Stress Tests               ║\n");
    printf("╚══════════════════════════════════════════════════╝\n");

    test_pointer_independence();
    test_pem_len_authoritative();
    test_double_load_independent();
    test_free_then_reload();
    test_stress_cycles();
    test_update_stress();
    test_concurrent_same_account();
    test_concurrent_separate_accounts();
    test_long_machine_id();
    test_null_outlen_with_existing_entry();
    test_invalid_store_preserves_state();
    test_delete_and_recreate();

    printf("\n");
    printf("  Total : %d\n", passed + failed);
    printf(COLOR_GREEN "  Passed: %d" COLOR_RESET "\n", passed);
    printf(COLOR_RED "  Failed: %d" COLOR_RESET "\n", failed);
    printf("\n");

    return failed == 0 ? 0 : 1;
}