/**
 * Copyright (c) 2026 Bivex
 *
 * Author: Bivex
 * Available for contact via email: support@b-b.top
 * For up-to-date contact information:
 * https://github.com/bivex
 *
 * Created: 2026-02-21 04:00
 * Last Updated: 2026-02-21 05:35
 *
 * Licensed under the MIT License.
 * Commercial licensing available upon request.
 */

/**
 * macOS Keychain Storage for License Private Keys
 * ===============================================
 * Uses the legacy Keychain Manager API (SecKeychainAddGenericPassword etc.)
 * which works for non-sandboxed CLI apps without code signing entitlements.
 *
 * The modern SecItem API requires proper code signing + entitlements;
 * the legacy API works reliably for all macOS apps including CLI tools.
 */

#include "macos_keychain.h"

#include <string.h>
#include <stdlib.h>

/* Suppress deprecation warnings — legacy API is intentional here */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

#include <Security/SecKeychain.h>
#include <Security/SecKeychainItem.h>

static const char KEYCHAIN_SERVICE[] = "com.bivex.license";

/* Use static const instead of enum to avoid narrowing conversion from size_t */
static const UInt32 KEYCHAIN_SERVICE_LEN = (UInt32)(sizeof(KEYCHAIN_SERVICE) - 1);

int32_t keychain_store_private_key(const char *machine_id,
                                   const char *pem_data,
                                   size_t pem_len) {
    if (!machine_id || machine_id[0] == '\0' || !pem_data || pem_len == 0)
        return -1;

    const UInt32 account_len = (UInt32) strlen(machine_id);
    const UInt32 data_len = (UInt32) pem_len;
    SecKeychainItemRef item_ref = NULL;
    OSStatus status;

    /* Try to find an existing entry first */
    void *existing_data = NULL;
    UInt32 existing_len = 0;
    status = SecKeychainFindGenericPassword(
        NULL, /* default keychain */
        KEYCHAIN_SERVICE_LEN,
        KEYCHAIN_SERVICE,
        account_len,
        machine_id,
        &existing_len,
        &existing_data,
        &item_ref
    );

    if (status == errSecSuccess) {
        /* Entry exists — update it */
        SecKeychainItemFreeContent(NULL, existing_data);
        status = SecKeychainItemModifyAttributesAndData(
            item_ref,
            NULL, /* don't change attributes */
            data_len,
            pem_data
        );
        CFRelease(item_ref);
        return (status == errSecSuccess) ? 0 : -1;
    }

    /* Entry does not exist — add it */
    status = SecKeychainAddGenericPassword(
        NULL, /* default keychain */
        KEYCHAIN_SERVICE_LEN,
        KEYCHAIN_SERVICE,
        account_len,
        machine_id,
        data_len,
        pem_data,
        NULL /* don't need item ref back */
    );

    return (status == errSecSuccess) ? 0 : -1;
}

char *keychain_load_private_key(const char *machine_id, size_t *out_len) {
    if (!machine_id || machine_id[0] == '\0' || !out_len)
        return NULL;

    *out_len = 0;

    const UInt32 account_len = (UInt32) strlen(machine_id);
    void *data = NULL;
    UInt32 data_len = 0;

    const OSStatus status = SecKeychainFindGenericPassword(
        NULL,
        KEYCHAIN_SERVICE_LEN,
        KEYCHAIN_SERVICE,
        account_len,
        machine_id,
        &data_len,
        &data,
        NULL
    );

    if (status != errSecSuccess || !data || data_len == 0)
        return NULL;

    char *result = malloc(data_len + 1);
    if (result) {
        memcpy(result, data, data_len);
        result[data_len] = '\0';
        *out_len = (size_t) data_len;
    }

    SecKeychainItemFreeContent(NULL, data);
    return result;
}

int32_t keychain_delete_private_key(const char *machine_id) {
    if (!machine_id || machine_id[0] == '\0')
        return -1;

    const UInt32 account_len = (UInt32) strlen(machine_id);
    SecKeychainItemRef item_ref = NULL;

    OSStatus status = SecKeychainFindGenericPassword(
        NULL,
        KEYCHAIN_SERVICE_LEN,
        KEYCHAIN_SERVICE,
        account_len,
        machine_id,
        NULL,
        NULL,
        &item_ref
    );

    if (status == errSecItemNotFound)
        return 0; /* nothing to delete */

    if (status != errSecSuccess)
        return -1;

    status = SecKeychainItemDelete(item_ref);
    CFRelease(item_ref);

    return (status == errSecSuccess) ? 0 : -1;
}

int32_t keychain_has_private_key(const char *machine_id) {
    if (!machine_id || machine_id[0] == '\0')
        return -1;

    const UInt32 account_len = (UInt32) strlen(machine_id);

    const OSStatus status = SecKeychainFindGenericPassword(
        NULL,
        KEYCHAIN_SERVICE_LEN,
        KEYCHAIN_SERVICE,
        account_len,
        machine_id,
        NULL,
        NULL,
        NULL
    );

    if (status == errSecSuccess)
        return 1;
    if (status == errSecItemNotFound)
        return 0;
    return -1;
}

#pragma clang diagnostic pop