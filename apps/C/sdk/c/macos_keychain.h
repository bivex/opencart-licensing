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
 * Secure storage of ECDSA private keys using the macOS Keychain.
 * Replaces insecure file-based storage at /tmp/ww_license_certs/private_key.pem
 *
 * The private key is stored with:
 * - Service: "com.bivex.license"
 * - Account: "{machine_id}" (IOPlatformUUID-based machine identifier)
 * - Access control: kSecAttrAccessibleAfterFirstUnlock (available after user logs in)
 *
 * Usage:
 *   // Store a private key (PEM format)
 *   keychain_store_private_key(machine_id, pem_string, pem_len);
 *
 *   // Retrieve a private key
 *   char *pem = keychain_load_private_key(machine_id, &len);
 *   // Use pem, then free(pem)
 *
 *   // Delete a private key
 *   keychain_delete_private_key(machine_id);
 */

#ifndef MACOS_KEYCHAIN_H
#define MACOS_KEYCHAIN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Store a private key in the macOS Keychain.
 *
 * @param machine_id  Machine identifier (IOPlatformUUID-based)
 * @param pem_data    PEM formatted private key data
 * @param pem_len     Length of PEM data
 * @return            0 on success, -1 on failure
 */
int32_t keychain_store_private_key(const char *machine_id,
                                   const char *pem_data,
                                   size_t pem_len);

/**
 * Load a private key from the macOS Keychain.
 *
 * @param machine_id  Machine identifier (IOPlatformUUID-based)
 * @param out_len     Output parameter for data length
 * @return            Newly allocated PEM data (caller must free), or NULL on failure
 */
char *keychain_load_private_key(const char *machine_id, size_t *out_len);

/**
 * Delete a private key from the macOS Keychain.
 *
 * @param machine_id  Machine identifier (IOPlatformUUID-based)
 * @return            0 on success, -1 on failure (including if key doesn't exist)
 */
int32_t keychain_delete_private_key(const char *machine_id);

/**
 * Check if a private key exists in the Keychain.
 *
 * @param machine_id  Machine identifier (IOPlatformUUID-based)
 * @return            1 if exists, 0 if not exists, -1 on error
 */
int32_t keychain_has_private_key(const char *machine_id);

#ifdef __cplusplus
}
#endif

#endif /* MACOS_KEYCHAIN_H */