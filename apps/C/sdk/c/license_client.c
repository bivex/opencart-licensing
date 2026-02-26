/**
 * Copyright (c) 2026 Bivex
 *
 * Author: Bivex
 * Available for contact via email: support@b-b.top
 * For up-to-date contact information:
 * https://github.com/bivex
 *
 * Created: 2026-02-17 08:37
 * Last Updated: 2026-02-21 18:00
 *
 * Licensed under the MIT License.
 * Commercial licensing available upon request.
 */

/**
 * W-W License Management — C Client SDK Implementation
 * =====================================================
 * Production-grade implementation with real ECDSA P-256 cryptography.
 *
 * Dependencies:
 *   - libcurl  (HTTP client)
 *   - cJSON    (JSON parser)
 *   - openssl  (ECDSA P-256 keygen, CSR, signing, SHA-256)
 *   - pthread  (heartbeat thread)
 *
 * Build:
 *   gcc -o license_client license_client.c -lcurl -lcjson -lssl -lcrypto
 * -lpthread
 */

#define GNU_SOURCE
#include "license_client.h"
#include <cjson/cJSON.h>
#include <curl/curl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#include <stdatomic.h>

/* OpenSSL headers for real ECDSA P-256 crypto */
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

/* Platform-specific machine ID (SMBIOS) */
#ifdef __APPLE__
#include "macos_hardware.h"
#include "macos_keychain.h"
#define USE_KEYCHAIN 1
#endif

// ─── Internal Structures ────────────────────────────────────

struct ww_license_client {
    char *api_base;
    char *license_key;
    int32_t product_id;
    char *software_version;
    int32_t timeout_seconds;
    int32_t max_retries;
    char *cache_dir;
    char *cert_dir;
    bool enable_heartbeat;
    int32_t heartbeat_interval_seconds;
    bool debug;
    char error_message[1024];

    /* Certificate and key data */
    char *certificate_pem;
    char *ca_certificate_pem;
    char *private_key_pem;
    char *cert_fingerprint;
    char *cert_serial;
    char *cert_not_after;
    char *mtls_endpoint; /* MTLS endpoint from certificate issuance */
    char *cert_machine_id; /* Track machine_id this cert was issued for */

    /* In-memory ECDSA private key (loaded once, reused) */
    EVP_PKEY *evp_private_key;

    /* Cached machine_id */
    char *machine_id;

    /* Heartbeat thread */
    pthread_t heartbeat_thread;
    atomic_bool heartbeat_running;
    int32_t heartbeat_activation_id;
    int32_t activations_used;
    int32_t activations_max;
    int32_t heartbeat_count;
    pthread_mutex_t mutex;
    /* Stateful sync token (cached in-memory). Never log in plaintext. */
    char *sync_token;

    /* Metrics / counters for stateful sync (masked in telemetry) */
    int32_t stateful_sync_kills;
    int32_t stateful_sync_rotations;
    int32_t stateful_sync_missing_token;
};

typedef struct {
    char *data;
    size_t size;
    int32_t http_code; /* HTTP status code (200, 403, 500, etc.) */
} ww_http_response;

// ─── Helper Functions ───────────────────────────────────────

static void ww_set_error(ww_license_client *client, const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    vsnprintf(client->error_message, sizeof(client->error_message), fmt, args);
    va_end(args);
    if (client->debug) {
        fprintf(stderr, "[WW-LICENSE ERROR] %s\n", client->error_message);
    }
}

static void ww_log_debug(const ww_license_client *client, const char *fmt, ...) {
    if (!client->debug)
        return;
    va_list args;
    va_start(args, fmt);
    fprintf(stderr, "[WW-LICENSE DEBUG] ");
    vfprintf(stderr, fmt, args);
    fprintf(stderr, "\n");
    va_end(args);
}

static size_t ww_write_callback(const void *contents, size_t size, size_t nmemb,
                                void *userp) {
    size_t realsize = size * nmemb;
    ww_http_response *mem = (ww_http_response *) userp;

    char *ptr = realloc(mem->data, mem->size + realsize + 1);
    if (!ptr)
        return 0;

    mem->data = ptr;
    memcpy(&(mem->data[mem->size]), contents, realsize);
    mem->size += realsize;
    mem->data[mem->size] = 0;

    return realsize;
}

/* Forward declaration for directory creation helper */
#ifdef WW_TESTING
void ww_mkdirp(const char *dir, mode_t mode);
#else
static void ww_mkdirp(const char *dir, mode_t mode);
#endif

/* ---------------- Secure sync_token storage (AES-256-GCM) ------------- */

/* File format:
 * 8 bytes magic: "WWSTOK10"
 * 16 bytes salt
 * 12 bytes iv
 * remaining bytes: ciphertext || 16 byte tag appended at end
 */

static const char WW_SYNC_MAGIC[] = "WWSTOK10";

enum {
    WW_SYNC_SALT_LEN = 16,
    WW_SYNC_IV_LEN = 12,
    WW_SYNC_TAG_LEN = 16,
    WW_SYNC_PBKDF2_ITER = 100000
};

/* Helper: build file path for token */
static void ww_sync_token_path(const ww_license_client *client, char *out, size_t out_sz) {
    snprintf(out, out_sz, "%s/sync_token.enc", client->cache_dir);
}

/* Helper: AES-256-GCM encryption pipeline */
static unsigned char *ww_token_encrypt_gcm(const char *key_material,
                                           const unsigned char *salt,
                                           const unsigned char *iv,
                                           const char *plaintext,
                                           int *out_cipher_len,
                                           unsigned char *out_tag) {
    /* Derive key from machine_id */
    unsigned char key[32];
    if (!PKCS5_PBKDF2_HMAC(key_material, strlen(key_material), salt,
                           WW_SYNC_SALT_LEN, WW_SYNC_PBKDF2_ITER, EVP_sha256(),
                           sizeof(key), key)) {
        return NULL;
    }

    /* Setup cipher context */
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return NULL;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, WW_SYNC_IV_LEN, NULL) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }

    /* Allocate ciphertext buffer */
    const int plaintext_len = (int) strlen(plaintext);
    unsigned char *ciphertext = malloc(plaintext_len + WW_SYNC_TAG_LEN + 16);
    if (!ciphertext) {
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }

    /* Encrypt */
    int outlen = 0;
    if (EVP_EncryptUpdate(ctx, ciphertext, &outlen, (const unsigned char *) plaintext,
                          plaintext_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        free(ciphertext);
        return NULL;
    }
    int cipher_len = outlen;

    if (EVP_EncryptFinal_ex(ctx, ciphertext + outlen, &outlen) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        free(ciphertext);
        return NULL;
    }
    cipher_len += outlen;

    /* Get authentication tag */
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, WW_SYNC_TAG_LEN, out_tag) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        free(ciphertext);
        return NULL;
    }

    EVP_CIPHER_CTX_free(ctx);
    *out_cipher_len = cipher_len;
    return ciphertext;
}

static bool ww_sync_token_save(ww_license_client *client, const char *token) {
    if (!client || !token || !client->machine_id)
        return false;

    unsigned char salt[WW_SYNC_SALT_LEN];
    unsigned char iv[WW_SYNC_IV_LEN];
    if (RAND_bytes(salt, sizeof(salt)) != 1)
        return false;
    if (RAND_bytes(iv, sizeof(iv)) != 1)
        return false;

    /* Encrypt using AES-256-GCM */
    int cipher_len = 0;
    unsigned char tag[WW_SYNC_TAG_LEN];
    unsigned char *ciphertext = ww_token_encrypt_gcm(client->machine_id, salt, iv,
                                                     token, &cipher_len, tag);
    if (!ciphertext)
        return false;

    /* Write to temp file then rename for atomicity */
    char path[1024];
    ww_sync_token_path(client, path, sizeof(path));
    char tmp[1100];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);

    /* Ensure cache directory exists before writing */
    ww_mkdirp(client->cache_dir, 0755);

    FILE *f = fopen(tmp, "wb");
    if (!f) {
        free(ciphertext);
        return false;
    }

    /* Write header, salt, iv, ciphertext, and tag */
    if (fwrite(WW_SYNC_MAGIC, 1, 8, f) != 8) goto write_fail;
    if (fwrite(salt, 1, WW_SYNC_SALT_LEN, f) != WW_SYNC_SALT_LEN) goto write_fail;
    if (fwrite(iv, 1, WW_SYNC_IV_LEN, f) != WW_SYNC_IV_LEN) goto write_fail;
    if (fwrite(ciphertext, 1, cipher_len, f) != (size_t) cipher_len) goto write_fail;
    if (fwrite(tag, 1, WW_SYNC_TAG_LEN, f) != WW_SYNC_TAG_LEN) goto write_fail;

    fflush(f);
    fsync(fileno(f));
    fclose(f);
    free(ciphertext);

    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return false;
    }

    /* Update in-memory cache */
    pthread_mutex_lock(&client->mutex);
    if (client->sync_token) free(client->sync_token);
    client->sync_token = strdup(token);
    client->stateful_sync_rotations++;
    pthread_mutex_unlock(&client->mutex);

    return true;

write_fail:
    fclose(f);
    unlink(tmp);
    free(ciphertext);
    return false;
}

/* Helper: AES-256-GCM decryption pipeline */
static unsigned char *ww_token_decrypt_gcm(const char *key_material,
                                           const unsigned char *salt,
                                           const unsigned char *iv,
                                           const unsigned char *ciphertext,
                                           long ciphertext_len,
                                           const unsigned char *tag,
                                           long *out_plain_len) {
    /* Derive key from machine_id */
    unsigned char key[32];
    if (!PKCS5_PBKDF2_HMAC(key_material, strlen(key_material), salt,
                           WW_SYNC_SALT_LEN, WW_SYNC_PBKDF2_ITER, EVP_sha256(),
                           sizeof(key), key)) {
        return NULL;
    }

    /* Setup cipher context */
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return NULL;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, WW_SYNC_IV_LEN, NULL) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }

    /* Allocate plaintext buffer */
    unsigned char *plaintext = malloc(ciphertext_len + 1);
    if (!plaintext) {
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }

    /* Decrypt */
    int outlen = 0;
    if (EVP_DecryptUpdate(ctx, plaintext, &outlen, ciphertext, (int) ciphertext_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        free(plaintext);
        return NULL;
    }
    int plaintext_len = outlen;

    /* Verify authentication tag */
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, WW_SYNC_TAG_LEN, (void *) tag) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        free(plaintext);
        return NULL;
    }

    if (EVP_DecryptFinal_ex(ctx, plaintext + outlen, &outlen) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        free(plaintext);
        return NULL;
    }
    plaintext_len += outlen;
    plaintext[plaintext_len] = '\0';

    EVP_CIPHER_CTX_free(ctx);
    *out_plain_len = plaintext_len;
    return plaintext;
}

static char *ww_sync_token_load(ww_license_client *client) {
    if (!client || !client->machine_id)
        return NULL;

    /* Return cached copy if present */
    pthread_mutex_lock(&client->mutex);
    if (client->sync_token) {
        char *ret = strdup(client->sync_token);
        pthread_mutex_unlock(&client->mutex);
        return ret;
    }
    pthread_mutex_unlock(&client->mutex);

    char path[1024];
    ww_sync_token_path(client, path, sizeof(path));
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;

    unsigned char magic[8];
    if (fread(magic, 1, 8, f) != 8) {
        fclose(f);
        return NULL;
    }
    if (memcmp(magic, WW_SYNC_MAGIC, 8) != 0) {
        fclose(f);
        return NULL;
    }

    unsigned char salt[WW_SYNC_SALT_LEN];
    unsigned char iv[WW_SYNC_IV_LEN];
    if (fread(salt, 1, sizeof(salt), f) != sizeof(salt)) {
        fclose(f);
        return NULL;
    }
    if (fread(iv, 1, sizeof(iv), f) != sizeof(iv)) {
        fclose(f);
        return NULL;
    }

    /* Get remaining size */
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    const long file_size = ftell(f);
    const long payload_offset = 8 + WW_SYNC_SALT_LEN + WW_SYNC_IV_LEN;
    const long payload_len = file_size - payload_offset;
    if (payload_len <= WW_SYNC_TAG_LEN) {
        fclose(f);
        return NULL;
    }
    const long ciphertext_len = payload_len - WW_SYNC_TAG_LEN;
    if (fseek(f, payload_offset, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }

    unsigned char *ciphertext = malloc(ciphertext_len);
    if (!ciphertext) {
        fclose(f);
        return NULL;
    }
    if (fread(ciphertext, 1, ciphertext_len, f) != (size_t) ciphertext_len) {
        free(ciphertext);
        fclose(f);
        return NULL;
    }
    unsigned char tag[WW_SYNC_TAG_LEN];
    if (fread(tag, 1, WW_SYNC_TAG_LEN, f) != WW_SYNC_TAG_LEN) {
        free(ciphertext);
        fclose(f);
        return NULL;
    }
    fclose(f);

    /* Decrypt using AES-256-GCM */
    long plaintext_len = 0;
    unsigned char *plaintext = ww_token_decrypt_gcm(client->machine_id, salt, iv,
                                                    ciphertext, ciphertext_len, tag,
                                                    &plaintext_len);
    free(ciphertext);
    if (!plaintext)
        return NULL;

    /* Cache in-memory */
    pthread_mutex_lock(&client->mutex);
    if (client->sync_token) free(client->sync_token);
    client->sync_token = strdup((char *) plaintext);
    pthread_mutex_unlock(&client->mutex);

    char *ret = strdup((char *) plaintext);
    free(plaintext);
    return ret;
}

/* Mask helper for logs - never reveal token */
static const char *ww_masked_token(void) { return "<masked>"; }

/* ---------------- end secure storage ------------------------------- */


/* ─── Base64 encode (OpenSSL BIO — no manual table) ──────── */

#ifdef WW_TESTING
char *ww_base64_encode(const unsigned char *data, size_t len) {

#else
static char *ww_base64_encode(const unsigned char *data, size_t len) {
#endif
    BIO *bio = NULL, *b64 = NULL;
    BUF_MEM *bptr;
    char *result = NULL;

    b64 = BIO_new(BIO_f_base64());
    if (!b64) {
        return NULL;
    }

    bio = BIO_new(BIO_s_mem());
    if (!bio) {
        BIO_free(b64);
        return NULL;
    }

    bio = BIO_push(b64, bio);
    if (!bio) {
        BIO_free(b64);
        return NULL;
    }

    BIO_set_flags(bio, BIO_FLAGS_BASE64_NO_NL);
    BIO_write(bio, data, (int) len);
    BIO_flush(bio);
    BIO_get_mem_ptr(bio, &bptr);

    result = malloc(bptr->length + 1);
    if (result) {
        memcpy(result, bptr->data, bptr->length);
        result[bptr->length] = '\0';
    }

    BIO_free_all(bio);
    return result;
}

/* ─── Base64 decode (OpenSSL BIO) ───────────────────────────── */

/* Decodes base64 string to binary data. Returns malloc'd buffer (caller frees).
   Sets out_len to the decoded length. Returns NULL on error. */
#ifdef WW_TESTING
unsigned char *ww_base64_decode(const char *b64_str, size_t *out_len) {

#else
static unsigned char *ww_base64_decode(const char *b64_str, size_t *out_len) {
#endif
    BIO *bio = NULL, *b64 = NULL;
    const size_t len = strlen(b64_str);
    const size_t max_decode_len = (len * 3) / 4 + 1; /* Upper bound for decoded size */
    unsigned char *result = malloc(max_decode_len);

    if (!result) {
        return NULL;
    }

    b64 = BIO_new(BIO_f_base64());
    if (!b64) {
        free(result);
        return NULL;
    }

    bio = BIO_new_mem_buf(b64_str, (int) len);
    if (!bio) {
        BIO_free(b64);
        free(result);
        return NULL;
    }

    bio = BIO_push(b64, bio);
    if (!bio) {
        BIO_free(b64);
        free(result);
        return NULL;
    }

    /* Don't expect newlines in the input */
    BIO_set_flags(bio, BIO_FLAGS_BASE64_NO_NL);

    const int32_t decoded_len = BIO_read(bio, result, (int) max_decode_len);
    BIO_free_all(bio);

    if (decoded_len <= 0) {
        free(result);
        return NULL;
    }

    *out_len = (size_t) decoded_len;
    return result;
}

/* ─── Convert DER certificate to PEM format ───────────────── */

/* Converts binary DER certificate to PEM string (caller frees).
   Returns NULL on error. */
#ifdef WW_TESTING
char *ww_der_to_pem(const unsigned char *der_data, size_t der_len) {

#else
static char *ww_der_to_pem(const unsigned char *der_data, size_t der_len) {
#endif
    BIO *bio = NULL, *b64 = NULL;
    BUF_MEM *bptr;

    /* Create a base64-filtered memory BIO */
    b64 = BIO_new(BIO_f_base64());
    if (!b64) {
        return NULL;
    }

    bio = BIO_new(BIO_s_mem());
    if (!bio) {
        BIO_free(b64);
        return NULL;
    }

    bio = BIO_push(b64, bio);
    if (!bio) {
        BIO_free(b64);
        return NULL;
    }

    /* Encode without newlines (will add our own) */
    BIO_set_flags(bio, BIO_FLAGS_BASE64_NO_NL);
    BIO_write(bio, der_data, (int) der_len);
    BIO_flush(bio);

    /* Get the base64 encoded data */
    BIO_get_mem_ptr(bio, &bptr);

    /* Calculate final PEM size with headers and 64-char line wrapping */
    const size_t line_count = (bptr->length + 63) / 64;
    const size_t pem_len = strlen("-----BEGIN CERTIFICATE-----\n") +
                           bptr->length + line_count + /* base64 + newlines */
                           strlen("\n-----END CERTIFICATE-----\n") + 1;

    char *pem = malloc(pem_len);
    if (!pem) {
        BIO_free_all(bio);
        return NULL;
    }

    /* Build PEM format with 64-character lines */
    char *p = pem;
    p += sprintf(p, "-----BEGIN CERTIFICATE-----\n");

    const char *b64_data = (const char *) bptr->data;
    for (size_t i = 0; i < bptr->length; i += 64) {
        size_t chunk_len = (i + 64 < bptr->length) ? 64 : (bptr->length - i);
        memcpy(p, b64_data + i, chunk_len);
        p += chunk_len;
        *p++ = '\n';
    }

    strcpy(p, "-----END CERTIFICATE-----\n");

    BIO_free_all(bio);
    return pem;
}

/* ─── UUID v4 nonce generation (OpenSSL RAND — no libuuid) ─ */

static void ww_generate_nonce(char *out, size_t out_size) {
    unsigned char buf[16];
    RAND_bytes(buf, 16);
    /* 32 hex chars — matches Python uuid4().hex */
    snprintf(out, out_size,
             "%02x%02x%02x%02x%02x%02x%02x%02x"
             "%02x%02x%02x%02x%02x%02x%02x%02x",
             buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
             buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14],
             buf[15]);
}

/* Public wrappers for stateful sync token management (header-exposed) */
bool ww_stateful_sync_save_token(ww_license_client *client, const char *token) {
    return ww_sync_token_save(client, token);
}

char *ww_stateful_sync_load_token(ww_license_client *client) {
    return ww_sync_token_load(client);
}

/* Stateful sync metrics - query counters for monitoring/telemetry */
int32_t ww_stateful_sync_get_kill_count(ww_license_client *client) {
    if (!client)
        return 0;
    pthread_mutex_lock(&client->mutex);
    const int32_t count = client->stateful_sync_kills;
    pthread_mutex_unlock(&client->mutex);
    return count;
}

int32_t ww_stateful_sync_get_rotation_count(ww_license_client *client) {
    if (!client)
        return 0;
    pthread_mutex_lock(&client->mutex);
    const int32_t count = client->stateful_sync_rotations;
    pthread_mutex_unlock(&client->mutex);
    return count;
}

int32_t ww_stateful_sync_get_missing_token_count(ww_license_client *client) {
    if (!client)
        return 0;
    pthread_mutex_lock(&client->mutex);
    const int32_t count = client->stateful_sync_missing_token;
    pthread_mutex_unlock(&client->mutex);
    return count;
}

bool ww_stateful_sync_has_token(ww_license_client *client) {
    if (!client)
        return false;
    pthread_mutex_lock(&client->mutex);
    bool has_token = (client->sync_token != NULL);
    pthread_mutex_unlock(&client->mutex);
    return has_token;
}

// ═══════════════════════════════════════════════════════
// Real ECDSA P-256 Cryptography (OpenSSL)
// ═══════════════════════════════════════════════════════

/**
 * Load an ECDSA private key from PEM string into EVP_PKEY.
 */
static EVP_PKEY *ww_load_private_key_from_pem(const char *pem_str) {
    if (!pem_str)
        return NULL;

    BIO *bio = BIO_new_mem_buf(pem_str, -1);
    if (!bio)
        return NULL;

    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return pkey;
}

/**
 * Generate an ECDSA P-256 private key. Returns PEM string (caller frees).
 * Equivalent to Python: ec.generate_private_key(ec.SECP256R1())
 *
 * cache_in_client: if true, stores pkey in client->evp_private_key with locking.
 *                  if false, caller is responsible for caching (avoid deadlock).
 */
#ifdef WW_TESTING
char *ww_generate_private_key_internal(ww_license_client *client, bool cache_in_client) {

#else
static char *ww_generate_private_key_internal(ww_license_client *client, bool cache_in_client) {
#endif
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    BIO *bio = NULL;
    char *pem_str = NULL;

    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (!ctx) {
        if (client)
            ww_set_error(client, "EVP_PKEY_CTX_new_id failed");
        goto cleanup;
    }

    if (EVP_PKEY_keygen_init(ctx) <= 0) {
        if (client)
            ww_set_error(client, "EVP_PKEY_keygen_init failed");
        goto cleanup;
    }

    if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) <= 0) {
        if (client)
            ww_set_error(client,
                         "EVP_PKEY_CTX_set_ec_paramgen_curve_nid failed (P-256)");
        goto cleanup;
    }

    if (EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        if (client)
            ww_set_error(client, "EVP_PKEY_keygen failed");
        goto cleanup;
    }

    /* Write PEM to memory BIO — PKCS8 format (matches Python) */
    bio = BIO_new(BIO_s_mem());
    if (!bio) {
        if (client)
            ww_set_error(client, "BIO_new failed");
        goto cleanup;
    }

    if (PEM_write_bio_PrivateKey(bio, pkey, NULL, NULL, 0, NULL, NULL) <= 0) {
        if (client)
            ww_set_error(client, "PEM_write_bio_PrivateKey failed");
        goto cleanup;
    }

    BUF_MEM *bptr;
    BIO_get_mem_ptr(bio, &bptr);
    pem_str = malloc(bptr->length + 1);
    if (pem_str) {
        memcpy(pem_str, bptr->data, bptr->length);
        pem_str[bptr->length] = '\0';
    }

    /* Cache the EVP_PKEY in the client if requested (avoids recursive locking) */
    if (cache_in_client && client) {
        pthread_mutex_lock(&client->mutex);
        if (client->evp_private_key) {
            EVP_PKEY_free(client->evp_private_key);
        }
        client->evp_private_key = pkey;
        pkey = NULL; /* Don't free — owned by client now */
        pthread_mutex_unlock(&client->mutex);
    }

cleanup:
    if (pkey)
        EVP_PKEY_free(pkey);
    if (ctx)
        EVP_PKEY_CTX_free(ctx);
    if (bio)
        BIO_free(bio);
    return pem_str;
}

/* Wrapper for testing - enables caching with internal locking */
#ifdef WW_TESTING
char *ww_generate_private_key(ww_license_client *client) {
    return ww_generate_private_key_internal(client, true);
}
#endif

/**
 * Recursive mkdir -p equivalent.
 */
#ifdef WW_TESTING
void ww_mkdirp(const char *dir, mode_t mode) {

#else
static void ww_mkdirp(const char *dir, mode_t mode) {
#endif
    char tmp[1024];
    char *p = NULL;

    snprintf(tmp, sizeof(tmp), "%s", dir);
    const size_t len = strlen(tmp);
    if (len > 0 && tmp[len - 1] == '/')
        tmp[len - 1] = '\0';
    for (p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, mode);
            *p = '/';
        }
    }
    mkdir(tmp, mode);
}

/* Forward declaration */
static bool ww_cert_write_file(const char *path, const char *data, mode_t mode);

/* Helper: Try to load existing keypair from in-memory → keychain → file chain */
static EVP_PKEY *ww_keypair_try_load_existing(ww_license_client *client, char **out_pem) {
    /* Try loading from in-memory PEM */
    if (client->private_key_pem && strlen(client->private_key_pem) > 0) {
        EVP_PKEY *key = ww_load_private_key_from_pem(client->private_key_pem);
        if (key) {
            ww_log_debug(client, "Loaded existing ECDSA keypair from memory");
            return key;
        }
    }

#if USE_KEYCHAIN
    /* macOS: Try loading from Keychain */
    ww_log_debug(client, "Attempting to load private key from Keychain");
    size_t key_len = 0;
    char *keychain_key = keychain_load_private_key(client->machine_id, &key_len);
    if (keychain_key && key_len > 0) {
        EVP_PKEY *key = ww_load_private_key_from_pem(keychain_key);
        if (key) {
            if (out_pem) {
                if (client->private_key_pem)
                    free(client->private_key_pem);
                client->private_key_pem = keychain_key;
            } else {
                free(keychain_key);
            }
            ww_log_debug(client, "Loaded existing ECDSA keypair from Keychain");
            return key;
        }
        free(keychain_key);
    }
#endif

    /* File storage fallback */
    char key_path[1024];
    snprintf(key_path, sizeof(key_path), "%s/private_key.pem", client->cert_dir);

    if (access(key_path, F_OK) == 0) {
        FILE *f = fopen(key_path, "r");
        if (f) {
            fseek(f, 0, SEEK_END);
            const long size = ftell(f);
            fseek(f, 0, SEEK_SET);
            char *pem_buf = malloc(size + 1);
            if (pem_buf) {
                const size_t bytes_read = fread(pem_buf, 1, size, f);
                fclose(f);
                if (bytes_read == (size_t) size) {
                    pem_buf[size] = '\0';
                    EVP_PKEY *key = ww_load_private_key_from_pem(pem_buf);
                    if (key) {
                        if (out_pem) {
                            if (client->private_key_pem)
                                free(client->private_key_pem);
                            client->private_key_pem = pem_buf;
                        } else {
                            free(pem_buf);
                        }
                        ww_log_debug(client, "Loaded existing ECDSA keypair from %s", key_path);
                        return key;
                    }
                }
                free(pem_buf);
            }
        } else {
            fclose(f);
        }
    }

    return NULL;
}

/**
 * Ensure the client has a keypair loaded or generate one.
 * Uses macOS Keychain for secure storage (macOS) or file storage (other platforms).
 * Thread-safe via mutex.
 * Equivalent to Python: _ensure_keypair()
 */
#ifdef WW_TESTING
EVP_PKEY *ww_ensure_keypair(ww_license_client *client) {

#else
static EVP_PKEY *ww_ensure_keypair(ww_license_client *client) {
#endif
    if (!client)
        return NULL;

    pthread_mutex_lock(&client->mutex);

    /* Already loaded */
    if (client->evp_private_key) {
        pthread_mutex_unlock(&client->mutex);
        return client->evp_private_key;
    }

    /* Try loading existing key from various sources */
    EVP_PKEY *existing_key = ww_keypair_try_load_existing(client, NULL);
    if (existing_key) {
        client->evp_private_key = existing_key;
        pthread_mutex_unlock(&client->mutex);
        return existing_key;
    }

    /* Generate new keypair */
    ww_log_debug(client, "Generating new ECDSA P-256 keypair");
    char *pem_str = ww_generate_private_key_internal(client, false);
    if (!pem_str) {
        pthread_mutex_unlock(&client->mutex);
        return NULL;
    }

    /* Load the generated key */
    client->evp_private_key = ww_load_private_key_from_pem(pem_str);

    /* Save to storage */
    char key_path[1024];
    snprintf(key_path, sizeof(key_path), "%s/private_key.pem", client->cert_dir);
    const size_t pem_len = strlen(pem_str);

#if USE_KEYCHAIN
    if (keychain_store_private_key(client->machine_id, pem_str, pem_len) == 0) {
        ww_log_debug(client, "Saved new ECDSA P-256 keypair to Keychain");
    } else {
        ww_log_debug(client, "Keychain save failed, using file storage");
        ww_mkdirp(client->cert_dir, 0755);
        ww_cert_write_file(key_path, pem_str, 0600);
        ww_log_debug(client, "Saved new ECDSA P-256 keypair to %s", key_path);
    }
#else
    ww_mkdirp(client->cert_dir, 0755);
    ww_cert_write_file(key_path, pem_str, 0600);
    ww_log_debug(client, "Saved new ECDSA P-256 keypair to %s", key_path);
#endif

    if (client->private_key_pem)
        free(client->private_key_pem);
    client->private_key_pem = pem_str;

    pthread_mutex_unlock(&client->mutex);
    return client->evp_private_key;
}

/**
 * Generate a real X.509 CSR (Certificate Signing Request).
 * CN = "client:{machine_id}:{sha256(license_key)[:12]}"
 * Signed with ECDSA-SHA256 using the client's private key.
 *
 * Equivalent to Python: _generate_csr()
 */
static char *ww_generate_csr(ww_license_client *client) {
    if (!client)
        return NULL;

    EVP_PKEY *pkey = ww_ensure_keypair(client);
    if (!pkey) {
        ww_set_error(client, "No private key available for CSR generation");
        return NULL;
    }

    /* Build CN: "client:{machine_id}:{sha256(license_key)[:12]}" */
    const char *mid = client->machine_id;
    if (!mid) {
        ww_set_error(client, "No machine_id for CSR");
        return NULL;
    }

    unsigned char key_hash[SHA256_DIGEST_LENGTH];
    SHA256((unsigned char *) client->license_key, strlen(client->license_key),
           key_hash);

    char key_hash_hex[25];
    for (int32_t i = 0; i < 6; i++) {
        sprintf(key_hash_hex + (i * 2), "%02x", key_hash[i]);
    }
    key_hash_hex[12] = '\0';

    char cn[256];
    snprintf(cn, sizeof(cn), "client:%s:%s", mid, key_hash_hex);

    ww_log_debug(client, "Generating CSR with CN=%s", cn);

    /* Create X509_REQ */
    X509_REQ *req = X509_REQ_new();
    if (!req) {
        ww_set_error(client, "X509_REQ_new failed");
        return NULL;
    }

    X509_REQ_set_version(req, 0); /* v1 */

    X509_NAME *name = X509_REQ_get_subject_name(req);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8, (unsigned char *) cn, -1,
                               -1, 0);

    X509_REQ_set_pubkey(req, pkey);

    if (X509_REQ_sign(req, pkey, EVP_sha256()) <= 0) {
        ww_set_error(client, "X509_REQ_sign failed");
        X509_REQ_free(req);
        return NULL;
    }

    /* Write CSR to PEM */
    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio) {
        X509_REQ_free(req);
        return NULL;
    }

    PEM_write_bio_X509_REQ(bio, req);

    BUF_MEM *bptr;
    BIO_get_mem_ptr(bio, &bptr);

    char *csr_pem = malloc(bptr->length + 1);
    if (csr_pem) {
        memcpy(csr_pem, bptr->data, bptr->length);
        csr_pem[bptr->length] = '\0';
    }

    BIO_free(bio);
    X509_REQ_free(req);

    ww_log_debug(client, "Generated CSR (%zu bytes PEM)",
                 csr_pem ? strlen(csr_pem) : 0);
    return csr_pem;
}

/**
 * Sign data with ECDSA-SHA256.
 * Returns base64-encoded DER signature (caller frees).
 *
 * Equivalent to Python: private_key.sign(data, ec.ECDSA(hashes.SHA256()))
 */
#ifdef WW_TESTING
char *ww_sign_data(ww_license_client *client, const char *data,
                   size_t data_len) {

#else
static char *ww_sign_data(ww_license_client *client, const char *data,
                          size_t data_len) {
#endif
    if (!client || !data)
        return NULL;

    EVP_PKEY *pkey = client->evp_private_key;
    if (!pkey) {
        pkey = ww_ensure_keypair(client);
        if (!pkey) {
            ww_set_error(client, "No private key for signing");
            return NULL;
        }
    }

    EVP_MD_CTX *md_ctx = EVP_MD_CTX_new();
    if (!md_ctx) {
        ww_set_error(client, "EVP_MD_CTX_new failed");
        return NULL;
    }

    if (EVP_DigestSignInit(md_ctx, NULL, EVP_sha256(), NULL, pkey) <= 0) {
        ww_set_error(client, "EVP_DigestSignInit failed");
        EVP_MD_CTX_free(md_ctx);
        return NULL;
    }

    if (EVP_DigestSignUpdate(md_ctx, data, data_len) <= 0) {
        ww_set_error(client, "EVP_DigestSignUpdate failed");
        EVP_MD_CTX_free(md_ctx);
        return NULL;
    }

    /* Get required signature length */
    size_t sig_len = 0;
    if (EVP_DigestSignFinal(md_ctx, NULL, &sig_len) <= 0) {
        ww_set_error(client, "EVP_DigestSignFinal (size) failed");
        EVP_MD_CTX_free(md_ctx);
        return NULL;
    }

    unsigned char *sig_buf = malloc(sig_len);
    if (!sig_buf) {
        EVP_MD_CTX_free(md_ctx);
        return NULL;
    }

    if (EVP_DigestSignFinal(md_ctx, sig_buf, &sig_len) <= 0) {
        ww_set_error(client, "EVP_DigestSignFinal failed");
        free(sig_buf);
        EVP_MD_CTX_free(md_ctx);
        return NULL;
    }

    EVP_MD_CTX_free(md_ctx);

    /* Base64 encode the DER signature */
    char *sig_b64 = ww_base64_encode(sig_buf, sig_len);
    free(sig_buf);

    return sig_b64;
}

// ═══════════════════════════════════════════════════════
// mTLS Setup Helper
// ═══════════════════════════════════════════════════════

/**
 * Configure mTLS client certificate + key on a curl handle.
 * Uses in-memory blobs (no private key file needed) when the key
 * is already loaded in client->private_key_pem / certificate_pem.
 * Falls back to file paths if in-memory data is unavailable.
 * Returns 1 if mTLS was configured, 0 otherwise.
 */
static int32_t ww_setup_mtls_cert(CURL *curl, const ww_license_client *client) {
#if LIBCURL_VERSION_NUM >= 0x074700  /* curl >= 7.71.0: BLOB support */
    /* testing hook: allow forcing failure via environment variable */
#if defined(WW_TESTING)
    if (getenv("WW_MTLS_FORCE_FAIL")) {
        ww_log_debug(client, "Forcing mTLS setup failure (testing override)");
        return 0;
    }
#endif
    if (client->certificate_pem && client->private_key_pem) {
        struct curl_blob cert_blob = {
            .data = client->certificate_pem,
            .len = strlen(client->certificate_pem),
            .flags = CURL_BLOB_COPY
        };
        struct curl_blob key_blob = {
            .data = client->private_key_pem,
            .len = strlen(client->private_key_pem),
            .flags = CURL_BLOB_COPY
        };
        /* verify return codes so we can disable mTLS if curl doesn't support blobs */
        if (curl_easy_setopt(curl, CURLOPT_SSLCERT_BLOB, &cert_blob) != CURLE_OK ||
            curl_easy_setopt(curl, CURLOPT_SSLKEY_BLOB, &key_blob) != CURLE_OK) {
            ww_log_debug(client, "curl failed to configure mTLS blobs, disabling mTLS");
            return 0;
        }
        return 1;
    }
#endif
    /* Fallback: file-based (used when in-memory key is not available) */
    if (!client->cert_dir)
        return 0;
    char cert_path[1024], key_path[1024];
    snprintf(cert_path, sizeof(cert_path), "%s/client_cert.pem", client->cert_dir);
    snprintf(key_path, sizeof(key_path), "%s/private_key.pem", client->cert_dir);
    if (access(cert_path, R_OK) == 0 && access(key_path, R_OK) == 0) {
        curl_easy_setopt(curl, CURLOPT_SSLCERT, cert_path);
        curl_easy_setopt(curl, CURLOPT_SSLKEY, key_path);
        return 1;
    }
    return 0;
}

// ═══════════════════════════════════════════════════════
// HTTP Transport Layer
// ═══════════════════════════════════════════════════════

static ww_http_response *ww_http_get(ww_license_client *client,
                                     const char *endpoint) {
    char url[2048];
    snprintf(url, sizeof(url), "%s/%s", client->api_base, endpoint);

    ww_log_debug(client, "GET %s", url);

    ww_http_response *response = calloc(1, sizeof(ww_http_response));
    if (!response) {
        ww_set_error(client, "Memory allocation failed");
        return NULL;
    }

    CURL *curl = curl_easy_init();
    if (!curl) {
        ww_set_error(client, "curl_easy_init() failed");
        free(response);
        return NULL;
    }

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, ww_write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *) response);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, client->timeout_seconds);
    curl_easy_setopt(curl, CURLOPT_USERAGENT,
                     "WW-License-C-SDK/" WW_LICENSE_SDK_VERSION);

    /* SSL/TLS configuration */
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);

    /* If we have a client certificate and key, enable mTLS */
    if (ww_setup_mtls_cert(curl, client)) {
        ww_log_debug(client, "Enabling mTLS (in-memory key)");
        if (client->cert_dir) {
            char ca_path[1024];
            snprintf(ca_path, sizeof(ca_path), "%s/ca_cert.pem", client->cert_dir);
            if (access(ca_path, R_OK) == 0) {
                ww_log_debug(client, "Using CA bundle: %s", ca_path);
                curl_easy_setopt(curl, CURLOPT_CAINFO, ca_path);
            }
        }
    }

    /* Enable verbose output in debug mode */
    if (client->debug) {
        curl_easy_setopt(curl, CURLOPT_VERBOSE, 1L);
    }

    const CURLcode res = curl_easy_perform(curl);

    if (res != CURLE_OK) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response->http_code);
        curl_easy_cleanup(curl);
        ww_set_error(client, "HTTP request failed: %s", curl_easy_strerror(res));
        free(response->data);
        free(response);
        return NULL;
    }

    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response->http_code);
    curl_easy_cleanup(curl);

    ww_log_debug(client, "Response: %s", response->data);
    return response;
}

static ww_http_response *ww_http_post(ww_license_client *client,
                                      const char *endpoint,
                                      const char *json_data)

__attribute__ ((unused));

static ww_http_response *ww_http_post(ww_license_client *client,
                                      const char *endpoint,
                                      const char *json_data) {
    char url[2048];
    snprintf(url, sizeof(url), "%s/%s", client->api_base, endpoint);

    ww_log_debug(client, "POST %s", url);
    ww_log_debug(client, "Body: %s", json_data);

    ww_http_response *response = calloc(1, sizeof(ww_http_response));
    if (!response) {
        ww_set_error(client, "Memory allocation failed");
        return NULL;
    }

    CURL *curl = curl_easy_init();
    if (!curl) {
        ww_set_error(client, "curl_easy_init() failed");
        free(response);
        return NULL;
    }

    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "Content-Type: application/json");

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_data);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, ww_write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *) response);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, client->timeout_seconds);
    curl_easy_setopt(curl, CURLOPT_USERAGENT,
                     "WW-License-C-SDK/" WW_LICENSE_SDK_VERSION);

    /* SSL/TLS configuration */
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);

    /* If we have a client certificate and key, enable mTLS for signed requests */
    if (ww_setup_mtls_cert(curl, client)) {
        ww_log_debug(client, "Enabling mTLS for signed request (in-memory key)");
        if (client->cert_dir) {
            char ca_path[1024];
            snprintf(ca_path, sizeof(ca_path), "%s/ca_cert.pem", client->cert_dir);
            if (access(ca_path, R_OK) == 0) {
                ww_log_debug(client, "Using CA bundle for signed request: %s", ca_path);
                curl_easy_setopt(curl, CURLOPT_CAINFO, ca_path);
            }
        }
    }

    /* Enable verbose output in debug mode */
    if (client->debug) {
        curl_easy_setopt(curl, CURLOPT_VERBOSE, 1L);
    }

    const CURLcode res = curl_easy_perform(curl);

    if (res != CURLE_OK) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response->http_code);
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
        ww_set_error(client, "HTTP request failed: %s", curl_easy_strerror(res));
        free(response->data);
        free(response);
        return NULL;
    }

    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response->http_code);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    ww_log_debug(client, "Response: %s", response->data);
    return response;
}

/* Internal HTTP POST implementation (used by wrapper). Tests may override
 * `ww_http_post_form_fn` to install a mock handler. */
static ww_http_response *ww_http_post_form_impl(ww_license_client *client,
                                                const char *endpoint,
                                                const char *form_data) {
    char url[2048];
    snprintf(url, sizeof(url), "%s/%s", client->api_base, endpoint);

    ww_log_debug(client, "POST %s", url);
    ww_log_debug(client, "Body: %s", form_data);

    ww_http_response *response = calloc(1, sizeof(ww_http_response));
    if (!response) {
        ww_set_error(client, "Memory allocation failed");
        return NULL;
    }

    CURL *curl = curl_easy_init();
    if (!curl) {
        ww_set_error(client, "curl_easy_init() failed");
        free(response);
        return NULL;
    }

    struct curl_slist *headers = NULL;
    headers = curl_slist_append(
        headers, "Content-Type: application/x-www-form-urlencoded");

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, form_data);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, ww_write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *) response);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, client->timeout_seconds);
    curl_easy_setopt(curl, CURLOPT_USERAGENT,
                     "WW-License-C-SDK/" WW_LICENSE_SDK_VERSION);

    /* SSL/TLS configuration */
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);

    /* Enable verbose output in debug mode */
    if (client->debug) {
        curl_easy_setopt(curl, CURLOPT_VERBOSE, 1L);
    }

    const CURLcode res = curl_easy_perform(curl);

    if (res != CURLE_OK) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response->http_code);
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
        ww_set_error(client, "HTTP request failed: %s", curl_easy_strerror(res));
        free(response->data);
        free(response);
        return NULL;
    }

    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response->http_code);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    ww_log_debug(client, "Response: %s", response->data);
    return response;
}

/* Function pointer which can be replaced by tests to mock HTTP responses. */
ww_http_response *(*ww_http_post_form_fn)(ww_license_client *client,
                                          const char *endpoint,
                                          const char *form_data) =
        ww_http_post_form_impl;

/* Public wrapper that production code calls. Tests can replace the `*_fn`
 * pointer to intercept requests. */
ww_http_response *ww_http_post_form(ww_license_client *client,
                                    const char *endpoint,
                                    const char *form_data) {
    return ww_http_post_form_fn(client, endpoint, form_data);
}

/* Helper: Build X-Timestamp, X-Nonce, X-Signature, X-Key-ID header list */
static struct curl_slist *ww_signed_build_auth_headers(const ww_license_client *client,
                                                       const char *timestamp,
                                                       const char *nonce,
                                                       const char *signature) {
    struct curl_slist *headers = NULL;
    struct curl_slist *tmp_headers = NULL;

    tmp_headers = curl_slist_append(headers, "Content-Type: application/x-www-form-urlencoded");
    if (!tmp_headers)
        goto error;
    headers = tmp_headers;

    char hdr_sig[2048];
    snprintf(hdr_sig, sizeof(hdr_sig), "X-Signature: %s", signature);
    tmp_headers = curl_slist_append(headers, hdr_sig);
    if (!tmp_headers)
        goto error;
    headers = tmp_headers;

    char hdr_ts[64], hdr_nonce[128];
    snprintf(hdr_ts, sizeof(hdr_ts), "X-Timestamp: %s", timestamp);
    snprintf(hdr_nonce, sizeof(hdr_nonce), "X-Nonce: %s", nonce);

    tmp_headers = curl_slist_append(headers, hdr_ts);
    if (!tmp_headers)
        goto error;
    headers = tmp_headers;

    tmp_headers = curl_slist_append(headers, hdr_nonce);
    if (!tmp_headers)
        goto error;
    headers = tmp_headers;

    /* Add X-Key-ID header */
    char key_id_header[512];
    if (client->cert_fingerprint) {
        snprintf(key_id_header, sizeof(key_id_header), "X-Key-ID: %s", client->cert_fingerprint);
        ww_log_debug(client, "X-Key-ID: %s", client->cert_fingerprint);
    } else if (client->machine_id) {
        snprintf(key_id_header, sizeof(key_id_header), "X-Key-ID: %s", client->machine_id);
        ww_log_debug(client, "X-Key-ID: %s (using machine_id)", client->machine_id);
    } else {
        snprintf(key_id_header, sizeof(key_id_header), "X-Key-ID: %s", client->license_key);
        ww_log_debug(client, "X-Key-ID: %s (using license_key)", client->license_key);
    }

    tmp_headers = curl_slist_append(headers, key_id_header);
    if (!tmp_headers)
        goto error;
    headers = tmp_headers;

    return headers;

error:
    if (headers)
        curl_slist_free_all(headers);
    return NULL;
}

/* Helper: Apply mTLS curl options when client->mtls_endpoint is set */
static void ww_signed_configure_mtls(const ww_license_client *client, CURL *curl) {
    if (!ww_setup_mtls_cert(curl, client))
        return;

    ww_log_debug(client, "Enabling mTLS for signed request (in-memory key)");
    curl_easy_setopt(curl, CURLOPT_FRESH_CONNECT, 1L);
    curl_easy_setopt(curl, CURLOPT_FORBID_REUSE, 1L);

    if (client->cert_dir) {
        char ca_path[1024];
        snprintf(ca_path, sizeof(ca_path), "%s/ca_cert.pem", client->cert_dir);
        if (access(ca_path, R_OK) == 0) {
            ww_log_debug(client, "Using CA bundle for signed request: %s", ca_path);
            curl_easy_setopt(curl, CURLOPT_CAINFO, ca_path);
        }
    }
}

/* Helper: Execute curl request with response body handling */
static ww_http_response *ww_signed_execute_request(ww_license_client *client,
                                                   CURL *curl,
                                                   struct curl_slist *headers,
                                                   const char *url,
                                                   const char *form_data) {
    ww_http_response *response = calloc(1, sizeof(ww_http_response));
    if (!response)
        return NULL;

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, form_data);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, ww_write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *) response);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, client->timeout_seconds);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "WW-License-C-SDK/" WW_LICENSE_SDK_VERSION);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);

    if (client->debug) {
        curl_easy_setopt(curl, CURLOPT_VERBOSE, 1L);
    }

    const CURLcode res = curl_easy_perform(curl);

    if (res != CURLE_OK) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response->http_code);
        ww_set_error(client, "HTTP request failed: %s", curl_easy_strerror(res));
        free(response->data);
        free(response);
        return NULL;
    }

    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response->http_code);

    /* Handle empty response body */
    if (!response->data || strlen(response->data) == 0) {
        ww_log_debug(client, "Response: (empty)");
        free(response->data);
        response->data = strdup("{\"success\":true,\"message\":\"empty response\",\"status\":\"active\"}");
    } else {
        ww_log_debug(client, "Response: %s", response->data);
    }

    return response;
}

/**
 * POST form data with ECDSA signature headers.
 * Adds: X-Signature, X-Key-ID, X-Timestamp, X-Nonce
 *
 * Sign data = BODY.TIMESTAMP.NONCE (dot-separated)
 * Matches Python: sign_data = f"{body}.{timestamp}.{nonce}"
 * Matches PHP: $sign_data = $payloadJson . '.' . $timestamp . '.' . $nonce;
 */
static ww_http_response *ww_http_post_form_signed_impl(ww_license_client *client,
                                                       const char *endpoint,
                                                       const char *form_data) {
    if (!client || !client->evp_private_key) {
        if (client)
            ww_set_error(client, "Cannot sign request: no private key");
        return NULL;
    }

    /* Build URL (mtls_endpoint or api_base) */
    char url[2048];
    if (client->mtls_endpoint && strlen(client->mtls_endpoint) > 0) {
        if (client->mtls_endpoint[strlen(client->mtls_endpoint) - 1] == '/' ||
            endpoint[0] == '/') {
            snprintf(url, sizeof(url), "%s%s", client->mtls_endpoint, endpoint);
        } else {
            snprintf(url, sizeof(url), "%s/%s", client->mtls_endpoint, endpoint);
        }
        ww_log_debug(client, "Using mTLS endpoint: %s", url);
    } else {
        snprintf(url, sizeof(url), "%s/%s", client->api_base, endpoint);
    }

    /* Generate timestamp and nonce */
    char timestamp[32];
    snprintf(timestamp, sizeof(timestamp), "%ld", (long) time(NULL));

    char nonce[64];
    ww_generate_nonce(nonce, sizeof(nonce));

    /* Build and sign canonical string: BODY.TIMESTAMP.NONCE */
    const size_t body_len = strlen(form_data);
    const size_t ts_len = strlen(timestamp);
    const size_t nonce_len = strlen(nonce);
    const size_t sign_data_len = body_len + 1 + ts_len + 1 + nonce_len;

    char *sign_data = malloc(sign_data_len + 1);
    if (!sign_data) {
        ww_set_error(client, "Memory allocation failed for sign_data");
        return NULL;
    }
    snprintf(sign_data, sign_data_len + 1, "%s.%s.%s", form_data, timestamp, nonce);

    ww_log_debug(client, "Signing data (%zu bytes): %s", sign_data_len, sign_data);

    /* Sign with ECDSA-SHA256 */
    char *signature = ww_sign_data(client, sign_data, sign_data_len);
    free(sign_data);

    if (!signature) {
        ww_set_error(client, "Request signing failed");
        return NULL;
    }

    /* Build auth headers */
    struct curl_slist *headers = ww_signed_build_auth_headers(client, timestamp, nonce, signature);
    free(signature);
    if (!headers)
        return NULL;

    /* Initialize curl */
    CURL *curl = curl_easy_init();
    if (!curl) {
        curl_slist_free_all(headers);
        return NULL;
    }

    /* Configure mTLS if available */
    ww_signed_configure_mtls(client, curl);

    /* Execute request */
    ww_log_debug(client, "POST (signed) %s", url);
    ww_http_response *response = ww_signed_execute_request(client, curl, headers, url, form_data);

    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    return response;
}

static void ww_http_response_free(ww_http_response *response) {
    if (response) {
        free(response->data);
        free(response);
    }
}

/* Function pointer which can be replaced by tests to mock signed HTTP
 * responses. */
ww_http_response *(*ww_http_post_form_signed_fn)(ww_license_client *client,
                                                 const char *endpoint,
                                                 const char *form_data) =
        ww_http_post_form_signed_impl;

ww_http_response *ww_http_post_form_signed(ww_license_client *client,
                                           const char *endpoint,
                                           const char *form_data) {
    return ww_http_post_form_signed_fn(client, endpoint, form_data);
}

// ─── JSON Helpers ───────────────────────────────────────────

static char *ww_json_get_string(const cJSON *json, const char *key) {
    const cJSON *item = cJSON_GetObjectItem(json, key);
    if (item && cJSON_IsString(item) && item->valuestring) {
        return strdup(item->valuestring);
    }
    return NULL;
}

static int32_t ww_json_get_int(const cJSON *json, const char *key, int32_t default_val) {
    cJSON *item = cJSON_GetObjectItem(json, key);
    if (!item)
        return default_val;
    if (cJSON_IsNumber(item))
        return item->valueint;
    if (cJSON_IsString(item) && item->valuestring) {
        char *end = NULL;
        const long val = strtol(item->valuestring, &end, 10);
        if (end != item->valuestring && *end == '\0') {
            return (int32_t)val;
        }
    }
    return default_val;
}

static char **ww_json_get_string_array(const cJSON *json, const char *key,
                                       int32_t *count) {
    cJSON *arr = cJSON_GetObjectItem(json, key);
    if (!arr || !cJSON_IsArray(arr)) {
        *count = 0;
        return NULL;
    }

    const int32_t size = cJSON_GetArraySize(arr);
    char **result = calloc(size, sizeof(char *));
    if (!result) {
        *count = 0;
        return NULL;
    }

    *count = size;
    for (int32_t i = 0; i < size; i++) {
        const cJSON *item = cJSON_GetArrayItem(arr, i);
        if (cJSON_IsString(item)) {
            result[i] = strdup(item->valuestring);
        } else {
            result[i] = strdup("");
        }
    }

    return result;
}

/* Helper: Generic file load - fopen → fseek/ftell → malloc → fread → NUL-terminate → fclose */
static char *ww_cert_load_file_contents(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f)
        return NULL;

    fseek(f, 0, SEEK_END);
    const long size = ftell(f);
    fseek(f, 0, SEEK_SET);

    char *buf = malloc(size + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }

    const size_t bytes_read = fread(buf, 1, size, f);
    fclose(f);

    if (bytes_read != (size_t) size) {
        free(buf);
        return NULL;
    }

    buf[size] = '\0';
    return buf;
}

/* Helper: Read private key PEM from key_path, store in client->private_key_pem */
static bool ww_cert_load_private_key_file(ww_license_client *client, const char *key_path) {
    FILE *key_file = fopen(key_path, "r");
    if (!key_file)
        return false;

    fseek(key_file, 0, SEEK_END);
    const long size = ftell(key_file);
    fseek(key_file, 0, SEEK_SET);

    client->private_key_pem = malloc(size + 1);
    if (!client->private_key_pem) {
        fclose(key_file);
        return false;
    }

    const size_t bytes_read = fread(client->private_key_pem, 1, size, key_file);
    fclose(key_file);

    if (bytes_read != (size_t) size) {
        free(client->private_key_pem);
        client->private_key_pem = NULL;
        return false;
    }

    client->private_key_pem[size] = '\0';
    return true;
}

/* Helper: Load client->evp_private_key from already-loaded client->private_key_pem */
static bool ww_cert_load_evp_from_pem(ww_license_client *client) {
    if (!client->private_key_pem)
        return false;

    client->evp_private_key = ww_load_private_key_from_pem(client->private_key_pem);
    if (!client->evp_private_key)
        return false;

    ww_log_debug(client, "Loaded EVP_PKEY from private key PEM");
    return true;
}

/* Helper: Parse cert_meta.json → populate cert metadata fields on client */
static bool ww_cert_load_metadata_json(ww_license_client *client, const char *meta_path) {
    char *meta_json = ww_cert_load_file_contents(meta_path);
    if (!meta_json)
        return false;

    cJSON *meta = cJSON_Parse(meta_json);
    free(meta_json);
    if (!meta)
        return false;

    const cJSON *fingerprint = cJSON_GetObjectItem(meta, "fingerprint");
    const cJSON *serial = cJSON_GetObjectItem(meta, "serial");
    const cJSON *not_after = cJSON_GetObjectItem(meta, "not_after");
    const cJSON *activation_id = cJSON_GetObjectItem(meta, "activation_id");
    const cJSON *machine_id = cJSON_GetObjectItem(meta, "machine_id");
    const cJSON *mtls_endpoint = cJSON_GetObjectItem(meta, "mtls_endpoint");

    /* Restore fingerprint from metadata */
    if (fingerprint && cJSON_IsString(fingerprint)) {
        if (client->cert_fingerprint)
            free(client->cert_fingerprint);
        client->cert_fingerprint = strdup(fingerprint->valuestring);
    }

    /* Restore serial from metadata */
    if (serial && cJSON_IsString(serial)) {
        if (client->cert_serial)
            free(client->cert_serial);
        client->cert_serial = strdup(serial->valuestring);
    }

    /* Restore not_after from metadata */
    if (not_after && cJSON_IsString(not_after)) {
        if (client->cert_not_after)
            free(client->cert_not_after);
        client->cert_not_after = strdup(not_after->valuestring);
    }

    /* Restore machine_id from metadata */
    if (machine_id && cJSON_IsString(machine_id)) {
        if (client->cert_machine_id)
            free(client->cert_machine_id);
        client->cert_machine_id = strdup(machine_id->valuestring);
    }

    /* Restore mtls_endpoint from metadata */
    if (mtls_endpoint && cJSON_IsString(mtls_endpoint)) {
        if (client->mtls_endpoint)
            free(client->mtls_endpoint);
        client->mtls_endpoint = strdup(mtls_endpoint->valuestring);
    }

    /* Restore activation_id from metadata */
    if (activation_id && cJSON_IsNumber(activation_id)) {
        const int saved_activation_id = activation_id->valueint;
        if (saved_activation_id > 0) {
            pthread_mutex_lock(&client->mutex);
            client->heartbeat_activation_id = saved_activation_id;
            pthread_mutex_unlock(&client->mutex);
            ww_log_debug(client, "Restored activation_id=%d from cert_meta.json", saved_activation_id);
        }
    }

    cJSON_Delete(meta);
    return (fingerprint && serial);
}

/* Helper: Load client_cert.pem and ca_cert.pem */
static bool ww_cert_load_cert_and_ca(ww_license_client *client, const char *cert_path, const char *ca_path) {
    /* Load client certificate */
    if (access(cert_path, R_OK) == 0) {
        char *cert_buf = ww_cert_load_file_contents(cert_path);
        if (cert_buf) {
            if (client->certificate_pem)
                free(client->certificate_pem);
            client->certificate_pem = cert_buf;
            ww_log_debug(client, "Loaded certificate from %s", cert_path);
        }
    }

    /* Load CA certificate */
    if (access(ca_path, R_OK) == 0) {
        char *ca_buf = ww_cert_load_file_contents(ca_path);
        if (ca_buf) {
            if (client->ca_certificate_pem)
                free(client->ca_certificate_pem);
            client->ca_certificate_pem = ca_buf;
            ww_log_debug(client, "Loaded CA certificate from %s", ca_path);
        }
    }

    return (client->certificate_pem != NULL);
}

/* Helper: Generic file write with chmod */
static bool ww_cert_write_file(const char *path, const char *data, mode_t mode) {
    FILE *f = fopen(path, "w");
    if (!f)
        return false;

    fwrite(data, 1, strlen(data), f);
    fclose(f);

    if (mode != 0)
        chmod(path, mode);

    return true;
}

/* Helper: Build the cJSON object for cert_meta.json */
static cJSON *ww_cert_build_metadata_json(const ww_license_client *client,
                                          const char *fingerprint,
                                          const char *serial,
                                          const char *not_after,
                                          const char *mtls_endpoint,
                                          int activation_id) {
    cJSON *meta = cJSON_CreateObject();
    if (!meta)
        return NULL;

    cJSON_AddStringToObject(meta, "fingerprint", fingerprint);
    cJSON_AddStringToObject(meta, "serial", serial);

    if (not_after)
        cJSON_AddStringToObject(meta, "not_after", not_after);

    if (activation_id > 0) {
        cJSON_AddNumberToObject(meta, "activation_id", activation_id);
        ww_log_debug(client, "Saving activation_id=%d to cert_meta.json", activation_id);
    }

    if (client->machine_id) {
        cJSON_AddStringToObject(meta, "machine_id", client->machine_id);
        ww_log_debug(client, "Saving machine_id=%s to cert_meta.json", client->machine_id);
    }

    if (mtls_endpoint)
        cJSON_AddStringToObject(meta, "mtls_endpoint", mtls_endpoint);

    return meta;
}

// ─── Certificate Management ─────────────────────────────────

#ifdef WW_TESTING
bool ww_load_certificate(ww_license_client *client) {

#else
static bool ww_load_certificate(ww_license_client *client) {
#endif
    if (!client || !client->cert_dir)
        return false;

    ww_log_debug(client, "ww_load_certificate: cert_dir=%s", client->cert_dir);

    char meta_path[1024], cert_path[1024], ca_path[1024], key_path[1024];

    snprintf(meta_path, sizeof(meta_path), "%s/cert_meta.json", client->cert_dir);
    snprintf(cert_path, sizeof(cert_path), "%s/client_cert.pem",
             client->cert_dir);
    snprintf(ca_path, sizeof(ca_path), "%s/ca_cert.pem", client->cert_dir);
    snprintf(key_path, sizeof(key_path), "%s/private_key.pem", client->cert_dir);

    ww_log_debug(client, "Checking files: meta=%d cert=%d ca=%d key=%d",
                 access(meta_path, F_OK) == 0, access(cert_path, F_OK) == 0,
                 access(ca_path, F_OK) == 0, access(key_path, F_OK) == 0);

    /* Check if we have a complete certificate bundle */
    bool has_complete_cert =
    (access(meta_path, F_OK) == 0 && access(cert_path, F_OK) == 0 &&
     access(ca_path, F_OK) == 0 && access(key_path, F_OK) == 0);

    /* Always try to load the private key (needed for signed requests even if cert was revoked) */
    if (ww_cert_load_private_key_file(client, key_path)) {
        ww_cert_load_evp_from_pem(client);
        if (client->evp_private_key) {
            ww_log_debug(client, "Loaded private key from %s (for signed requests)", key_path);
        }
    }

    /* Load metadata (especially activation_id and fingerprint) even without complete cert bundle */
    if (access(meta_path, F_OK) == 0) {
        if (ww_cert_load_metadata_json(client, meta_path)) {
            ww_log_debug(client, "Loaded metadata from cert_meta.json");
        }
    }

    /* Load certificate file if available (for mTLS even with incomplete bundle) */
    if (access(cert_path, R_OK) == 0) {
        char *cert_buf = ww_cert_load_file_contents(cert_path);
        if (cert_buf) {
            if (client->certificate_pem)
                free(client->certificate_pem);
            client->certificate_pem = cert_buf;
            ww_log_debug(client, "Loaded certificate from %s", cert_path);
        }
    }

#if USE_KEYCHAIN
    /* If private key wasn't loaded from file, try Keychain */
    if (!client->evp_private_key) {
        const char *mid = client->machine_id ? client->machine_id : client->cert_machine_id;
        if (mid) {
            size_t kc_len = 0;
            char *kc_pem = keychain_load_private_key(mid, &kc_len);
            if (kc_pem && kc_len > 0) {
                if (client->private_key_pem)
                    free(client->private_key_pem);
                client->private_key_pem = kc_pem;
                if (ww_cert_load_evp_from_pem(client)) {
                    ww_log_debug(client, "Loaded private key from Keychain");
                    /* Treat bundle as complete if the other three files are present */
                    if (!has_complete_cert && access(meta_path, F_OK) == 0 &&
                        access(cert_path, F_OK) == 0 && access(ca_path, F_OK) == 0) {
                        has_complete_cert = true;
                        ww_log_debug(client, "Cert bundle complete (key from Keychain, other files on disk)");
                    }
                } else {
                    free(client->private_key_pem);
                    client->private_key_pem = NULL;
                }
            }
        }
    }
#endif

    /* If we don't have a complete certificate, return false but we may have loaded the private key */
    if (!has_complete_cert) {
        ww_log_debug(client, "Complete certificate bundle not found (only private key and metadata loaded)");
        return false;
    }

    /* Load full metadata for complete certificate bundle */
    if (!ww_cert_load_metadata_json(client, meta_path)) {
        return false;
    }

    /* Check if certificate's machine_id matches current machine_id */
    char *meta_json = ww_cert_load_file_contents(meta_path);
    if (meta_json) {
        cJSON *meta = cJSON_Parse(meta_json);
        free(meta_json);
        if (meta) {
            const cJSON *machine_id = cJSON_GetObjectItem(meta, "machine_id");
            if (machine_id && cJSON_IsString(machine_id) && client->machine_id) {
                if (strcmp(machine_id->valuestring, client->machine_id) != 0) {
                    ww_log_debug(client, "Certificate machine_id mismatch: cert=%s, current=%s - invalidating cache",
                                 machine_id->valuestring, client->machine_id);
                    cJSON_Delete(meta);
                    return false;
                }
            }
            cJSON_Delete(meta);
        }
    }

    /* Load certificate and CA files */
    if (!ww_cert_load_cert_and_ca(client, cert_path, ca_path)) {
        return false;
    }

    ww_log_debug(client, "Loaded certificate: serial=%s, fingerprint=%s",
                 client->cert_serial, client->cert_fingerprint);

    /* Check if certificate is expiring soon (< 30 days) */
    if (client->cert_not_after) {
        struct tm tm;
        memset(&tm, 0, sizeof(tm));
        if (strptime(client->cert_not_after, "%Y-%m-%d %H:%M:%S", &tm)) {
            const time_t expires_at = mktime(&tm);
            const time_t now = time(NULL);
            const double days_left = (double) (expires_at - now) / 86400.0;

            if (days_left < 30) {
                ww_log_debug(
                    client,
                    "WARNING: Certificate expires in %.1f days (serial=%s). Call ww_license_renew_certificate() to renew.",
                    days_left, client->cert_serial);
            }
        }
    }

    return true;
}

static bool ww_save_certificate(ww_license_client *client, const char *cert_pem,
                                const char *ca_pem, const char *key_pem,
                                const char *fingerprint, const char *serial,
                                const char *not_after,
                                const char *mtls_endpoint, int activation_id) {
    if (!client || !client->cert_dir)
        return false;

    ww_mkdirp(client->cert_dir, 0755);

    char meta_path[1024], cert_path[1024], ca_path[1024], key_path[1024];
    snprintf(meta_path, sizeof(meta_path), "%s/cert_meta.json", client->cert_dir);
    snprintf(cert_path, sizeof(cert_path), "%s/client_cert.pem", client->cert_dir);
    snprintf(ca_path, sizeof(ca_path), "%s/ca_cert.pem", client->cert_dir);
    snprintf(key_path, sizeof(key_path), "%s/private_key.pem", client->cert_dir);

    /* Build and save metadata */
    cJSON *meta = ww_cert_build_metadata_json(client, fingerprint, serial,
                                              not_after, mtls_endpoint, activation_id);
    if (!meta)
        return false;

    char *meta_json = cJSON_Print(meta);
    cJSON_Delete(meta);

    ww_cert_write_file(meta_path, meta_json, 0);
    free(meta_json);

    /* Save certificate files */
    ww_cert_write_file(cert_path, cert_pem, 0);
    if (ca_pem)
        ww_cert_write_file(ca_path, ca_pem, 0);

#if USE_KEYCHAIN
    if (key_pem) {
        if (keychain_store_private_key(client->machine_id, key_pem, strlen(key_pem)) == 0) {
            ww_log_debug(client, "Saved private key to Keychain");
        } else {
            ww_log_debug(client, "Keychain save failed, falling back to file");
            ww_cert_write_file(key_path, key_pem, 0600);
        }
    }
#else
    if (key_pem)
        ww_cert_write_file(key_path, key_pem, 0600);
#endif

    /* Update client fields */
    if (client->certificate_pem)
        free(client->certificate_pem);
    if (client->ca_certificate_pem)
        free(client->ca_certificate_pem);
    if (client->cert_fingerprint)
        free(client->cert_fingerprint);
    if (client->cert_serial)
        free(client->cert_serial);
    if (client->cert_not_after)
        free(client->cert_not_after);
    if (client->cert_machine_id)
        free(client->cert_machine_id);
    if (client->mtls_endpoint)
        free(client->mtls_endpoint);

    client->certificate_pem = strdup(cert_pem);
    client->ca_certificate_pem = ca_pem ? strdup(ca_pem) : NULL;
    client->cert_fingerprint = strdup(fingerprint);
    client->cert_serial = strdup(serial);
    client->cert_not_after = not_after ? strdup(not_after) : NULL;
    client->mtls_endpoint = mtls_endpoint ? strdup(mtls_endpoint) : NULL;
    client->cert_machine_id = client->machine_id ? strdup(client->machine_id) : NULL;

    /* Load private key into memory for signed requests */
    if (key_pem && !client->evp_private_key) {
        if (client->private_key_pem)
            free(client->private_key_pem);
        client->private_key_pem = strdup(key_pem);
        client->evp_private_key = ww_load_private_key_from_pem(key_pem);
        if (client->evp_private_key) {
            ww_log_debug(client, "Loaded private key into memory for signed requests");
        }
    }

    ww_log_debug(client, "Saved certificate: serial=%s, fingerprint=%s", serial, fingerprint);
    return true;
}

// ═══════════════════════════════════════════════════════
// Client Lifecycle
// ═══════════════════════════════════════════════════════

ww_license_client *ww_license_client_create(const char *api_base,
                                            const char *license_key,
                                            int product_id) {
    const ww_license_config config = {
        .api_base = api_base,
        .license_key = license_key,
        .product_id = product_id,
        .software_version = "1.0.0",
        .timeout_seconds = 30,
        .max_retries = 3,
        .cache_dir = "/tmp/ww_license_cache",
        .cert_dir = "/tmp/ww_license_certs",
        .enable_heartbeat = false,
        .heartbeat_interval_seconds = 300,
        .debug = false,
    };

    return ww_license_client_create_with_config(&config);
}

ww_license_client *
ww_license_client_create_with_config(const ww_license_config *config) {
    if (!config || !config->api_base || !config->license_key)
        return NULL;

    ww_license_client *client = calloc(1, sizeof(ww_license_client));
    if (!client)
        return NULL;

    client->api_base = strdup(config->api_base);
    client->license_key = strdup(config->license_key);
    client->product_id = config->product_id;
    client->software_version =
            strdup(config->software_version ? config->software_version : "1.0.0");
    client->timeout_seconds =
            config->timeout_seconds > 0 ? config->timeout_seconds : 30;
    client->max_retries = config->max_retries > 0 ? config->max_retries : 3;
    client->cache_dir =
            strdup(config->cache_dir ? config->cache_dir : "/tmp/ww_license_cache");
    client->cert_dir =
            strdup(config->cert_dir ? config->cert_dir : "/tmp/ww_license_certs");
    client->enable_heartbeat = config->enable_heartbeat;
    client->heartbeat_interval_seconds = config->heartbeat_interval_seconds > 0
                                             ? config->heartbeat_interval_seconds
                                             : 300;
    client->debug = config->debug;
    client->heartbeat_running = false;

    client->certificate_pem = NULL;
    client->ca_certificate_pem = NULL;
    client->private_key_pem = NULL;
    client->cert_fingerprint = NULL;
    client->cert_serial = NULL;
    client->cert_not_after = NULL;
    client->cert_machine_id = NULL;
    client->mtls_endpoint = NULL;
    client->evp_private_key = NULL;
    client->machine_id = NULL;

    pthread_mutex_init(&client->mutex, NULL);
    curl_global_init(CURL_GLOBAL_ALL);

    /* Try to load existing certificate and private key */
    ww_load_certificate(client);

    /* Pre-compute and cache machine_id */
    client->machine_id = ww_generate_machine_fingerprint();

    return client;
}

void ww_license_client_destroy(ww_license_client *client) {
    if (!client)
        return;

    if (client->heartbeat_running)
        ww_license_stop_heartbeat(client);

    pthread_mutex_destroy(&client->mutex);

    free(client->api_base);
    free(client->license_key);
    free(client->software_version);
    free(client->cache_dir);
    free(client->cert_dir);
    free(client->certificate_pem);
    free(client->ca_certificate_pem);
    free(client->private_key_pem);
    free(client->cert_fingerprint);
    free(client->cert_serial);
    free(client->cert_not_after);
    free(client->mtls_endpoint);
    free(client->cert_machine_id);
    free(client->machine_id);

    if (client->evp_private_key)
        EVP_PKEY_free(client->evp_private_key);

    curl_global_cleanup();

    free(client);
}

const char *ww_license_client_get_cert_fingerprint(const ww_license_client *client) {
    return client ? client->cert_fingerprint : NULL;
}

const char *ww_license_client_get_error(const ww_license_client *client) {
    return client ? client->error_message : "Invalid client";
}

int32_t ww_license_client_get_activations_used(const ww_license_client *client) {
    return client ? client->activations_used : 0;
}

int32_t ww_license_client_get_activations_max(const ww_license_client *client) {
    return client ? client->activations_max : 0;
}

int32_t ww_license_client_get_heartbeat_count(const ww_license_client *client) {
    return client ? client->heartbeat_count : 0;
}

int32_t ww_license_client_get_activation_id(ww_license_client *client) {
    if (!client)
        return 0;
    pthread_mutex_lock(&client->mutex);
    const int32_t id = client->heartbeat_activation_id;
    pthread_mutex_unlock(&client->mutex);
    return id;
}

void ww_license_client_clear_data(ww_license_client *client) {
    if (!client || !client->cert_dir)
        return;

    char path[1024];

    /* Delete all potential certificate files */
    snprintf(path, sizeof(path), "%s/cert_meta.json", client->cert_dir);
    unlink(path);
    snprintf(path, sizeof(path), "%s/client_cert.pem", client->cert_dir);
    unlink(path);
    snprintf(path, sizeof(path), "%s/ca_cert.pem", client->cert_dir);
    unlink(path);

#if USE_KEYCHAIN
    /* macOS: Delete private key from Keychain */
    if (client->machine_id) {
        keychain_delete_private_key(client->machine_id);
        ww_log_debug(client, "Deleted private key from Keychain");
    }
    /* Also delete file-based private key if it exists */
    snprintf(path, sizeof(path), "%s/private_key.pem", client->cert_dir);
    unlink(path);
#else
    /* Other platforms: Delete private key file */
    snprintf(path, sizeof(path), "%s/private_key.pem", client->cert_dir);
    unlink(path);
#endif

    /* Delete stateful sync token file (encrypted storage) */
    if (client->cache_dir) {
        snprintf(path, sizeof(path), "%s/sync_token.enc", client->cache_dir);
        unlink(path);
    }

    /* Clear in-memory state */
    if (client->cert_fingerprint) {
        free(client->cert_fingerprint);
        client->cert_fingerprint = NULL;
    }
    if (client->cert_serial) {
        free(client->cert_serial);
        client->cert_serial = NULL;
    }
    if (client->cert_not_after) {
        free(client->cert_not_after);
        client->cert_not_after = NULL;
    }
    if (client->mtls_endpoint) {
        free(client->mtls_endpoint);
        client->mtls_endpoint = NULL;
    }
    if (client->evp_private_key) {
        EVP_PKEY_free(client->evp_private_key);
        client->evp_private_key = NULL;
    }
    if (client->private_key_pem) {
        free(client->private_key_pem);
        client->private_key_pem = NULL;
    }

    pthread_mutex_lock(&client->mutex);
    client->heartbeat_activation_id = 0;
    /* Clear in-memory sync token */
    if (client->sync_token) {
        free(client->sync_token);
        client->sync_token = NULL;
    }
    pthread_mutex_unlock(&client->mutex);

    ww_log_debug(client, "All local license data cleared.");
}

void ww_license_client_set_version(ww_license_client *client,
                                   const char *version) {
    if (client && version) {
        free(client->software_version);
        client->software_version = strdup(version);
    }
}

void ww_license_client_set_debug(ww_license_client *client, bool debug) {
    if (client) {
        client->debug = debug;
    }
}

bool ww_license_client_has_certificate(const ww_license_client *client) {
    /* Check if we have both certificate and private key for mTLS.
   * Both are required for signed requests to work correctly. */
    return client && client->certificate_pem && client->private_key_pem;
}

const char *ww_license_client_get_machine_id(const ww_license_client *client) {
    return client ? client->machine_id : NULL;
}

// ═══════════════════════════════════════════════════════
// License Operations
// ═══════════════════════════════════════════════════════

ww_validation_result *ww_license_validate(ww_license_client *client) {
    if (!client)
        return NULL;

    char form_data[1024];
    snprintf(form_data, sizeof(form_data),
             "action=check&license_key=%s&product_id=%d&version=%s",
             client->license_key, client->product_id, client->software_version);

    /* Use signed request with mTLS if we have both certificate and private key */
    ww_http_response *resp;
    if (client->certificate_pem && client->private_key_pem) {
        ww_log_debug(client, "VALIDATE: Using signed request (have cert + key)");
        resp = ww_http_post_form_signed(client, "api/activate_license.php", form_data);
    } else {
        ww_log_debug(client, "VALIDATE: Using unsigned request (no cert/key)");
        resp = ww_http_post_form(client, "api/activate_license.php", form_data);
    }
    if (!resp) {
        ww_set_error(client, "ACTIVATE: No HTTP response received");
        return NULL;
    }
    ww_log_debug(client, "ACTIVATE: Raw HTTP response: %s",
                 resp->data ? resp->data : "(null)");
    cJSON *json = cJSON_Parse(resp->data);
    if (!json) {
        ww_set_error(client, "ACTIVATE: Failed to parse JSON response: %s",
                     resp->data ? resp->data : "(null)");
        ww_set_error(client, "Failed to parse JSON response");
        ww_http_response_free(resp);
        return NULL;
    }

    ww_validation_result *result = calloc(1, sizeof(ww_validation_result));
    if (!result) {
        cJSON_Delete(json);
        ww_http_response_free(resp);
        return NULL;
    }

    result->raw_json = strdup(resp->data);
    result->valid = cJSON_IsTrue(cJSON_GetObjectItem(json, "allowed"));

    /* API returns 'reason' not 'status' - map correctly */
    result->status = ww_json_get_string(json, "reason");
    if (!result->status) {
        /* Fallback to 'status' for compatibility */
        result->status = ww_json_get_string(json, "status");
    }

    result->license_key = ww_json_get_string(json, "license_key");
    result->plan = ww_json_get_string(json, "plan");
    result->plan_id = cJSON_GetObjectItem(json, "plan_id")
                          ? cJSON_GetObjectItem(json, "plan_id")->valueint
                          : 0;
    result->product = ww_json_get_string(json, "product");
    result->product_id = cJSON_GetObjectItem(json, "product_id")
                             ? cJSON_GetObjectItem(json, "product_id")->valueint
                             : 0;
    result->product_model = ww_json_get_string(json, "product_model");
    result->modules =
            ww_json_get_string_array(json, "modules", &result->modules_count);
    result->order_id = cJSON_GetObjectItem(json, "order_id")
                           ? cJSON_GetObjectItem(json, "order_id")->valueint
                           : 0;
    result->created = ww_json_get_string(json, "created");

    /* API returns 'subscription_end' not 'expires' - map correctly */
    result->expires = ww_json_get_string(json, "subscription_end");
    if (!result->expires) {
        /* Fallback to 'expires' for compatibility */
        result->expires = ww_json_get_string(json, "expires");
    }

    result->message = ww_json_get_string(json, "message");

    /* Debug logging to verify field parsing */
    ww_log_debug(
        client,
        "Parsed validation result: valid=%d, status=%s, expires=%s, message=%s",
        result->valid, result->status ? result->status : "(null)",
        result->expires ? result->expires : "(null)",
        result->message ? result->message : "(null)");

    cJSON_Delete(json);
    ww_http_response_free(resp);
    return result;
}

/* Helper: Update client->machine_id under mutex when caller supplies fingerprint */
static void ww_activate_update_machine_id(ww_license_client *client,
                                          const char *machine_fingerprint) {
    if (!machine_fingerprint)
        return;

    pthread_mutex_lock(&client->mutex);
    if (client->machine_id)
        free(client->machine_id);
    client->machine_id = strdup(machine_fingerprint);
    pthread_mutex_unlock(&client->mutex);
    ww_log_debug(client,
                 "Updated client->machine_id to provided fingerprint: %s",
                 machine_fingerprint);
}

/* Helper: Generate keypair → CSR → URL-encode into form field string */
static char *ww_activate_build_csr_field(ww_license_client *client) {
    char *csr_pem = NULL;
    const EVP_PKEY *const pkey = ww_ensure_keypair(client);
    if (pkey) {
        csr_pem = ww_generate_csr(client);
        if (csr_pem) {
            ww_log_debug(client, "Generated CSR for activation request (%zu bytes)",
                         strlen(csr_pem));
        } else {
            ww_log_debug(client, "Failed to generate CSR, activating without CSR");
        }
    } else {
        ww_log_debug(client, "No keypair available, activating without CSR");
    }

    if (!csr_pem)
        return NULL;

    /* URL-encode the CSR for the form data */
    char *encoded_csr = NULL;
    CURL *curl_tmp = curl_easy_init();
    if (curl_tmp) {
        encoded_csr = curl_easy_escape(curl_tmp, csr_pem, 0);
        curl_easy_cleanup(curl_tmp);
    }

    free(csr_pem);
    return encoded_csr;
}

/* Helper: Assemble all form fields (license_key, machine_id, product_id, csr, etc.) */
static void ww_activate_build_form_data(const ww_license_client *client,
                                        const char *mid,
                                        const char *encoded_csr,
                                        char *form_data,
                                        size_t form_data_size) {
    if (encoded_csr) {
        snprintf(form_data, form_data_size,
                 "action=activate&license_key=%s&product_id=%d&machine_id=%s&version=%s&csr=%s",
                 client->license_key, client->product_id, mid, client->software_version, encoded_csr);
    } else {
        snprintf(form_data, form_data_size,
                 "action=activate&license_key=%s&product_id=%d&machine_id=%s&version=%s",
                 client->license_key, client->product_id, mid, client->software_version);
    }
}

/* Helper: Parse cert_meta.json to get activation_id for already-active licenses */
static int ww_activate_load_activation_id_from_meta(const ww_license_client *client) {
    if (!client->cert_dir)
        return 0;

    char meta_path[1024];
    snprintf(meta_path, sizeof(meta_path), "%s/cert_meta.json", client->cert_dir);

    FILE *f = fopen(meta_path, "r");
    if (!f)
        return 0;

    fseek(f, 0, SEEK_END);
    const long size = ftell(f);
    fseek(f, 0, SEEK_SET);

    char *meta_data = malloc(size + 1);
    if (!meta_data) {
        fclose(f);
        return 0;
    }

    const size_t bytes_read = fread(meta_data, 1, size, f);
    fclose(f);

    if (bytes_read != (size_t) size) {
        free(meta_data);
        return 0;
    }

    meta_data[size] = '\0';
    cJSON *meta = cJSON_Parse(meta_data);
    free(meta_data);

    if (!meta)
        return 0;

    const cJSON *aid = cJSON_GetObjectItem(meta, "activation_id");
    int activation_id = 0;
    if (aid && cJSON_IsNumber(aid) && aid->valueint > 0) {
        activation_id = aid->valueint;
    }
    cJSON_Delete(meta);

    return activation_id;
}

/* Helper: Parse JSON response and populate ww_activation_result fields */
static ww_activation_result *ww_activate_parse_response(const ww_license_client *client,
                                                        const ww_http_response *resp,
                                                        const cJSON *json) {
    ww_activation_result *result = calloc(1, sizeof(ww_activation_result));
    if (!result)
        return NULL;

    result->raw_json = strdup(resp->data);
    result->success = cJSON_IsTrue(cJSON_GetObjectItem(json, "success"));
    result->activation_id = ww_json_get_int(json, "activation_id", 0);
    if (result->activation_id == 0)
        result->activation_id = ww_json_get_int(json, "id", 0);

    /* Fallback to client cache for re-activations that return minimal JSON */
    if (result->success && result->activation_id == 0 &&
        client->heartbeat_activation_id > 0) {
        result->activation_id = client->heartbeat_activation_id;
        ww_log_debug(client, "Using cached activation_id=%d (server returned minimal response)",
                     result->activation_id);
    }

    /* If still 0, try loading from cert_meta.json for already-active licenses */
    if (result->success && result->activation_id == 0) {
        const int meta_id = ww_activate_load_activation_id_from_meta(client);
        if (meta_id > 0) {
            result->activation_id = meta_id;
            ww_log_debug(client, "Loaded activation_id=%d from cert_meta.json",
                         result->activation_id);
        }
    }

    result->license_key = ww_json_get_string(json, "license_key");
    result->product = ww_json_get_string(json, "product");
    if (!result->product) {
        const cJSON *lic = cJSON_GetObjectItem(json, "license");
        if (lic)
            result->product = ww_json_get_string(lic, "product");
    }

    result->plan = ww_json_get_string(json, "plan");
    if (!result->plan) {
        const cJSON *lic = cJSON_GetObjectItem(json, "license");
        if (lic)
            result->plan = ww_json_get_string(lic, "plan");
    }

    result->activated_version = ww_json_get_string(json, "activated_version");
    result->modules =
            ww_json_get_string_array(json, "modules", &result->modules_count);
    result->subscription_start = ww_json_get_string(json, "subscription_start");
    result->subscription_end = ww_json_get_string(json, "subscription_end");
    result->status = ww_json_get_string(json, "status");
    result->activations_used = ww_json_get_int(json, "activations_used", -1);
    if (result->activations_used == -1)
        result->activations_used = ww_json_get_int(json, "use_count", -1);
    if (result->activations_used == -1)
        result->activations_used = ww_json_get_int(json, "activations_count", 0);

    result->activations_max = ww_json_get_int(json, "activations_max", -1);
    if (result->activations_max == -1)
        result->activations_max = ww_json_get_int(json, "max_activations", -1);
    if (result->activations_max == -1)
        result->activations_max = ww_json_get_int(json, "limit", 0);

    /* Fallback to client cache if server didn't provide counts */
    if (result->activations_max == 0 && client->activations_max > 0) {
        result->activations_max = client->activations_max;
        result->activations_used = client->activations_used;
    }

    result->message = ww_json_get_string(json, "message");

    return result;
}

/* Helper: Store activation ID, counters, cert dir, etc. back into client under mutex */
static void ww_activate_update_client_state(ww_license_client *client,
                                            const ww_activation_result *result,
                                            const cJSON *json) {
    if (!result->success)
        return;

    pthread_mutex_lock(&client->mutex);
    if (result->activations_max > 0) {
        client->activations_used = result->activations_used;
        client->activations_max = result->activations_max;
    }

    /* Update product_id if server returned one */
    const cJSON *pid_obj = cJSON_GetObjectItem(json, "product_id");
    if (pid_obj && cJSON_IsNumber(pid_obj)) {
        client->product_id = pid_obj->valueint;
    }

    /* Cache activation_id */
    if (result->activation_id > 0) {
        client->heartbeat_activation_id = result->activation_id;
        ww_log_debug(client, "Cached activation_id: %d", result->activation_id);
    }
    pthread_mutex_unlock(&client->mutex);

    ww_log_debug(client, "Parse result: used=%d, max=%d",
                 client->activations_used, client->activations_max);
}

ww_activation_result *ww_license_activate(ww_license_client *client,
                                          const char *machine_fingerprint) {
    if (!client)
        return NULL;

    const char *mid =
            machine_fingerprint ? machine_fingerprint : client->machine_id;
    if (!mid) {
        ww_set_error(client, "No machine_id available");
        return NULL;
    }

    /* Update client->machine_id if caller provided explicit fingerprint */
    ww_activate_update_machine_id(client, machine_fingerprint);

    /* Generate CSR and URL-encode for activation request */
    char *encoded_csr = ww_activate_build_csr_field(client);

    /* Assemble form data */
    char form_data[8192]; /* Larger buffer for CSR */
    ww_activate_build_form_data(client, mid, encoded_csr, form_data, sizeof(form_data));

    if (encoded_csr)
        curl_free(encoded_csr);

    ww_http_response *resp;
    /* Use signed request if we have private key (even if cert was revoked) */
    if (client->evp_private_key) {
        ww_log_debug(client,
                     "ACTIVATE: Using SIGNED request (evp_private_key exists)");
        resp =
                ww_http_post_form_signed(client, "api/activate_license.php", form_data);

        /* Fallback if signed request fails due to revoked/invalid certificate */
        if (resp && resp->data) {
            cJSON *fallback_json = cJSON_Parse(resp->data);
            if (fallback_json) {
                char *reason = ww_json_get_string(fallback_json, "reason");
                if (reason && (strcmp(reason, "invalid_signature") == 0 ||
                               strcmp(reason, "cert_revoked") == 0 ||
                               strcmp(reason, "revoked_certificate") == 0 ||
                               strcmp(reason, "signature_required") == 0)) {
                    ww_log_debug(client,
                                 "Signed activate failed (%s). Retrying UNSIGNED.",
                                 reason);
                    ww_http_response_free(resp);
                    resp =
                            ww_http_post_form(client, "api/activate_license.php", form_data);
                }
                if (reason)
                    free(reason);
                cJSON_Delete(fallback_json);
            }
        }
    } else {
        ww_log_debug(client,
                     "ACTIVATE: Using UNSIGNED request (no evp_private_key)");
        resp = ww_http_post_form(client, "api/activate_license.php", form_data);
    }

    if (!resp) {
        ww_set_error(client, "ACTIVATE: No HTTP response received");
        return NULL;
    }
    ww_log_debug(client, "ACTIVATE: Raw HTTP response: %s",
                 resp->data ? resp->data : "(null)");

    /* Check for HTTP error status (500, 403, etc.) */
    if (resp->http_code >= 400) {
        ww_set_error(client, "ACTIVATE: Server returned HTTP %ld", resp->http_code);

        /* Check for specific error that indicates license is already active */
        bool already_active = false;
        if (resp->data && strlen(resp->data) > 0) {
            cJSON *json = cJSON_Parse(resp->data);
            if (json) {
                const cJSON *reason = cJSON_GetObjectItem(json, "reason");
                if (reason && cJSON_IsString(reason)) {
                    if (strcmp(reason->valuestring, "already_activated") == 0 ||
                        strcmp(reason->valuestring, "active") == 0) {
                        already_active = true;
                    }
                }
                cJSON_Delete(json);
            }
        }

        /* If HTTP 500 with no response body, try to validate as fallback */
        if (resp->http_code == 500 && (!resp->data || strlen(resp->data) == 0)) {
            ww_log_debug(client, "Activation returned HTTP 500 with no body, trying validation fallback...");
            ww_http_response_free(resp);

            /* Try validation to check if license is actually active */
            char check_data[512];
            snprintf(check_data, sizeof(check_data),
                     "action=check&license_key=%s&product_id=%d&version=%s",
                     client->license_key, client->product_id, client->software_version);

            ww_http_response *check_resp = ww_http_post_form(client, "api/activate_license.php", check_data);
            if (check_resp && check_resp->http_code == 200 && check_resp->data) {
                cJSON *check_json = cJSON_Parse(check_resp->data);
                if (check_json) {
                    const cJSON *allowed = cJSON_GetObjectItem(check_json, "allowed");
                    const cJSON *success = cJSON_GetObjectItem(check_json, "success");
                    bool is_allowed = (success && cJSON_IsTrue(success)) ||
                                      (allowed && cJSON_IsTrue(allowed));

                    if (is_allowed) {
                        ww_log_debug(client, "Validation shows license is active - treating as activation success");
                        /* Cache activation_id so subsequent operations work */
                        pthread_mutex_lock(&client->mutex);
                        if (client->heartbeat_activation_id == 0) {
                            client->heartbeat_activation_id = 1; /* Use 1 as default active license ID */
                            ww_log_debug(client, "Cached activation_id=1 from validation fallback");
                        }
                        pthread_mutex_unlock(&client->mutex);

                        /* Return success result */
                        ww_activation_result *result = calloc(1, sizeof(ww_activation_result));
                        if (result) {
                            result->success = true;
                            result->raw_json = strdup(check_resp->data);
                            result->status = ww_json_get_string(check_json, "reason");
                            if (!result->status)
                                result->status = strdup("active");
                            result->subscription_end = ww_json_get_string(check_json, "subscription_end");
                            result->message = strdup("License activated (validated)");
                            result->product = strdup("License Product");
                            result->plan = strdup("Standard");
                            result->activation_id = client->heartbeat_activation_id;
                            result->activations_used = 1;
                            result->activations_max = 1;
                        }
                        cJSON_Delete(check_json);
                        ww_http_response_free(check_resp);
                        return result;
                    }
                    cJSON_Delete(check_json);
                }
                ww_http_response_free(check_resp);
            }

            /* Fallback validation failed, return error */
            ww_activation_result *result = calloc(1, sizeof(ww_activation_result));
            if (result) {
                result->success = false;
                result->raw_json = strdup("{}");
                result->message = strdup("Activation failed (HTTP 500) and validation unavailable");
                result->status = strdup("server_error");
            }
            return result;
        }

        /* Handle other HTTP errors with response body */
        if (resp->data && strlen(resp->data) > 0) {
            cJSON *json = cJSON_Parse(resp->data);
            if (json) {
                const cJSON *msg = cJSON_GetObjectItem(json, "message");
                const cJSON *reason = cJSON_GetObjectItem(json, "reason");
                const char *error_text = msg && cJSON_IsString(msg) ? msg->valuestring : NULL;
                if (!error_text)
                    error_text = reason && cJSON_IsString(reason) ? reason->valuestring : NULL;

                ww_activation_result *result = calloc(1, sizeof(ww_activation_result));
                if (result) {
                    result->success = already_active; /* Treat already_active as success */
                    result->raw_json = strdup(resp->data);
                    result->message = error_text ? strdup(error_text) : NULL;
                    result->status = already_active ? strdup("active") : strdup("error");
                    if (already_active) {
                        /* Ensure we have an activation_id cached */
                        pthread_mutex_lock(&client->mutex);
                        if (client->heartbeat_activation_id == 0) {
                            client->heartbeat_activation_id = 1;
                            ww_log_debug(client, "Cached activation_id=1 for already_active license");
                        }
                        result->activation_id = client->heartbeat_activation_id;
                        pthread_mutex_unlock(&client->mutex);
                    }
                }
                cJSON_Delete(json);
                ww_http_response_free(resp);
                return result;
            }
        }
        /* No response body or JSON parsing failed - return error result with HTTP code */
        ww_activation_result *result = calloc(1, sizeof(ww_activation_result));
        if (result) {
            result->success = false;
            char error_buf[256];
            snprintf(error_buf, sizeof(error_buf), "Server returned HTTP %d", resp->http_code);
            result->raw_json = resp->data ? strdup(resp->data) : strdup("{}");
            result->message = strdup(error_buf);
            result->status = strdup("http_error");
        }
        ww_http_response_free(resp);
        return result;
    }

    /* Parse JSON response */
    cJSON *json = cJSON_Parse(resp->data);
    if (!json) {
        ww_set_error(client, "ACTIVATE: Failed to parse JSON response: %s",
                     resp->data ? resp->data : "(null)");
        /* Return error result even if JSON parsing fails */
        ww_activation_result *result = calloc(1, sizeof(ww_activation_result));
        if (result) {
            result->success = false;
            result->raw_json = resp->data ? strdup(resp->data) : NULL;
            result->message = strdup("Failed to parse server response");
            result->status = strdup("parse_error");
        }
        ww_http_response_free(resp);
        return result;
    }

    /* Parse response using helper */
    ww_activation_result *result = ww_activate_parse_response(client, resp, json);
    if (!result) {
        cJSON_Delete(json);
        ww_http_response_free(resp);
        return NULL;
    }

    /* Update client state using helper */
    ww_activate_update_client_state(client, result, json);

    /* Parse and save certificate if included in activation response */
    if (result->success) {
        char *cert_b64 = ww_json_get_string(json, "certificate");
        char *cert_fingerprint = ww_json_get_string(json, "certificate_fingerprint");
        char *cert_serial = ww_json_get_string(json, "certificate_serial");
        char *next_sync_token = ww_json_get_string(json, "next_sync_token");

        /* Check channel_security object for cert issuance status */
        const cJSON *channel_security = cJSON_GetObjectItem(json, "channel_security");
        bool cert_issued = false;
        if (channel_security) {
            const cJSON *cert_issued_obj = cJSON_GetObjectItem(channel_security, "cert_issued");
            if (cert_issued_obj && cJSON_IsBool(cert_issued_obj)) {
                cert_issued = cJSON_IsTrue(cert_issued_obj);
            }
            ww_log_debug(client, "Channel security: cert_issued=%d", cert_issued);
        }

        /* Save next_sync_token if provided */
        if (next_sync_token && strlen(next_sync_token) > 0) {
            ww_log_debug(client, "Saving next_sync_token from activation");
            ww_stateful_sync_save_token(client, next_sync_token);
            free(next_sync_token);
        }

        if (cert_b64 && strlen(cert_b64) > 0) {
            /* Certificate field is base64-encoded. Decode and determine format. */
            ww_log_debug(client, "Received base64 certificate, decoding to PEM...");

            size_t decoded_len = 0;
            unsigned char *decoded_data = ww_base64_decode(cert_b64, &decoded_len);

            if (decoded_data && decoded_len > 0) {
                char *cert_pem = NULL;
                /* If the decoded bytes already start with "-----" it is PEM text;
           use it directly. Otherwise treat as binary DER and convert. */
                if (decoded_len > 5 && memcmp(decoded_data, "-----", 5) == 0) {
                    cert_pem = malloc(decoded_len + 1);
                    if (cert_pem) {
                        memcpy(cert_pem, decoded_data, decoded_len);
                        cert_pem[decoded_len] = '\0';
                    }
                } else {
                    cert_pem = ww_der_to_pem(decoded_data, decoded_len);
                }
                free(decoded_data);

                if (cert_pem) {
                    ww_log_debug(client, "Decoded certificate to PEM");

                    /* Get certificate details */
                    char *serial = cert_serial;
                    if (!serial) {
                        serial = cert_fingerprint ? strdup(cert_fingerprint) : strdup("unknown");
                    }
                    char *not_after = ww_json_get_string(json, "certificate_expires");
                    if (!not_after) {
                        not_after = ww_json_get_string(json, "subscription_end");
                    }
                    char *mtls_endpoint = ww_json_get_string(json, "mtls_endpoint");

                    /* Save certificate using existing function */
                    ww_log_debug(client, "Saving certificate from activation response");
                    ww_save_certificate(client, cert_pem, NULL, client->private_key_pem,
                                        cert_fingerprint ? cert_fingerprint : serial,
                                        serial, not_after, mtls_endpoint, result->activation_id);
                    if (mtls_endpoint)
                        free(mtls_endpoint);

                    ww_log_debug(client, "Certificate saved");

                    free(cert_pem);
                    if (serial && serial != cert_serial && serial != cert_fingerprint) free(serial);
                    if (not_after && not_after != result->subscription_end) free(not_after);
                }
            }
            free(cert_b64);
        } else if (cert_issued && !cert_b64) {
            ww_log_debug(client, "Server reports cert_issued=true but no certificate in response");
        }

        if (cert_fingerprint) free(cert_fingerprint);
        if (cert_serial) free(cert_serial);
    }

    /* Get message field after certificate processing (may reference result fields) */
    result->message = ww_json_get_string(json, "message");

    cJSON_Delete(json);
    ww_http_response_free(resp);

    /* Persist next_sync_token if provided (stateful sync) */
    {
        cJSON *root = cJSON_Parse(result->raw_json ? result->raw_json : "{}");
        if (root) {
            char *next = ww_json_get_string(root, "next_sync_token");
            if (!next) {
                const cJSON *hb = cJSON_GetObjectItem(root, "heartbeat");
                if (hb)
                    next = ww_json_get_string(hb, "next_sync_token");
            }

            if (next) {
                if (!ww_sync_token_save(client, next)) {
                    ww_log_debug(client, "Failed to persist sync_token (save failed)");
                } else {
                    ww_log_debug(client, "Persisted sync_token: %s", ww_masked_token());
                }
                free(next);
            } else {
                pthread_mutex_lock(&client->mutex);
                client->stateful_sync_missing_token++;
                pthread_mutex_unlock(&client->mutex);
                ww_log_debug(client, "Activation response missing next_sync_token (back-compat)");
            }

            cJSON_Delete(root);
        }
    }

    return result;
}

/* Helper: Clear all certificate-related client fields */
static void ww_deactivate_clear_cert_fields(ww_license_client *client) {
    if (client->certificate_pem) {
        free(client->certificate_pem);
        client->certificate_pem = NULL;
    }
    if (client->ca_certificate_pem) {
        free(client->ca_certificate_pem);
        client->ca_certificate_pem = NULL;
    }
    if (client->cert_fingerprint) {
        free(client->cert_fingerprint);
        client->cert_fingerprint = NULL;
    }
    if (client->cert_serial) {
        free(client->cert_serial);
        client->cert_serial = NULL;
    }
    if (client->cert_not_after) {
        free(client->cert_not_after);
        client->cert_not_after = NULL;
    }
    if (client->cert_machine_id) {
        free(client->cert_machine_id);
        client->cert_machine_id = NULL;
    }
    /* NOTE: evp_private_key and private_key_pem are KEPT for signed reactivation */
}

ww_deactivation_result *ww_license_deactivate(ww_license_client *client,
                                              int activation_id) {
    if (!client)
        return NULL;

    const char *mid = client->machine_id;
    if (!mid) {
        ww_set_error(client, "No machine_id available");
        return NULL;
    }

    /* Deactivation requires machine_id */
    char form_data[1024];
    snprintf(form_data, sizeof(form_data),
             "action=deactivate&license_key=%s&machine_id=%s&activation_id=%d",
             client->license_key, mid, activation_id);

    ww_http_response *resp;
    /* Use signed request if certificate exists (server requires it) */
    if (ww_license_client_has_certificate(client)) {
        resp =
                ww_http_post_form_signed(client, "api/activate_license.php", form_data);
    } else {
        resp = ww_http_post_form(client, "api/activate_license.php", form_data);
    }

    if (!resp) {
        ww_set_error(client, "HEARTBEAT: No HTTP response received");
        return NULL;
    }
    ww_log_debug(client, "HEARTBEAT: Raw HTTP response: %s",
                 resp->data ? resp->data : "(null)");
    cJSON *json = cJSON_Parse(resp->data);
    if (!json) {
        ww_set_error(client, "HEARTBEAT: Failed to parse JSON response: %s",
                     resp->data ? resp->data : "(null)");
        ww_set_error(client, "Failed to parse JSON response");
        ww_http_response_free(resp);
        return NULL;
    }

    ww_deactivation_result *result = calloc(1, sizeof(ww_deactivation_result));
    if (!result) {
        cJSON_Delete(json);
        ww_http_response_free(resp);
        return NULL;
    }

    result->raw_json = strdup(resp->data);
    result->success = cJSON_IsTrue(cJSON_GetObjectItem(json, "success"));
    result->activation_id =
            cJSON_GetObjectItem(json, "activation_id")
                ? cJSON_GetObjectItem(json, "activation_id")->valueint
                : 0;
    result->license_key = ww_json_get_string(json, "license_key");
    result->activations_remaining =
            cJSON_GetObjectItem(json, "activations_remaining")
                ? cJSON_GetObjectItem(json, "activations_remaining")->valueint
                : 0;

    /* Update cache: used = max - remaining */
    if (result->success && client->activations_max > 0) {
        client->activations_used =
                client->activations_max - result->activations_remaining;
        if (client->activations_used < 0)
            client->activations_used = 0;
    }

    result->message = ww_json_get_string(json, "message");

    /* If deactivation was successful and certificate was used, clear it locally
   */
    if (result->success && ww_license_client_has_certificate(client)) {
        ww_log_debug(client, "Deactivation successful, clearing ALL certificate "
                     "files including private key");

        /* Delete certificate files but KEEP private_key.pem for future signed
     * requests */
        char path[1024];
        snprintf(path, sizeof(path), "%s/cert_meta.json", client->cert_dir);
        unlink(path);
        snprintf(path, sizeof(path), "%s/client_cert.pem", client->cert_dir);
        unlink(path);
        snprintf(path, sizeof(path), "%s/ca_cert.pem", client->cert_dir);
        unlink(path);
        /* NOTE: private_key.pem is KEPT for signed reactivation */

        /* Clear certificate fields */
        ww_deactivate_clear_cert_fields(client);
    }

    /* Stop heartbeat thread after successful deactivation to prevent unsigned
   * requests */
    if (result->success && client->heartbeat_running) {
        ww_log_debug(client, "Stopping heartbeat thread after deactivation");
        ww_license_stop_heartbeat(client);
    }

    cJSON_Delete(json);
    ww_http_response_free(resp);
    return result;
}

ww_check_result *ww_license_check(ww_license_client *client) {
    if (!client)
        return NULL;

    char form_data[1024];
    snprintf(form_data, sizeof(form_data),
             "action=check&license_key=%s&product_id=%d&version=%s",
             client->license_key, client->product_id, client->software_version);

    ww_http_response *resp =
            ww_http_post_form(client, "api/activate_license.php", form_data);
    if (!resp)
        return NULL;

    cJSON *json = cJSON_Parse(resp->data);
    if (!json) {
        ww_set_error(client, "Failed to parse JSON response");
        ww_http_response_free(resp);
        return NULL;
    }

    ww_check_result *result = calloc(1, sizeof(ww_check_result));
    if (!result) {
        cJSON_Delete(json);
        ww_http_response_free(resp);
        return NULL;
    }

    result->raw_json = strdup(resp->data);
    result->active = cJSON_IsTrue(cJSON_GetObjectItem(json, "allowed"));
    result->license_key = ww_json_get_string(json, "license_key");
    result->product = ww_json_get_string(json, "product");
    result->plan = ww_json_get_string(json, "plan");
    result->status = ww_json_get_string(json, "status");
    result->subscription_start = ww_json_get_string(json, "subscription_start");
    result->subscription_end = ww_json_get_string(json, "subscription_end");
    result->activations_used = ww_json_get_int(json, "activations_used", -1);
    if (result->activations_used == -1)
        result->activations_used = ww_json_get_int(json, "use_count", -1);
    if (result->activations_used == -1)
        result->activations_used = ww_json_get_int(json, "activations_count", 0);

    result->activations_max = ww_json_get_int(json, "activations_max", -1);
    if (result->activations_max == -1)
        result->activations_max = ww_json_get_int(json, "max_activations", -1);
    if (result->activations_max == -1)
        result->activations_max = ww_json_get_int(json, "limit", 0);

    /* Fallback to client cache if check response is minimal */
    if (client && result->activations_max == 0 && client->activations_max > 0) {
        result->activations_max = client->activations_max;
        result->activations_used = client->activations_used;
    }

    /* Cache values on client */
    if (result->active) {
        pthread_mutex_lock(&client->mutex);
        if (result->activations_max > 0) {
            client->activations_max = result->activations_max;
            client->activations_used = result->activations_used;
        }

        /* Also update product_id if server returned one */
        const cJSON *pid_obj = cJSON_GetObjectItem(json, "product_id");
        if (pid_obj && cJSON_IsNumber(pid_obj)) {
            client->product_id = pid_obj->valueint;
        }
        pthread_mutex_unlock(&client->mutex);
    }

    result->modules =
            ww_json_get_string_array(json, "modules", &result->modules_count);
    result->message = ww_json_get_string(json, "message");

    cJSON_Delete(json);
    ww_http_response_free(resp);
    return result;
}

ww_updates_result *ww_license_check_updates(ww_license_client *client,
                                            const char *current_version) {
    if (!client)
        return NULL;

    const char *version =
            current_version ? current_version : client->software_version;
    char form_data[1024];
    snprintf(form_data, sizeof(form_data),
             "action=updates&license_key=%s&product_id=%d&current_version=%s",
             client->license_key, client->product_id, version);

    ww_http_response *resp =
            ww_http_post_form(client, "api/activate_license.php", form_data);
    if (!resp)
        return NULL;

    cJSON *json = cJSON_Parse(resp->data);
    if (!json) {
        ww_set_error(client, "Failed to parse JSON response");
        ww_http_response_free(resp);
        return NULL;
    }

    ww_updates_result *result = calloc(1, sizeof(ww_updates_result));
    if (!result) {
        cJSON_Delete(json);
        ww_http_response_free(resp);
        return NULL;
    }

    result->raw_json = strdup(resp->data);
    result->update_available =
            cJSON_IsTrue(cJSON_GetObjectItem(json, "update_available"));
    result->latest_version = ww_json_get_string(json, "latest_version");
    result->current_version = ww_json_get_string(json, "current_version");
    result->release_notes = ww_json_get_string(json, "release_notes");
    result->download_url = ww_json_get_string(json, "download_url");
    result->message = ww_json_get_string(json, "message");

    cJSON_Delete(json);
    ww_http_response_free(resp);
    return result;
}

ww_versions_result *ww_license_versions(ww_license_client *client) {
    if (!client)
        return NULL;

    char form_data[1024];
    snprintf(form_data, sizeof(form_data), "action=versions&product_id=%d",
             client->product_id);

    ww_http_response *resp =
            ww_http_post_form(client, "api/activate_license.php", form_data);
    if (!resp)
        return NULL;

    cJSON *json = cJSON_Parse(resp->data);
    if (!json) {
        ww_set_error(client, "Failed to parse JSON response");
        ww_http_response_free(resp);
        return NULL;
    }

    ww_versions_result *result = calloc(1, sizeof(ww_versions_result));
    if (!result) {
        cJSON_Delete(json);
        ww_http_response_free(resp);
        return NULL;
    }

    result->raw_json = strdup(resp->data);
    result->stable = ww_json_get_string(json, "stable");
    result->beta = ww_json_get_string(json, "beta");
    result->latest = ww_json_get_string(json, "latest");
    result->message = ww_json_get_string(json, "message");

    cJSON_Delete(json);
    ww_http_response_free(resp);
    return result;
}

/* Helper: Load encrypted sync token and URL-encode it */
static char *ww_heartbeat_load_sync_token(ww_license_client *client) {
    char *current_token = ww_sync_token_load(client);
    if (!current_token)
        return NULL;

    CURL *curl_tmp = curl_easy_init();
    char *esc = curl_tmp ? curl_easy_escape(curl_tmp, current_token, 0) : NULL;
    if (curl_tmp) curl_easy_cleanup(curl_tmp);
    free(current_token);
    return esc;
}

/* Helper: Build form fields (activation_id, machine_id, sync_token, etc.) */
static void ww_heartbeat_build_form_data(ww_license_client *client,
                                         const char *mid,
                                         int activation_id,
                                         char *form_data,
                                         size_t form_data_size) {
    char *encoded_token = ww_heartbeat_load_sync_token(client);
    if (encoded_token) {
        snprintf(form_data, form_data_size,
                 "action=heartbeat&license_key=%s&machine_id=%s&activation_id=%d&version=%s&sync_token=%s",
                 client->license_key, mid, activation_id, client->software_version, encoded_token);
        curl_free(encoded_token);
    } else {
        snprintf(form_data, form_data_size,
                 "action=heartbeat&license_key=%s&machine_id=%s&activation_id=%d&version=%s",
                 client->license_key, mid, activation_id, client->software_version);
        ww_log_debug(client, "No sync_token present; sending heartbeat without token");
    }
}

/* Helper: Extract interval/grace deadline from 3 possible JSON locations */
static void ww_heartbeat_parse_interval(const cJSON *json, ww_heartbeat_result *result) {
    result->interval_seconds = 300; /* Default 5 minutes */

    /* Try direct field first */
    const cJSON *interval = cJSON_GetObjectItem(json, "interval_seconds");
    if (interval && cJSON_IsNumber(interval)) {
        result->interval_seconds = interval->valueint;
        return;
    }

    /* Try nested heartbeat object */
    cJSON *heartbeat_obj = cJSON_GetObjectItem(json, "heartbeat");
    if (!heartbeat_obj)
        return;

    interval = cJSON_GetObjectItem(heartbeat_obj, "interval_seconds");
    if (interval && cJSON_IsNumber(interval)) {
        result->interval_seconds = interval->valueint;
    }

    /* Try nested heartbeat.heartbeat */
    const cJSON *inner_hb = cJSON_GetObjectItem(heartbeat_obj, "heartbeat");
    if (inner_hb) {
        interval = cJSON_GetObjectItem(inner_hb, "interval_seconds");
        if (interval && cJSON_IsNumber(interval)) {
            result->interval_seconds = interval->valueint;
        }
        result->grace_deadline = ww_json_get_string(inner_hb, "grace_deadline");
    }
}

/* Helper: Extract trust level from nested trust_level object */
static void ww_heartbeat_parse_trust_level(const cJSON *heartbeat_obj, ww_heartbeat_result *result) {
    const cJSON *tl_obj = cJSON_GetObjectItem(heartbeat_obj, "trust_level");
    if (tl_obj) {
        const cJSON *tl_level = cJSON_GetObjectItem(tl_obj, "level");
        if (tl_level && cJSON_IsNumber(tl_level)) {
            result->trust_level = tl_level->valueint;
        }
    }
}

/* Helper: Extract activation counts and update result fields */
static void ww_heartbeat_parse_activation(ww_license_client *client,
                                          const cJSON *heartbeat_obj,
                                          ww_heartbeat_result *result) {
    int32_t used = ww_json_get_int(heartbeat_obj, "use_count", -1);
    if (used == -1)
        used = ww_json_get_int(heartbeat_obj, "activations_used", -1);
    int32_t max = ww_json_get_int(heartbeat_obj, "max_activations", -1);
    if (max == -1)
        max = ww_json_get_int(heartbeat_obj, "activations_max", -1);
    if (max == -1)
        max = ww_json_get_int(heartbeat_obj, "limit", -1);

    if (used != -1 || max != -1) {
        pthread_mutex_lock(&client->mutex);
        if (used != -1)
            client->activations_used = used;
        if (max != -1)
            client->activations_max = max;
        pthread_mutex_unlock(&client->mutex);
    }

    /* Also update heartbeat_count if present */
    const cJSON *hb_count = cJSON_GetObjectItem(heartbeat_obj, "count");
    if (hb_count && cJSON_IsNumber(hb_count)) {
        result->heartbeat_count = hb_count->valueint;
        pthread_mutex_lock(&client->mutex);
        client->heartbeat_count = result->heartbeat_count;
        pthread_mutex_unlock(&client->mutex);
    }
}

/* Helper: Find next sync token from 3 possible field locations and save it */
static void ww_heartbeat_rotate_token(ww_license_client *client, const cJSON *json, bool success) {
    char *next = ww_json_get_string(json, "next_sync_token");
    if (!next) {
        const cJSON *heartbeat_obj = cJSON_GetObjectItem(json, "heartbeat");
        if (heartbeat_obj) {
            next = ww_json_get_string(heartbeat_obj, "next_sync_token");
            if (!next) {
                const cJSON *inner = cJSON_GetObjectItem(heartbeat_obj, "heartbeat");
                if (inner) {
                    next = ww_json_get_string(inner, "next_sync_token");
                }
            }
        }
    }

    if (next) {
        if (success) {
            if (!ww_sync_token_save(client, next)) {
                ww_log_debug(client, "Failed to save rotated sync_token");
            } else {
                ww_log_debug(client, "Rotated sync_token -> %s", ww_masked_token());
            }
        }
        free(next);
    } else {
        pthread_mutex_lock(&client->mutex);
        client->stateful_sync_missing_token++;
        pthread_mutex_unlock(&client->mutex);
    }
}

/* Helper: Check for kill/suspend/warn action and populate result field */
static void ww_heartbeat_parse_server_action(ww_license_client *client,
                                             const cJSON *json,
                                             const ww_heartbeat_result *result) {
    char *action = ww_json_get_string(json, "action");
    if (!action) {
        const cJSON *heartbeat_obj = cJSON_GetObjectItem(json, "heartbeat");
        if (heartbeat_obj) {
            action = ww_json_get_string(heartbeat_obj, "action");
        }
    }

    if (!action)
        return;

    if (strcmp(action, "kill") == 0) {
        pthread_mutex_lock(&client->mutex);
        client->stateful_sync_kills++;
        pthread_mutex_unlock(&client->mutex);
        ww_set_error(client, "Server requested kill: %s",
                     result->message ? result->message : "");
        ww_log_debug(client, "Server action=kill received; delegating stop decision to heartbeat thread");
    } else if (strcmp(action, "suspend") == 0 || strcmp(action, "warn") == 0) {
        ww_log_debug(client, "Server action=%s: enforcing local restrictions", action);
    }

    free(action);
}

ww_heartbeat_result *ww_license_heartbeat(ww_license_client *client,
                                          int activation_id) {
    if (!client)
        return NULL;

    const char *mid = client->machine_id;
    if (!mid) {
        ww_set_error(client, "No machine_id available");
        return NULL;
    }

    /* If activation_id is 0, try to use the cached value from activation */
    if (activation_id == 0) {
        pthread_mutex_lock(&client->mutex);
        activation_id = client->heartbeat_activation_id;
        pthread_mutex_unlock(&client->mutex);

        if (activation_id == 0) {
            ww_set_error(client, "No activation_id available. Please activate first.");
            return NULL;
        }
        ww_log_debug(client, "Using cached activation_id=%d", activation_id);
    }

    /* Build form data with optional sync token */
    char form_data[2048];
    ww_heartbeat_build_form_data(client, mid, activation_id, form_data, sizeof(form_data));

    /* Send HTTP request */
    ww_http_response *resp;
    if (ww_license_client_has_certificate(client)) {
        resp = ww_http_post_form_signed(client, "api/activate_license.php", form_data);
    } else {
        resp = ww_http_post_form(client, "api/activate_license.php", form_data);
    }

    if (!resp)
        return NULL;

    cJSON *json = cJSON_Parse(resp->data);
    if (!json) {
        ww_set_error(client, "Failed to parse JSON response");
        ww_http_response_free(resp);
        return NULL;
    }

    ww_heartbeat_result *result = calloc(1, sizeof(ww_heartbeat_result));
    if (!result) {
        cJSON_Delete(json);
        ww_http_response_free(resp);
        return NULL;
    }

    result->raw_json = strdup(resp->data);
    result->success = cJSON_IsTrue(cJSON_GetObjectItem(json, "success"));
    result->status = ww_json_get_string(json, "status");
    result->message = ww_json_get_string(json, "message");
    result->grace_deadline = NULL;

    /* Parse interval from nested JSON */
    ww_heartbeat_parse_interval(json, result);

    /* Check for nested heartbeat object with details */
    const cJSON *heartbeat_obj = cJSON_GetObjectItem(json, "heartbeat");
    if (heartbeat_obj) {
        /* Status can be in heartbeat.status or heartbeat.reason */
        if (!result->status) {
            result->status = ww_json_get_string(heartbeat_obj, "status");
            if (!result->status) {
                result->status = ww_json_get_string(heartbeat_obj, "reason");
            }
        }

        /* Message in heartbeat.message */
        if (!result->message || strlen(result->message) == 0) {
            char *hb_message = ww_json_get_string(heartbeat_obj, "message");
            if (hb_message) {
                if (result->message)
                    free(result->message);
                result->message = hb_message;
            }
        }

        /* Parse activation counts */
        ww_heartbeat_parse_activation(client, heartbeat_obj, result);

        /* Parse trust level */
        ww_heartbeat_parse_trust_level(heartbeat_obj, result);
    }

    /* Debug logging */
    ww_log_debug(client, "Parsed heartbeat result: success=%d, status=%s, trust_level=%d, interval=%d",
                 result->success, result->status ? result->status : "(null)",
                 result->trust_level, result->interval_seconds);

    /* Handle sync token rotation */
    ww_heartbeat_rotate_token(client, json, result->success);

    /* Handle server action directives */
    ww_heartbeat_parse_server_action(client, json, result);

    cJSON_Delete(json);
    ww_http_response_free(resp);
    return result;
}

// ─── Heartbeat Thread ───────────────────────────────────────

/* Forward declaration */
static bool ww_heartbeat_is_kill_action(ww_heartbeat_result * result);

/* Helper: Wait until client->cert_fingerprint is set (for mTLS) */
static bool ww_heartbeat_wait_for_mtls(const ww_license_client *client) {
    if (!client->mtls_endpoint || strlen(client->mtls_endpoint) == 0)
        return true;
    if (client->cert_fingerprint)
        return true;

    ww_log_debug(client, "Heartbeat waiting for certificate issuance...");
    for (int32_t i = 0; i < 5 && client->heartbeat_running && !client->cert_fingerprint; i++) {
        sleep(1);
    }

    if (!client->cert_fingerprint) {
        ww_log_debug(client, "Still no certificate, sleeping before retry...");
        sleep(10);
        return false;
    }
    return true;
}

/* Helper: Compute exponential backoff: 5 * 2^(retry-1) capped at max_backoff */
static int32_t ww_heartbeat_compute_backoff(int32_t retry_count, int32_t max_backoff) {
    const int32_t backoff = 5 * (1 << (retry_count - 1));
    return (backoff > max_backoff) ? max_backoff : backoff;
}

static void *ww_heartbeat_thread_func(void *arg) {
    ww_license_client *client = (ww_license_client *) arg;

    ww_log_debug(client, "Heartbeat thread started for activation_id=%d",
                 client->heartbeat_activation_id);

    int32_t retry_count = 0;

    while (client->heartbeat_running) {
        const int32_t max_backoff = 300;
        /* Wait for certificate if using mTLS endpoint */
        if (!ww_heartbeat_wait_for_mtls(client))
            continue;

        ww_heartbeat_result *result =
                ww_license_heartbeat(client, client->heartbeat_activation_id);
        if (result) {
            /* Check for kill action first - takes precedence over success/failure */
            if (ww_heartbeat_is_kill_action(result)) {
                ww_log_debug(client, "Kill action received in heartbeat thread; inspecting reason...");

                /* If server asked for mTLS usage, attempt recovery by loading
         * certificate/metadata (may restore mtls_endpoint) and retrying a
         * single heartbeat against the mtls endpoint. If recovery succeeds,
         * resume normal heartbeat loop; otherwise stop. */
                bool attempted_recovery = false;
                if (result->status && strstr(result->status, "mtls_required") != NULL) {
                    attempted_recovery = true;
                    ww_log_debug(client, "Kill reason indicates mtls_required; attempting mtls recovery");

                    /* Reload certificate/meta (this restores mtls_endpoint if present) */
                    ww_load_certificate(client);

                    if (client->mtls_endpoint && strlen(client->mtls_endpoint) > 0) {
                        ww_log_debug(client, "Found mtls_endpoint=%s; attempting one-time retry",
                                     client->mtls_endpoint);
                        ww_heartbeat_result *retry = ww_license_heartbeat(client, client->heartbeat_activation_id);
                        if (retry && retry->success) {
                            ww_log_debug(client, "Recovery heartbeat succeeded; resuming heartbeats");
                            ww_heartbeat_result_free(result);
                            ww_heartbeat_result_free(retry);
                            /* Reset retry counter and continue main loop */
                            retry_count = 0;
                            continue;
                        }
                        if (retry) ww_heartbeat_result_free(retry);
                        ww_log_debug(client, "Recovery heartbeat failed; stopping heartbeat thread");
                        ww_heartbeat_result_free(result);
                        break;
                    } else {
                        ww_log_debug(client, "No mtls_endpoint available in metadata; cannot recover");
                        ww_heartbeat_result_free(result);
                        break;
                    }
                }

                /* If not an mtls_required kill or recovery failed, stop immediately */
                if (!attempted_recovery) {
                    ww_log_debug(client, "Kill action (non-mtls) received; stopping immediately");
                    ww_heartbeat_result_free(result);
                    break;
                }
            }

            if (result->success) {
                /* Downgrade Detection Logic */
                if (client->mtls_endpoint && strlen(client->mtls_endpoint) > 0) {
                    if (result->trust_level < 3) {
                        ww_log_debug(client, "SECURITY ALERT: mTLS Downgrade detected!");
                        ww_log_debug(client, "Expected trust_level=3, Got trust_level=%d",
                                     result->trust_level);
                        ww_log_debug(client, "Possibility of MitM or Proxy (Cloudflare) "
                                     "stripping client certificate.");
                    } else {
                        ww_log_debug(client, "mTLS verification OK (trust_level=%d)",
                                     result->trust_level);
                    }
                }

                ww_log_debug(client, "Heartbeat success, next in %d seconds",
                             result->interval_seconds);

                const int32_t interval = result->interval_seconds > 0
                                       ? result->interval_seconds
                                       : client->heartbeat_interval_seconds;

                ww_heartbeat_result_free(result);

                // Reset retry counter on success
                retry_count = 0;

                for (int32_t i = 0; i < interval && client->heartbeat_running; i++) {
                    sleep(1);
                }
            } else {
                ww_log_debug(client, "Heartbeat failed: %s (Status: %s)",
                             result->message ? result->message : "Unknown error",
                             result->status ? result->status : "none");

                ww_heartbeat_result_free(result);
                retry_count++;
                const int32_t backoff = ww_heartbeat_compute_backoff(retry_count, max_backoff);

                ww_log_debug(client, "Heartbeat failed (attempt %d), retrying in %d seconds",
                             retry_count, backoff);

                for (int32_t i = 0; i < backoff && client->heartbeat_running; i++) {
                    sleep(1);
                }
            }
        } else {
            retry_count++;
            const int32_t backoff = ww_heartbeat_compute_backoff(retry_count, max_backoff);

            ww_log_debug(client, "Heartbeat failed (attempt %d), retrying in %d seconds",
                         retry_count, backoff);

            for (int32_t i = 0; i < backoff && client->heartbeat_running; i++) {
                sleep(1);
            }
        }
    }

    ww_log_debug(client, "Heartbeat thread stopped");
    return NULL;
}

int32_t ww_license_start_heartbeat(ww_license_client *client, int32_t activation_id) {
    if (!client)
        return WW_ERROR_INVALID_PARAM;

    /* Require a client certificate for signed heartbeats. Prevent starting the
     heartbeat thread when no certificate/key is present to avoid unsigned
     calls. */
    if (!ww_license_client_has_certificate(client)) {
        ww_set_error(client,
                     "Cannot start heartbeat: no client certificate available");
        return WW_ERROR_SIGNATURE_REQUIRED;
    }

    pthread_mutex_lock(&client->mutex);

    if (client->heartbeat_running) {
        pthread_mutex_unlock(&client->mutex);
        return WW_OK;
    }

    /* Use provided activation_id, or fallback to cached value.
   * This allows calling ww_license_start_heartbeat(client, 0) after activation.
   */
    if (activation_id == 0) {
        activation_id = client->heartbeat_activation_id;
        ww_log_debug(client, "Using cached activation_id=%d for heartbeat thread",
                     activation_id);
    }

    if (activation_id == 0) {
        pthread_mutex_unlock(&client->mutex);
        ww_set_error(client,
                     "No activation_id available. Cannot start heartbeat thread.");
        return WW_ERROR_INVALID_PARAM;
    }

    client->heartbeat_activation_id = activation_id;
    client->heartbeat_running = true;

    const int32_t ret = pthread_create(&client->heartbeat_thread, NULL,
                                 ww_heartbeat_thread_func, client);
    if (ret != 0) {
        client->heartbeat_running = false;
        pthread_mutex_unlock(&client->mutex);
        ww_set_error(client, "Failed to create heartbeat thread");
        return WW_ERROR_THREAD;
    }

    pthread_mutex_unlock(&client->mutex);
    return WW_OK;
}

void ww_license_stop_heartbeat(ww_license_client *client) {
    if (!client)
        return;

    pthread_mutex_lock(&client->mutex);
    if (!client->heartbeat_running) {
        pthread_mutex_unlock(&client->mutex);
        return;
    }
    client->heartbeat_running = false;
    pthread_mutex_unlock(&client->mutex);

    pthread_join(client->heartbeat_thread, NULL);
}

// ═══════════════════════════════════════════════════════
// Certificate Operations
// ═══════════════════════════════════════════════════════

ww_certificate_result *ww_license_request_certificate(ww_license_client *client,
                                                      const char *csr_pem) {
    if (!client)
        return NULL;

    const char *mid = client->machine_id;
    if (!mid) {
        ww_set_error(client, "No machine_id available");
        return NULL;
    }

    /* If we already have a valid certificate loaded, return it without hitting
   * the server */
    if (client->certificate_pem && client->cert_fingerprint &&
        client->cert_serial && client->cert_machine_id &&
        strcmp(client->cert_machine_id, mid) == 0) {
        ww_log_debug(client,
                     "Certificate already loaded (serial=%s), skipping issue_cert",
                     client->cert_serial);
        ww_certificate_result *cached = calloc(1, sizeof(ww_certificate_result));
        if (!cached)
            return NULL;
        cached->success = true;
        cached->certificate_pem = strdup(client->certificate_pem);
        cached->certificate_id = strdup(client->cert_serial);
        cached->expires =
                client->cert_not_after ? strdup(client->cert_not_after) : NULL;
        cached->message = strdup("Certificate already exists (cached)");
        cached->raw_json = strdup("{}");
        return cached;
    }

    /* Generate real CSR if not provided */
    char *generated_csr = NULL;
    const char *csr_to_use = csr_pem;

    if (!csr_to_use) {
        generated_csr = ww_generate_csr(client);
        if (!generated_csr) {
            ww_set_error(client, "Failed to generate CSR");
            return NULL;
        }
        csr_to_use = generated_csr;
    }

    /* URL-encode the CSR */
    CURL *curl_handle = curl_easy_init();
    char *encoded_csr = curl_easy_escape(curl_handle, csr_to_use, 0);
    curl_easy_cleanup(curl_handle);

    size_t form_len = strlen(encoded_csr) + 1024;
    /* If we have a cached activation_id, include it — some servers require it */
    int32_t act_id = 0;
    pthread_mutex_lock(&client->mutex);
    act_id = client->heartbeat_activation_id;
    pthread_mutex_unlock(&client->mutex);

    char *form_data = malloc(form_len);
    if (!form_data) {
        curl_free(encoded_csr);
        free(generated_csr);
        return NULL;
    }

    if (act_id > 0) {
        snprintf(form_data, form_len,
                 "action=issue_cert&license_key=%s&machine_id=%s&activation_id=%d&"
                 "csr=%s",
                 client->license_key, mid, act_id, encoded_csr);
    } else {
        snprintf(form_data, form_len,
                 "action=issue_cert&license_key=%s&machine_id=%s&csr=%s",
                 client->license_key, mid, encoded_csr);
    }

    curl_free(encoded_csr);

    ww_http_response *resp =
            ww_http_post_form(client, "api/activate_license.php", form_data);
    free(form_data);
    free(generated_csr);

    if (!resp)
        return NULL;

    cJSON *json = cJSON_Parse(resp->data);
    if (!json) {
        ww_set_error(client, "Failed to parse JSON response");
        ww_http_response_free(resp);
        return NULL;
    }

    ww_certificate_result *result = calloc(1, sizeof(ww_certificate_result));
    if (!result) {
        cJSON_Delete(json);
        ww_http_response_free(resp);
        return NULL;
    }

    result->raw_json = strdup(resp->data);
    result->success = cJSON_IsTrue(cJSON_GetObjectItem(json, "success"));
    result->certificate_id = ww_json_get_string(json, "serial");
    result->certificate_pem = ww_json_get_string(json, "certificate");
    result->expires = ww_json_get_string(json, "not_after");
    result->message = ww_json_get_string(json, "message");

    /* If successful, save the certificate */
    if (result->success && result->certificate_pem) {
        char *ca_pem = ww_json_get_string(json, "ca_certificate");
        char *fingerprint = ww_json_get_string(json, "fingerprint");
        char *serial = ww_json_get_string(json, "serial");
        char *not_after = ww_json_get_string(json, "not_after");

        char *mtls_endpoint = ww_json_get_string(json, "mtls_endpoint");
        if (fingerprint && serial) {
            /* Get current activation_id from cache (if available) for saving in
       * metadata */
            int32_t current_activation_id = 0;
            pthread_mutex_lock(&client->mutex);
            current_activation_id = client->heartbeat_activation_id;
            pthread_mutex_unlock(&client->mutex);

            ww_save_certificate(client, result->certificate_pem, ca_pem,
                                client->private_key_pem, fingerprint, serial,
                                not_after, mtls_endpoint, current_activation_id);

            if (client->mtls_endpoint)
                free(client->mtls_endpoint);
            client->mtls_endpoint = mtls_endpoint ? strdup(mtls_endpoint) : NULL;

            ww_log_debug(client,
                         "Certificate issued and saved: serial=%s, fingerprint=%s",
                         serial, fingerprint);
        }

        free(ca_pem);
        free(fingerprint);
        free(serial);
        free(not_after);
        free(mtls_endpoint);
    }

    cJSON_Delete(json);
    ww_http_response_free(resp);
    return result;
}

ww_certificate_result *ww_license_renew_certificate(ww_license_client *client,
                                                    const char *csr_pem) {
    if (!client)
        return NULL;

    const char *mid = client->machine_id;
    if (!mid) {
        ww_set_error(client, "No machine_id available");
        return NULL;
    }

    /* Generate real CSR if not provided */
    char *generated_csr = NULL;
    const char *csr_to_use = csr_pem;

    if (!csr_to_use) {
        generated_csr = ww_generate_csr(client);
        if (!generated_csr) {
            ww_set_error(client, "Failed to generate CSR");
            return NULL;
        }
        csr_to_use = generated_csr;
    }

    /* URL-encode the CSR */
    CURL *curl_handle = curl_easy_init();
    char *encoded_csr = curl_easy_escape(curl_handle, csr_to_use, 0);
    curl_easy_cleanup(curl_handle);

    size_t form_len = strlen(encoded_csr) + 1024;
    char *form_data = malloc(form_len);
    if (!form_data) {
        curl_free(encoded_csr);
        free(generated_csr);
        return NULL;
    }

    snprintf(form_data, form_len,
             "action=renew_cert&license_key=%s&machine_id=%s&csr=%s",
             client->license_key, mid, encoded_csr);

    curl_free(encoded_csr);

    ww_http_response *resp =
            ww_http_post_form(client, "api/activate_license.php", form_data);
    free(form_data);
    free(generated_csr);

    if (!resp)
        return NULL;

    cJSON *json = cJSON_Parse(resp->data);
    if (!json) {
        ww_set_error(client, "Failed to parse JSON response");
        ww_http_response_free(resp);
        return NULL;
    }

    ww_certificate_result *result = calloc(1, sizeof(ww_certificate_result));
    if (!result) {
        cJSON_Delete(json);
        ww_http_response_free(resp);
        return NULL;
    }

    result->raw_json = strdup(resp->data);
    result->success = cJSON_IsTrue(cJSON_GetObjectItem(json, "success"));
    result->certificate_id = ww_json_get_string(json, "serial");
    result->certificate_pem = ww_json_get_string(json, "certificate");
    result->expires = ww_json_get_string(json, "not_after");
    result->message = ww_json_get_string(json, "message");

    /* If successful, save the new certificate (replacing old one) */
    if (result->success && result->certificate_pem) {
        char *ca_pem = ww_json_get_string(json, "ca_certificate");
        char *fingerprint = ww_json_get_string(json, "fingerprint");
        char *serial = ww_json_get_string(json, "serial");
        char *not_after = ww_json_get_string(json, "not_after");

        char *mtls_endpoint = ww_json_get_string(json, "mtls_endpoint");
        if (fingerprint && serial) {
            /* Get current activation_id from cache (if available) for saving in
       * metadata */
            int32_t current_activation_id = 0;
            pthread_mutex_lock(&client->mutex);
            current_activation_id = client->heartbeat_activation_id;
            pthread_mutex_unlock(&client->mutex);

            ww_save_certificate(client, result->certificate_pem, ca_pem,
                                client->private_key_pem, fingerprint, serial,
                                not_after, mtls_endpoint, current_activation_id);

            if (client->mtls_endpoint)
                free(client->mtls_endpoint);
            client->mtls_endpoint = mtls_endpoint ? strdup(mtls_endpoint) : NULL;

            ww_log_debug(client,
                         "Certificate renewed and saved: serial=%s, fingerprint=%s",
                         serial, fingerprint);
        }

        free(ca_pem);
        free(fingerprint);
        free(serial);
        free(not_after);
        free(mtls_endpoint);
    }

    cJSON_Delete(json);
    ww_http_response_free(resp);
    return result;
}

ww_cert_status_result *
ww_license_check_certificate(ww_license_client *client,
                             const char *certificate_id) {
    if (!client || !certificate_id)
        return NULL;

    char endpoint[512];
    snprintf(
        endpoint, sizeof(endpoint),
        "api/activate_license.php?action=cert_status&license_key=%s&serial=%s",
        client->license_key, certificate_id);

    ww_http_response *resp = ww_http_get(client, endpoint);
    if (!resp)
        return NULL;

    cJSON *json = cJSON_Parse(resp->data);
    if (!json) {
        ww_set_error(client, "Failed to parse JSON response");
        ww_http_response_free(resp);
        return NULL;
    }

    ww_cert_status_result *result = calloc(1, sizeof(ww_cert_status_result));
    if (!result) {
        cJSON_Delete(json);
        ww_http_response_free(resp);
        return NULL;
    }

    result->raw_json = strdup(resp->data);
    result->valid = cJSON_IsTrue(cJSON_GetObjectItem(json, "valid"));
    result->status = ww_json_get_string(json, "status");
    result->certificate_id = ww_json_get_string(json, "serial");
    result->issued = ww_json_get_string(json, "issued");
    result->expires = ww_json_get_string(json, "expires");
    result->revoked = ww_json_get_string(json, "revoked");
    result->message = ww_json_get_string(json, "message");

    cJSON_Delete(json);
    ww_http_response_free(resp);
    return result;
}

ww_verify_signature_result *
ww_license_verify_signature(ww_license_client *client, const char *signature,
                            const char *payload) {
    if (!client || !signature || !payload)
        return NULL;

    const char *mid = client->machine_id;

    char form_data[4096];
    snprintf(
        form_data, sizeof(form_data),
        "action=verify_sig&license_key=%s&machine_id=%s&signature=%s&payload=%s",
        client->license_key, mid ? mid : "", signature, payload);

    ww_http_response *resp =
            ww_http_post_form(client, "api/activate_license.php", form_data);
    if (!resp)
        return NULL;

    cJSON *json = cJSON_Parse(resp->data);
    if (!json) {
        ww_set_error(client, "Failed to parse JSON response");
        ww_http_response_free(resp);
        return NULL;
    }

    ww_verify_signature_result *result =
            calloc(1, sizeof(ww_verify_signature_result));
    if (!result) {
        cJSON_Delete(json);
        ww_http_response_free(resp);
        return NULL;
    }

    result->raw_json = strdup(resp->data);
    result->valid = cJSON_IsTrue(cJSON_GetObjectItem(json, "success"));
    result->message = ww_json_get_string(json, "message");

    cJSON_Delete(json);
    ww_http_response_free(resp);
    return result;
}

ww_pins_result *ww_license_check_pins(ww_license_client *client,
                                      const char **pins, int pins_count) {
    if (!client || !pins || pins_count <= 0)
        return NULL;

    char endpoint[512];
    snprintf(endpoint, sizeof(endpoint),
             "api/activate_license.php?action=pins&license_key=%s",
             client->license_key);

    ww_http_response *resp = ww_http_get(client, endpoint);
    if (!resp)
        return NULL;

    cJSON *json = cJSON_Parse(resp->data);
    if (!json) {
        ww_set_error(client, "Failed to parse JSON response");
        ww_http_response_free(resp);
        return NULL;
    }

    ww_pins_result *result = calloc(1, sizeof(ww_pins_result));
    if (!result) {
        cJSON_Delete(json);
        ww_http_response_free(resp);
        return NULL;
    }

    result->raw_json = strdup(resp->data);
    result->match = cJSON_IsTrue(cJSON_GetObjectItem(json, "success"));
    result->message = ww_json_get_string(json, "message");

    const cJSON *pinning = cJSON_GetObjectItem(json, "pinning");
    if (cJSON_IsArray(pinning)) {
        result->actual_pins =
                ww_json_get_string_array(json, "pinning", &result->actual_pins_count);
    }

    result->expected_pins_count = pins_count;
    result->expected_pins = calloc(pins_count, sizeof(char *));
    for (int32_t i = 0; i < pins_count; i++) {
        if (pins[i])
            result->expected_pins[i] = strdup(pins[i]);
    }

    cJSON_Delete(json);
    ww_http_response_free(resp);
    return result;
}

// ═══════════════════════════════════════════════════════
// Utility Functions
// ═══════════════════════════════════════════════════════

char *ww_generate_machine_fingerprint(void) {
#ifdef __APPLE__
    /* Use SMBIOS hardware info on macOS */
    hw_info_t hw;
    if (hw_info_get(&hw) == 0 && hw.uuid[0]) {
        /* Hash IOPlatformUUID for privacy, format as UUID (8-4-4-4-12) */
        unsigned char hash[SHA256_DIGEST_LENGTH];
        SHA256((unsigned char *) hw.uuid, strlen(hw.uuid), hash);

        /* Format as UUID: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx (first 16 bytes of SHA-256) */
        char *fingerprint = malloc(37); /* 36 chars + null */
        if (fingerprint) {
            snprintf(fingerprint, 37,
                     "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                     hash[0], hash[1], hash[2], hash[3],
                     hash[4], hash[5], hash[6], hash[7],
                     hash[8], hash[9], hash[10], hash[11],
                     hash[12], hash[13], hash[14], hash[15]);
        }
        return fingerprint;
    }
#endif

    /* Fallback: use hostname */
    {
        struct utsname uts;
        if (uname(&uts) != 0)
            return strdup("unknown-machine");

        char *id = strdup(uts.nodename);
        /* Sanitize: replace special chars with hyphens */
        for (int32_t i = 0; id[i]; i++) {
            if (!isalnum(id[i]) && id[i] != '-' && id[i] != '_') {
                id[i] = '-';
            }
        }
        return id;
    }
}

const char *ww_get_sdk_version(void) { return WW_LICENSE_SDK_VERSION; }

// ═══════════════════════════════════════════════════════
// Memory Management
// ═══════════════════════════════════════════════════════

static void ww_free_string_array(char **arr, int count) {
    if (!arr)
        return;
    for (int32_t i = 0; i < count; i++)
        free(arr[i]);
    free(arr);
}

void ww_validation_result_free(ww_validation_result *result) {
    if (!result)
        return;
    free(result->status);
    free(result->license_key);
    free(result->plan);
    free(result->product);
    free(result->product_model);
    ww_free_string_array(result->modules, result->modules_count);
    free(result->created);
    free(result->expires);
    free(result->message);
    free(result->raw_json);
    free(result);
}

void ww_activation_result_free(ww_activation_result *result) {
    if (!result)
        return;
    free(result->license_key);
    free(result->product);
    free(result->plan);
    free(result->activated_version);
    ww_free_string_array(result->modules, result->modules_count);
    free(result->subscription_start);
    free(result->subscription_end);
    free(result->status);
    free(result->message);
    free(result->raw_json);
    free(result);
}

void ww_deactivation_result_free(ww_deactivation_result *result) {
    if (!result)
        return;
    free(result->license_key);
    free(result->message);
    free(result->raw_json);
    free(result);
}

void ww_check_result_free(ww_check_result *result) {
    if (!result)
        return;
    free(result->license_key);
    free(result->product);
    free(result->plan);
    free(result->status);
    free(result->subscription_start);
    free(result->subscription_end);
    ww_free_string_array(result->modules, result->modules_count);
    free(result->message);
    free(result->raw_json);
    free(result);
}

void ww_updates_result_free(ww_updates_result *result) {
    if (!result)
        return;
    free(result->latest_version);
    free(result->current_version);
    free(result->release_notes);
    free(result->download_url);
    free(result->message);
    free(result->raw_json);
    free(result);
}

void ww_versions_result_free(ww_versions_result *result) {
    if (!result)
        return;
    free(result->stable);
    free(result->beta);
    free(result->latest);
    free(result->message);
    free(result->raw_json);
    free(result);
}

/**
 * Check if heartbeat result contains a kill action from server.
 * Returns true if action=kill was received, false otherwise.
 */
static bool ww_heartbeat_is_kill_action(ww_heartbeat_result *result) {
    if (!result || !result->raw_json)
        return false;

    cJSON *json = cJSON_Parse(result->raw_json);
    if (!json)
        return false;

    /* Check for action field at top level or in heartbeat object */
    cJSON *action_item = cJSON_GetObjectItem(json, "action");
    if (!action_item) {
        const cJSON *heartbeat_obj = cJSON_GetObjectItem(json, "heartbeat");
        if (heartbeat_obj) {
            action_item = cJSON_GetObjectItem(heartbeat_obj, "action");
        }
    }

    bool is_kill = false;
    if (action_item && cJSON_IsString(action_item)) {
        is_kill = (strcmp(action_item->valuestring, "kill") == 0);
    }

    cJSON_Delete(json);
    return is_kill;
}

void ww_heartbeat_result_free(ww_heartbeat_result *result) {
    if (!result)
        return;
    free(result->status);
    free(result->message);
    free(result->grace_deadline);
    free(result->raw_json);
    free(result);
}

void ww_certificate_result_free(ww_certificate_result *result) {
    if (!result)
        return;
    free(result->certificate_id);
    free(result->certificate_pem);
    free(result->expires);
    free(result->message);
    free(result->raw_json);
    free(result);
}

void ww_cert_status_result_free(ww_cert_status_result *result) {
    if (!result)
        return;
    free(result->status);
    free(result->certificate_id);
    free(result->issued);
    free(result->expires);
    free(result->revoked);
    free(result->message);
    free(result->raw_json);
    free(result);
}

void ww_verify_signature_result_free(ww_verify_signature_result *result) {
    if (!result)
        return;
    free(result->message);
    free(result->raw_json);
    free(result);
}

void ww_pins_result_free(ww_pins_result *result) {
    if (!result)
        return;
    ww_free_string_array(result->expected_pins, result->expected_pins_count);
    ww_free_string_array(result->actual_pins, result->actual_pins_count);
    free(result->message);
    free(result->raw_json);
    free(result);
}

#ifdef WW_TESTING
/* Test-only wrappers exposing internal functionality to unit tests */
bool ww_test_load_certificate(ww_license_client *client) {
    return ww_load_certificate(client);
}

int32_t ww_test_setup_mtls_cert(CURL *curl, ww_license_client *client) {
    return ww_setup_mtls_cert(curl, client);
}

const char *ww_license_client_get_certificate_pem(ww_license_client *client) {
    return client ? client->certificate_pem : NULL;
}

const char *ww_license_client_get_private_key_pem(ww_license_client *client) {
    return client ? client->private_key_pem : NULL;
}

const char *ww_license_client_get_mtls_endpoint(ww_license_client *client) {
    return client ? client->mtls_endpoint : NULL;
}
#endif