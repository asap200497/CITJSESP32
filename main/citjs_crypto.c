
#include "citjs_crypto.h"
#include "esp_log.h"
#include <stdbool.h>
#include <string.h>
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

static const char *TAG = "CITJS_CRYPTO";

// ==========================================
// GENERATE DEVICE IDENTITY
// ==========================================

static psa_status_t generate_identity(void)
{
    psa_key_attributes_t attributes =
        PSA_KEY_ATTRIBUTES_INIT;

    psa_set_key_id(
        &attributes,
        CITJS_IDENTITY_KEY_ID
    );

    psa_set_key_lifetime(
        &attributes,
        PSA_KEY_LIFETIME_PERSISTENT
    );

    psa_set_key_type(
        &attributes,
        PSA_KEY_TYPE_ECC_KEY_PAIR(
            PSA_ECC_FAMILY_SECP_R1
        )
    );

    psa_set_key_bits(
        &attributes,
        CITJS_ECC_KEY_BITS
    );

    psa_set_key_usage_flags(
        &attributes,
        PSA_KEY_USAGE_SIGN_HASH |
        PSA_KEY_USAGE_VERIFY_HASH
    );

    psa_set_key_algorithm(
        &attributes,
        PSA_ALG_ECDSA(PSA_ALG_SHA_256)
    );

    psa_key_id_t key_id = 0;

    psa_status_t status = psa_generate_key(
        &attributes,
        &key_id
    );

    psa_reset_key_attributes(&attributes);

    if (status != PSA_SUCCESS) {
        ESP_LOGE(
            TAG,
            "Key generation failed: %ld",
            (long)status
        );

        return status;
    }

    ESP_LOGI(TAG, "Device identity generated");

    return PSA_SUCCESS;
}

// ==========================================
// EXPORT PUBLIC KEY
// ==========================================

psa_status_t citjs_crypto_get_public_key(
    uint8_t *buffer,
    size_t buffer_size,
    size_t *key_length
)
{
    return psa_export_public_key(
        CITJS_IDENTITY_KEY_ID,
        buffer,
        buffer_size,
        key_length
    );
}

// ==========================================
// VALIDATE KEY ATTRIBUTES
// ==========================================

static bool validate_identity(
    const psa_key_attributes_t *attributes
)
{
    psa_key_usage_t usage =
        psa_get_key_usage_flags(attributes);

    psa_key_usage_t required_usage =
        PSA_KEY_USAGE_SIGN_HASH |
        PSA_KEY_USAGE_VERIFY_HASH;

    psa_key_usage_t allowed_usage =
        required_usage |
        PSA_KEY_USAGE_SIGN_MESSAGE |
        PSA_KEY_USAGE_VERIFY_MESSAGE;

    ESP_LOGI(TAG, "Existing key attributes:");

    ESP_LOGI(
        TAG, "Type: 0x%08lX",
        (unsigned long)psa_get_key_type(attributes)
    );

    ESP_LOGI(
        TAG, "Bits: %u",
        (unsigned int)psa_get_key_bits(attributes)
    );

    ESP_LOGI(
        TAG, "Lifetime: 0x%08lX",
        (unsigned long)psa_get_key_lifetime(attributes)
    );

    ESP_LOGI(
        TAG, "Algorithm: 0x%08lX",
        (unsigned long)psa_get_key_algorithm(attributes)
    );

    ESP_LOGI(
        TAG, "Usage: 0x%08lX",
        (unsigned long)usage
    );

    return
        psa_get_key_type(attributes) ==
            PSA_KEY_TYPE_ECC_KEY_PAIR(
                PSA_ECC_FAMILY_SECP_R1
            ) &&

        psa_get_key_bits(attributes) ==
            CITJS_ECC_KEY_BITS &&

        psa_get_key_lifetime(attributes) ==
            PSA_KEY_LIFETIME_PERSISTENT &&

        psa_get_key_algorithm(attributes) ==
            PSA_ALG_ECDSA(PSA_ALG_SHA_256) &&

        (usage & required_usage) ==
            required_usage &&

        (usage & ~allowed_usage) == 0;
}

// ==========================================
// CRYPTOGRAPHIC SELF-TEST
// ==========================================

static psa_status_t citjs_crypto_selftest(void)
{
    psa_status_t status;

    ESP_LOGI(
        TAG,
        "Starting cryptographic self-tests"
    );

    // Generate random challenge

    uint8_t challenge[32];

    status = psa_generate_random(
        challenge,
        sizeof(challenge)
    );

    if (status != PSA_SUCCESS) {
        ESP_LOGE(
            TAG,
            "Random generation failed: %ld",
            (long)status
        );

        return status;
    }

    // Generate ECDSA signature

    uint8_t signature[64];
    size_t signature_length = 0;

    status = psa_sign_message(
        CITJS_IDENTITY_KEY_ID,
        PSA_ALG_ECDSA(PSA_ALG_SHA_256),
        challenge,
        sizeof(challenge),
        signature,
        sizeof(signature),
        &signature_length
    );

    if (status != PSA_SUCCESS) {
        ESP_LOGE(
            TAG,
            "Signature generation failed: %ld",
            (long)status
        );

        return status;
    }

    if (signature_length != sizeof(signature)) {
        return PSA_ERROR_DATA_INVALID;
    }

    ESP_LOGI(
        TAG,
        "ECDSA signature generated: %u bytes",
        (unsigned int)signature_length
    );

    // Verify valid signature

    status = psa_verify_message(
        CITJS_IDENTITY_KEY_ID,
        PSA_ALG_ECDSA(PSA_ALG_SHA_256),
        challenge,
        sizeof(challenge),
        signature,
        signature_length
    );

    if (status != PSA_SUCCESS) {
        ESP_LOGE(
            TAG,
            "Signature verification failed: %ld",
            (long)status
        );

        return status;
    }

    ESP_LOGI(
        TAG,
        "ECDSA verification successful"
    );

    // Modify challenge and verify rejection

    challenge[0] ^= 0x01;

    status = psa_verify_message(
        CITJS_IDENTITY_KEY_ID,
        PSA_ALG_ECDSA(PSA_ALG_SHA_256),
        challenge,
        sizeof(challenge),
        signature,
        signature_length
    );

    if (status != PSA_ERROR_INVALID_SIGNATURE) {
        ESP_LOGE(
            TAG,
            "Unexpected verification result: %ld",
            (long)status
        );

        return PSA_ERROR_BAD_STATE;
    }

    ESP_LOGI(
        TAG,
        "Modified challenge correctly rejected"
    );

    // Verify private key export is prohibited

    uint8_t private_key[32] = {0};
    size_t private_key_length = 0;

    status = psa_export_key(
        CITJS_IDENTITY_KEY_ID,
        private_key,
        sizeof(private_key),
        &private_key_length
    );

    // Clear temporary private key buffer

    volatile uint8_t *p = private_key;

    for (size_t i = 0; i < sizeof(private_key); i++) {
        p[i] = 0;
    }

    if (status != PSA_ERROR_NOT_PERMITTED) {
        ESP_LOGE(
            TAG,
            "Unexpected export status: %ld",
            (long)status
        );

        return PSA_ERROR_BAD_STATE;
    }

    ESP_LOGI(
        TAG,
        "Private key export correctly denied"
    );

    ESP_LOGI(
        TAG,
        "All cryptographic self-tests passed"
    );

    return PSA_SUCCESS;
}

static psa_status_t generate_ecdh_key(
    psa_key_id_t *key_id
)
{
    psa_key_attributes_t attributes =
        PSA_KEY_ATTRIBUTES_INIT;

    psa_set_key_type(
        &attributes,
        PSA_KEY_TYPE_ECC_KEY_PAIR(
            PSA_ECC_FAMILY_SECP_R1
        )
    );

    psa_set_key_bits(&attributes, 256);

    psa_set_key_lifetime(
        &attributes,
        PSA_KEY_LIFETIME_VOLATILE
    );

    psa_set_key_usage_flags(
        &attributes,
        PSA_KEY_USAGE_DERIVE
    );

    psa_set_key_algorithm(
        &attributes,
        PSA_ALG_ECDH
    );

    psa_status_t status = psa_generate_key(
        &attributes,
        key_id
    );

    psa_reset_key_attributes(&attributes);

    return status;
}

static psa_status_t citjs_ecdh_selftest(void)
{
    psa_status_t status;

    psa_key_id_t key_a = 0;
    psa_key_id_t key_b = 0;

    uint8_t public_a[65];
    uint8_t public_b[65];

    size_t public_a_length = 0;
    size_t public_b_length = 0;

    uint8_t secret_a[32] = {0};
    uint8_t secret_b[32] = {0};

    size_t secret_a_length = 0;
    size_t secret_b_length = 0;

    ESP_LOGI(TAG, "Starting ECDH self-test");

    // Generate two independent key pairs

    status = generate_ecdh_key(&key_a);

    if (status != PSA_SUCCESS)
        goto cleanup;

    status = generate_ecdh_key(&key_b);

    if (status != PSA_SUCCESS)
        goto cleanup;

    ESP_LOGI(TAG, "ECDH key pairs generated");

    // Export public keys

    status = psa_export_public_key(
        key_a,
        public_a,
        sizeof(public_a),
        &public_a_length
    );

    if (status != PSA_SUCCESS)
        goto cleanup;

    status = psa_export_public_key(
        key_b,
        public_b,
        sizeof(public_b),
        &public_b_length
    );

    if (status != PSA_SUCCESS)
        goto cleanup;

    if (public_a_length != 65 ||
        public_b_length != 65) {

        status = PSA_ERROR_DATA_INVALID;
        goto cleanup;
    }

    ESP_LOGI(TAG, "Both public keys exported");

    // Party A calculates the shared secret

    status = psa_raw_key_agreement(
        PSA_ALG_ECDH,
        key_a,
        public_b,
        public_b_length,
        secret_a,
        sizeof(secret_a),
        &secret_a_length
    );

    if (status != PSA_SUCCESS)
        goto cleanup;

    // Party B calculates the shared secret

    status = psa_raw_key_agreement(
        PSA_ALG_ECDH,
        key_b,
        public_a,
        public_a_length,
        secret_b,
        sizeof(secret_b),
        &secret_b_length
    );

    if (status != PSA_SUCCESS)
        goto cleanup;

    ESP_LOGI(TAG, "Shared secrets calculated");

    // Compare results

    if (secret_a_length != 32 ||
        secret_b_length != 32 ||
        memcmp(secret_a, secret_b, 32) != 0) {

        status = PSA_ERROR_DATA_INVALID;
        goto cleanup;
    }

    ESP_LOGI(TAG, "Shared secrets MATCH");
    ESP_LOGI(TAG, "ECDH SELF-TEST PASSED");

    status = PSA_SUCCESS;

cleanup:

    // Clear temporary shared secrets

    volatile uint8_t *a = secret_a;
    volatile uint8_t *b = secret_b;

    for (size_t i = 0; i < 32; i++) {
        a[i] = 0;
        b[i] = 0;
    }

    // Destroy temporary key pairs

    if (key_a != 0) {
        psa_status_t rc = psa_destroy_key(key_a);
        if (status == PSA_SUCCESS)
            status = rc;
    }

    if (key_b != 0) {
        psa_status_t rc = psa_destroy_key(key_b);
        if (status == PSA_SUCCESS)
            status = rc;
    }

    if (status != PSA_SUCCESS) {

        ESP_LOGE(
            TAG,
            "ECDH self-test failed: %ld",
            (long)status
        );
    }

    return status;
}

static psa_status_t citjs_hkdf_selftest(void)
{
    psa_status_t status;

    psa_key_derivation_operation_t operation =
        PSA_KEY_DERIVATION_OPERATION_INIT;

    uint8_t ikm[22];

    memset(ikm, 0x0B, sizeof(ikm));

    const uint8_t salt[] = {
        0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B,
        0x0C
    };

    const uint8_t info[] = {
        0xF0, 0xF1, 0xF2, 0xF3,
        0xF4, 0xF5, 0xF6, 0xF7,
        0xF8, 0xF9
    };

    const uint8_t expected[42] = {
        0x3C, 0xB2, 0x5F, 0x25,
        0xFA, 0xAC, 0xD5, 0x7A,
        0x90, 0x43, 0x4F, 0x64,
        0xD0, 0x36, 0x2F, 0x2A,
        0x2D, 0x2D, 0x0A, 0x90,
        0xCF, 0x1A, 0x5A, 0x4C,
        0x5D, 0xB0, 0x2D, 0x56,
        0xEC, 0xC4, 0xC5, 0xBF,
        0x34, 0x00, 0x72, 0x08,
        0xD5, 0xB8, 0x87, 0x18,
        0x58, 0x65
    };

    uint8_t output[42];

    ESP_LOGI(TAG, "Starting HKDF-SHA256 self-test");

    status = psa_key_derivation_setup(
        &operation,
        PSA_ALG_HKDF(PSA_ALG_SHA_256)
    );

    if (status != PSA_SUCCESS)
        goto cleanup;

    // Salt

    status = psa_key_derivation_input_bytes(
        &operation,
        PSA_KEY_DERIVATION_INPUT_SALT,
        salt,
        sizeof(salt)
    );

    if (status != PSA_SUCCESS)
        goto cleanup;

    // Input key material

    status = psa_key_derivation_input_bytes(
        &operation,
        PSA_KEY_DERIVATION_INPUT_SECRET,
        ikm,
        sizeof(ikm)
    );

    if (status != PSA_SUCCESS)
        goto cleanup;

    // Context information

    status = psa_key_derivation_input_bytes(
        &operation,
        PSA_KEY_DERIVATION_INPUT_INFO,
        info,
        sizeof(info)
    );

    if (status != PSA_SUCCESS)
        goto cleanup;

    // Derive output

    status = psa_key_derivation_output_bytes(
        &operation,
        output,
        sizeof(output)
    );

    if (status != PSA_SUCCESS)
        goto cleanup;

    // Compare against RFC 5869

    if (memcmp(
            output,
            expected,
            sizeof(expected)
        ) != 0) {

        ESP_LOGE(TAG, "HKDF test vector mismatch");

        status = PSA_ERROR_DATA_INVALID;

        goto cleanup;
    }

    ESP_LOGI(TAG, "RFC 5869 test vector MATCH");
    ESP_LOGI(TAG, "HKDF-SHA256 SELF-TEST PASSED");

cleanup:

    psa_key_derivation_abort(&operation);

    if (status != PSA_SUCCESS) {

        ESP_LOGE(
            TAG,
            "HKDF self-test failed: %ld",
            (long)status
        );
    }

    return status;
}


static psa_status_t citjs_aes_gcm_selftest(void)
{
    psa_status_t status;

    psa_key_id_t key_id = 0;

    psa_key_attributes_t attributes =
        PSA_KEY_ATTRIBUTES_INIT;

    uint8_t nonce[12];

    uint8_t plaintext[32] = {0};
    uint8_t ciphertext[48] = {0};
    uint8_t decrypted[32] = {0};

    uint8_t aad[] = "CITJS-PROVISIONING-V1";

    size_t ciphertext_length = 0;
    size_t decrypted_length = 0;

    ESP_LOGI(TAG, "Starting AES-256-GCM self-test");

    // Generate temporary AES-256 key

    psa_set_key_type(
        &attributes,
        PSA_KEY_TYPE_AES
    );

    psa_set_key_bits(
        &attributes,
        256
    );

    psa_set_key_lifetime(
        &attributes,
        PSA_KEY_LIFETIME_VOLATILE
    );

    psa_set_key_usage_flags(
        &attributes,
        PSA_KEY_USAGE_ENCRYPT |
        PSA_KEY_USAGE_DECRYPT
    );

    psa_set_key_algorithm(
        &attributes,
        PSA_ALG_GCM
    );

    status = psa_generate_key(
        &attributes,
        &key_id
    );

    psa_reset_key_attributes(&attributes);

    if (status != PSA_SUCCESS)
        goto cleanup;

    ESP_LOGI(TAG, "AES-256 transport key generated");

    // Generate a fresh IV

    status = psa_generate_random(
        nonce,
        sizeof(nonce)
    );

    if (status != PSA_SUCCESS)
        goto cleanup;

    // Simulate an operational key

    status = psa_generate_random(
        plaintext,
        sizeof(plaintext)
    );

    if (status != PSA_SUCCESS)
        goto cleanup;

    // Encrypt operational key

    status = psa_aead_encrypt(
        key_id,
        PSA_ALG_GCM,
        nonce,
        sizeof(nonce),
        aad,
        sizeof(aad) - 1,
        plaintext,
        sizeof(plaintext),
        ciphertext,
        sizeof(ciphertext),
        &ciphertext_length
    );

    if (status != PSA_SUCCESS)
        goto cleanup;

    if (ciphertext_length != sizeof(ciphertext)) {

        status = PSA_ERROR_DATA_INVALID;

        goto cleanup;
    }

    ESP_LOGI(
        TAG,
        "Encrypted payload: %u bytes",
        (unsigned int)ciphertext_length
    );

    // Decrypt operational key

    status = psa_aead_decrypt(
        key_id,
        PSA_ALG_GCM,
        nonce,
        sizeof(nonce),
        aad,
        sizeof(aad) - 1,
        ciphertext,
        ciphertext_length,
        decrypted,
        sizeof(decrypted),
        &decrypted_length
    );

    if (status != PSA_SUCCESS)
        goto cleanup;

    // Compare original and decrypted keys

    if (decrypted_length != sizeof(plaintext) ||
        memcmp(
            plaintext,
            decrypted,
            sizeof(plaintext)
        ) != 0) {

        status = PSA_ERROR_DATA_INVALID;

        goto cleanup;
    }

    ESP_LOGI(TAG, "AES-GCM decryption successful");
    ESP_LOGI(TAG, "Original and decrypted data MATCH");

    // Tamper test 1: modify ciphertext

    ciphertext[0] ^= 0x01;

    status = psa_aead_decrypt(
        key_id,
        PSA_ALG_GCM,
        nonce,
        sizeof(nonce),
        aad,
        sizeof(aad) - 1,
        ciphertext,
        ciphertext_length,
        decrypted,
        sizeof(decrypted),
        &decrypted_length
    );

    if (status != PSA_ERROR_INVALID_SIGNATURE) {

        ESP_LOGE(TAG, "Ciphertext tamper test failed");

        status = PSA_ERROR_BAD_STATE;

        goto cleanup;
    }

    ESP_LOGI(TAG, "Modified ciphertext correctly rejected");

    // Restore ciphertext

    ciphertext[0] ^= 0x01;

    // Tamper test 2: modify authenticated context

    aad[0] ^= 0x01;

    status = psa_aead_decrypt(
        key_id,
        PSA_ALG_GCM,
        nonce,
        sizeof(nonce),
        aad,
        sizeof(aad) - 1,
        ciphertext,
        ciphertext_length,
        decrypted,
        sizeof(decrypted),
        &decrypted_length
    );

    if (status != PSA_ERROR_INVALID_SIGNATURE) {

        ESP_LOGE(TAG, "AAD tamper test failed");

        status = PSA_ERROR_BAD_STATE;

        goto cleanup;
    }

    ESP_LOGI(TAG, "Modified AAD correctly rejected");

    status = PSA_SUCCESS;

cleanup:

    // Clear temporary secret material

    volatile uint8_t *p = plaintext;
    volatile uint8_t *d = decrypted;

    for (size_t i = 0; i < sizeof(plaintext); i++) {
        p[i] = 0;
        d[i] = 0;
    }

    if (key_id != 0) {

        psa_status_t rc = psa_destroy_key(key_id);

        if (status == PSA_SUCCESS)
            status = rc;
    }

    if (status == PSA_SUCCESS) {

        ESP_LOGI(TAG, "AES-256-GCM SELF-TEST PASSED");

    } else {

        ESP_LOGE(
            TAG,
            "AES-GCM self-test failed: %ld",
            (long)status
        );
    }

    return status;
}



static psa_status_t citjs_verify_server_signature(
    const uint8_t *message,
    size_t message_length,
    const uint8_t *signature,
    size_t signature_length
)
{
    psa_status_t status;
    psa_key_id_t key_id = 0;

    if (!message ||
        message_length == 0 ||
        !signature ||
        signature_length != 64) {

        return PSA_ERROR_INVALID_ARGUMENT;
    }

    psa_key_attributes_t attributes =
        PSA_KEY_ATTRIBUTES_INIT;

    psa_set_key_type(
        &attributes,
        PSA_KEY_TYPE_ECC_PUBLIC_KEY(
            PSA_ECC_FAMILY_SECP_R1
        )
    );

    psa_set_key_bits(&attributes, 256);

    psa_set_key_lifetime(
        &attributes,
        PSA_KEY_LIFETIME_VOLATILE
    );

    psa_set_key_usage_flags(
        &attributes,
        PSA_KEY_USAGE_VERIFY_MESSAGE
    );

    psa_set_key_algorithm(
        &attributes,
        PSA_ALG_ECDSA(PSA_ALG_SHA_256)
    );

    status = psa_import_key(
        &attributes,
        CITJS_SERVER_PUBLIC_KEY,
        sizeof(CITJS_SERVER_PUBLIC_KEY),
        &key_id
    );

    psa_reset_key_attributes(&attributes);

    if (status != PSA_SUCCESS) {

        ESP_LOGE(
            TAG,
            "Server public key import failed: %ld",
            (long)status
        );

        return status;
    }

    status = psa_verify_message(
        key_id,
        PSA_ALG_ECDSA(PSA_ALG_SHA_256),
        message,
        message_length,
        signature,
        signature_length
    );

    psa_status_t cleanup_status =
        psa_destroy_key(key_id);

    if (status == PSA_SUCCESS)
        status = cleanup_status;

    return status;
}

static psa_status_t citjs_server_selftest(void)
{
    ESP_LOGI(
        TAG,
        "Starting server authentication self-test"
    );

    psa_status_t status =
        citjs_verify_server_signature(
            CITJS_SERVER_TEST_MESSAGE,
            sizeof(CITJS_SERVER_TEST_MESSAGE),
            CITJS_SERVER_TEST_SIGNATURE,
            sizeof(CITJS_SERVER_TEST_SIGNATURE)
        );

    if (status != PSA_SUCCESS) {

        ESP_LOGE(
            TAG,
            "HSM signature verification failed: %ld",
            (long)status
        );

        return status;
    }

    ESP_LOGI(
        TAG,
        "HSM signature verification successful"
    );

    // Negative test

    uint8_t modified_message[
        sizeof(CITJS_SERVER_TEST_MESSAGE)
    ];

    memcpy(
        modified_message,
        CITJS_SERVER_TEST_MESSAGE,
        sizeof(modified_message)
    );

    modified_message[0] ^= 0x01;

    status = citjs_verify_server_signature(
        modified_message,
        sizeof(modified_message),
        CITJS_SERVER_TEST_SIGNATURE,
        sizeof(CITJS_SERVER_TEST_SIGNATURE)
    );

    if (status != PSA_ERROR_INVALID_SIGNATURE) {

        ESP_LOGE(
            TAG,
            "Server signature tamper test failed"
        );

        return PSA_ERROR_BAD_STATE;
    }

    ESP_LOGI(
        TAG,
        "Modified server message correctly rejected"
    );

    ESP_LOGI(
        TAG,
        "SERVER AUTHENTICATION SELF-TEST PASSED"
    );

    return PSA_SUCCESS;
}


// ==========================================
// DEVELOPMENT PROVISIONING SESSION
// ==========================================
//
// The session holds volatile PSA keys and public transcript data.
// All transitions and timer cleanup share the same mutex.
// No operational key is installed in this implementation.

static SemaphoreHandle_t provision_mutex;
static esp_timer_handle_t provision_timer;

typedef enum {
    PROVISION_IDLE = 0,
    PROVISION_HELLO_GENERATED,
    PROVISION_WAITING_SERVER_PROOF,
    PROVISION_MUTUALLY_AUTHENTICATED
} provision_phase_t;

static struct {
    psa_key_id_t ecdh_key;
    psa_key_id_t transport_key;
    psa_key_id_t confirmation_key;
    provision_phase_t phase;
    int64_t deadline_us;
    uint8_t hello[CITJS_PROVISION_HELLO_SIZE];
    uint8_t session_id[16];
    uint8_t transcript_hash[32];
} provision_session;

// Keep failed-to-destroy handles so a later abort can retry.
static psa_status_t provision_destroy_key(psa_key_id_t *key)
{
    if (*key == 0)
        return PSA_SUCCESS;

    psa_status_t rc = psa_destroy_key(*key);
    if (rc == PSA_SUCCESS || rc == PSA_ERROR_INVALID_HANDLE) {
        *key = 0;
        return PSA_SUCCESS;
    }
    ESP_LOGE(TAG, "Provisioning key destruction failed: %ld", (long)rc);
    return rc;
}

// Must be called with provision_mutex held.
static psa_status_t provision_clear_locked(void)
{
    bool was_active = provision_session.phase != PROVISION_IDLE ||
        provision_session.ecdh_key != 0 ||
        provision_session.transport_key != 0 ||
        provision_session.confirmation_key != 0;

    // Invalidate permissions BEFORE attempting key destruction.
    provision_session.phase = PROVISION_IDLE;
    provision_session.deadline_us = 0;
    memset(provision_session.hello, 0, sizeof(provision_session.hello));
    memset(provision_session.session_id, 0, sizeof(provision_session.session_id));
    memset(provision_session.transcript_hash, 0, sizeof(provision_session.transcript_hash));

    if (provision_timer != NULL)
        (void)esp_timer_stop(provision_timer);

    psa_status_t rc = provision_destroy_key(&provision_session.ecdh_key);
    psa_status_t transport_rc = provision_destroy_key(&provision_session.transport_key);
    psa_status_t confirm_rc = provision_destroy_key(&provision_session.confirmation_key);
    if (rc == PSA_SUCCESS) rc = transport_rc;
    if (rc == PSA_SUCCESS) rc = confirm_rc;
    if (was_active && rc == PSA_SUCCESS)
        ESP_LOGI(TAG, "Provisioning session cleared");
    return rc;
}

static void provision_expiry_callback(void *arg)
{
    (void)arg;

    if (xSemaphoreTake(provision_mutex, portMAX_DELAY) != pdTRUE)
        return;

    // An earlier timer callback may already be queued when a session
    // is replaced. Never clear a newer session before its deadline.
    if (provision_session.deadline_us != 0 &&
        esp_timer_get_time() >= provision_session.deadline_us) {

        ESP_LOGI(TAG, "Provisioning session expired");
        (void)provision_clear_locked();
    }

    xSemaphoreGive(provision_mutex);
}

static psa_status_t provision_session_init(void)
{
    if (provision_mutex != NULL && provision_timer != NULL)
        return PSA_SUCCESS;

    provision_mutex = xSemaphoreCreateMutex();

    if (provision_mutex == NULL)
        return PSA_ERROR_INSUFFICIENT_MEMORY;

    const esp_timer_create_args_t timer_args = {
        .callback = provision_expiry_callback,
        .name = "citjs_provision"
    };

    if (esp_timer_create(&timer_args, &provision_timer) != ESP_OK) {
        vSemaphoreDelete(provision_mutex);
        provision_mutex = NULL;
        provision_timer = NULL;
        ESP_LOGE(TAG, "Provisioning timer initialization failed");
        return PSA_ERROR_BAD_STATE;
    }

    ESP_LOGI(TAG, "Provisioning session manager ready");
    return PSA_SUCCESS;
}

psa_status_t citjs_crypto_provision_abort(void)
{
    if (provision_mutex == NULL)
        return PSA_SUCCESS;

    if (xSemaphoreTake(provision_mutex, portMAX_DELAY) != pdTRUE)
        return PSA_ERROR_BAD_STATE;

    psa_status_t status = provision_clear_locked();

    xSemaphoreGive(provision_mutex);
    return status;
}

psa_status_t citjs_crypto_provision_begin(
    const uint8_t factory_mac[CITJS_PROVISION_MAC_SIZE],
    uint8_t *hello,
    size_t hello_capacity,
    size_t *hello_length
)
{
    // ECDSA signs ASCII context (without NUL), then the intended
    // server's 65-byte public key, then MAC || nonce || ephemeral key.
    static const uint8_t context[] = "CITJS-PROVISION-DEVICE-HELLO-V1";

    uint8_t message[sizeof(context) - 1
                    + sizeof(CITJS_SERVER_PUBLIC_KEY)
                    + CITJS_PROVISION_SIGNATURE_OFFSET];

    size_t public_key_length = 0;
    size_t signature_length = 0;

    psa_status_t status;

    if (hello_length == NULL)
        return PSA_ERROR_INVALID_ARGUMENT;

    *hello_length = 0;

    if (factory_mac == NULL || hello == NULL)
        return PSA_ERROR_INVALID_ARGUMENT;

    if (hello_capacity < CITJS_PROVISION_HELLO_SIZE)
        return PSA_ERROR_BUFFER_TOO_SMALL;

    if (provision_mutex == NULL || provision_timer == NULL)
        return PSA_ERROR_BAD_STATE;

    if (xSemaphoreTake(provision_mutex, portMAX_DELAY) != pdTRUE)
        return PSA_ERROR_BAD_STATE;

    // Do not silently replace an active session.
    if (provision_session.deadline_us != 0 &&
        esp_timer_get_time() < provision_session.deadline_us) {

        xSemaphoreGive(provision_mutex);
        return PSA_ERROR_ALREADY_EXISTS;
    }

    status = provision_clear_locked();

    if (status != PSA_SUCCESS)
        goto done;

    status = generate_ecdh_key(&provision_session.ecdh_key);

    if (status != PSA_SUCCESS)
        goto failure;

    uint8_t *data = provision_session.hello;

    memcpy(data + CITJS_PROVISION_MAC_OFFSET,
           factory_mac, CITJS_PROVISION_MAC_SIZE);

    status = psa_generate_random(
        data + CITJS_PROVISION_NONCE_OFFSET,
        CITJS_PROVISION_NONCE_SIZE
    );

    if (status != PSA_SUCCESS)
        goto failure;

    status = psa_export_public_key(
        provision_session.ecdh_key,
        data + CITJS_PROVISION_ECDH_OFFSET,
        CITJS_PUBLIC_KEY_SIZE,
        &public_key_length
    );

    if (status != PSA_SUCCESS)
        goto failure;

    if (public_key_length != CITJS_PUBLIC_KEY_SIZE ||
        data[CITJS_PROVISION_ECDH_OFFSET] != 0x04) {

        status = PSA_ERROR_DATA_INVALID;
        goto failure;
    }

    memcpy(message, context, sizeof(context) - 1);
    memcpy(message + sizeof(context) - 1,
           CITJS_SERVER_PUBLIC_KEY, sizeof(CITJS_SERVER_PUBLIC_KEY));
    memcpy(message + sizeof(context) - 1 + sizeof(CITJS_SERVER_PUBLIC_KEY),
           data, CITJS_PROVISION_SIGNATURE_OFFSET);

    status = psa_sign_message(
        CITJS_IDENTITY_KEY_ID,
        PSA_ALG_ECDSA(PSA_ALG_SHA_256),
        message,
        sizeof(message),
        data + CITJS_PROVISION_SIGNATURE_OFFSET,
        CITJS_SIGNATURE_SIZE,
        &signature_length
    );

    if (status != PSA_SUCCESS)
        goto failure;

    if (signature_length != CITJS_SIGNATURE_SIZE) {
        status = PSA_ERROR_DATA_INVALID;
        goto failure;
    }

    provision_session.deadline_us =
        esp_timer_get_time() + (int64_t)CITJS_PROVISION_TIMEOUT_US;

    if (esp_timer_start_once(provision_timer,
                             CITJS_PROVISION_TIMEOUT_US) != ESP_OK) {

        status = PSA_ERROR_BAD_STATE;
        goto failure;
    }

    provision_session.phase = PROVISION_HELLO_GENERATED;
    memcpy(hello, data, CITJS_PROVISION_HELLO_SIZE);
    *hello_length = CITJS_PROVISION_HELLO_SIZE;

    ESP_LOGI(TAG, "PROVISION_BEGIN: ephemeral P-256 key generated");
    ESP_LOGI(TAG, "Signed device hello: %u bytes; expires in 60 seconds",
             (unsigned int)*hello_length);

    status = PSA_SUCCESS;
    goto done;

failure:
    ESP_LOGE(TAG, "PROVISION_BEGIN failed: %ld", (long)status);
    (void)provision_clear_locked();

done:
    xSemaphoreGive(provision_mutex);
    return status;
}

// The caller holds the session mutex until all intermediate secrets are cleared.
static void provision_wipe(void *buffer, size_t length)
{
    volatile uint8_t *p = buffer;
    while (length--) *p++ = 0;
}

static psa_status_t provision_hkdf(
    const uint8_t secret[32], const uint8_t salt[32],
    const uint8_t *info, size_t info_length, uint8_t output[32])
{
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_status_t rc = psa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_256));
    if (rc == PSA_SUCCESS)
        rc = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT, salt, 32);
    if (rc == PSA_SUCCESS)
        rc = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SECRET, secret, 32);
    if (rc == PSA_SUCCESS)
        rc = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO, info, info_length);
    if (rc == PSA_SUCCESS)
        rc = psa_key_derivation_output_bytes(&op, output, 32);
    psa_status_t abort_rc = psa_key_derivation_abort(&op);
    return rc == PSA_SUCCESS ? abort_rc : rc;
}

psa_status_t citjs_crypto_provision_confirm(
    const uint8_t *server, size_t server_length,
    uint8_t *proof, size_t proof_capacity, size_t *proof_length)
{
    static const uint8_t context[] = "CITJS-PROVISION-SERVER-HELLO-V1";
    static const uint8_t transport_info[] = "CITJS-PROVISION-TRANSPORT-V1";
    static const uint8_t confirm_info[] = "CITJS-PROVISION-CONFIRM-V1";
    static const uint8_t proof_context[] = "CITJS-PROVISION-DEVICE-PROOF-V1";
    uint8_t transcript[sizeof(context)-1 + sizeof(CITJS_SERVER_PUBLIC_KEY)
                       + CITJS_PROVISION_HELLO_SIZE + CITJS_PROVISION_SERVER_SIZE];
    uint8_t hash[32] = {0}, secret[32] = {0}, transport[32] = {0}, confirm[32] = {0};
    uint8_t proof_message[sizeof(proof_context)-1 + 32];
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    size_t actual = 0;
    psa_status_t rc = PSA_ERROR_BAD_STATE;
    if (!proof_length) return PSA_ERROR_INVALID_ARGUMENT;
    *proof_length = 0;
    if (!server || server_length != CITJS_PROVISION_SERVER_SIZE ||
        !proof || proof_capacity < CITJS_PROVISION_PROOF_SIZE)
        return PSA_ERROR_INVALID_ARGUMENT;
    if (!provision_mutex || xSemaphoreTake(provision_mutex, portMAX_DELAY) != pdTRUE)
        return PSA_ERROR_BAD_STATE;

    if (provision_session.phase != PROVISION_HELLO_GENERATED ||
        provision_session.ecdh_key == 0 || provision_session.deadline_us == 0 ||
        esp_timer_get_time() >= provision_session.deadline_us)
        goto cleanup;
    if (server[48] != 0x04) {
        rc = PSA_ERROR_INVALID_ARGUMENT;
        goto cleanup;
    }

    size_t offset = 0;
    memcpy(transcript + offset, context, sizeof(context)-1);
    offset += sizeof(context)-1;
    memcpy(transcript + offset, CITJS_SERVER_PUBLIC_KEY, sizeof(CITJS_SERVER_PUBLIC_KEY));
    offset += sizeof(CITJS_SERVER_PUBLIC_KEY);
    memcpy(transcript + offset, provision_session.hello, CITJS_PROVISION_HELLO_SIZE);
    offset += CITJS_PROVISION_HELLO_SIZE;
    memcpy(transcript + offset, server, CITJS_PROVISION_SERVER_SIZE);
    rc = citjs_verify_server_signature(transcript, sizeof(transcript)-64, server+113, 64);
    if (rc != PSA_SUCCESS) goto cleanup;
    ESP_LOGI(TAG, "PROVISION_CONFIRM: HSM server signature verified");

    rc = psa_hash_compute(PSA_ALG_SHA_256, transcript, sizeof(transcript), hash, sizeof(hash), &actual);
    if (rc != PSA_SUCCESS) goto cleanup;
    if (actual != 32) { rc = PSA_ERROR_DATA_INVALID; goto cleanup; }
    rc = psa_raw_key_agreement(PSA_ALG_ECDH, provision_session.ecdh_key,
                               server+48, 65, secret, sizeof(secret), &actual);
    if (rc != PSA_SUCCESS) goto cleanup;
    if (actual != 32) { rc = PSA_ERROR_DATA_INVALID; goto cleanup; }
    rc = provision_hkdf(secret, hash, transport_info, sizeof(transport_info)-1, transport);
    if (rc != PSA_SUCCESS) goto cleanup;
    rc = provision_hkdf(secret, hash, confirm_info, sizeof(confirm_info)-1, confirm);
    if (rc != PSA_SUCCESS) goto cleanup;
    ESP_LOGI(TAG, "PROVISION_CONFIRM: ECDH and separate HKDF keys derived");
    // Session keys are volatile, non-exportable PSA objects.
    // No transport operation is exposed by this firmware yet.
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, 256);
    psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_GCM);
    rc = psa_import_key(&attr, transport, sizeof(transport),
                        &provision_session.transport_key);
    if (rc != PSA_SUCCESS) goto cleanup;
    psa_reset_key_attributes(&attr);

    psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
    psa_set_key_bits(&attr, 256);
    psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE |
                                  PSA_KEY_USAGE_VERIFY_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_256));
    rc = psa_import_key(&attr, confirm, sizeof(confirm),
                        &provision_session.confirmation_key);
    if (rc != PSA_SUCCESS) goto cleanup;
    memcpy(proof_message, proof_context, sizeof(proof_context)-1);
    memcpy(proof_message + sizeof(proof_context)-1, hash, 32);
    memcpy(proof, server, 16);
    rc = psa_mac_compute(provision_session.confirmation_key, PSA_ALG_HMAC(PSA_ALG_SHA_256),
                         proof_message, sizeof(proof_message), proof+16, 32, &actual);
    if (rc != PSA_SUCCESS) goto cleanup;
    if (actual != 32) { rc = PSA_ERROR_DATA_INVALID; goto cleanup; }
    if (esp_timer_get_time() >= provision_session.deadline_us) {
        rc = PSA_ERROR_BAD_STATE;
        goto cleanup;
    }

cleanup:
    psa_reset_key_attributes(&attr);
    provision_wipe(secret, sizeof(secret));
    provision_wipe(transport, sizeof(transport));
    provision_wipe(confirm, sizeof(confirm));

    // The ECDH private key is no longer needed, even on success.
    if (rc == PSA_SUCCESS)
        rc = provision_destroy_key(&provision_session.ecdh_key);

    if (rc == PSA_SUCCESS &&
        esp_timer_get_time() >= provision_session.deadline_us)
        rc = PSA_ERROR_BAD_STATE;

    if (rc == PSA_SUCCESS) {
        memcpy(provision_session.session_id, server, 16);
        memcpy(provision_session.transcript_hash, hash, 32);
        memset(provision_session.hello, 0, sizeof(provision_session.hello));
        provision_session.phase = PROVISION_WAITING_SERVER_PROOF;
        *proof_length = CITJS_PROVISION_PROOF_SIZE;
        ESP_LOGI(TAG, "PROVISION_CONFIRM: device proof generated; awaiting server proof");
    } else {
        (void)provision_clear_locked();
        provision_wipe(proof, CITJS_PROVISION_PROOF_SIZE);
        ESP_LOGE(TAG, "PROVISION_CONFIRM failed: %ld", (long)rc);
    }
    xSemaphoreGive(provision_mutex);
    return rc;
}

// Server proof: session_id[16] || HMAC(confirm, SERVER-PROOF context || hash).
// Reply: session_id[16] || HMAC(confirm, FINISH-ACK context || hash).
// The acknowledged exchange is still temporary and does not provision the device.
psa_status_t citjs_crypto_provision_finish_auth(
    const uint8_t *server_proof, size_t server_proof_length,
    uint8_t *ack, size_t ack_capacity, size_t *ack_length)
{
    static const uint8_t server_context[] = "CITJS-PROVISION-SERVER-PROOF-V1";
    static const uint8_t ack_context[] = "CITJS-PROVISION-FINISH-ACK-V1";
    uint8_t server_message[sizeof(server_context)-1 + 32];
    uint8_t ack_message[sizeof(ack_context)-1 + 32];
    size_t actual = 0;
    psa_status_t rc = PSA_ERROR_BAD_STATE;

    if (!ack_length) return PSA_ERROR_INVALID_ARGUMENT;
    *ack_length = 0;
    if (!server_proof || server_proof_length != CITJS_PROVISION_PROOF_SIZE ||
        !ack || ack_capacity < CITJS_PROVISION_PROOF_SIZE)
        return PSA_ERROR_INVALID_ARGUMENT;

    if (!provision_mutex || xSemaphoreTake(provision_mutex, portMAX_DELAY) != pdTRUE)
        return PSA_ERROR_BAD_STATE;

    if (provision_session.phase != PROVISION_WAITING_SERVER_PROOF ||
        provision_session.confirmation_key == 0 ||
        provision_session.transport_key == 0 ||
        provision_session.deadline_us == 0 ||
        esp_timer_get_time() >= provision_session.deadline_us)
        goto failure;

    if (memcmp(server_proof, provision_session.session_id, 16) != 0) {
        rc = PSA_ERROR_INVALID_SIGNATURE;
        goto failure;
    }

    memcpy(server_message, server_context, sizeof(server_context)-1);
    memcpy(server_message + sizeof(server_context)-1,
           provision_session.transcript_hash, 32);
    rc = psa_mac_verify(provision_session.confirmation_key,
                        PSA_ALG_HMAC(PSA_ALG_SHA_256),
                        server_message, sizeof(server_message),
                        server_proof + 16, 32);
    if (rc != PSA_SUCCESS) goto failure;

    memcpy(ack_message, ack_context, sizeof(ack_context)-1);
    memcpy(ack_message + sizeof(ack_context)-1,
           provision_session.transcript_hash, 32);
    memcpy(ack, provision_session.session_id, 16);
    rc = psa_mac_compute(provision_session.confirmation_key,
                         PSA_ALG_HMAC(PSA_ALG_SHA_256),
                         ack_message, sizeof(ack_message),
                         ack + 16, 32, &actual);
    if (rc != PSA_SUCCESS) goto failure;
    if (actual != 32) { rc = PSA_ERROR_DATA_INVALID; goto failure; }
    if (esp_timer_get_time() >= provision_session.deadline_us) {
        rc = PSA_ERROR_BAD_STATE;
        goto failure;
    }

    provision_session.phase = PROVISION_MUTUALLY_AUTHENTICATED;
    *ack_length = CITJS_PROVISION_PROOF_SIZE;
    ESP_LOGI(TAG, "PROVISION_FINISH_AUTH: server proof verified");
    ESP_LOGI(TAG, "Provisioning session MUTUALLY_AUTHENTICATED (temporary)");
    xSemaphoreGive(provision_mutex);
    return PSA_SUCCESS;

failure:
    (void)provision_clear_locked();
    provision_wipe(ack, CITJS_PROVISION_PROOF_SIZE);
    ESP_LOGE(TAG, "PROVISION_FINISH_AUTH failed: %ld", (long)rc);
    xSemaphoreGive(provision_mutex);
    return rc;
}

// ==========================================
// INITIALIZE CRYPTOGRAPHIC SUBSYSTEM
// ==========================================

psa_status_t citjs_crypto_init(void)
{
    psa_status_t status = psa_crypto_init();

    if (status != PSA_SUCCESS) {
        ESP_LOGE(
            TAG,
            "PSA initialization failed: %ld",
            (long)status
        );

        return status;
    }

    ESP_LOGI(TAG, "PSA Crypto initialized");

    psa_key_attributes_t attributes =
        PSA_KEY_ATTRIBUTES_INIT;

    status = psa_get_key_attributes(
        CITJS_IDENTITY_KEY_ID,
        &attributes
    );

    if (status == PSA_ERROR_DOES_NOT_EXIST ||
        status == PSA_ERROR_INVALID_HANDLE) {

        psa_reset_key_attributes(&attributes);

        ESP_LOGI(
            TAG,
            "Creating new device identity"
        );

        status = generate_identity();

        if (status != PSA_SUCCESS) {
            return status;
        }

    } else if (status == PSA_SUCCESS) {

        bool valid = validate_identity(&attributes);

        psa_reset_key_attributes(&attributes);

        if (!valid) {
            ESP_LOGE(
                TAG,
                "Invalid existing identity attributes"
            );

            return PSA_ERROR_BAD_STATE;
        }

        ESP_LOGI(
            TAG,
            "Existing device identity found"
        );

    } else {

        psa_reset_key_attributes(&attributes);

        ESP_LOGE(
            TAG,
            "Identity lookup failed: %ld",
            (long)status
        );

        return status;
    }

    // Retrieve public key

    uint8_t public_key[CITJS_PUBLIC_KEY_SIZE];
    size_t public_key_length = 0;

    status = citjs_crypto_get_public_key(
        public_key,
        sizeof(public_key),
        &public_key_length
    );

    if (status != PSA_SUCCESS) {
        ESP_LOGE(
            TAG,
            "Public key retrieval failed: %ld",
            (long)status
        );

        return status;
    }

    if (public_key_length != CITJS_PUBLIC_KEY_SIZE ||
        public_key[0] != 0x04) {

        ESP_LOGE(TAG, "Invalid public key format");

        return PSA_ERROR_DATA_INVALID;
    }

    ESP_LOGI(
        TAG,
        "Public key length: %u bytes",
        (unsigned int)public_key_length
    );

    ESP_LOG_BUFFER_HEX(
        TAG,
        public_key,
        public_key_length
    );

    status = citjs_crypto_selftest();

    if (status != PSA_SUCCESS)
        return status;

    status = citjs_ecdh_selftest();

    if (status != PSA_SUCCESS)
        return status;

    status = citjs_hkdf_selftest();

    if (status != PSA_SUCCESS)
        return status;

    status = citjs_aes_gcm_selftest();

    if (status != PSA_SUCCESS)
        return status;

    status = citjs_server_selftest();

    if (status != PSA_SUCCESS)
        return status;

    return provision_session_init();
}




psa_status_t citjs_crypto_sign_challenge(
    const uint8_t *challenge,
    size_t challenge_length,
    uint8_t *signature,
    size_t signature_size,
    size_t *signature_length
)
{
    static const uint8_t context[] =
        "CITJS-DEVICE-AUTH-V1";

    if (challenge == NULL ||
        signature == NULL ||
        signature_length == NULL) {

        return PSA_ERROR_INVALID_ARGUMENT;
    }

    *signature_length = 0;

    if (challenge_length != CITJS_CHALLENGE_SIZE) {

        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (signature_size < CITJS_SIGNATURE_SIZE) {

        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    uint8_t message[
        sizeof(context) - 1 + CITJS_CHALLENGE_SIZE
    ];

    memcpy(
        message,
        context,
        sizeof(context) - 1
    );

    memcpy(
        message + sizeof(context) - 1,
        challenge,
        CITJS_CHALLENGE_SIZE
    );

    psa_status_t status = psa_sign_message(
        CITJS_IDENTITY_KEY_ID,
        PSA_ALG_ECDSA(PSA_ALG_SHA_256),
        message,
        sizeof(message),
        signature,
        signature_size,
        signature_length
    );

    if (status != PSA_SUCCESS) {

        ESP_LOGE(
            TAG,
            "Challenge signing failed: %ld",
            (long)status
        );

        return status;
    }

    if (*signature_length != CITJS_SIGNATURE_SIZE) {

        return PSA_ERROR_DATA_INVALID;
    }

    ESP_LOGI(
        TAG,
        "Authentication signature generated: %u bytes",
        (unsigned int)*signature_length
    );

    return PSA_SUCCESS;
}
