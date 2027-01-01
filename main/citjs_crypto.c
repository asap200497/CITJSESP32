
#include "citjs_crypto.h"
#include "citjs_storage.h"
#include "esp_log.h"
#include <stdbool.h>
#include <string.h>
#include "esp_timer.h"
#include "esp_mac.h"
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
// Pending operational keys are separate persistent objects.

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
    psa_key_id_t install_kek;
    psa_key_id_t install_candidate;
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
        provision_session.confirmation_key != 0 ||
        provision_session.install_kek != 0 ||
        provision_session.install_candidate != 0;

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
    psa_status_t kek_rc = provision_destroy_key(&provision_session.install_kek);
    psa_status_t candidate_rc = provision_destroy_key(&provision_session.install_candidate);
    if (rc == PSA_SUCCESS) rc = kek_rc;
    if (rc == PSA_SUCCESS) rc = candidate_rc;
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

    citjs_config_t config;
    uint8_t activation[CITJS_ACTIVATION_TOKEN_SIZE];
    bool activation_found = false;
    if (citjs_storage_load(&config) != ESP_OK ||
        citjs_storage_activation_load(activation, &activation_found) != ESP_OK) {
        xSemaphoreGive(provision_mutex);
        return PSA_ERROR_STORAGE_FAILURE;
    }
    if (config.provisioned || activation_found) {
        xSemaphoreGive(provision_mutex);
        return PSA_ERROR_NOT_PERMITTED;
    }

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
    // Transport key permits authenticated decryption only.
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


// RFC 3394 unwrap, specialized for a 32-byte key (n=4). AES itself is PSA.
// Reject the integrity check before releasing key bytes.
static psa_status_t provision_unwrap_256(
    psa_key_id_t kek, const uint8_t wrapped[40], uint8_t key[32])
{
    uint8_t a[8], r[32], block[16], out[16];
    psa_status_t rc = PSA_SUCCESS;
    size_t actual = 0;
    provision_wipe(key, 32);
    memcpy(a, wrapped, 8);
    memcpy(r, wrapped + 8, 32);

    for (int j = 5; j >= 0; --j) {
        for (int i = 4; i >= 1; --i) {
            uint64_t t = (uint64_t)(4 * j + i);
            memcpy(block, a, 8);
            for (int k = 7; k >= 0; --k) {
                block[k] ^= (uint8_t)t;
                t >>= 8;
            }
            memcpy(block + 8, r + (i - 1) * 8, 8);
            rc = psa_cipher_decrypt(kek, PSA_ALG_ECB_NO_PADDING,
                block, sizeof(block), out, sizeof(out), &actual);
            if (rc != PSA_SUCCESS) goto done;
            if (actual != sizeof(out)) {
                rc = PSA_ERROR_DATA_INVALID;
                goto done;
            }
            memcpy(a, out, 8);
            memcpy(r + (i - 1) * 8, out + 8, 8);
        }
    }
    uint8_t diff = 0;
    for (size_t i = 0; i < sizeof(a); ++i) diff |= a[i] ^ 0xA6u;
    if (diff != 0) {
        rc = PSA_ERROR_INVALID_SIGNATURE;
        goto done;
    }
    memcpy(key, r, 32);
done:
    provision_wipe(a, sizeof(a));
    provision_wipe(r, sizeof(r));
    provision_wipe(block, sizeof(block));
    provision_wipe(out, sizeof(out));
    return rc;
}

static psa_status_t provision_import_kek(const uint8_t key[32], psa_key_id_t *id)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, 256);
    psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_ECB_NO_PADDING);
    psa_status_t rc = psa_import_key(&attr, key, 32, id);
    psa_reset_key_attributes(&attr);
    return rc;
}

static psa_status_t provision_import_operational(
    const uint8_t key[32], bool persistent, psa_key_id_t *id)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, 256);
    psa_set_key_lifetime(&attr, persistent ?
        PSA_KEY_LIFETIME_PERSISTENT : PSA_KEY_LIFETIME_VOLATILE);
    if (persistent) psa_set_key_id(&attr, CITJS_OPERATIONAL_KEY_ID);
    // No export, copy, encrypt, decrypt or derive permissions.
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_CMAC);
    psa_status_t rc = psa_import_key(&attr, key, 32, id);
    psa_reset_key_attributes(&attr);
    return rc;
}


// Public RFC 3394 section 4.6 vector; no persistent objects are created.
static psa_status_t provision_install_selftest(void)
{
    static const uint8_t test_kek[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    static const uint8_t expected[32] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    static const uint8_t wrapped[40] = {
        0x28, 0xc9, 0xf4, 0x04, 0xc4, 0xb8, 0x10, 0xf4,
        0xcb, 0xcc, 0xb3, 0x5c, 0xfb, 0x87, 0xf8, 0x26,
        0x3f, 0x57, 0x86, 0xe2, 0xd8, 0x0e, 0xd3, 0x26,
        0xcb, 0xc7, 0xf0, 0xe7, 0x1a, 0x99, 0xf4, 0x3b,
        0xfb, 0x98, 0x8b, 0x9b, 0x7a, 0x02, 0xdd, 0x21
    };
    static const uint8_t expected_cmac[16] = {
        0xe0, 0x5a, 0xf2, 0xd7, 0xeb, 0x71, 0xc8, 0x2e,
        0x03, 0x7a, 0x04, 0x14, 0xca, 0x7a, 0x5c, 0xda
    };

    uint8_t key[32] = {0}, mac[16] = {0}, tampered[40];
    psa_key_id_t kek_id = 0, cmac_id = 0;
    size_t actual = 0;
    psa_status_t rc = provision_import_kek(test_kek, &kek_id);
    if (rc != PSA_SUCCESS) goto done;
    rc = provision_unwrap_256(kek_id, wrapped, key);
    if (rc != PSA_SUCCESS) goto done;
    if (memcmp(key, expected, sizeof(key)) != 0) { rc = PSA_ERROR_DATA_INVALID; goto done; }
    rc = provision_import_operational(key, false, &cmac_id);
    if (rc != PSA_SUCCESS) goto done;
    rc = psa_mac_compute(cmac_id, PSA_ALG_CMAC, key, 0, mac, sizeof(mac), &actual);
    if (rc != PSA_SUCCESS) goto done;
    if (actual != sizeof(mac) || memcmp(mac, expected_cmac, sizeof(mac)) != 0) {
        rc = PSA_ERROR_DATA_INVALID;
        goto done;
    }
    memcpy(tampered, wrapped, sizeof(tampered));
    tampered[0] ^= 1;
    rc = provision_unwrap_256(kek_id, tampered, key);
    if (rc != PSA_ERROR_INVALID_SIGNATURE) { rc = PSA_ERROR_BAD_STATE; goto done; }
    for (size_t i = 0; i < sizeof(key); ++i) {
        if (key[i] != 0) { rc = PSA_ERROR_BAD_STATE; goto done; }
    }
    rc = PSA_SUCCESS;
done:
    provision_wipe(key, sizeof(key));
    provision_wipe(mac, sizeof(mac));
    psa_status_t tmp_rc = provision_destroy_key(&cmac_id);
    if (rc == PSA_SUCCESS) rc = tmp_rc;
    tmp_rc = provision_destroy_key(&kek_id);
    if (rc == PSA_SUCCESS) rc = tmp_rc;
    if (rc == PSA_SUCCESS)
        ESP_LOGI(TAG, "AES-256 KEY WRAP AND CMAC SELF-TEST PASSED");
    else
        ESP_LOGE(TAG, "AES-256 KEY WRAP/CMAC self-test failed: %ld", (long)rc);
    return rc;
}

static psa_status_t provision_check_operational(bool *exists)
{
    *exists = false;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_status_t rc = psa_get_key_attributes(CITJS_OPERATIONAL_KEY_ID, &attr);
    if (rc == PSA_ERROR_DOES_NOT_EXIST || rc == PSA_ERROR_INVALID_HANDLE) {
        rc = PSA_SUCCESS;
    } else if (rc == PSA_SUCCESS) {
        *exists = true;
        psa_key_usage_t usage = psa_get_key_usage_flags(&attr);
        psa_key_usage_t required = PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE;
        // Some PSA implementations add hash permission bits for message signing.
        // Permit no export/copy or non-MAC functionality.
        psa_key_usage_t allowed = required | PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH;
        if (psa_get_key_type(&attr) != PSA_KEY_TYPE_AES ||
            psa_get_key_bits(&attr) != 256 ||
            psa_get_key_lifetime(&attr) != PSA_KEY_LIFETIME_PERSISTENT ||
            psa_get_key_algorithm(&attr) != PSA_ALG_CMAC ||
            (usage & required) != required || (usage & ~allowed) != 0)
            rc = PSA_ERROR_BAD_STATE;
    }
    psa_reset_key_attributes(&attr);
    return rc;
}

static psa_status_t provision_check_install_state(
    citjs_config_t *config, citjs_install_record_t *record,
    bool *found, bool *key_exists)
{
    if (citjs_storage_load(config) != ESP_OK ||
        citjs_storage_install_load(record, found) != ESP_OK)
        return PSA_ERROR_STORAGE_FAILURE;
    psa_status_t rc = provision_check_operational(key_exists);
    if (rc != PSA_SUCCESS) return rc;
    if ((*key_exists && !*found) ||
        (*found && record->phase == CITJS_INSTALL_STAGED && !*key_exists) ||
        (config->provisioned && (!*found || !*key_exists ||
            record->phase != CITJS_INSTALL_STAGED ||
            config->key_version != record->key_version)) ||
        (!config->provisioned && config->key_version != 0))
        return PSA_ERROR_BAD_STATE;
    return PSA_SUCCESS;
}

// Wire format (all integers big endian):
// id[16] || factory MAC[6] || SHA256(identity point)[32] || BDK ID[16] ||
// version[4] || install session ID[16] || transcript hash[32] || CMAC[16]
// || ECDSA-P256 r||s[64]. All offsets match provisioningCrypto.ts.
#define ACT_ID_OFFSET 0u
#define ACT_MAC_OFFSET 16u
#define ACT_IDENTITY_OFFSET 22u
#define ACT_BDK_OFFSET 54u
#define ACT_VERSION_OFFSET 70u
#define ACT_SESSION_OFFSET 74u
#define ACT_TRANSCRIPT_OFFSET 90u
#define ACT_RECEIPT_OFFSET 122u
#define ACT_UNSIGNED_SIZE 138u
_Static_assert(CITJS_PROVISION_ACTIVATE_SIZE == ACT_UNSIGNED_SIZE + CITJS_SIGNATURE_SIZE,
    "Invalid activation size");
_Static_assert(CITJS_PROVISION_ACTIVATE_SIZE == CITJS_ACTIVATION_TOKEN_SIZE,
    "Invalid activation storage size");

static psa_status_t provision_verify_activation(
    const uint8_t token[CITJS_PROVISION_ACTIVATE_SIZE],
    const citjs_install_record_t *record)
{
    static const uint8_t auth_context[] = "CITJS-PROVISION-ACTIVATION-V1";
    static const uint8_t receipt_context[] = "CITJS-PROVISION-INSTALLED-V1";
    uint8_t message[sizeof(auth_context)-1 + sizeof(CITJS_SERVER_PUBLIC_KEY) + ACT_UNSIGNED_SIZE];
    uint8_t receipt_message[sizeof(receipt_context)-1 + 32 + 16 + 16 + 4];
    uint8_t factory_mac[6], point[CITJS_PUBLIC_KEY_SIZE], identity_hash[32];
    size_t actual = 0;

    if (record->phase != CITJS_INSTALL_STAGED || record->key_version != 1 ||
        memcmp(token + ACT_VERSION_OFFSET, (const uint8_t[]){0,0,0,1}, 4) != 0 ||
        memcmp(token + ACT_BDK_OFFSET, record->bdk_id, CITJS_BDK_ID_SIZE) != 0)
        return PSA_ERROR_NOT_PERMITTED;
    if (esp_efuse_mac_get_default(factory_mac) != ESP_OK)
        return PSA_ERROR_HARDWARE_FAILURE;
    if (memcmp(factory_mac, token + ACT_MAC_OFFSET, sizeof(factory_mac)) != 0)
        return PSA_ERROR_NOT_PERMITTED;

    psa_status_t rc = citjs_crypto_get_public_key(point, sizeof(point), &actual);
    if (rc != PSA_SUCCESS) return rc;
    if (actual != sizeof(point) || point[0] != 0x04) return PSA_ERROR_DATA_INVALID;
    rc = psa_hash_compute(PSA_ALG_SHA_256, point, sizeof(point),
        identity_hash, sizeof(identity_hash), &actual);
    if (rc != PSA_SUCCESS) return rc;
    if (actual != sizeof(identity_hash) ||
        memcmp(identity_hash, token + ACT_IDENTITY_OFFSET, sizeof(identity_hash)) != 0)
        return PSA_ERROR_NOT_PERMITTED;

    size_t off = sizeof(auth_context)-1;
    memcpy(message, auth_context, off);
    memcpy(message + off, CITJS_SERVER_PUBLIC_KEY, sizeof(CITJS_SERVER_PUBLIC_KEY));
    off += sizeof(CITJS_SERVER_PUBLIC_KEY);
    memcpy(message + off, token, ACT_UNSIGNED_SIZE);
    rc = citjs_verify_server_signature(message, sizeof(message),
        token + ACT_UNSIGNED_SIZE, CITJS_SIGNATURE_SIZE);
    if (rc != PSA_SUCCESS) return rc;

    // Verify the original installation receipt with the persistent key.
    // This also works after a reboot and without temporary ECDH keys.
    off = sizeof(receipt_context)-1;
    memcpy(receipt_message, receipt_context, off);
    memcpy(receipt_message + off, token + ACT_TRANSCRIPT_OFFSET, 32); off += 32;
    memcpy(receipt_message + off, token + ACT_SESSION_OFFSET, 16); off += 16;
    memcpy(receipt_message + off, token + ACT_BDK_OFFSET, 16); off += 16;
    memcpy(receipt_message + off, token + ACT_VERSION_OFFSET, 4);
    return psa_mac_verify(CITJS_OPERATIONAL_KEY_ID, PSA_ALG_CMAC,
        receipt_message, sizeof(receipt_message), token + ACT_RECEIPT_OFFSET, 16);
}

// Commit configuration only after immutable signed authorization is durable
// and verified. The caller has already validated the installation state.
static psa_status_t provision_commit_activation(citjs_config_t *config)
{
    if (config->provisioned)
        return config->key_version == 1 ? PSA_SUCCESS : PSA_ERROR_BAD_STATE;
    config->provisioned = 1;
    config->key_version = 1;
    if (citjs_storage_save(config) != ESP_OK)
        return PSA_ERROR_STORAGE_FAILURE;
    ESP_LOGI(TAG, "Operational activation committed");
    return PSA_SUCCESS;
}

static psa_status_t provision_install_boot_check(void)
{
    citjs_config_t config;
    citjs_install_record_t record;
    bool found, key_exists;
    psa_status_t rc = provision_check_install_state(&config, &record, &found, &key_exists);
    if (rc != PSA_SUCCESS) {
        ESP_LOGE(TAG, "Operational key/storage inconsistency: %ld", (long)rc);
        return rc;
    }
    uint8_t token[CITJS_ACTIVATION_TOKEN_SIZE];
    bool activation_found;
    if (citjs_storage_activation_load(token, &activation_found) != ESP_OK)
        return PSA_ERROR_STORAGE_FAILURE;
    if (config.provisioned && !activation_found)
        return PSA_ERROR_BAD_STATE;
    if (activation_found) {
        if (!found || !key_exists || record.phase != CITJS_INSTALL_STAGED)
            return PSA_ERROR_BAD_STATE;
        rc = provision_verify_activation(token, &record);
        if (rc != PSA_SUCCESS) return rc;
        // Power loss between authorization and configuration commits:
        // finish the previously authorized transaction, never re-import key.
        if (!config.provisioned)
            ESP_LOGI(TAG, "Recovering interrupted activation commit");
        rc = provision_commit_activation(&config);
        if (rc != PSA_SUCCESS) return rc;
        ESP_LOGI(TAG, "Persistent activation authorization verified");
    }
    ESP_LOGI(TAG, "Operational provisioning: %s",
        config.provisioned ? "PROVISIONED" :
        found ? "INSTALLATION_PENDING" : "UNPROVISIONED");
    return PSA_SUCCESS;
}

// An initial install never activates the lock. The durable intent protects
// against power loss between NVS commit and PSA import. A later authenticated
// session can retry the SAME BDK/version and cryptographically compare keys.
psa_status_t citjs_crypto_provision_install(
    const uint8_t *envelope, size_t envelope_length,
    uint8_t *receipt, size_t receipt_capacity, size_t *receipt_length)
{
    static const uint8_t aad_context[] = "CITJS-PROVISION-OPERATIONAL-DELIVERY-V1";
    static const uint8_t kek_context[] = "CITJS-PROVISION-OPERATIONAL-KEK-V1";
    static const uint8_t receipt_context[] = "CITJS-PROVISION-INSTALLED-V1";
    uint8_t aad[sizeof(aad_context)-1 + 32 + 16];
    uint8_t kek_message[sizeof(kek_context)-1 + 32];
    uint8_t receipt_message[sizeof(receipt_context)-1 + 32 + 16 + 16 + 4];
    uint8_t plaintext[60] = {0}, kek[32] = {0}, operational[32] = {0};
    uint8_t candidate_mac[16] = {0};
    psa_key_id_t installed_id = 0;
    citjs_config_t config;
    citjs_install_record_t record;
    bool found = false, key_exists = false;
    size_t actual = 0;
    psa_status_t rc = PSA_ERROR_BAD_STATE;

    if (!receipt_length) return PSA_ERROR_INVALID_ARGUMENT;
    *receipt_length = 0;
    if (!envelope || envelope_length != CITJS_PROVISION_INSTALL_SIZE ||
        !receipt || receipt_capacity < CITJS_PROVISION_RECEIPT_SIZE)
        return PSA_ERROR_INVALID_ARGUMENT;
    if (!provision_mutex || xSemaphoreTake(provision_mutex, portMAX_DELAY) != pdTRUE)
        return PSA_ERROR_BAD_STATE;

    if (provision_session.phase != PROVISION_MUTUALLY_AUTHENTICATED ||
        provision_session.deadline_us == 0 ||
        esp_timer_get_time() >= provision_session.deadline_us ||
        !provision_session.transport_key || !provision_session.confirmation_key)
        goto cleanup;
    if (memcmp(envelope, provision_session.session_id, 16) != 0) {
        rc = PSA_ERROR_INVALID_SIGNATURE;
        goto cleanup;
    }

    memcpy(aad, aad_context, sizeof(aad_context)-1);
    memcpy(aad + sizeof(aad_context)-1, provision_session.transcript_hash, 32);
    memcpy(aad + sizeof(aad_context)-1 + 32, provision_session.session_id, 16);
    // Node envelope: ID[16] || nonce[12] || ciphertext[60] || tag[16].
    rc = psa_aead_decrypt(provision_session.transport_key, PSA_ALG_GCM,
        envelope + 16, 12, aad, sizeof(aad), envelope + 28, 76,
        plaintext, sizeof(plaintext), &actual);
    if (rc != PSA_SUCCESS) goto cleanup;
    if (actual != sizeof(plaintext) ||
        memcmp(plaintext, (const uint8_t[]){0, 0, 0, 1}, 4) != 0) {
        rc = PSA_ERROR_DATA_INVALID;
        goto cleanup;
    }

    rc = provision_check_install_state(&config, &record, &found, &key_exists);
    if (rc != PSA_SUCCESS) goto cleanup;
    uint8_t activation[CITJS_ACTIVATION_TOKEN_SIZE];
    bool activation_found = false;
    if (citjs_storage_activation_load(activation, &activation_found) != ESP_OK) {
        rc = PSA_ERROR_STORAGE_FAILURE;
        goto cleanup;
    }
    if (config.provisioned || activation_found || (found &&
        memcmp(record.bdk_id, plaintext + 4, CITJS_BDK_ID_SIZE) != 0)) {
        rc = PSA_ERROR_NOT_PERMITTED;
        goto cleanup;
    }

    memcpy(kek_message, kek_context, sizeof(kek_context)-1);
    memcpy(kek_message + sizeof(kek_context)-1, provision_session.transcript_hash, 32);
    rc = psa_mac_compute(provision_session.confirmation_key, PSA_ALG_HMAC(PSA_ALG_SHA_256),
        kek_message, sizeof(kek_message), kek, sizeof(kek), &actual);
    if (rc != PSA_SUCCESS) goto cleanup;
    if (actual != sizeof(kek)) { rc = PSA_ERROR_DATA_INVALID; goto cleanup; }
    rc = provision_import_kek(kek, &provision_session.install_kek);
    provision_wipe(kek, sizeof(kek));
    if (rc != PSA_SUCCESS) goto cleanup;
    rc = provision_unwrap_256(provision_session.install_kek, plaintext + 20, operational);
    if (rc != PSA_SUCCESS) goto cleanup;
    rc = provision_destroy_key(&provision_session.install_kek);
    if (rc != PSA_SUCCESS) goto cleanup;

    size_t off = sizeof(receipt_context)-1;
    memcpy(receipt_message, receipt_context, off);
    memcpy(receipt_message + off, provision_session.transcript_hash, 32); off += 32;
    memcpy(receipt_message + off, provision_session.session_id, 16); off += 16;
    memcpy(receipt_message + off, plaintext + 4, 16); off += 16;
    memcpy(receipt_message + off, plaintext, 4);
    if (esp_timer_get_time() >= provision_session.deadline_us) {
        rc = PSA_ERROR_BAD_STATE;
        goto cleanup;
    }

    if (key_exists) {
        // Do not overwrite even if the BDK ID matches: prove that this
        // delivered key equals the already-installed key using a CMAC.
        rc = provision_import_operational(operational, false, &provision_session.install_candidate);
        provision_wipe(operational, sizeof(operational));
        if (rc != PSA_SUCCESS) goto cleanup;
        rc = psa_mac_compute(provision_session.install_candidate, PSA_ALG_CMAC,
            receipt_message, sizeof(receipt_message), candidate_mac, sizeof(candidate_mac), &actual);
        if (rc != PSA_SUCCESS) goto cleanup;
        if (actual != sizeof(candidate_mac)) { rc = PSA_ERROR_DATA_INVALID; goto cleanup; }
        rc = psa_mac_verify(CITJS_OPERATIONAL_KEY_ID, PSA_ALG_CMAC,
            receipt_message, sizeof(receipt_message), candidate_mac, sizeof(candidate_mac));
        if (rc != PSA_SUCCESS) goto cleanup;
        ESP_LOGI(TAG, "Pending operational key matched; reusing persistent key");
    } else {
        if (!found) {
            memset(&record, 0, sizeof(record));
            record.format = CITJS_INSTALL_FORMAT;
            record.key_version = 1;
            record.phase = CITJS_INSTALL_INTENT;
            memcpy(record.bdk_id, plaintext + 4, CITJS_BDK_ID_SIZE);
            if (citjs_storage_install_save(&record) != ESP_OK) {
                rc = PSA_ERROR_STORAGE_FAILURE;
                goto cleanup;
            }
        }
        // Never destroy or replace a persistent operational key on failure.
        if (esp_timer_get_time() >= provision_session.deadline_us) {
            rc = PSA_ERROR_BAD_STATE;
            goto cleanup;
        }
        rc = provision_import_operational(operational, true, &installed_id);
        provision_wipe(operational, sizeof(operational));
        if (rc != PSA_SUCCESS) goto cleanup;
        if (installed_id != CITJS_OPERATIONAL_KEY_ID) { rc = PSA_ERROR_BAD_STATE; goto cleanup; }
        rc = provision_check_operational(&key_exists);
        if (rc != PSA_SUCCESS) goto cleanup;
        if (!key_exists) { rc = PSA_ERROR_BAD_STATE; goto cleanup; }
    }

    record.phase = CITJS_INSTALL_STAGED;
    if (citjs_storage_install_save(&record) != ESP_OK) {
        rc = PSA_ERROR_STORAGE_FAILURE;
        goto cleanup;
    }
    memcpy(receipt, provision_session.session_id, 16);
    rc = psa_mac_compute(CITJS_OPERATIONAL_KEY_ID, PSA_ALG_CMAC,
        receipt_message, sizeof(receipt_message), receipt + 16, 16, &actual);
    if (rc != PSA_SUCCESS) goto cleanup;
    if (actual != 16) { rc = PSA_ERROR_DATA_INVALID; goto cleanup; }
    if (esp_timer_get_time() >= provision_session.deadline_us) {
        rc = PSA_ERROR_BAD_STATE;
        goto cleanup;
    }

cleanup:
    provision_wipe(plaintext, sizeof(plaintext));
    provision_wipe(kek, sizeof(kek));
    provision_wipe(operational, sizeof(operational));
    provision_wipe(candidate_mac, sizeof(candidate_mac));
    // All transient handles are tracked in the session, including on failure.
    // No further use of transport keys in this session; the durable pending
    // record survives abort, disconnect or reboot.
    psa_status_t tmp_rc = provision_clear_locked();
    if (rc == PSA_SUCCESS) rc = tmp_rc;
    if (rc == PSA_SUCCESS) {
        *receipt_length = CITJS_PROVISION_RECEIPT_SIZE;
        ESP_LOGI(TAG, "PROVISION_INSTALL: persistent key staged; receipt generated (32 bytes)");
    } else {
        provision_wipe(receipt, CITJS_PROVISION_RECEIPT_SIZE);
        ESP_LOGE(TAG, "PROVISION_INSTALL failed: %ld", (long)rc);
    }
    xSemaphoreGive(provision_mutex);
    return rc;
}

// Activation is a separate durable operation; no live temporary session
// is required. An exact replay regenerates an acknowledgement after verifying
// the saved token and persistent key, but cannot replace either.
psa_status_t citjs_crypto_provision_activate(
    const uint8_t *token, size_t token_length,
    uint8_t *ack, size_t ack_capacity, size_t *ack_length)
{
    static const uint8_t ack_context[] = "CITJS-PROVISION-ACTIVATED-V1";
    uint8_t message[sizeof(ack_context)-1 + sizeof(CITJS_SERVER_PUBLIC_KEY)
        + CITJS_PROVISION_ACTIVATE_SIZE];
    uint8_t saved[CITJS_ACTIVATION_TOKEN_SIZE];
    bool found = false, key_exists = false, saved_found = false;
    citjs_install_record_t record;
    citjs_config_t config;
    size_t signature_length = 0;

    if (!ack_length) return PSA_ERROR_INVALID_ARGUMENT;
    *ack_length = 0;
    if (!token || token_length != CITJS_PROVISION_ACTIVATE_SIZE ||
        !ack || ack_capacity < CITJS_PROVISION_ACTIVATION_ACK_SIZE)
        return PSA_ERROR_INVALID_ARGUMENT;
    if (!provision_mutex || xSemaphoreTake(provision_mutex, portMAX_DELAY) != pdTRUE)
        return PSA_ERROR_BAD_STATE;

    psa_status_t rc = provision_check_install_state(&config, &record, &found, &key_exists);
    if (rc != PSA_SUCCESS) goto done;
    if (!found || !key_exists || record.phase != CITJS_INSTALL_STAGED) {
        rc = PSA_ERROR_NOT_PERMITTED;
        goto done;
    }
    if (citjs_storage_activation_load(saved, &saved_found) != ESP_OK) {
        rc = PSA_ERROR_STORAGE_FAILURE;
        goto done;
    }
    if ((config.provisioned && !saved_found) ||
        (saved_found && memcmp(saved, token, sizeof(saved)) != 0)) {
        rc = PSA_ERROR_NOT_PERMITTED;
        goto done;
    }
    rc = provision_verify_activation(token, &record);
    if (rc != PSA_SUCCESS) goto done;
    ESP_LOGI(TAG, "Activation authority signature and installed key receipt verified");

    // Invalidate any temporary session before allowing operational state.
    rc = provision_clear_locked();
    if (rc != PSA_SUCCESS) goto done;
    if (!saved_found && citjs_storage_activation_save(token) != ESP_OK) {
        rc = PSA_ERROR_STORAGE_FAILURE;
        goto done;
    }
    rc = provision_commit_activation(&config);
    if (rc != PSA_SUCCESS) goto done;

    // ACK is emitted only after both persistent commits succeeded.
    // On any error signing or delivering it, retry the same authorization.
    size_t off = sizeof(ack_context)-1;
    memcpy(message, ack_context, off);
    memcpy(message + off, CITJS_SERVER_PUBLIC_KEY, sizeof(CITJS_SERVER_PUBLIC_KEY));
    off += sizeof(CITJS_SERVER_PUBLIC_KEY);
    memcpy(message + off, token, token_length);
    memcpy(ack, token + ACT_ID_OFFSET, 16);
    rc = psa_sign_message(CITJS_IDENTITY_KEY_ID, PSA_ALG_ECDSA(PSA_ALG_SHA_256),
        message, sizeof(message), ack + 16, CITJS_SIGNATURE_SIZE, &signature_length);
    if (rc == PSA_SUCCESS && signature_length != CITJS_SIGNATURE_SIZE)
        rc = PSA_ERROR_DATA_INVALID;
done:
    if (rc == PSA_SUCCESS) {
        *ack_length = CITJS_PROVISION_ACTIVATION_ACK_SIZE;
        ESP_LOGI(TAG, "PROVISION_ACTIVATE: PROVISIONED; signed acknowledgement generated (80 bytes)");
    } else {
        provision_wipe(ack, CITJS_PROVISION_ACTIVATION_ACK_SIZE);
        ESP_LOGE(TAG, "PROVISION_ACTIVATE failed: %ld", (long)rc);
    }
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

    status = provision_install_selftest();
    if (status != PSA_SUCCESS) return status;

    status = provision_install_boot_check();
    if (status != PSA_SUCCESS) return status;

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
