
#include "citjs_crypto.h"
#include "esp_log.h"
#include <stdbool.h>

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

    // Execute self-tests before enabling BLE

    return citjs_crypto_selftest();
}
