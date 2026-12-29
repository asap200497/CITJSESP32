
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include "ble_service.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "psa/crypto.h"
#include "citjs_storage.h"
#include "citjs_crypto.h"

static const char *TAG = "SECURITY";

static void check_psa(psa_status_t status)
{
    if (status != PSA_SUCCESS)
    {
        ESP_LOGE(TAG, "PSA error: %ld", (long)status);
        abort();
    }
}

static void print_hex(
    const char *label,
    const uint8_t *data,
    size_t length)
{
    printf("%-12s: ", label);

    for (size_t i = 0; i < length; i++)
        printf("%02X", data[i]);

    printf("\n");
}

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "led_strip.h"
#include "esp_err.h"

#define LED_GPIO 48

extern "C" void app_main(void)
{

    printf("\n>>> APP_MAIN STARTED <<<\n");
    fflush(stdout);

    led_strip_handle_t led_strip;

    led_strip_config_t strip_config = {};
    strip_config.strip_gpio_num = LED_GPIO;
    strip_config.max_leds = 1;
    strip_config.led_model = LED_MODEL_WS2812;

    led_strip_rmt_config_t rmt_config = {};
    rmt_config.resolution_hz = 10 * 1000 * 1000;

    printf("\n>>> BEFORE BLE INIT <<<\n");
    fflush(stdout);

    ESP_ERROR_CHECK(citjs_storage_init());



    psa_status_t crypto_status = citjs_crypto_init();

    if (crypto_status != PSA_SUCCESS) {

        ESP_LOGE(
            TAG,
            "Crypto initialization failed: %ld",
            (long)crypto_status
        );

        return;
    }

    
    ble_service_init();

    printf("\n>>> AFTER BLE INIT <<<\n");
    fflush(stdout);
    
    ESP_ERROR_CHECK(
        led_strip_new_rmt_device(
            &strip_config,
            &rmt_config,
            &led_strip
        )
    );

    while (true)
    {
        // RED
        led_strip_set_pixel(led_strip, 0, 32, 0, 0);
        led_strip_refresh(led_strip);
        vTaskDelay(pdMS_TO_TICKS(1000));

        // GREEN
        led_strip_set_pixel(led_strip, 0, 0, 32, 0);
        led_strip_refresh(led_strip);
        vTaskDelay(pdMS_TO_TICKS(1000));

        // BLUE
        led_strip_set_pixel(led_strip, 0, 0, 0, 32);
        led_strip_refresh(led_strip);
        vTaskDelay(pdMS_TO_TICKS(1000));

        // OFF
        led_strip_clear(led_strip);
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}


extern "C" void nackupapp_main(void)
{
    ESP_LOGI(TAG, "PSA AES-256 Experiment");

    check_psa(psa_crypto_init());

    uint8_t key[32] = {
        0x01, 0x01, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01,
    };

    uint8_t plaintext[32] = {
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00

    };

    uint8_t expected[16] = {
        0x8E, 0xA2, 0xB7, 0xCA,
        0x51, 0x67, 0x45, 0xBF,
        0xEA, 0xFC, 0x49, 0x90,
        0x4B, 0x49, 0x60, 0x89
    };

    uint8_t encrypted[32] = {};
    uint8_t decrypted[32] = {};

    size_t encrypted_len = 0;
    size_t decrypted_len = 0;

    // Configure key attributes
    psa_key_attributes_t attributes =
        PSA_KEY_ATTRIBUTES_INIT;

    psa_set_key_type(
        &attributes,
        PSA_KEY_TYPE_AES
    );

    psa_set_key_bits(&attributes, 256);

    psa_set_key_usage_flags(
        &attributes,
        PSA_KEY_USAGE_ENCRYPT |
        PSA_KEY_USAGE_DECRYPT
    );

    psa_set_key_algorithm(
        &attributes,
        PSA_ALG_ECB_NO_PADDING
    );

    psa_set_key_lifetime(
        &attributes,
        PSA_KEY_LIFETIME_VOLATILE
    );

    // Import key and obtain a handle
    mbedtls_svc_key_id_t key_id;

    check_psa(psa_import_key(
        &attributes,
        key,
        sizeof(key),
        &key_id
    ));

    psa_reset_key_attributes(&attributes);

    // Encryption
    int64_t start = esp_timer_get_time();

    check_psa(psa_cipher_encrypt(
        key_id,
        PSA_ALG_ECB_NO_PADDING,
        plaintext,
        sizeof(plaintext),
        encrypted,
        sizeof(encrypted),
        &encrypted_len
    ));

    int64_t elapsed = esp_timer_get_time() - start;

    // Decryption
    check_psa(psa_cipher_decrypt(
        key_id,
        PSA_ALG_ECB_NO_PADDING,
        encrypted,
        encrypted_len,
        decrypted,
        sizeof(decrypted),
        &decrypted_len
    ));

    print_hex("KEY", key, sizeof(key));
    print_hex("PLAINTEXT", plaintext, sizeof(plaintext));
    print_hex("ENCRYPTED", encrypted, encrypted_len);
    print_hex("DECRYPTED", decrypted, decrypted_len);

    printf("Encryption time: %lld us\n",
           (long long)elapsed);

    if (encrypted_len == sizeof(expected) &&
        decrypted_len == sizeof(plaintext) &&
        memcmp(encrypted, expected, 16) == 0 &&
        memcmp(plaintext, decrypted, 16) == 0)
    {
        ESP_LOGI(TAG, "AES verification SUCCESS");
    }
    else
    {
        ESP_LOGE(TAG, "AES verification FAILED");
    }
    // Destroy the volatile key
    check_psa(psa_destroy_key(key_id));

    ESP_LOGI(TAG, "PSA key destroyed");
}
