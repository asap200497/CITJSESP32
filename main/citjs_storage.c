

#include "citjs_storage.h"

#include <string.h>

#include "nvs.h"
#include "nvs_flash.h"
#include "esp_log.h"

static const char *TAG = "CITJS_STORAGE";

#define STORAGE_NAMESPACE "citjs"
#define STORAGE_CONFIG_KEY "config"

_Static_assert(
    sizeof(citjs_config_t) == 80,
    "Unexpected configuration size"
);

// ==========================================
// DEFAULT CONFIGURATION
// ==========================================

void citjs_storage_defaults(
    citjs_config_t *config
)
{
    if (config == NULL) {
        return;
    }

    memset(config, 0, sizeof(citjs_config_t));

    config->config_version =
        CITJS_CONFIG_VERSION;

    config->key_version = 0;

    config->provisioned = 0;
}

// ==========================================
// VALIDATE CONFIGURATION
// ==========================================

static bool validate_config(
    const citjs_config_t *config
)
{
    if (config == NULL) {
        return false;
    }

    if (config->config_version !=
        CITJS_CONFIG_VERSION) {

        return false;
    }

    if (config->provisioned > 1) {
        return false;
    }

    if (memchr(
        config->serial_number,
        '\0',
        CITJS_SERIAL_SIZE
    ) == NULL) {

        return false;
    }

    if (memchr(
        config->customer_id,
        '\0',
        CITJS_CUSTOMER_ID_SIZE
    ) == NULL) {

        return false;
    }

    return true;
}

// ==========================================
// LOAD CONFIGURATION
// ==========================================

esp_err_t citjs_storage_load(
    citjs_config_t *config
)
{
    if (config == NULL) {
        return ESP_ERR_INVALID_ARG;
    }

    nvs_handle_t handle;

    esp_err_t err = nvs_open(
        STORAGE_NAMESPACE,
        NVS_READONLY,
        &handle
    );

    if (err != ESP_OK) {
        return err;
    }

    citjs_config_t stored_config;

    size_t length = sizeof(stored_config);

    err = nvs_get_blob(
        handle,
        STORAGE_CONFIG_KEY,
        &stored_config,
        &length
    );

    nvs_close(handle);

    if (err != ESP_OK) {
        return err;
    }

    if (length != sizeof(stored_config)) {

        ESP_LOGE(
            TAG,
            "Invalid configuration size"
        );

        return ESP_ERR_INVALID_SIZE;
    }

    if (!validate_config(&stored_config)) {

        ESP_LOGE(
            TAG,
            "Invalid configuration"
        );

        return ESP_ERR_INVALID_STATE;
    }

    memcpy(
        config,
        &stored_config,
        sizeof(citjs_config_t)
    );

    return ESP_OK;
}

// ==========================================
// SAVE CONFIGURATION
// ==========================================

esp_err_t citjs_storage_save(
    const citjs_config_t *config
)
{
    if (!validate_config(config)) {
        return ESP_ERR_INVALID_ARG;
    }

    nvs_handle_t handle;

    esp_err_t err = nvs_open(
        STORAGE_NAMESPACE,
        NVS_READWRITE,
        &handle
    );

    if (err != ESP_OK) {
        return err;
    }

    err = nvs_set_blob(
        handle,
        STORAGE_CONFIG_KEY,
        config,
        sizeof(citjs_config_t)
    );

    if (err == ESP_OK) {

        err = nvs_commit(handle);
    }

    nvs_close(handle);

    if (err != ESP_OK) {

        ESP_LOGE(
            TAG,
            "Save failed: %s",
            esp_err_to_name(err)
        );

        return err;
    }

    ESP_LOGI(
        TAG,
        "Configuration saved"
    );

    return ESP_OK;
}

// ==========================================
// INITIALIZE STORAGE
// ==========================================

esp_err_t citjs_storage_init(void)
{
    esp_err_t err = nvs_flash_init();

    if (err != ESP_OK) {

        ESP_LOGE(
            TAG,
            "NVS initialization failed: %s",
            esp_err_to_name(err)
        );

        return err;
    }

    citjs_config_t config;

    err = citjs_storage_load(&config);

    if (err == ESP_ERR_NVS_NOT_FOUND) {

        ESP_LOGI(
            TAG,
            "Creating default configuration"
        );

        citjs_storage_defaults(&config);

        err = citjs_storage_save(&config);

        if (err != ESP_OK) {
            return err;
        }

    } else if (err != ESP_OK) {

        ESP_LOGE(
            TAG,
            "Configuration load failed: %s",
            esp_err_to_name(err)
        );

        return err;
    }

    ESP_LOGI(
        TAG,
        "Storage initialized"
    );

    ESP_LOGI(
        TAG,
        "Configuration version: %lu",
        (unsigned long)config.config_version
    );

    ESP_LOGI(
        TAG,
        "Serial number: %s",
        config.serial_number[0]
            ? config.serial_number
            : "Not assigned"
    );

    ESP_LOGI(
        TAG,
        "Customer: %s",
        config.customer_id[0]
            ? config.customer_id
            : "Not assigned"
    );

    ESP_LOGI(
        TAG,
        "Key version: %lu",
        (unsigned long)config.key_version
    );

    ESP_LOGI(
        TAG,
        "Provisioned: %s",
        config.provisioned
            ? "YES"
            : "NO"
    );

    return ESP_OK;
}
