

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

// The journal contains public metadata only; the key lives in PSA storage.
// Commit intent BEFORE importing any persistent key. Never erase on error.
#define STORAGE_INSTALL_KEY "op_install"
_Static_assert(sizeof(citjs_install_record_t) == 28, "Unexpected install record size");

static bool validate_install(const citjs_install_record_t *r)
{
    return r && r->format == CITJS_INSTALL_FORMAT && r->key_version == 1 &&
        (r->phase == CITJS_INSTALL_INTENT || r->phase == CITJS_INSTALL_STAGED);
}

esp_err_t citjs_storage_install_load(citjs_install_record_t *record, bool *found)
{
    if (!record || !found) return ESP_ERR_INVALID_ARG;
    *found = false;
    memset(record, 0, sizeof(*record));
    nvs_handle_t handle;
    esp_err_t err = nvs_open(STORAGE_NAMESPACE, NVS_READONLY, &handle);
    if (err != ESP_OK) return err;
    size_t len = sizeof(*record);
    err = nvs_get_blob(handle, STORAGE_INSTALL_KEY, record, &len);
    nvs_close(handle);
    if (err == ESP_ERR_NVS_NOT_FOUND) return ESP_OK;
    if (err != ESP_OK) return err;
    if (len != sizeof(*record) || !validate_install(record))
        return ESP_ERR_INVALID_STATE;
    *found = true;
    return ESP_OK;
}

esp_err_t citjs_storage_install_save(const citjs_install_record_t *record)
{
    if (!validate_install(record)) return ESP_ERR_INVALID_ARG;
    citjs_install_record_t existing;
    bool found;
    esp_err_t err = citjs_storage_install_load(&existing, &found);
    if (err != ESP_OK) return err;
    if ((!found && record->phase != CITJS_INSTALL_INTENT) ||
        (found && (existing.key_version != record->key_version ||
            memcmp(existing.bdk_id, record->bdk_id, CITJS_BDK_ID_SIZE) != 0 ||
            record->phase < existing.phase)))
        return ESP_ERR_INVALID_STATE;
    if (found && existing.phase == record->phase) return ESP_OK;

    nvs_handle_t handle;
    err = nvs_open(STORAGE_NAMESPACE, NVS_READWRITE, &handle);
    if (err != ESP_OK) return err;
    err = nvs_set_blob(handle, STORAGE_INSTALL_KEY, record, sizeof(*record));
    if (err == ESP_OK) err = nvs_commit(handle);
    nvs_close(handle);
    return err;
}


// Exactly one initial activation authorization. Only the crypto layer may
// call save, after checking authority signature, device identity and CMAC.
#define STORAGE_ACTIVATION_KEY "op_activate"

esp_err_t citjs_storage_activation_load(
    uint8_t token[CITJS_ACTIVATION_TOKEN_SIZE], bool *found)
{
    if (!token || !found) return ESP_ERR_INVALID_ARG;
    *found = false;
    memset(token, 0, CITJS_ACTIVATION_TOKEN_SIZE);
    nvs_handle_t handle;
    esp_err_t rc = nvs_open(STORAGE_NAMESPACE, NVS_READONLY, &handle);
    if (rc != ESP_OK) return rc;
    size_t len = CITJS_ACTIVATION_TOKEN_SIZE;
    rc = nvs_get_blob(handle, STORAGE_ACTIVATION_KEY, token, &len);
    nvs_close(handle);
    if (rc == ESP_ERR_NVS_NOT_FOUND) return ESP_OK;
    if (rc != ESP_OK) return rc;
    if (len != CITJS_ACTIVATION_TOKEN_SIZE) return ESP_ERR_INVALID_SIZE;
    *found = true;
    return ESP_OK;
}

esp_err_t citjs_storage_activation_save(
    const uint8_t token[CITJS_ACTIVATION_TOKEN_SIZE])
{
    if (!token) return ESP_ERR_INVALID_ARG;
    uint8_t existing[CITJS_ACTIVATION_TOKEN_SIZE];
    bool found;
    esp_err_t rc = citjs_storage_activation_load(existing, &found);
    if (rc != ESP_OK) return rc;
    if (found)
        return memcmp(existing, token, sizeof(existing)) == 0
            ? ESP_OK : ESP_ERR_INVALID_STATE;

    nvs_handle_t handle;
    rc = nvs_open(STORAGE_NAMESPACE, NVS_READWRITE, &handle);
    if (rc != ESP_OK) return rc;
    rc = nvs_set_blob(handle, STORAGE_ACTIVATION_KEY, token, CITJS_ACTIVATION_TOKEN_SIZE);
    if (rc == ESP_OK) rc = nvs_commit(handle);
    nvs_close(handle);
    return rc;
}
