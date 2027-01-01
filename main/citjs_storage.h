
#ifndef CITJS_STORAGE_H
#define CITJS_STORAGE_H

#include <stdint.h>
#include <stdbool.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CITJS_CONFIG_VERSION    1
#define CITJS_SERIAL_SIZE       32
#define CITJS_CUSTOMER_ID_SIZE  32

typedef struct {

    uint32_t config_version;

    char serial_number[CITJS_SERIAL_SIZE];

    char customer_id[CITJS_CUSTOMER_ID_SIZE];

    uint32_t key_version;

    uint8_t provisioned;

    uint8_t reserved[7];

} citjs_config_t;

// Separate journal: preserve the existing 80-byte v1 configuration.
#define CITJS_INSTALL_FORMAT 1u
#define CITJS_INSTALL_INTENT 1u
#define CITJS_INSTALL_STAGED 2u
#define CITJS_BDK_ID_SIZE 16u

typedef struct {
    uint32_t format;
    uint32_t key_version;
    uint8_t bdk_id[CITJS_BDK_ID_SIZE];
    uint32_t phase;
} citjs_install_record_t;

esp_err_t citjs_storage_install_load(citjs_install_record_t *record, bool *found);
esp_err_t citjs_storage_install_save(const citjs_install_record_t *record);

// Immutable, signed activation authorization. Store before setting the
// provisioned flag so power-loss recovery can revalidate it at boot.
#define CITJS_ACTIVATION_TOKEN_SIZE 202u
esp_err_t citjs_storage_activation_load(
    uint8_t token[CITJS_ACTIVATION_TOKEN_SIZE], bool *found);
esp_err_t citjs_storage_activation_save(
    const uint8_t token[CITJS_ACTIVATION_TOKEN_SIZE]);

// Initialize persistent storage

esp_err_t citjs_storage_init(void);

// Load device configuration

esp_err_t citjs_storage_load(
    citjs_config_t *config
);

// Save device configuration

esp_err_t citjs_storage_save(
    const citjs_config_t *config
);

// Generate default configuration

void citjs_storage_defaults(
    citjs_config_t *config
);

#ifdef __cplusplus
}
#endif

#endif

