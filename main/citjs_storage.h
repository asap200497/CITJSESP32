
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

