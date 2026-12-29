#include <string.h>
#include "ble_service.h"

#include "esp_log.h"
#include "esp_err.h"
#include "nvs_flash.h"

#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"

#include "host/ble_hs.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"
#include "host/ble_gatt.h"

#define DEVICE_NAME "CITJS-LOCK-001"

static const ble_uuid128_t citjs_service_uuid =
    BLE_UUID128_INIT(
        0x01, 0x10, 0x00, 0x2f,
        0xe8, 0x52, 0x12, 0xa8,
        0x93, 0x4c, 0x21, 0x7b,
        0x01, 0x00, 0x42, 0x8f
    );

static const struct ble_gatt_svc_def citjs_services[] =
{
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &citjs_service_uuid.u,
    },
    {
        0
    }
};
static const char *TAG = "BLE_SERVICE";

static uint8_t own_addr_type;

static void ble_start_advertising(void);

static int ble_gap_event(
    struct ble_gap_event *event,
    void *arg)
{
    switch (event->type)
    {
        case BLE_GAP_EVENT_CONNECT:

            ESP_LOGI(TAG,
                "Connection event, status=%d",
                event->connect.status);

            if (event->connect.status != 0)
            {
                ble_start_advertising();
            }

            break;

        case BLE_GAP_EVENT_DISCONNECT:

            ESP_LOGI(TAG, "Device disconnected");

            ble_start_advertising();

            break;

        case BLE_GAP_EVENT_ADV_COMPLETE:

            ESP_LOGI(TAG, "Advertising completed");

            ble_start_advertising();

            break;

        default:
            break;
    }

    return 0;
}
static void ble_start_advertising(void)
{
    struct ble_hs_adv_fields fields = {0};
    struct ble_hs_adv_fields response = {0};
    struct ble_gap_adv_params params = {0};

    int rc;

    // Primary advertising packet
    fields.flags =
        BLE_HS_ADV_F_DISC_GEN |
        BLE_HS_ADV_F_BREDR_UNSUP;

    fields.uuids128 = &citjs_service_uuid;
    fields.num_uuids128 = 1;
    fields.uuids128_is_complete = 1;

    rc = ble_gap_adv_set_fields(&fields);

    if (rc != 0)
    {
        ESP_LOGE(TAG,
            "Error setting advertising fields: %d", rc);
        return;
    }

    // Scan response packet
    response.name = (const uint8_t *) DEVICE_NAME;
    response.name_len = strlen(DEVICE_NAME);
    response.name_is_complete = 1;

    rc = ble_gap_adv_rsp_set_fields(&response);

    if (rc != 0)
    {
        ESP_LOGE(TAG,
            "Error setting scan response: %d", rc);
        return;
    }

    // Advertising parameters
    params.conn_mode = BLE_GAP_CONN_MODE_UND;
    params.disc_mode = BLE_GAP_DISC_MODE_GEN;

    params.itvl_min = 160;
    params.itvl_max = 320;

    rc = ble_gap_adv_start(
        own_addr_type,
        NULL,
        BLE_HS_FOREVER,
        &params,
        ble_gap_event,
        NULL
    );

    if (rc != 0)
    {
        ESP_LOGE(TAG,
            "Error starting advertising: %d", rc);
        return;
    }

    ESP_LOGI(TAG, "Advertising as %s", DEVICE_NAME);
    ESP_LOGI(TAG, "CITJS Service UUID advertised");
}

static void ble_on_sync(void)
{
    int rc = ble_hs_id_infer_auto(
        0,
        &own_addr_type
    );

    if (rc != 0)
    {
        ESP_LOGE(TAG,
            "Error determining BLE address: %d", rc);

        return;
    }

    ESP_LOGI(TAG, "BLE host synchronized");

    ble_start_advertising();
}

static void ble_on_reset(int reason)
{
    ESP_LOGE(TAG, "BLE host reset: %d", reason);
}

static void ble_host_task(void *param)
{
    ESP_LOGI(TAG, "BLE host task started");

    nimble_port_run();

    nimble_port_freertos_deinit();
}

void ble_service_init(void)
{
    ESP_LOGI(TAG, "Initializing NimBLE");

    esp_err_t ret = nvs_flash_init();

    ESP_ERROR_CHECK(ret);

    ESP_ERROR_CHECK(nimble_port_init());

    ble_hs_cfg.sync_cb = ble_on_sync;
    ble_hs_cfg.reset_cb = ble_on_reset;

    ble_svc_gap_init();
    ble_svc_gatt_init();
    
    int gatt_rc = ble_gatts_count_cfg(citjs_services);

    if (gatt_rc != 0)
    {
        ESP_LOGE(TAG, "GATT count error: %d", gatt_rc);
        return;
    }

    gatt_rc = ble_gatts_add_svcs(citjs_services);

    if (gatt_rc != 0)
    {
        ESP_LOGE(TAG, "GATT registration error: %d", gatt_rc);
        return;
    }

    ESP_LOGI(TAG, "CITJS GATT service registered");
    int rc = ble_svc_gap_device_name_set(DEVICE_NAME);

    if (rc != 0)
    {
        ESP_LOGE(TAG, "Error setting device name: %d", rc);
        return;
    }

    nimble_port_freertos_init(ble_host_task);

    ESP_LOGI(TAG, "NimBLE initialized");
}