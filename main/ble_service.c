
#include <string.h>
#include "ble_service.h"

#include "esp_log.h"
#include "esp_err.h"
#include "nvs_flash.h"
#include "citjs_protocol.h"
#include "citjs_crypto.h"
#include "host/ble_att.h"

#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"

#include "host/ble_hs.h"
#include "host/ble_gatt.h"
#include "os/os_mbuf.h"

#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"

#define DEVICE_NAME "CITJS-LOCK-001"

static const char *TAG = "BLE_SERVICE";

static uint8_t own_addr_type;

static uint16_t connection_handle = BLE_HS_CONN_HANDLE_NONE;
static uint16_t response_handle;

static bool notifications_enabled = false;

// ==========================================
// CITJS SERVICE UUID
// 8f420001-7b21-4c93-a812-52e82f001001
// ==========================================

static const ble_uuid128_t citjs_service_uuid =
    BLE_UUID128_INIT(
        0x01, 0x10, 0x00, 0x2f,
        0xe8, 0x52, 0x12, 0xa8,
        0x93, 0x4c, 0x21, 0x7b,
        0x01, 0x00, 0x42, 0x8f
    );

// ==========================================
// COMMAND CHARACTERISTIC UUID
// 8f420002-7b21-4c93-a812-52e82f001001
// ==========================================

static const ble_uuid128_t citjs_command_uuid =
    BLE_UUID128_INIT(
        0x01, 0x10, 0x00, 0x2f,
        0xe8, 0x52, 0x12, 0xa8,
        0x93, 0x4c, 0x21, 0x7b,
        0x02, 0x00, 0x42, 0x8f
    );

// ==========================================
// RESPONSE CHARACTERISTIC UUID
// 8f420003-7b21-4c93-a812-52e82f001001
// ==========================================

static const ble_uuid128_t citjs_response_uuid =
    BLE_UUID128_INIT(
        0x01, 0x10, 0x00, 0x2f,
        0xe8, 0x52, 0x12, 0xa8,
        0x93, 0x4c, 0x21, 0x7b,
        0x03, 0x00, 0x42, 0x8f
    );

static void ble_start_advertising(void);

// ==========================================
// SEND RESPONSE TO MOBILE
// ==========================================

static int ble_send_response(
    const uint8_t *response,
    uint16_t length)
{
    if (connection_handle == BLE_HS_CONN_HANDLE_NONE)
    {
        ESP_LOGW(TAG, "No connected device");
        return BLE_HS_ENOTCONN;
    }

    if (!notifications_enabled)
    {
        ESP_LOGW(TAG, "Notifications not enabled");
        return BLE_HS_EINVAL;
    }

    uint16_t mtu = ble_att_mtu(connection_handle);

    if (mtu < 3 || length > mtu - 3) {
        ESP_LOGW(TAG, "Response exceeds negotiated ATT MTU: %u", mtu);
        return BLE_HS_EINVAL;
    }

    struct os_mbuf *om = ble_hs_mbuf_from_flat(
        response,
        length
    );

    if (om == NULL)
    {
        ESP_LOGE(TAG, "Cannot allocate response buffer");
        return BLE_HS_ENOMEM;
    }

    int rc = ble_gatts_notify_custom(
        connection_handle,
        response_handle,
        om
    );

    if (rc != 0)
    {
        ESP_LOGE(TAG, "Notification error: %d", rc);
        return rc;
    }

    ESP_LOGI(TAG, "TX: %u bytes", length);

    ESP_LOG_BUFFER_HEX(TAG, response, length);

    return 0;
}


// ==========================================
// GATT COMMAND ACCESS CALLBACK
// ==========================================

static int command_access_cb(
    uint16_t conn_handle,
    uint16_t attr_handle,
    struct ble_gatt_access_ctxt *ctxt,
    void *arg)
{
    if (ctxt->op != BLE_GATT_ACCESS_OP_WRITE_CHR)
    {
        return BLE_ATT_ERR_WRITE_NOT_PERMITTED;
    }

    if (conn_handle != connection_handle ||
        !notifications_enabled)
    {
        return BLE_ATT_ERR_UNLIKELY;
    }

    uint8_t request[CITJS_MAX_PACKET_SIZE];
    uint8_t response[CITJS_MAX_PACKET_SIZE];

    uint16_t length = OS_MBUF_PKTLEN(ctxt->om);

    if (length < CITJS_HEADER_SIZE ||
        length > CITJS_MAX_PACKET_SIZE)
    {
        ESP_LOGW(TAG, "Invalid packet length: %u", length);

        return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    }

    int rc = os_mbuf_copydata(
        ctxt->om,
        0,
        length,
        request
    );

    if (rc != 0)
    {
        ESP_LOGE(TAG, "Error copying packet: %d", rc);

        return BLE_ATT_ERR_UNLIKELY;
    }

    ESP_LOGI(TAG, "RX: %u bytes", length);

    ESP_LOG_BUFFER_HEX(TAG, request, length);

    // The signed hello is 174 bytes including the 7-byte header.
    if (request[0] == CITJS_PROTOCOL_VERSION &&
        request[1] == CITJS_CMD_PROVISION_BEGIN &&
        ble_att_mtu(conn_handle) <
            CITJS_HEADER_SIZE + CITJS_PROVISION_HELLO_SIZE + 3) {
        ESP_LOGW(TAG, "PROVISION_BEGIN requires ATT MTU >= 177");
        return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    }

    int response_length = citjs_process_packet(
        request,
        length,
        response,
        sizeof(response)
    );

    if (response_length <= 0)
    {
        ESP_LOGE(TAG, "Protocol processing error");

        return BLE_ATT_ERR_UNLIKELY;
    }

    rc = ble_send_response(
        response,
        (uint16_t)response_length
    );

    if (rc != 0)
    {
        // If a successful hello could not be sent, discard its key.
        if (response[1] == CITJS_CMD_PROVISION_BEGIN &&
            response[4] == CITJS_OK)
            (void)citjs_crypto_provision_abort();

        return BLE_ATT_ERR_UNLIKELY;
    }

    return 0;
}

// ==========================================
// RESPONSE CHARACTERISTIC CALLBACK
// ==========================================

static int response_access_cb(
    uint16_t conn_handle,
    uint16_t attr_handle,
    struct ble_gatt_access_ctxt *ctxt,
    void *arg)
{
    // Response is notification-only.
    return BLE_ATT_ERR_READ_NOT_PERMITTED;
}

// ==========================================
// GATT CHARACTERISTICS
// ==========================================

static const struct ble_gatt_chr_def
    citjs_characteristics[] =
{
    {
        .uuid = &citjs_command_uuid.u,
        .access_cb = command_access_cb,
        .flags = BLE_GATT_CHR_F_WRITE,
    },
    {
        .uuid = &citjs_response_uuid.u,
        .access_cb = response_access_cb,
        .val_handle = &response_handle,
        .flags = BLE_GATT_CHR_F_NOTIFY,
    },
    {
        0
    }
};

// ==========================================
// GATT SERVICE
// ==========================================

static const struct ble_gatt_svc_def citjs_services[] =
{
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &citjs_service_uuid.u,
        .characteristics = citjs_characteristics,
    },
    {
        0
    }
};

// ==========================================
// GAP EVENTS
// ==========================================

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
            else
            {
                (void)citjs_crypto_provision_abort();

                connection_handle =
                    event->connect.conn_handle;

                notifications_enabled = false;

                ESP_LOGI(TAG,
                    "Connected, handle=%u",
                    connection_handle);
            }

            break;

        case BLE_GAP_EVENT_DISCONNECT:

            ESP_LOGI(TAG,
                "Device disconnected, reason=%d",
                event->disconnect.reason);

            (void)citjs_crypto_provision_abort();

            connection_handle =
                BLE_HS_CONN_HANDLE_NONE;

            notifications_enabled = false;

            ble_start_advertising();

            break;

        case BLE_GAP_EVENT_SUBSCRIBE:

            ESP_LOGI(TAG,
                "Subscription: attr=%u notify=%d",
                event->subscribe.attr_handle,
                event->subscribe.cur_notify);

            if (event->subscribe.attr_handle ==
                response_handle &&
                event->subscribe.conn_handle ==
                connection_handle)
            {
                notifications_enabled =
                    event->subscribe.cur_notify;

                if (!notifications_enabled)
                    (void)citjs_crypto_provision_abort();

                ESP_LOGI(TAG,
                    "Response notifications: %s",
                    notifications_enabled ?
                    "ENABLED" : "DISABLED");
            }

            break;

        case BLE_GAP_EVENT_MTU:

            ESP_LOGI(TAG,
                "MTU updated: %u",
                event->mtu.value);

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

// ==========================================
// BLE ADVERTISING
// ==========================================

static void ble_start_advertising(void)
{
    struct ble_hs_adv_fields fields = {0};
    struct ble_hs_adv_fields response = {0};
    struct ble_gap_adv_params params = {0};

    int rc;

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

    response.name = (const uint8_t *)DEVICE_NAME;
    response.name_len = strlen(DEVICE_NAME);
    response.name_is_complete = 1;

    rc = ble_gap_adv_rsp_set_fields(&response);

    if (rc != 0)
    {
        ESP_LOGE(TAG,
            "Error setting scan response: %d", rc);

        return;
    }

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

// ==========================================
// BLE HOST SYNCHRONIZATION
// ==========================================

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

    ESP_LOGI(TAG,
        "Response characteristic handle: %u",
        response_handle);

    ble_start_advertising();
}

static void ble_on_reset(int reason)
{
    (void)citjs_crypto_provision_abort();
    connection_handle = BLE_HS_CONN_HANDLE_NONE;
    notifications_enabled = false;

    ESP_LOGE(TAG, "BLE host reset: %d", reason);
}

// ==========================================
// BLE HOST TASK
// ==========================================

static void ble_host_task(void *param)
{
    ESP_LOGI(TAG, "BLE host task started");

    nimble_port_run();

    nimble_port_freertos_deinit();
}

// ==========================================
// BLE INITIALIZATION
// ==========================================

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
        ESP_LOGE(TAG,
            "GATT count error: %d", gatt_rc);

        return;
    }

    gatt_rc = ble_gatts_add_svcs(citjs_services);

    if (gatt_rc != 0)
    {
        ESP_LOGE(TAG,
            "GATT registration error: %d", gatt_rc);

        return;
    }

    ESP_LOGI(TAG, "CITJS GATT service registered");
    ESP_LOGI(TAG, "Command characteristic registered");
    ESP_LOGI(TAG, "Response characteristic registered");

    int rc = ble_svc_gap_device_name_set(DEVICE_NAME);

    if (rc != 0)
    {
        ESP_LOGE(TAG,
            "Error setting device name: %d", rc);

        return;
    }

    nimble_port_freertos_init(ble_host_task);

    ESP_LOGI(TAG, "NimBLE initialized");
}