

#include "citjs_protocol.h"

#include <string.h>

#include "esp_mac.h"
#include "esp_app_desc.h"
#include "esp_log.h"

static const char *TAG = "CITJS_PROTOCOL";

// ==========================================
// READ UINT16 BIG ENDIAN
// ==========================================

static uint16_t read_u16(const uint8_t *buffer)
{
    return ((uint16_t)buffer[0] << 8)
           | buffer[1];
}

// ==========================================
// WRITE UINT16 BIG ENDIAN
// ==========================================

static void write_u16(
    uint8_t *buffer,
    uint16_t value
)
{
    buffer[0] = (uint8_t)(value >> 8);
    buffer[1] = (uint8_t)(value & 0xFF);
}

// ==========================================
// BUILD RESPONSE
// ==========================================

static int build_response(
    uint8_t command,
    uint16_t request_id,
    uint8_t status,
    const uint8_t *payload,
    uint16_t payload_length,
    uint8_t *response,
    size_t capacity
)
{
    size_t total_length =
        CITJS_HEADER_SIZE + payload_length;

    if (total_length > capacity ||
        total_length > CITJS_MAX_PACKET_SIZE) {
        return -1;
    }

    response[0] = CITJS_PROTOCOL_VERSION;
    response[1] = command;

    write_u16(&response[2], request_id);

    response[4] = status;

    write_u16(&response[5], payload_length);

    if (payload_length > 0) {

        memcpy(
            &response[CITJS_HEADER_SIZE],
            payload,
            payload_length
        );
    }

    return (int)total_length;
}

// ==========================================
// GET DEVICE INFORMATION
// ==========================================

static int get_device_info(uint8_t *buffer)
{
    memset(buffer, 0, CITJS_INFO_SIZE);

    // Hardware type

    buffer[CITJS_INFO_HW_OFFSET] =
        CITJS_HW_ESP32S3;

    // Factory MAC address

    uint8_t mac[6];

    esp_err_t err = esp_efuse_mac_get_default(mac);

    if (err != ESP_OK) {

        ESP_LOGE(
            TAG,
            "Failed to read factory MAC"
        );

        return -1;
    }

    memcpy(
        &buffer[CITJS_INFO_MAC_OFFSET],
        mac,
        sizeof(mac)
    );

    // Firmware version

    const esp_app_desc_t *app =
        esp_app_get_description();

    memcpy(
        &buffer[CITJS_INFO_FW_OFFSET],
        app->version,
        strnlen(
            app->version,
            CITJS_INFO_FW_SIZE
        )
    );

    // Provisioning status
    // Actual persistent state not implemented yet.

    buffer[CITJS_INFO_PROV_OFFSET] =
        CITJS_PROVISION_UNKNOWN;

    ESP_LOGI(
        TAG,
        "GET_INFO: MAC=%02X:%02X:%02X:%02X:%02X:%02X",
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5]
    );

    ESP_LOGI(
        TAG,
        "Firmware: %.32s",
        app->version
    );

    return CITJS_INFO_SIZE;
}

// ==========================================
// PROCESS PACKET
// ==========================================

int citjs_process_packet(
    const uint8_t *request,
    size_t request_length,
    uint8_t *response,
    size_t response_capacity
)
{
    if (!request ||
        !response ||
        request_length < CITJS_HEADER_SIZE ||
        request_length > CITJS_MAX_PACKET_SIZE) {

        return -1;
    }

    uint8_t version = request[0];
    uint8_t command = request[1];

    uint16_t request_id =
        read_u16(&request[2]);

    uint16_t payload_length =
        read_u16(&request[5]);

    uint8_t status = CITJS_OK;

    const uint8_t *payload = NULL;

    uint16_t response_length = 0;

    uint8_t info_buffer[CITJS_INFO_SIZE];

    if (version != CITJS_PROTOCOL_VERSION) {

        status = CITJS_ERR_VERSION;

    } else if (
        request_length !=
            CITJS_HEADER_SIZE + payload_length ||
        request[4] != 0
    ) {

        status = CITJS_ERR_LENGTH;

    } else {

        switch (command) {

            // ==============================
            // PING
            // ==============================

            case CITJS_CMD_PING:

                if (payload_length != 0) {

                    status = CITJS_ERR_LENGTH;
                    break;
                }

                payload =
                    (const uint8_t *)"PONG";

                response_length = 4;

                break;

            // ==============================
            // GET_INFO
            // ==============================

            case CITJS_CMD_GET_INFO:

                if (payload_length != 0) {

                    status = CITJS_ERR_LENGTH;
                    break;
                }

                if (get_device_info(info_buffer) < 0) {

                    status = CITJS_ERR_INTERNAL;
                    break;
                }

                payload = info_buffer;

                response_length =
                    CITJS_INFO_SIZE;

                break;

            // ==============================
            // UNKNOWN COMMAND
            // ==============================

            default:

                status = CITJS_ERR_COMMAND;

                break;
        }
    }

    return build_response(
        command,
        request_id,
        status,
        payload,
        response_length,
        response,
        response_capacity
    );
}
