

#include "citjs_protocol.h"
#include "esp_timer.h"
#include <string.h>
#include "citjs_storage.h"
#include "esp_mac.h"
#include "esp_app_desc.h"
#include "esp_log.h"
#include "citjs_crypto.h"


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

static void write_u32(
    uint8_t *buffer,
    uint32_t value
)
{
    buffer[0] = (uint8_t)(value >> 24);
    buffer[1] = (uint8_t)(value >> 16);
    buffer[2] = (uint8_t)(value >> 8);
    buffer[3] = (uint8_t)(value & 0xFF);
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


    citjs_config_t config;

    esp_err_t storage_err =
        citjs_storage_load(&config);

    if (storage_err == ESP_OK) {
            citjs_install_record_t record;
        bool found = false;
        if (citjs_storage_install_load(&record, &found) != ESP_OK) {
            buffer[CITJS_INFO_PROV_OFFSET] = CITJS_PROVISION_UNKNOWN;
        } else {
            buffer[CITJS_INFO_PROV_OFFSET] = config.provisioned
                ? CITJS_PROVISIONED
                : found ? CITJS_INSTALLATION_PENDING : CITJS_NOT_PROVISIONED;
        }

    } else {

        buffer[CITJS_INFO_PROV_OFFSET] =
                CITJS_PROVISION_UNKNOWN;
    }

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
        // GET DEVICE STATUS
        // ==========================================

        static int get_device_status(uint8_t *buffer)
        {
            memset(buffer, 0, CITJS_STATUS_SIZE);

            // Lock state
            // Physical lock sensor not integrated yet.

            buffer[CITJS_STATUS_LOCK_OFFSET] =
                CITJS_LOCK_UNKNOWN;

            // Battery voltage in millivolts
            // ADC monitoring not implemented yet.

            write_u16(
                &buffer[CITJS_STATUS_BATTERY_OFFSET],
                CITJS_UNKNOWN_U16
            );

            // Actual device uptime in seconds

            uint32_t uptime =
                (uint32_t)(esp_timer_get_time() / 1000000ULL);

            write_u32(
                &buffer[CITJS_STATUS_UPTIME_OFFSET],
                uptime
            );

            // Failed authentication attempts
            // Authentication state not integrated yet.

            buffer[CITJS_STATUS_ATTEMPTS_OFFSET] =
                CITJS_UNKNOWN_U8;

            // Remaining lockout time in seconds

            write_u32(
                &buffer[CITJS_STATUS_LOCKOUT_OFFSET],
                CITJS_UNKNOWN_U32
            );

            ESP_LOGI(
                TAG,
                "GET_STATUS: uptime=%lu seconds",
                (unsigned long)uptime
            );

            return CITJS_STATUS_SIZE;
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

    uint8_t public_key_buffer[CITJS_PUBLIC_KEY_SIZE];

    size_t public_key_length = 0;


    uint8_t provision_buffer[CITJS_PROVISION_HELLO_SIZE];

    uint8_t signature_buffer[CITJS_SIGNATURE_SIZE];

    size_t signature_length = 0;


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

    uint8_t status_buffer[CITJS_STATUS_SIZE];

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
            // GET_STATUS
            // ==============================

            case CITJS_CMD_GET_STATUS:

                if (payload_length != 0) {

                    status = CITJS_ERR_LENGTH;
                    break;
                }

                if (get_device_status(status_buffer) < 0) {

                    status = CITJS_ERR_INTERNAL;
                    break;
                }

                payload = status_buffer;

                response_length = CITJS_STATUS_SIZE;

                break;

            case CITJS_CMD_GET_PUBLIC_KEY:
            {
                if (payload_length != 0) {

                    status = CITJS_ERR_LENGTH;
                    break;
                }

                psa_status_t crypto_status =
                    citjs_crypto_get_public_key(
                        public_key_buffer,
                        sizeof(public_key_buffer),
                        &public_key_length
                    );

                if (crypto_status != PSA_SUCCESS ||
                    public_key_length != CITJS_PUBLIC_KEY_SIZE ||
                    public_key_buffer[0] != 0x04) {

                    status = CITJS_ERR_INTERNAL;
                    break;
                }

                payload = public_key_buffer;

                response_length = (uint16_t)public_key_length;

                break;
            }


// ==============================
// AUTHENTICATE_DEVICE
// ==============================

            case CITJS_CMD_AUTHENTICATE_DEVICE:
            {
                if (payload_length != CITJS_CHALLENGE_SIZE) {

                    status = CITJS_ERR_LENGTH;
                    break;
                }

                const uint8_t *challenge =
                    &request[CITJS_HEADER_SIZE];

                psa_status_t crypto_status =
                    citjs_crypto_sign_challenge(
                        challenge,
                        payload_length,
                        signature_buffer,
                        sizeof(signature_buffer),
                        &signature_length
                    );

                if (crypto_status != PSA_SUCCESS ||
                    signature_length != CITJS_SIGNATURE_SIZE) {

                    status = CITJS_ERR_INTERNAL;
                    break;
                }

                payload = signature_buffer;

                response_length = (uint16_t)signature_length;

                break;
            }


            case CITJS_CMD_PROVISION_BEGIN:
            {
                if (payload_length != 0) {
                    status = CITJS_ERR_LENGTH;
                    break;
                }

                if (response_capacity <
                    CITJS_HEADER_SIZE + CITJS_PROVISION_HELLO_SIZE) {
                    status = CITJS_ERR_INTERNAL;
                    break;
                }

                uint8_t mac[CITJS_PROVISION_MAC_SIZE];

                if (esp_efuse_mac_get_default(mac) != ESP_OK) {
                    status = CITJS_ERR_INTERNAL;
                    break;
                }

                size_t hello_length = 0;
                psa_status_t rc = citjs_crypto_provision_begin(
                    mac,
                    provision_buffer,
                    sizeof(provision_buffer),
                    &hello_length
                );

                if (rc == PSA_ERROR_ALREADY_EXISTS) {
                    status = CITJS_ERR_BUSY;
                    break;
                }
                if (rc == PSA_ERROR_NOT_PERMITTED) {
                    status = CITJS_ERR_UNAUTHORIZED;
                    break;
                }

                if (rc != PSA_SUCCESS ||
                    hello_length != CITJS_PROVISION_HELLO_SIZE) {
                    if (rc == PSA_SUCCESS)
                        (void)citjs_crypto_provision_abort();

                    status = CITJS_ERR_INTERNAL;
                    break;
                }

                payload = provision_buffer;
                response_length = (uint16_t)hello_length;
                break;
            }

            case CITJS_CMD_PROVISION_CONFIRM:
            {
                if (payload_length != CITJS_PROVISION_SERVER_SIZE) {
                    status = CITJS_ERR_LENGTH;
                    (void)citjs_crypto_provision_abort();
                    break;
                }
                if (response_capacity < CITJS_HEADER_SIZE + CITJS_PROVISION_PROOF_SIZE) {
                    status = CITJS_ERR_INTERNAL;
                    (void)citjs_crypto_provision_abort();
                    break;
                }
                size_t proof_length = 0;
                psa_status_t rc = citjs_crypto_provision_confirm(
                    request + CITJS_HEADER_SIZE, payload_length,
                    provision_buffer, sizeof(provision_buffer), &proof_length);
                if (rc != PSA_SUCCESS || proof_length != CITJS_PROVISION_PROOF_SIZE) {
                    status = CITJS_ERR_UNAUTHORIZED;
                    break;
                }
                payload = provision_buffer;
                response_length = (uint16_t)proof_length;
                break;
            }

            case CITJS_CMD_PROVISION_FINISH_AUTH:
            {
                if (payload_length != CITJS_PROVISION_PROOF_SIZE) {
                    status = CITJS_ERR_LENGTH;
                    (void)citjs_crypto_provision_abort();
                    break;
                }
                if (response_capacity < CITJS_HEADER_SIZE + CITJS_PROVISION_PROOF_SIZE) {
                    status = CITJS_ERR_INTERNAL;
                    (void)citjs_crypto_provision_abort();
                    break;
                }

                size_t ack_length = 0;
                psa_status_t rc = citjs_crypto_provision_finish_auth(
                    request + CITJS_HEADER_SIZE, payload_length,
                    provision_buffer, sizeof(provision_buffer), &ack_length);
                if (rc != PSA_SUCCESS || ack_length != CITJS_PROVISION_PROOF_SIZE) {
                    status = CITJS_ERR_UNAUTHORIZED;
                    (void)citjs_crypto_provision_abort();
                    break;
                }
                payload = provision_buffer;
                response_length = (uint16_t)ack_length;
                break;
            }

            case CITJS_CMD_PROVISION_INSTALL:
            {
                if (payload_length != CITJS_PROVISION_INSTALL_SIZE) {
                    status = CITJS_ERR_LENGTH;
                    (void)citjs_crypto_provision_abort();
                    break;
                }
                if (response_capacity < CITJS_HEADER_SIZE + CITJS_PROVISION_RECEIPT_SIZE) {
                    status = CITJS_ERR_INTERNAL;
                    (void)citjs_crypto_provision_abort();
                    break;
                }
                size_t receipt_length = 0;
                psa_status_t rc = citjs_crypto_provision_install(
                    request + CITJS_HEADER_SIZE, payload_length,
                    provision_buffer, sizeof(provision_buffer), &receipt_length);
                if (rc != PSA_SUCCESS || receipt_length != CITJS_PROVISION_RECEIPT_SIZE) {
                    status = (rc == PSA_ERROR_BAD_STATE || rc == PSA_ERROR_NOT_PERMITTED ||
                        rc == PSA_ERROR_INVALID_SIGNATURE || rc == PSA_ERROR_DATA_INVALID)
                        ? CITJS_ERR_UNAUTHORIZED : CITJS_ERR_INTERNAL;
                    (void)citjs_crypto_provision_abort();
                    break;
                }
                payload = provision_buffer;
                response_length = (uint16_t)receipt_length;
                break;
            }

            case CITJS_CMD_PROVISION_ACTIVATE:
            {
                if (payload_length != CITJS_PROVISION_ACTIVATE_SIZE) {
                    status = CITJS_ERR_LENGTH;
                    break;
                }
                if (response_capacity < CITJS_HEADER_SIZE + CITJS_PROVISION_ACTIVATION_ACK_SIZE) {
                    status = CITJS_ERR_INTERNAL;
                    break;
                }
                size_t ack_length = 0;
                psa_status_t rc = citjs_crypto_provision_activate(
                    request + CITJS_HEADER_SIZE, payload_length,
                    provision_buffer, sizeof(provision_buffer), &ack_length);
                if (rc != PSA_SUCCESS || ack_length != CITJS_PROVISION_ACTIVATION_ACK_SIZE) {
                    status = (rc == PSA_ERROR_BAD_STATE || rc == PSA_ERROR_NOT_PERMITTED ||
                        rc == PSA_ERROR_INVALID_SIGNATURE || rc == PSA_ERROR_DATA_INVALID)
                        ? CITJS_ERR_UNAUTHORIZED : CITJS_ERR_INTERNAL;
                    break;
                }
                payload = provision_buffer;
                response_length = (uint16_t)ack_length;
                break;
            }

            case CITJS_CMD_PROVISION_ABORT:
                if (payload_length != 0) {
                    status = CITJS_ERR_LENGTH;
                    break;
                }

                if (citjs_crypto_provision_abort() != PSA_SUCCESS)
                    status = CITJS_ERR_INTERNAL;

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
