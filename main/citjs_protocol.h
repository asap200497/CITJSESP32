 
#ifndef CITJS_PROTOCOL_H
#define CITJS_PROTOCOL_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CITJS_PROTOCOL_VERSION  0x01
#define CITJS_HEADER_SIZE       7
#define CITJS_MAX_PACKET_SIZE   244

// Commands

#define CITJS_CMD_PING          0x01
#define CITJS_CMD_GET_INFO      0x02
#define CITJS_CMD_GET_STATUS    0x03
#define CITJS_CMD_GET_PUBLIC_KEY  0x04
#define CITJS_CMD_AUTHENTICATE_DEVICE  0x05
#define CITJS_CMD_PROVISION_BEGIN       0x06
#define CITJS_CMD_PROVISION_ABORT       0x07
#define CITJS_CMD_PROVISION_CONFIRM     0x08
#define CITJS_CMD_PROVISION_FINISH_AUTH 0x09
#define CITJS_CMD_PROVISION_INSTALL     0x0A
#define CITJS_CMD_PROVISION_ACTIVATE    0x0B

// Response status

#define CITJS_OK                0x00
#define CITJS_ERR_VERSION       0x01
#define CITJS_ERR_COMMAND       0x02
#define CITJS_ERR_LENGTH        0x03
#define CITJS_ERR_INTERNAL      0x04
#define CITJS_ERR_UNAUTHORIZED  0x05
#define CITJS_ERR_BUSY          0x06

// Hardware types

#define CITJS_HW_ESP32S3        0x01

// Provisioning status

#define CITJS_NOT_PROVISIONED   0x00
#define CITJS_PROVISIONED       0x01
#define CITJS_INSTALLATION_PENDING 0x02
#define CITJS_PROVISION_UNKNOWN 0xFF

// GET_INFO payload

#define CITJS_INFO_SIZE         40
#define CITJS_INFO_HW_OFFSET    0
#define CITJS_INFO_MAC_OFFSET   1
#define CITJS_INFO_FW_OFFSET    7
#define CITJS_INFO_FW_SIZE      32
#define CITJS_INFO_PROV_OFFSET  39


// Lock states

#define CITJS_LOCK_CLOSED       0x00
#define CITJS_LOCK_OPEN         0x01
#define CITJS_LOCK_BLOCKED      0x02
#define CITJS_LOCK_UNKNOWN      0xFF

// Unavailable values

#define CITJS_UNKNOWN_U8        0xFF
#define CITJS_UNKNOWN_U16       0xFFFF
#define CITJS_UNKNOWN_U32       0xFFFFFFFFUL

// GET_STATUS payload

#define CITJS_STATUS_SIZE           12

#define CITJS_STATUS_LOCK_OFFSET     0
#define CITJS_STATUS_BATTERY_OFFSET  1
#define CITJS_STATUS_UPTIME_OFFSET   3
#define CITJS_STATUS_ATTEMPTS_OFFSET 7
#define CITJS_STATUS_LOCKOUT_OFFSET  8

typedef struct {

    uint8_t version;
    uint8_t command;
    uint16_t request_id;
    uint8_t status;
    uint16_t payload_length;
    const uint8_t *payload;

} citjs_packet_t;

int citjs_process_packet(
    const uint8_t *request,
    size_t request_length,
    uint8_t *response,
    size_t response_capacity
);

#ifdef __cplusplus
}
#endif

#endif
