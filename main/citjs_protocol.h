#ifndef CITJS_PROTOCOL_H
#define CITJS_PROTOCOL_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CITJS_PROTOCOL_VERSION  0x01
#define CITJS_HEADER_SIZE       7
#define CITJS_MAX_PACKET_SIZE   128

// Commands

#define CITJS_CMD_PING          0x01
#define CITJS_CMD_GET_INFO      0x02
#define CITJS_CMD_GET_STATUS    0x03

// Status codes

#define CITJS_OK                0x00
#define CITJS_ERR_VERSION       0x01
#define CITJS_ERR_COMMAND       0x02
#define CITJS_ERR_LENGTH        0x03
#define CITJS_ERR_INTERNAL      0x04
#define CITJS_ERR_UNAUTHORIZED  0x05

typedef struct
{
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
