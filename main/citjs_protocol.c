#include "citjs_protocol.h"
#include <string.h>

static uint16_t read_u16(const uint8_t *buffer)
{
    return ((uint16_t)buffer[0] << 8) |
           buffer[1];
}

static void write_u16(
    uint8_t *buffer,
    uint16_t value)
{
    buffer[0] = (uint8_t)(value >> 8);
    buffer[1] = (uint8_t)(value & 0xFF);
}

static int build_response(
    uint8_t command,
    uint16_t request_id,
    uint8_t status,
    const uint8_t *payload,
    uint16_t payload_length,
    uint8_t *response,
    size_t capacity)
{
    size_t total_length =
        CITJS_HEADER_SIZE + payload_length;

    if (total_length > capacity)
    {
        return -1;
    }

    response[0] = CITJS_PROTOCOL_VERSION;
    response[1] = command;

    write_u16(&response[2], request_id);

    response[4] = status;

    write_u16(&response[5], payload_length);

    if (payload_length > 0)
    {
        memcpy(
            &response[CITJS_HEADER_SIZE],
            payload,
            payload_length
        );
    }

    return (int)total_length;
}

int citjs_process_packet(
    const uint8_t *request,
    size_t request_length,
    uint8_t *response,
    size_t response_capacity)
{
    if (!request || !response ||
        request_length < CITJS_HEADER_SIZE ||
        request_length > CITJS_MAX_PACKET_SIZE)
    {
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

    if (version != CITJS_PROTOCOL_VERSION)
    {
        status = CITJS_ERR_VERSION;
    }
    else if (
        request_length !=
        CITJS_HEADER_SIZE + payload_length ||
        request[4] != 0)
    {
        status = CITJS_ERR_LENGTH;
    }
    else
    {
        switch (command)
        {
            case CITJS_CMD_PING:

                if (payload_length != 0)
                {
                    status = CITJS_ERR_LENGTH;
                    break;
                }

                payload = (const uint8_t *)"PONG";
                response_length = 4;

                break;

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
