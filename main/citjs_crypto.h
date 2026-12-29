
#ifndef CITJS_CRYPTO_H
#define CITJS_CRYPTO_H

#include <stdint.h>
#include <stddef.h>
#include "psa/crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CITJS_IDENTITY_KEY_ID       0x00001001
#define CITJS_PUBLIC_KEY_SIZE       65
#define CITJS_ECC_KEY_BITS          256

// Initialize cryptographic subsystem
psa_status_t citjs_crypto_init(void);

// Retrieve device public key
psa_status_t citjs_crypto_get_public_key(
    uint8_t *buffer,
    size_t buffer_size,
    size_t *key_length
);

#ifdef __cplusplus
}
#endif

#endif

