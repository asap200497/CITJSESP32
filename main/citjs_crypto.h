
#ifndef CITJS_CRYPTO_H
#define CITJS_CRYPTO_H

#include <stdint.h>
#include <stddef.h>
#include "psa/crypto.h"
#include "citjs_server_trust.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CITJS_IDENTITY_KEY_ID       0x00001001
#define CITJS_OPERATIONAL_KEY_ID    0x00001002
#define CITJS_PUBLIC_KEY_SIZE       65
#define CITJS_ECC_KEY_BITS          256


#define CITJS_CHALLENGE_SIZE  32
#define CITJS_SIGNATURE_SIZE  64

// Development provisioning hello (all fields are public).
#define CITJS_PROVISION_MAC_SIZE       6
#define CITJS_PROVISION_NONCE_SIZE     32
#define CITJS_PROVISION_MAC_OFFSET     0
#define CITJS_PROVISION_NONCE_OFFSET   6
#define CITJS_PROVISION_ECDH_OFFSET    38
#define CITJS_PROVISION_SIGNATURE_OFFSET 103
#define CITJS_PROVISION_HELLO_SIZE     167
#define CITJS_PROVISION_SERVER_SIZE    177
#define CITJS_PROVISION_PROOF_SIZE     48
#define CITJS_PROVISION_INSTALL_SIZE   104
#define CITJS_PROVISION_RECEIPT_SIZE   32
#define CITJS_PROVISION_ACTIVATE_SIZE  202
#define CITJS_PROVISION_ACTIVATION_ACK_SIZE 80
#define CITJS_PROVISION_TIMEOUT_US     60000000ULL

// One temporary session at a time; expires after 60 seconds.
// Does not install any key or change provisioning status.
psa_status_t citjs_crypto_provision_begin(
    const uint8_t factory_mac[CITJS_PROVISION_MAC_SIZE],
    uint8_t *hello,
    size_t hello_capacity,
    size_t *hello_length
);

// Verify the pinned server signature, derive keys, return session ID + HMAC.
// Retains volatile transport and confirmation keys until the original deadline.
psa_status_t citjs_crypto_provision_confirm(
    const uint8_t *server, size_t server_length,
    uint8_t *proof, size_t proof_capacity, size_t *proof_length
);

// Verify server proof and return an authenticated 48-byte finish acknowledgement.
// No operational keys are accepted or written.
psa_status_t citjs_crypto_provision_finish_auth(
    const uint8_t *server_proof, size_t server_proof_length,
    uint8_t *ack, size_t ack_capacity, size_t *ack_length
);

// Install an authenticated delivery, or verify an identical pending key.
// Returns session ID (16 bytes) + AES-CMAC (16 bytes). Not activation.
psa_status_t citjs_crypto_provision_install(
    const uint8_t *envelope, size_t envelope_length,
    uint8_t *receipt, size_t receipt_capacity, size_t *receipt_length
);

// Verify a durable signed activation authorization against the installed
// key and the device identity. Return activation ID + ECDSA acknowledgement
// only after persistent config commit. Same-token retry is idempotent.
psa_status_t citjs_crypto_provision_activate(
    const uint8_t *token, size_t token_length,
    uint8_t *ack, size_t ack_capacity, size_t *ack_length
);

// Safe to call before initialization or with no active session.
psa_status_t citjs_crypto_provision_abort(void);

// Initialize cryptographic subsystem
psa_status_t citjs_crypto_init(void);

// Retrieve device public key
psa_status_t citjs_crypto_get_public_key(
    uint8_t *buffer,
    size_t buffer_size,
    size_t *key_length
);
psa_status_t citjs_crypto_sign_challenge(
    const uint8_t *challenge,
    size_t challenge_length,
    uint8_t *signature,
    size_t signature_size,
    size_t *signature_length
);
#ifdef __cplusplus
}
#endif

#endif

