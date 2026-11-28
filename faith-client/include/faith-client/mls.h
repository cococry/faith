#pragma once

#include <faith-client/client.h>

/* MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519 (RFC 9420). */
#define FAITH_MLS_CIPHER_SUITE 0x0001
#define FAITH_MLS_CREDENTIAL_IDENTITY_SIZE                                     \
  (FAITH_AUTH_ID_SIZE + FAITH_DEVICE_ID_SIZE)

/* Encodes the BasicCredential identity bytes as auth_id || device_id.
 * out_size must be exactly FAITH_MLS_CREDENTIAL_IDENTITY_SIZE. */
faith_status_code_t faith_mls_credential_identity(faith_client_t *client,
                                                  uint8_t        *out,
                                                  size_t          out_size);
