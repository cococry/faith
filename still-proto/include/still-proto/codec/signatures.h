#pragma once

#include "../core/crypto.h"

#include "commands.h"

#define STILL_SIGNATURE_DEVICE_LINK_RESPONSE_SIZE                              \
  (STILL_AUTH_ID_SIZE /* auth ID */ +                                          \
   STILL_DEVICE_ID_SIZE /* new device ID */ +                                  \
   STILL_ED25519_PUBLIC_KEY_SIZE /* new device public key */ +                 \
   STILL_DEVICE_LINK_CODE_SIZE /* device-link verification code */ +           \
   sizeof(uint64_t) /* request expiration timestamp */ +                       \
   STILL_DEVICE_ID_SIZE /* responding authorized device ID */ +                \
   sizeof(uint32_t) /* approve/deny response type */)

#define STILL_SIGNATURE_MSG_REQUEST_RESPONSE_SIZE                              \
  (STILL_AUTH_ID_SIZE /* auth ID requesting */ +                               \
   STILL_AUTH_ID_SIZE /* auth ID receiving */ +                                \
   STILL_DEVICE_ID_SIZE /* device id receiving */) +                           \
      STILL_REQUEST_ID_SIZE /* server request ID */ +                          \
      sizeof(uint32_t) /* type */

#define STILL_SIGNATURE_HELLO_HANDSHAKE_SIZE                                   \
  (STILL_AUTH_ID_SIZE /* auth ID */ +                                          \
   STILL_DEVICE_ID_SIZE /* client device ID */ +                               \
   STILL_ED25519_PUBLIC_KEY_SIZE /* client public key */ +                     \
   sizeof(uint64_t) /* client nonce */ + sizeof(uint64_t) /* server nonce */)

#define STILL_SIGNATURE_HELLO_HANDSHAKE_SIZE_MAX                               \
  (STILL_SIGNATURE_HELLO_HANDSHAKE_SIZE + STILL_USERNAME_MAX)

typedef struct {
  still_auth_id_t   auth_id;
  still_device_id_t device_id;

  uint8_t  public_key[STILL_ED25519_PUBLIC_KEY_SIZE];
  uint64_t client_nonce;
  uint64_t server_nonce;
  char     username[STILL_USERNAME_MAX + 1];

} still_signature_hello_handshake_t;

typedef struct {
  still_auth_id_t   auth_id;
  still_device_id_t device_id_new;
  uint8_t           public_key_new_device[STILL_ED25519_PUBLIC_KEY_SIZE];

  uint8_t  code[STILL_DEVICE_LINK_CODE_SIZE];
  uint64_t expires_at_ms;

  still_device_id_t                 device_id_responding;
  still_device_link_response_type_t type;

} still_signature_device_link_response_t;

still_status_code_t
still_gen_sign_buf_hello_handshake(uint8_t *out_buf, size_t *out_size,
                                   size_t buf_cap_in_bytes,
                                   const still_signature_hello_handshake_t *n);

still_status_code_t still_gen_sign_buf_device_link_response(
    uint8_t *out_buf, size_t *out_size, size_t buf_cap_in_bytes,
    const still_signature_device_link_response_t *in);

#define STILL_CONVERSATION_RESPONSE_DOMAIN "still/conversation-response/v1"
#define STILL_SIGNATURE_CONVERSATION_RESPONSE_SIZE                             \
  (sizeof(STILL_CONVERSATION_RESPONSE_DOMAIN) - 1 +                            \
   STILL_CONVERSATION_RESPONSE_SIZE + STILL_AUTH_ID_SIZE +                     \
   STILL_DEVICE_ID_SIZE)

#define STILL_CONVERSATION_POLICY_RESPONSE_DOMAIN                              \
  "still/conversation-response/v2"
#define STILL_SIGNATURE_CONVERSATION_POLICY_RESPONSE_SIZE                      \
  (sizeof(STILL_CONVERSATION_POLICY_RESPONSE_DOMAIN) - 1 +                     \
   STILL_CONVERSATION_POLICY_RESPONSE_SIZE + STILL_AUTH_ID_SIZE +              \
   STILL_DEVICE_ID_SIZE)

void still_gen_sign_buf_conversation_policy_response(
    uint8_t       out[STILL_SIGNATURE_CONVERSATION_POLICY_RESPONSE_SIZE],
    const uint8_t response[STILL_CONVERSATION_POLICY_RESPONSE_SIZE],
    const still_auth_id_t *recipient, const still_device_id_t *device);

void still_gen_sign_buf_conversation_response(
    uint8_t                out[STILL_SIGNATURE_CONVERSATION_RESPONSE_SIZE],
    const uint8_t          response[STILL_CONVERSATION_RESPONSE_SIZE],
    const still_auth_id_t *recipient, const still_device_id_t *device);
