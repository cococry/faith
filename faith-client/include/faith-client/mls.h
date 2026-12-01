#pragma once

#include <faith-client/client.h>
#include <faith-proto/codec/mls.h>

#define FAITH_MLS_CREDENTIAL_IDENTITY_SIZE                                     \
  (FAITH_AUTH_ID_SIZE + FAITH_DEVICE_ID_SIZE)

faith_status_code_t faith_mls_credential_identity(faith_client_t *client,
                                                  uint8_t        *out,
                                                  size_t          out_size);

faith_status_code_t
faith_mls_keypackage_create(faith_client_t *client, uint64_t not_before,
                            uint64_t not_after,
                            uint8_t  out_ref[FAITH_MLS_KEYPACKAGE_REF_SIZE]);

faith_status_code_t
faith_mls_keypackage_export(faith_client_t *client,
                            const uint8_t   ref[FAITH_MLS_KEYPACKAGE_REF_SIZE],
                            uint8_t *out, size_t cap, size_t *out_size);

faith_status_code_t
faith_mls_keypackage_discard(faith_client_t *client,
                             const uint8_t ref[FAITH_MLS_KEYPACKAGE_REF_SIZE]);

faith_status_code_t
faith_mls_keypackage_submit(faith_client_t *client,
                            const uint8_t   ref[FAITH_MLS_KEYPACKAGE_REF_SIZE]);

faith_status_code_t
faith_mls_keypackage_offer(faith_client_t                *client,
                           const faith_conversation_id_t *conversation,
                           const uint8_t ref[FAITH_MLS_KEYPACKAGE_REF_SIZE]);

faith_status_code_t faith_mls_send(faith_client_t                    *client,
                                   faith_command_type_t               type,
                                   const faith_mls_message_wrapper_t *wrapper);

typedef enum {
  FAITH_MLS_APPLICATION_CHAT = 1,
  FAITH_MLS_APPLICATION_USERNAME = 2,
} faith_mls_application_kind_t;

typedef struct {
  faith_mls_application_kind_t kind;
  uint8_t                      message_id[16];
  uint64_t                     sent_at_ms;
  const uint8_t               *text;
  size_t                       text_size;
} faith_mls_application_t;

/* Encode or decode the application data carried inside MLS encryption.
 * After decode, text refers to the input buffer. */
faith_status_code_t
faith_mls_application_encode(uint8_t *out, size_t cap, size_t *out_size,
                             const faith_mls_application_t *application);

faith_status_code_t
faith_mls_application_decode(const uint8_t *data, size_t size,
                             faith_mls_application_t *application);
