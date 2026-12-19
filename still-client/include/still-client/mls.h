#pragma once

#include <still-client/client.h>
#include <still-proto/codec/mls.h>

#define STILL_MLS_CREDENTIAL_IDENTITY_SIZE                                     \
  (STILL_AUTH_ID_SIZE + STILL_DEVICE_ID_SIZE)

still_status_code_t still_mls_credential_identity(still_client_t *client,
                                                  uint8_t        *out,
                                                  size_t          out_size);

still_status_code_t
still_mls_keypackage_create(still_client_t *client, uint64_t not_before,
                            uint64_t not_after,
                            uint8_t  out_ref[STILL_MLS_KEYPACKAGE_REF_SIZE]);

still_status_code_t
still_mls_keypackage_export(still_client_t *client,
                            const uint8_t   ref[STILL_MLS_KEYPACKAGE_REF_SIZE],
                            uint8_t *out, size_t cap, size_t *out_size);

still_status_code_t
still_mls_keypackage_discard(still_client_t *client,
                             const uint8_t ref[STILL_MLS_KEYPACKAGE_REF_SIZE]);

still_status_code_t
still_mls_keypackage_submit(still_client_t *client,
                            const uint8_t   ref[STILL_MLS_KEYPACKAGE_REF_SIZE]);

still_status_code_t
still_mls_keypackage_offer(still_client_t                *client,
                           const still_conversation_id_t *conversation,
                           const uint8_t ref[STILL_MLS_KEYPACKAGE_REF_SIZE]);

still_status_code_t still_mls_send(still_client_t                    *client,
                                   still_command_type_t               type,
                                   const still_mls_message_wrapper_t *wrapper);

typedef enum {
  STILL_MLS_APPLICATION_CHAT = 1,
  STILL_MLS_APPLICATION_USERNAME = 2,
} still_mls_application_kind_t;

typedef struct {
  still_mls_application_kind_t kind;
  uint8_t                      message_id[16];
  uint64_t                     sent_at_ms;
  const uint8_t               *text;
  size_t                       text_size;
} still_mls_application_t;

/* Encode or decode the application data carried inside MLS encryption.
 * After decode, text refers to the input buffer. */
still_status_code_t
still_mls_application_encode(uint8_t *out, size_t cap, size_t *out_size,
                             const still_mls_application_t *application);

still_status_code_t
still_mls_application_decode(const uint8_t *data, size_t size,
                             still_mls_application_t *application);
