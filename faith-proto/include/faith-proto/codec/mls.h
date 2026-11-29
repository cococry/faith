#pragma once

#include "../core/core.h"
#include "auth.h"
#include "commands.h"

#define FAITH_MLS_VERSION 1u
#define FAITH_MLS_CIPHER_SUITE 0x0001u
#define FAITH_MLS_KEY_SIZE 32u
#define FAITH_MLS_KEYPACKAGE_REF_SIZE 32u
#define FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE 304u
#define FAITH_MLS_ADD_MAX 31u
#define FAITH_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX \
  (FAITH_COMMAND_PAYLOAD_SIZE_MAX - FAITH_CONVERSATION_ID_SIZE)

typedef struct {
  faith_conversation_id_t conversation_id;
  const uint8_t          *message;
  faith_body_size_t       message_size;
} faith_mls_message_wrapper_t;

typedef struct {
  size_t count;
  uint8_t refs[FAITH_MLS_ADD_MAX][FAITH_MLS_KEYPACKAGE_REF_SIZE];
  bool by_reference[FAITH_MLS_ADD_MAX];
  uint8_t proposal_ref[FAITH_MLS_KEYPACKAGE_REF_SIZE];
} faith_mls_add_refs_t;

faith_status_code_t
faith_mls_message_wrapper_encode(uint8_t *out, size_t cap,
                                 faith_body_size_t *out_size,
                                 const faith_mls_message_wrapper_t *wrapper);

faith_status_code_t
faith_mls_message_wrapper_decode(const uint8_t *data, faith_body_size_t size,
                                 faith_mls_message_wrapper_t *out);

faith_status_code_t faith_mls_initial_add_refs(
    const faith_mls_message_wrapper_t *wrapper, faith_command_type_t type,
    faith_mls_add_refs_t *out);

typedef struct {
  uint8_t init_key[FAITH_MLS_KEY_SIZE];
  uint8_t encryption_key[FAITH_MLS_KEY_SIZE];
  uint8_t signature_key[FAITH_MLS_KEY_SIZE];
  faith_auth_id_t auth_id;
  faith_device_id_t device_id;
  uint64_t not_before;
  uint64_t not_after;
  uint8_t leaf_signature[FAITH_ED25519_SIGNATURE_SIZE];
  uint8_t signature[FAITH_ED25519_SIGNATURE_SIZE];
} faith_mls_keypackage_t;

faith_status_code_t
faith_mls_keypackage_encode(uint8_t *out, size_t cap, size_t *out_size,
                            const faith_mls_keypackage_t *keypackage);
faith_status_code_t faith_mls_keypackage_decode(const uint8_t *data,
                                                size_t size,
                                                faith_mls_keypackage_t *out);

faith_status_code_t
faith_mls_keypackage_sign_content(const faith_mls_keypackage_t *keypackage,
                                  bool leaf, uint8_t *out, size_t cap,
                                  size_t *out_size);

faith_status_code_t faith_mls_keypackage_verify(
    const uint8_t *data, size_t size, const faith_auth_id_t *expected_auth,
    const faith_device_id_t *expected_device, uint64_t now);

faith_status_code_t
faith_mls_keypackage_reference(const uint8_t *data, size_t size,
                               uint8_t out[FAITH_MLS_KEYPACKAGE_REF_SIZE]);
