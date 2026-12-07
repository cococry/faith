#pragma once

#include "../core/core.h"
#include "auth.h"
#include "commands.h"

#define FAITH_MLS_VERSION                  1u
#define FAITH_MLS_CIPHER_SUITE             0x0001u
#define FAITH_MLS_KEY_SIZE                 32u
#define FAITH_MLS_KEYPACKAGE_REF_SIZE      32u
#define FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE 304u
#define FAITH_MLS_KEYPACKAGE_MAX_SIZE      1024u
#define FAITH_MLS_LEAF_MAX_SIZE            512u
#define FAITH_MLS_PROPOSALS_MAX            31u
#define FAITH_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX                             \
  (FAITH_COMMAND_PAYLOAD_SIZE_MAX - FAITH_CONVERSATION_ID_SIZE)

typedef struct {
  faith_conversation_id_t conversation_id;
  const uint8_t          *message;
  faith_body_size_t       message_size;
} faith_mls_message_wrapper_t;

typedef enum {
  FAITH_MLS_ADD,
  FAITH_MLS_REMOVE,
  FAITH_MLS_PROPOSAL_REFERENCE,
  FAITH_MLS_UPDATE
} faith_mls_change_kind_t;

typedef struct {
  faith_mls_change_kind_t kind;
  uint32_t                leaf;
  uint8_t                 ref[FAITH_MLS_KEYPACKAGE_REF_SIZE];
} faith_mls_change_t;

typedef struct {
  uint64_t           epoch;
  uint32_t           sender_leaf;
  bool               has_path;
  faith_auth_id_t    path_auth;
  faith_device_id_t  path_device;
  size_t             count;
  faith_mls_change_t changes[FAITH_MLS_PROPOSALS_MAX];
  uint8_t            proposal_ref[FAITH_MLS_KEYPACKAGE_REF_SIZE];
} faith_mls_delivery_t;

faith_status_code_t
faith_mls_message_wrapper_encode(uint8_t *out, size_t cap,
                                 faith_body_size_t                 *out_size,
                                 const faith_mls_message_wrapper_t *wrapper);

faith_status_code_t
faith_mls_message_wrapper_decode(const uint8_t *data, faith_body_size_t size,
                                 faith_mls_message_wrapper_t *out);

faith_status_code_t
faith_mls_delivery_decode(const faith_mls_message_wrapper_t *wrapper,
                          faith_command_type_t type, faith_mls_delivery_t *out);

faith_status_code_t faith_mls_extensions_validate(const uint8_t *data,
                                                  size_t         size,
                                                  const uint8_t *capabilities,
                                                  size_t capabilities_size);

typedef struct {
  uint8_t           init_key[FAITH_MLS_KEY_SIZE];
  uint8_t           encryption_key[FAITH_MLS_KEY_SIZE];
  uint8_t           signature_key[FAITH_MLS_KEY_SIZE];
  faith_auth_id_t   auth_id;
  faith_device_id_t device_id;
  uint64_t          not_before;
  uint64_t          not_after;
  uint8_t           leaf_signature[FAITH_ED25519_SIGNATURE_SIZE];
  uint8_t           signature[FAITH_ED25519_SIGNATURE_SIZE];
} faith_mls_keypackage_t;

faith_status_code_t
faith_mls_keypackage_encode(uint8_t *out, size_t cap, size_t *out_size,
                            const faith_mls_keypackage_t *keypackage);

faith_status_code_t faith_mls_keypackage_decode(const uint8_t          *data,
                                                size_t                  size,
                                                faith_mls_keypackage_t *out);

faith_status_code_t faith_mls_keypackage_body_end(const uint8_t *data,
                                                  size_t size, size_t *offset);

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
