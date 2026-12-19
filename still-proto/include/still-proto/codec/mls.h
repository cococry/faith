#pragma once

#include "../core/core.h"
#include "auth.h"
#include "commands.h"

#define STILL_MLS_VERSION                  1u
#define STILL_MLS_CIPHER_SUITE             0x0001u
#define STILL_MLS_KEY_SIZE                 32u
#define STILL_MLS_KEYPACKAGE_REF_SIZE      32u
#define STILL_MLS_KEYPACKAGE_ENVELOPE_SIZE 304u
#define STILL_MLS_KEYPACKAGE_MAX_SIZE      1024u
#define STILL_MLS_LEAF_MAX_SIZE            512u
#define STILL_MLS_PROPOSALS_MAX            31u
#define STILL_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX                             \
  (STILL_COMMAND_PAYLOAD_SIZE_MAX - STILL_CONVERSATION_ID_SIZE)

typedef struct {
  still_conversation_id_t conversation_id;
  const uint8_t          *message;
  still_body_size_t       message_size;
} still_mls_message_wrapper_t;

typedef enum {
  STILL_MLS_ADD,
  STILL_MLS_REMOVE,
  STILL_MLS_PROPOSAL_REFERENCE,
  STILL_MLS_UPDATE
} still_mls_change_kind_t;

typedef struct {
  still_mls_change_kind_t kind;
  uint32_t                leaf;
  uint8_t                 ref[STILL_MLS_KEYPACKAGE_REF_SIZE];
} still_mls_change_t;

typedef struct {
  uint64_t           epoch;
  uint32_t           sender_leaf;
  bool               has_path;
  still_auth_id_t    path_auth;
  still_device_id_t  path_device;
  size_t             count;
  still_mls_change_t changes[STILL_MLS_PROPOSALS_MAX];
  uint8_t            proposal_ref[STILL_MLS_KEYPACKAGE_REF_SIZE];
} still_mls_delivery_t;

still_status_code_t
still_mls_message_wrapper_encode(uint8_t *out, size_t cap,
                                 still_body_size_t                 *out_size,
                                 const still_mls_message_wrapper_t *wrapper);

still_status_code_t
still_mls_message_wrapper_decode(const uint8_t *data, still_body_size_t size,
                                 still_mls_message_wrapper_t *out);

still_status_code_t
still_mls_delivery_decode(const still_mls_message_wrapper_t *wrapper,
                          still_command_type_t type, still_mls_delivery_t *out);

still_status_code_t still_mls_extensions_validate(const uint8_t *data,
                                                  size_t         size,
                                                  const uint8_t *capabilities,
                                                  size_t capabilities_size);

typedef struct {
  uint8_t           init_key[STILL_MLS_KEY_SIZE];
  uint8_t           encryption_key[STILL_MLS_KEY_SIZE];
  uint8_t           signature_key[STILL_MLS_KEY_SIZE];
  still_auth_id_t   auth_id;
  still_device_id_t device_id;
  uint64_t          not_before;
  uint64_t          not_after;
  uint8_t           leaf_signature[STILL_ED25519_SIGNATURE_SIZE];
  uint8_t           signature[STILL_ED25519_SIGNATURE_SIZE];
} still_mls_keypackage_t;

still_status_code_t
still_mls_keypackage_encode(uint8_t *out, size_t cap, size_t *out_size,
                            const still_mls_keypackage_t *keypackage);

still_status_code_t still_mls_keypackage_decode(const uint8_t          *data,
                                                size_t                  size,
                                                still_mls_keypackage_t *out);

still_status_code_t still_mls_keypackage_body_end(const uint8_t *data,
                                                  size_t size, size_t *offset);

still_status_code_t
still_mls_keypackage_sign_content(const still_mls_keypackage_t *keypackage,
                                  bool leaf, uint8_t *out, size_t cap,
                                  size_t *out_size);

still_status_code_t still_mls_keypackage_verify(
    const uint8_t *data, size_t size, const still_auth_id_t *expected_auth,
    const still_device_id_t *expected_device, uint64_t now);

still_status_code_t
still_mls_keypackage_reference(const uint8_t *data, size_t size,
                               uint8_t out[STILL_MLS_KEYPACKAGE_REF_SIZE]);
