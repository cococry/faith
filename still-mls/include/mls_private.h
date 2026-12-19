#pragma once

#include "mls_crypto.h"
#include "mls_tree.h"

#define ST_MLS_SKIPPED_KEYS    32u
#define ST_MLS_APPLICATION_MAX (2 + 16 + 8 + STILL_GROUP_MAX_TEXT)
#define ST_MLS_PRIVATE_PLAIN_MAX                                               \
  (4 + ST_MLS_APPLICATION_MAX + 2 + STILL_ED25519_SIGNATURE_SIZE)

typedef struct {
  uint8_t key[ST_MLS_AEAD_KEY_SIZE];
  uint8_t nonce[ST_MLS_NONCE_SIZE];
} still_mls_message_key_t;

typedef struct {
  uint8_t  secret[STILL_MLS_KEY_SIZE];
  uint64_t generation;
} still_mls_sender_ratchet_t;

typedef struct {
  still_mls_message_key_t keys;
  uint32_t                generation;
  uint32_t                leaf;
  bool                    present;
} still_mls_skipped_key_t;

typedef struct {
  uint64_t                   nodes;
  uint32_t                   senders;
  uint32_t                   skipped_next;
  uint8_t                    sender_data[STILL_MLS_KEY_SIZE];
  uint8_t                    secrets[ST_MLS_TREE_NODES][STILL_MLS_KEY_SIZE];
  still_mls_sender_ratchet_t ratchets[ST_MLS_TREE_LEAVES];
  still_mls_skipped_key_t    skipped[ST_MLS_SKIPPED_KEYS];
} still_mls_application_state_t;

typedef struct {
  uint8_t  data[ST_MLS_APPLICATION_MAX];
  size_t   size;
  uint32_t sender;
} still_mls_private_content_t;

struct still_mls_group;

still_status_code_t
still_mls_secret_tree_init(still_mls_application_state_t *state,
                           const still_mls_tree_t        *tree,
                           const uint8_t epoch[STILL_MLS_KEY_SIZE]);

still_status_code_t still_mls_private_seal(const struct still_mls_group  *group,
                                           still_mls_application_state_t *state,
                                           still_mls_span_t    application,
                                           still_mls_buffer_t *out);

still_status_code_t still_mls_private_open(const struct still_mls_group  *group,
                                           still_mls_application_state_t *state,
                                           still_mls_span_t               wire,
                                           still_mls_private_content_t   *out);
