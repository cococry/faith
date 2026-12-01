#pragma once

#include "mls_crypto.h"
#include "mls_tree.h"

#define FH_MLS_SKIPPED_KEYS    32u
#define FH_MLS_APPLICATION_MAX (2 + 16 + 8 + FAITH_GROUP_MAX_TEXT)
#define FH_MLS_PRIVATE_PLAIN_MAX                                               \
  (4 + FH_MLS_APPLICATION_MAX + 2 + FAITH_ED25519_SIGNATURE_SIZE)

typedef struct {
  uint8_t key[FH_MLS_AEAD_KEY_SIZE];
  uint8_t nonce[FH_MLS_NONCE_SIZE];
} faith_mls_message_key_t;

typedef struct {
  uint8_t  secret[FAITH_MLS_KEY_SIZE];
  uint64_t generation;
} faith_mls_sender_ratchet_t;

typedef struct {
  faith_mls_message_key_t keys;
  uint32_t                generation;
  uint32_t                leaf;
  bool                    present;
} faith_mls_skipped_key_t;

typedef struct {
  uint64_t                   nodes;
  uint32_t                   senders;
  uint32_t                   skipped_next;
  uint8_t                    sender_data[FAITH_MLS_KEY_SIZE];
  uint8_t                    secrets[FH_MLS_TREE_NODES][FAITH_MLS_KEY_SIZE];
  faith_mls_sender_ratchet_t ratchets[FH_MLS_TREE_LEAVES];
  faith_mls_skipped_key_t    skipped[FH_MLS_SKIPPED_KEYS];
} faith_mls_application_state_t;

typedef struct {
  uint8_t  data[FH_MLS_APPLICATION_MAX];
  size_t   size;
  uint32_t sender;
} faith_mls_private_content_t;

struct faith_mls_group;

faith_status_code_t
faith_mls_secret_tree_init(faith_mls_application_state_t *state,
                           const faith_mls_tree_t        *tree,
                           const uint8_t epoch[FAITH_MLS_KEY_SIZE]);

faith_status_code_t faith_mls_private_seal(const struct faith_mls_group  *group,
                                           faith_mls_application_state_t *state,
                                           faith_mls_span_t    application,
                                           faith_mls_buffer_t *out);

faith_status_code_t faith_mls_private_open(const struct faith_mls_group  *group,
                                           faith_mls_application_state_t *state,
                                           faith_mls_span_t               wire,
                                           faith_mls_private_content_t   *out);
