#pragma once

#include "mls_epoch.h"
#include "mls_private.h"
#include "mls_proposal.h"

typedef struct {
  uint8_t package[STILL_MLS_KEYPACKAGE_ENVELOPE_SIZE];
  uint8_t signing[STILL_MLS_KEY_SIZE];
  uint8_t init[STILL_MLS_KEY_SIZE];
  uint8_t leaf[STILL_MLS_KEY_SIZE];
} still_mls_join_key_t;

typedef struct still_mls_group {
  still_conversation_id_t       id;
  uint64_t                      epoch;
  still_mls_tree_t              tree;
  still_mls_private_tree_t      local;
  uint8_t                       signing[STILL_MLS_KEY_SIZE];
  uint8_t                       init_secret[STILL_MLS_KEY_SIZE];
  uint8_t                       confirmed[STILL_MLS_KEY_SIZE];
  uint8_t                       interim[STILL_MLS_KEY_SIZE];
  still_mls_application_state_t application;
  uint8_t                       membership[STILL_MLS_KEY_SIZE];
  uint8_t                       tree_hash[STILL_MLS_KEY_SIZE];
} still_mls_group_t;

typedef struct {
  uint8_t reference[STILL_MLS_KEYPACKAGE_REF_SIZE];
  uint8_t private_key[STILL_MLS_KEY_SIZE];
} still_mls_local_update_t;

typedef struct {
  still_mls_buffer_t commit;
  still_mls_buffer_t welcome;
  still_mls_group_t  next;
} still_mls_commit_t;

still_status_code_t still_mls_join_key_generate(const still_auth_id_t   *auth,
                                                const still_device_id_t *device,
                                                uint64_t not_before,
                                                uint64_t not_after,
                                                still_mls_join_key_t *out);

still_status_code_t still_mls_group_create(const still_conversation_id_t *id,
                                           const still_mls_join_key_t    *key,
                                           still_mls_group_t             *out);

still_status_code_t still_mls_group_context(const still_mls_group_t *group,
                                            uint64_t                 epoch,
                                            still_mls_buffer_t      *out);

bool still_mls_group_active(const still_mls_group_t *group);

still_status_code_t
still_mls_group_set_epoch_keys(still_mls_group_t *group,
                               const uint8_t      epoch[STILL_MLS_KEY_SIZE]);

still_status_code_t
still_mls_group_update_proposal(const still_mls_group_t  *group,
                                still_mls_buffer_t       *out,
                                still_mls_local_update_t *update);

still_status_code_t
still_mls_group_read_proposal(const still_mls_group_t *group,
                              still_mls_span_t message, uint64_t now,
                              still_mls_proposal_t *out);

still_status_code_t still_mls_group_commit(
    const still_mls_group_t *group, const still_mls_proposal_t *proposals,
    size_t count, uint32_t references, uint64_t now, still_mls_commit_t *out);

still_status_code_t still_mls_group_apply_commit(
    const still_mls_group_t *group, still_mls_span_t message,
    const still_mls_proposal_t *cache, size_t cache_count,
    const still_mls_local_update_t *update, uint64_t now,
    still_mls_group_t *out);

still_status_code_t still_mls_group_join(const still_conversation_id_t *id,
                                         const still_auth_id_t         *inviter,
                                         const still_mls_join_key_t    *key,
                                         still_mls_span_t               welcome,
                                         still_mls_group_t             *out);

still_status_code_t still_mls_welcome_build(
    const still_mls_group_t *next, const still_mls_tree_t *proposed,
    const still_mls_proposal_t *proposals, size_t count,
    const still_mls_proposal_result_t *changes,
    const uint8_t                      joiner[STILL_MLS_KEY_SIZE],
    const uint8_t                      welcome[STILL_MLS_KEY_SIZE],
    const uint8_t                      confirmation[STILL_MLS_KEY_SIZE],
    const still_mls_path_secrets_t *path, still_mls_buffer_t *out);
