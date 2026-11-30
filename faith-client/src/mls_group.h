#pragma once

#include "mls_epoch.h"
#include "mls_proposal.h"

typedef struct {
  uint8_t package[FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE];
  uint8_t signing[FAITH_MLS_KEY_SIZE];
  uint8_t init[FAITH_MLS_KEY_SIZE];
  uint8_t leaf[FAITH_MLS_KEY_SIZE];
} faith_mls_join_key_t;

typedef struct {
  faith_conversation_id_t id;
  uint64_t                epoch;
  faith_mls_tree_t           tree;
  faith_mls_private_tree_t   local;
  uint8_t                 signing[FAITH_MLS_KEY_SIZE];
  uint8_t                 secret[FAITH_MLS_KEY_SIZE];
  uint8_t                 confirmed[FAITH_MLS_KEY_SIZE];
  uint8_t                 interim[FAITH_MLS_KEY_SIZE];
} faith_mls_group_t;

typedef struct {
  uint8_t reference[FAITH_MLS_KEYPACKAGE_REF_SIZE];
  uint8_t private_key[FAITH_MLS_KEY_SIZE];
} faith_mls_local_update_t;

typedef struct {
  faith_mls_buffer_t commit;
  faith_mls_buffer_t welcome;
  faith_mls_group_t  next;
} faith_mls_commit_t;

faith_status_code_t faith_mls_join_key_generate(const faith_auth_id_t   *auth,
                                             const faith_device_id_t *device,
                                             uint64_t           not_before,
                                             uint64_t           not_after,
                                             faith_mls_join_key_t *out);

faith_status_code_t faith_mls_group_create(const faith_conversation_id_t *id,
                                        const faith_mls_join_key_t       *key,
                                        faith_mls_group_t                *out);

faith_status_code_t faith_mls_group_context(const faith_mls_group_t *group,
                                         uint64_t epoch, faith_mls_buffer_t *out);

bool                faith_mls_group_active(const faith_mls_group_t *group);

faith_status_code_t
                    faith_mls_group_send_proposal(const faith_mls_group_t    *group,
                                               const faith_mls_proposal_t *proposal, uint64_t now,
                                               faith_mls_buffer_t *out);

faith_status_code_t faith_mls_group_update_proposal(const faith_mls_group_t  *group,
                                                 faith_mls_buffer_t       *out,
                                                 faith_mls_local_update_t *update);

faith_status_code_t faith_mls_group_read_proposal(const faith_mls_group_t *group,
                                               faith_mls_span_t         message,
                                               uint64_t              now,
                                               faith_mls_proposal_t    *out);

faith_status_code_t faith_mls_group_commit(const faith_mls_group_t    *group,
                                        const faith_mls_proposal_t *proposals,
                                        size_t count, uint32_t references,
                                        uint64_t now, faith_mls_commit_t *out);

faith_status_code_t
faith_mls_group_apply_commit(const faith_mls_group_t *group, faith_mls_span_t message,
                          const faith_mls_proposal_t *cache, size_t cache_count,
                          const faith_mls_local_update_t *update, uint64_t now,
                          faith_mls_group_t *out);

faith_status_code_t faith_mls_group_join(const faith_conversation_id_t *id,
                                      const faith_auth_id_t         *inviter,
                                      const faith_mls_join_key_t       *key,
                                      faith_mls_span_t                  welcome,
                                      faith_mls_group_t                *out);

faith_status_code_t
faith_mls_welcome_build(const faith_mls_group_t *next, const faith_mls_tree_t *proposed,
                     const faith_mls_proposal_t *proposals, size_t count,
                     const faith_mls_proposal_result_t *changes,
                     const uint8_t                   joiner[FAITH_MLS_KEY_SIZE],
                     const uint8_t welcome[FAITH_MLS_KEY_SIZE],
                     const uint8_t confirmation[FAITH_MLS_KEY_SIZE],
                     const faith_mls_path_secrets_t *path, faith_mls_buffer_t *out);
