#pragma once

#include "mls_path.h"

typedef enum {
  FH_MLS_PROPOSAL_ADD = 1,
  FH_MLS_PROPOSAL_UPDATE = 2,
  FH_MLS_PROPOSAL_REMOVE = 3,
} faith_mls_proposal_type_t;

typedef struct {
  uint16_t type;
  uint32_t sender;
  uint8_t  reference[FAITH_MLS_KEYPACKAGE_REF_SIZE];
  union {
    uint8_t       package[FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE];
    faith_mls_leaf_t update;
    uint32_t      remove;
  } body;
} faith_mls_proposal_t;

typedef struct {
  uint32_t added;
  uint32_t removed;
  uint32_t updated;
  uint32_t added_leaf[FAITH_MLS_PROPOSALS_MAX];
} faith_mls_proposal_result_t;

faith_status_code_t faith_mls_proposal_encode(const faith_mls_proposal_t *proposal,
                                           faith_mls_buffer_t         *out);

faith_status_code_t faith_mls_proposal_decode(const uint8_t *data, size_t size,
                                           size_t *offset, uint32_t sender,
                                           faith_mls_proposal_t *out);

faith_status_code_t
faith_mls_proposal_ref(faith_mls_span_t authenticated,
                    uint8_t       out[FAITH_MLS_KEYPACKAGE_REF_SIZE]);

faith_status_code_t
faith_mls_package_leaf(const uint8_t  package[FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE],
                    faith_mls_leaf_t *leaf);

faith_status_code_t
faith_mls_apply_proposals(const faith_mls_tree_t *tree, faith_mls_span_t group_id,
                       uint32_t committer, const faith_mls_proposal_t *proposals,
                       size_t count, uint64_t now, faith_mls_tree_t *out,
                       faith_mls_proposal_result_t *result);
