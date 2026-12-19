#pragma once

#include "mls_path.h"

enum {
  ST_MLS_PROPOSAL_ADD = 1,
  ST_MLS_PROPOSAL_UPDATE = 2,
  ST_MLS_PROPOSAL_REMOVE = 3,
};

typedef struct {
  uint16_t type;
  uint16_t package_size;
  uint32_t sender;
  uint8_t  reference[STILL_MLS_KEYPACKAGE_REF_SIZE];
  union {
    uint8_t          package[STILL_MLS_KEYPACKAGE_MAX_SIZE];
    still_mls_leaf_t update;
    uint32_t         remove;
  } body;
} still_mls_proposal_t;

typedef struct {
  uint32_t added;
  uint32_t removed;
  uint32_t updated;
  uint32_t added_leaf[STILL_MLS_PROPOSALS_MAX];
} still_mls_proposal_result_t;

still_status_code_t
still_mls_proposal_encode(const still_mls_proposal_t *proposal,
                          still_mls_buffer_t         *out);

still_status_code_t still_mls_proposal_decode(const uint8_t *data, size_t size,
                                              size_t *offset, uint32_t sender,
                                              still_mls_proposal_t *out);

still_status_code_t
still_mls_proposal_ref(still_mls_span_t authenticated,
                       uint8_t          out[STILL_MLS_KEYPACKAGE_REF_SIZE]);

still_status_code_t still_mls_package_leaf(still_mls_span_t  package,
                                           still_mls_leaf_t *leaf);

still_status_code_t still_mls_apply_proposals(
    const still_mls_tree_t *tree, still_mls_span_t group_id, uint32_t committer,
    const still_mls_proposal_t *proposals, size_t count, uint64_t now,
    still_mls_tree_t *out, still_mls_proposal_result_t *result);
