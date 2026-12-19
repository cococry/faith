#pragma once

#include "mls_crypto.h"
#include "mls_tree.h"

typedef struct {
  uint64_t known;
  uint8_t  keys[ST_MLS_TREE_NODES][STILL_MLS_KEY_SIZE];
  uint32_t leaf;
} still_mls_private_tree_t;

typedef struct {
  uint8_t path[ST_MLS_TREE_DEPTH][STILL_MLS_KEY_SIZE];
  uint8_t commit[STILL_MLS_KEY_SIZE];
} still_mls_path_secrets_t;

typedef struct {
  const uint8_t   *key;
  still_mls_span_t ciphertexts;
} still_mls_update_node_t;

typedef struct {
  still_mls_leaf_t        leaf;
  still_mls_update_node_t nodes[ST_MLS_TREE_DEPTH];
  size_t                  count;
} still_mls_update_path_t;

still_status_code_t still_mls_leaf_verify(const still_mls_leaf_t *leaf,
                                          still_mls_span_t        group_id,
                                          uint32_t                index);

still_status_code_t still_mls_leaf_update(
    const still_mls_tree_t *tree, uint32_t index, still_mls_span_t group_id,
    const uint8_t signing_key[STILL_MLS_KEY_SIZE],
    const uint8_t encryption_key[STILL_MLS_KEY_SIZE], still_mls_leaf_t *out);

still_status_code_t
still_mls_private_init(const still_mls_tree_t *tree, uint32_t leaf,
                       const uint8_t             key[STILL_MLS_KEY_SIZE],
                       still_mls_private_tree_t *out);

still_status_code_t
still_mls_private_join_path(const still_mls_tree_t *tree, uint32_t signer,
                            const uint8_t             path[STILL_MLS_KEY_SIZE],
                            still_mls_private_tree_t *local);

void still_mls_private_prune(const still_mls_tree_t   *before,
                             const still_mls_tree_t   *after,
                             still_mls_private_tree_t *local);

still_status_code_t still_mls_path_stage(
    const still_mls_tree_t *tree, uint32_t sender, still_mls_span_t group_id,
    const uint8_t signing_key[STILL_MLS_KEY_SIZE],
    const uint8_t seed[STILL_MLS_KEY_SIZE], still_mls_tree_t *next,
    still_mls_private_tree_t *local, still_mls_path_secrets_t *secrets);

still_status_code_t
still_mls_path_encode(const still_mls_tree_t *tree,
                      const still_mls_tree_t *next, uint32_t sender,
                      uint32_t added, still_mls_span_t context,
                      const still_mls_path_secrets_t *secrets, uint8_t *out,
                      size_t cap, size_t *offset);

still_status_code_t still_mls_path_decode(const uint8_t *data, size_t size,
                                          size_t                  *offset,
                                          still_mls_update_path_t *out);

still_status_code_t still_mls_path_merge(const still_mls_tree_t *tree,
                                         uint32_t sender, uint32_t added,
                                         still_mls_span_t group_id,
                                         const still_mls_update_path_t *update,
                                         still_mls_tree_t              *next);

still_status_code_t still_mls_path_open(const still_mls_tree_t *tree,
                                        const still_mls_tree_t *next,
                                        uint32_t sender, uint32_t added,
                                        still_mls_span_t                context,
                                        const still_mls_update_path_t  *update,
                                        const still_mls_private_tree_t *local,
                                        still_mls_private_tree_t       *out,
                                        uint8_t commit[STILL_MLS_KEY_SIZE]);

const uint8_t *still_mls_path_share(const still_mls_tree_t *tree,
                                    uint32_t sender, uint32_t to,
                                    const still_mls_path_secrets_t *secrets);
