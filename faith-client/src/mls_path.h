#pragma once

#include "mls_crypto.h"
#include "mls_tree.h"

typedef struct {
  uint64_t known;
  uint8_t  keys[FH_MLS_TREE_NODES][FAITH_MLS_KEY_SIZE];
  uint32_t leaf;
} faith_mls_private_tree_t;

typedef struct {
  uint8_t path[FH_MLS_TREE_DEPTH][FAITH_MLS_KEY_SIZE];
  uint8_t commit[FAITH_MLS_KEY_SIZE];
} faith_mls_path_secrets_t;

typedef struct {
  const uint8_t   *key;
  faith_mls_span_t ciphertexts;
} faith_mls_update_node_t;

typedef struct {
  faith_mls_leaf_t        leaf;
  faith_mls_update_node_t nodes[FH_MLS_TREE_DEPTH];
  size_t                  count;
} faith_mls_update_path_t;

faith_status_code_t faith_mls_leaf_verify(const faith_mls_leaf_t *leaf,
                                          faith_mls_span_t        group_id,
                                          uint32_t                index);

faith_status_code_t faith_mls_leaf_update(
    const faith_mls_tree_t *tree, uint32_t index, faith_mls_span_t group_id,
    const uint8_t signing_key[FAITH_MLS_KEY_SIZE],
    const uint8_t encryption_key[FAITH_MLS_KEY_SIZE], faith_mls_leaf_t *out);

faith_status_code_t
faith_mls_private_init(const faith_mls_tree_t *tree, uint32_t leaf,
                       const uint8_t             key[FAITH_MLS_KEY_SIZE],
                       faith_mls_private_tree_t *out);

faith_status_code_t
faith_mls_private_join_path(const faith_mls_tree_t *tree, uint32_t signer,
                            const uint8_t             path[FAITH_MLS_KEY_SIZE],
                            faith_mls_private_tree_t *local);

void faith_mls_private_prune(const faith_mls_tree_t   *before,
                             const faith_mls_tree_t   *after,
                             faith_mls_private_tree_t *local);

faith_status_code_t faith_mls_path_stage(
    const faith_mls_tree_t *tree, uint32_t sender, faith_mls_span_t group_id,
    const uint8_t signing_key[FAITH_MLS_KEY_SIZE],
    const uint8_t seed[FAITH_MLS_KEY_SIZE], faith_mls_tree_t *next,
    faith_mls_private_tree_t *local, faith_mls_path_secrets_t *secrets);

faith_status_code_t
faith_mls_path_encode(const faith_mls_tree_t *tree,
                      const faith_mls_tree_t *next, uint32_t sender,
                      uint32_t added, faith_mls_span_t context,
                      const faith_mls_path_secrets_t *secrets, uint8_t *out,
                      size_t cap, size_t *offset);

faith_status_code_t faith_mls_path_decode(const uint8_t *data, size_t size,
                                          size_t                  *offset,
                                          faith_mls_update_path_t *out);

faith_status_code_t faith_mls_path_merge(const faith_mls_tree_t *tree,
                                         uint32_t sender, uint32_t added,
                                         faith_mls_span_t group_id,
                                         const faith_mls_update_path_t *update,
                                         faith_mls_tree_t              *next);

faith_status_code_t faith_mls_path_open(const faith_mls_tree_t *tree,
                                        const faith_mls_tree_t *next,
                                        uint32_t sender, uint32_t added,
                                        faith_mls_span_t                context,
                                        const faith_mls_update_path_t  *update,
                                        const faith_mls_private_tree_t *local,
                                        faith_mls_private_tree_t       *out,
                                        uint8_t commit[FAITH_MLS_KEY_SIZE]);

const uint8_t *faith_mls_path_share(const faith_mls_tree_t *tree,
                                    uint32_t sender, uint32_t to,
                                    const faith_mls_path_secrets_t *secrets);
