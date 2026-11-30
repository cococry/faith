#pragma once

#include <faith-client/mls.h>

#define FH_MLS_TREE_LEAVES   FAITH_GROUP_MAX_MEMBERS
#define FH_MLS_TREE_NODES    (2 * FH_MLS_TREE_LEAVES - 1)
#define FH_MLS_TREE_DEPTH    5
#define FH_MLS_LEAF_MAX_SIZE 512
#define FH_MLS_TREE_MAX_WIRE_SIZE                                              \
  (FH_MLS_TREE_LEAVES * (FH_MLS_LEAF_MAX_SIZE + 2) +                           \
   (FH_MLS_TREE_LEAVES - 1) *                                                  \
       (2 * FAITH_MLS_KEY_SIZE + FH_MLS_TREE_LEAVES * 4 + 6) +                 \
   4)

typedef enum {
  FH_MLS_LEAF_KEYPACKAGE = 1,
  FH_MLS_LEAF_UPDATE = 2,
  FH_MLS_LEAF_COMMIT = 3,
} faith_mls_leaf_source_t;

typedef struct {
  uint8_t  wire[FH_MLS_LEAF_MAX_SIZE];
  uint16_t size;
  uint16_t credential_offset;
  uint16_t credential_size;
  uint16_t source_offset;
  uint16_t tbs_size;
  uint16_t signature_offset;
  uint8_t  source;
  uint8_t  parent_hash_size;
} faith_mls_leaf_t;

typedef struct {
  uint8_t  key[FAITH_MLS_KEY_SIZE];
  uint8_t  parent_hash[FAITH_MLS_KEY_SIZE];
  uint32_t unmerged;
  uint8_t  parent_hash_size;
  bool     present;
} faith_mls_parent_t;

typedef struct {
  faith_mls_leaf_t   leaves[FH_MLS_TREE_LEAVES];
  faith_mls_parent_t parents[FH_MLS_TREE_LEAVES - 1];
  uint32_t           leaf_count;
} faith_mls_tree_t;

typedef struct {
  uint8_t nodes[FH_MLS_TREE_NODES];
  size_t  count;
} faith_mls_resolution_t;

typedef struct {
  uint8_t                parent;
  uint8_t                sibling;
  faith_mls_resolution_t resolution;
} faith_mls_path_step_t;

typedef struct {
  faith_mls_path_step_t steps[FH_MLS_TREE_DEPTH];
  size_t                count;
} faith_mls_path_t;

faith_status_code_t faith_mls_leaf_decode(const uint8_t *data, size_t size,
                                          size_t           *offset,
                                          faith_mls_leaf_t *out);

const uint8_t *faith_mls_leaf_signature_key(const faith_mls_leaf_t *leaf);

const uint8_t *faith_mls_tree_key(const faith_mls_tree_t *tree, uint32_t node);

faith_status_code_t faith_mls_tree_decode(const uint8_t *data, size_t size,
                                          faith_mls_tree_t *out);

faith_status_code_t faith_mls_tree_encode(const faith_mls_tree_t *tree,
                                          uint8_t *out, size_t cap,
                                          size_t *size);

faith_status_code_t faith_mls_tree_add(faith_mls_tree_t       *tree,
                                       const faith_mls_leaf_t *leaf,
                                       uint32_t               *index);

faith_status_code_t faith_mls_tree_replace(faith_mls_tree_t       *tree,
                                           uint32_t                index,
                                           const faith_mls_leaf_t *leaf);

faith_status_code_t faith_mls_tree_remove(faith_mls_tree_t *tree,
                                          uint32_t          index);

faith_status_code_t faith_mls_tree_resolve(const faith_mls_tree_t *tree,
                                           uint32_t                node,
                                           faith_mls_resolution_t *out);

faith_status_code_t faith_mls_tree_path(const faith_mls_tree_t *tree,
                                        uint32_t leaf, faith_mls_path_t *out);

faith_status_code_t faith_mls_tree_hash(const faith_mls_tree_t *tree,
                                        uint32_t                node,
                                        uint8_t out[FAITH_MLS_KEY_SIZE]);

faith_status_code_t faith_mls_tree_parent_hash(const faith_mls_tree_t   *tree,
                                               const faith_mls_parent_t *parent,
                                               uint32_t sibling,
                                               uint8_t out[FAITH_MLS_KEY_SIZE]);

faith_status_code_t faith_mls_tree_validate(const faith_mls_tree_t *tree);

uint32_t faith_mls_tree_parent(uint32_t node);

uint32_t faith_mls_tree_root(const faith_mls_tree_t *tree);

bool faith_mls_tree_contains(uint32_t subtree, uint32_t node);
