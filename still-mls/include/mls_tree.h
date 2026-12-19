#pragma once

#include <still-client/mls.h>

#define ST_MLS_TREE_LEAVES   STILL_GROUP_MAX_MEMBERS
#define ST_MLS_TREE_NODES    (2 * ST_MLS_TREE_LEAVES - 1)
#define ST_MLS_TREE_DEPTH    5
#define ST_MLS_LEAF_MAX_SIZE STILL_MLS_LEAF_MAX_SIZE
#define ST_MLS_TREE_MAX_WIRE_SIZE                                              \
  (ST_MLS_TREE_LEAVES * (ST_MLS_LEAF_MAX_SIZE + 2) +                           \
   (ST_MLS_TREE_LEAVES - 1) *                                                  \
       (2 * STILL_MLS_KEY_SIZE + ST_MLS_TREE_LEAVES * 4 + 6) +                 \
   4)

enum {
  ST_MLS_LEAF_KEYPACKAGE = 1,
  ST_MLS_LEAF_UPDATE = 2,
  ST_MLS_LEAF_COMMIT = 3,
};

typedef struct {
  uint8_t  wire[ST_MLS_LEAF_MAX_SIZE];
  uint16_t size;
  uint16_t credential_offset;
  uint16_t credential_size;
  uint16_t source_offset;
  uint16_t tbs_size;
  uint16_t signature_offset;
  uint8_t  source;
  uint8_t  parent_hash_size;
} still_mls_leaf_t;

typedef struct {
  uint8_t  key[STILL_MLS_KEY_SIZE];
  uint8_t  parent_hash[STILL_MLS_KEY_SIZE];
  uint32_t unmerged;
  uint8_t  parent_hash_size;
  bool     present;
} still_mls_parent_t;

typedef struct {
  still_mls_leaf_t   leaves[ST_MLS_TREE_LEAVES];
  still_mls_parent_t parents[ST_MLS_TREE_LEAVES - 1];
  uint32_t           leaf_count;
} still_mls_tree_t;

typedef struct {
  uint8_t nodes[ST_MLS_TREE_NODES];
  size_t  count;
} still_mls_resolution_t;

typedef struct {
  uint8_t                parent;
  uint8_t                sibling;
  still_mls_resolution_t resolution;
} still_mls_path_step_t;

typedef struct {
  still_mls_path_step_t steps[ST_MLS_TREE_DEPTH];
  size_t                count;
} still_mls_path_t;

still_status_code_t still_mls_leaf_decode(const uint8_t *data, size_t size,
                                          size_t           *offset,
                                          still_mls_leaf_t *out);

const uint8_t *still_mls_leaf_signature_key(const still_mls_leaf_t *leaf);

const uint8_t *still_mls_tree_key(const still_mls_tree_t *tree, uint32_t node);

still_status_code_t still_mls_tree_decode(const uint8_t *data, size_t size,
                                          still_mls_tree_t *out);

still_status_code_t still_mls_tree_encode(const still_mls_tree_t *tree,
                                          uint8_t *out, size_t cap,
                                          size_t *size);

still_status_code_t still_mls_tree_add(still_mls_tree_t       *tree,
                                       const still_mls_leaf_t *leaf,
                                       uint32_t               *index);

still_status_code_t still_mls_tree_replace(still_mls_tree_t       *tree,
                                           uint32_t                index,
                                           const still_mls_leaf_t *leaf);

still_status_code_t still_mls_tree_remove(still_mls_tree_t *tree,
                                          uint32_t          index);

still_status_code_t still_mls_tree_resolve(const still_mls_tree_t *tree,
                                           uint32_t                node,
                                           still_mls_resolution_t *out);

still_status_code_t still_mls_tree_path(const still_mls_tree_t *tree,
                                        uint32_t leaf, still_mls_path_t *out);

still_status_code_t still_mls_tree_hash(const still_mls_tree_t *tree,
                                        uint32_t                node,
                                        uint8_t out[STILL_MLS_KEY_SIZE]);

still_status_code_t still_mls_tree_parent_hash(const still_mls_tree_t   *tree,
                                               const still_mls_parent_t *parent,
                                               uint32_t sibling,
                                               uint8_t out[STILL_MLS_KEY_SIZE]);

still_status_code_t still_mls_tree_validate(const still_mls_tree_t *tree);

uint32_t still_mls_tree_parent(uint32_t node);

uint32_t still_mls_tree_root(const still_mls_tree_t *tree);

bool still_mls_tree_contains(uint32_t subtree, uint32_t node);
