#include "mls_tree.h"
#include "mls_crypto.h"
#include <faith-proto/codec/helpers.h>
#include <string.h>

_Static_assert(FH_MLS_TREE_LEAVES == (1u << FH_MLS_TREE_DEPTH),
               "the tree limit must match its depth");
_Static_assert(FH_MLS_TREE_LEAVES <= 32, "unmerged leaves must fit in a mask");

static uint32_t            _mls_tree_level_bit(uint32_t node);
static uint32_t            _mls_tree_left(uint32_t parent);
static uint32_t            _mls_tree_right(uint32_t parent);
static uint32_t            _mls_tree_subtree_leaves(uint32_t node);
static uint32_t            _mls_tree_width(const faith_mls_tree_t *tree);
static bool                _mls_tree_valid_size(const faith_mls_tree_t *tree);
static bool                _mls_tree_leaf_keys_unique(const faith_mls_tree_t *tree,
                                             const faith_mls_leaf_t *leaf,
                                             uint32_t             except_signature);
static void                _mls_tree_blank_ancestors(faith_mls_tree_t *tree, uint32_t node);
static faith_status_code_t _mls_tree_read_key(const uint8_t *data, size_t size,
                                     size_t *offset, const uint8_t **key);
static faith_status_code_t _mls_tree_read_parent(const uint8_t *data, size_t size,
                                        size_t *offset, faith_mls_parent_t *out);
static faith_status_code_t _mls_tree_append_parent(uint8_t *out, size_t cap,
                                          size_t                *offset,
                                          const faith_mls_parent_t *parent,
                                          uint32_t               excluded);
static faith_status_code_t _mls_tree_resolve(const faith_mls_tree_t *tree, uint32_t node,
                                    faith_mls_resolution_t *out);
static faith_status_code_t _mls_tree_hash(const faith_mls_tree_t *tree, uint32_t node,
                                 uint32_t excluded,
                                 uint8_t  out[FAITH_MLS_KEY_SIZE]);
static bool _mls_tree_hash_child_matches(const faith_mls_tree_t *tree, uint32_t child,
                                uint32_t      unmerged,
                                const uint8_t expected[FAITH_MLS_KEY_SIZE]);

static uint32_t _mls_tree_level_bit(uint32_t node) {
  return (node + 1) & ~node;
}

static uint32_t _mls_tree_left(uint32_t parent) {
  return parent ^ (_mls_tree_level_bit(parent) >> 1);
}

static uint32_t _mls_tree_right(uint32_t parent) {
  return parent + (_mls_tree_level_bit(parent) >> 1);
}

static uint32_t _mls_tree_subtree_leaves(uint32_t node) {
  const uint32_t bit = _mls_tree_level_bit(node);
  const uint32_t first = (node + 1 - bit) / 2;

  return (UINT32_MAX >> (32 - bit)) << first;
}

static uint32_t _mls_tree_width(const faith_mls_tree_t *tree) {
  return tree->leaf_count * 2 - 1;
}

static bool _mls_tree_valid_size(const faith_mls_tree_t *tree) {
  return tree && tree->leaf_count && tree->leaf_count <= FH_MLS_TREE_LEAVES &&
         !(tree->leaf_count & (tree->leaf_count - 1));
}

static bool _mls_tree_leaf_keys_unique(const faith_mls_tree_t *tree,
                              const faith_mls_leaf_t *leaf,
                              uint32_t             except_signature) {
  for (uint32_t node = 0; node < _mls_tree_width(tree); node++) {
    const uint8_t *key = faith_mls_tree_key(tree, node);

    if (key && !memcmp(key, leaf->wire + 1, FAITH_MLS_KEY_SIZE))
      return false;

    if (!(node & 1) && node / 2 != except_signature &&
        tree->leaves[node / 2].size &&
        !memcmp(faith_mls_leaf_signature_key(&tree->leaves[node / 2]),
                faith_mls_leaf_signature_key(leaf), FAITH_MLS_KEY_SIZE))
      return false;
  }

  return true;
}

static void _mls_tree_blank_ancestors(faith_mls_tree_t *tree, uint32_t node) {
  for (const uint32_t root = faith_mls_tree_root(tree); node != root;) {
    node = faith_mls_tree_parent(node);
    tree->parents[node / 2] = (faith_mls_parent_t){0};
  }
}

static faith_status_code_t _mls_tree_read_key(const uint8_t *data, size_t size,
                                     size_t *offset, const uint8_t **key) {
  size_t len;
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, *offset, *key, len);

  return len == FAITH_MLS_KEY_SIZE ? FAITH_OK : FAITH_ERR_INVALID;
}

static faith_status_code_t _mls_tree_read_parent(const uint8_t *data, size_t size,
                                        size_t *offset, faith_mls_parent_t *out) {
  const uint8_t *key, *hash, *leaves;
  size_t         hash_size, leaves_size;
  _FH_CHECK_RETURN(_mls_tree_read_key(data, size, offset, &key));
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, *offset, hash, hash_size);
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, *offset, leaves, leaves_size);

  if ((hash_size && hash_size != FAITH_MLS_KEY_SIZE) ||
      leaves_size % sizeof(uint32_t) ||
      leaves_size > FH_MLS_TREE_LEAVES * sizeof(uint32_t))
    return FAITH_ERR_INVALID;

  uint32_t unmerged = 0;
  for (size_t pos = 0; pos < leaves_size;) {
    uint32_t leaf;
    FAITH_DECODE_U32_BE_RETURN(leaves, leaves_size, pos, leaf);

    if (leaf >= FH_MLS_TREE_LEAVES || (unmerged >> leaf))
      return FAITH_ERR_INVALID;

    unmerged |= UINT32_C(1) << leaf;
  }

  memcpy(out->key, key, FAITH_MLS_KEY_SIZE);
  memcpy(out->parent_hash, hash, hash_size);
  out->parent_hash_size = hash_size;
  out->unmerged = unmerged;
  out->present = true;

  return FAITH_OK;
}

static faith_status_code_t _mls_tree_append_parent(uint8_t *out, size_t cap,
                                          size_t                *offset,
                                          const faith_mls_parent_t *parent,
                                          uint32_t               excluded) {
  uint8_t  leaves[FH_MLS_TREE_LEAVES * sizeof(uint32_t)];
  uint8_t *encoded = leaves;
  size_t   size = 0;
  uint32_t unmerged = parent->unmerged & ~excluded;

  for (uint32_t leaf = 0; unmerged; leaf++, unmerged >>= 1) {
    if (unmerged & 1)
      FAITH_ENCODE_U32_BE_RETURN(encoded, sizeof(leaves), size, leaf);
  }

  _FH_CHECK_RETURN(
      faith_mls_put_vector(out, cap, offset, parent->key, sizeof(parent->key)));
  _FH_CHECK_RETURN(faith_mls_put_vector(out, cap, offset, parent->parent_hash,
                                     parent->parent_hash_size));

  return faith_mls_put_vector(out, cap, offset, leaves, size);
}

static faith_status_code_t _mls_tree_resolve(const faith_mls_tree_t *tree, uint32_t node,
                                    faith_mls_resolution_t *out) {
  if (!(node & 1)) {
    if (tree->leaves[node / 2].size)
      out->nodes[out->count++] = node;

    return FAITH_OK;
  }

  const faith_mls_parent_t *parent = &tree->parents[node / 2];

  if (!parent->present) {
    _FH_CHECK_RETURN(_mls_tree_resolve(tree, _mls_tree_left(node), out));

    return _mls_tree_resolve(tree, _mls_tree_right(node), out);
  }

  out->nodes[out->count++] = node;
  uint32_t unmerged = parent->unmerged;

  if (unmerged & ~_mls_tree_subtree_leaves(node))
    return FAITH_ERR_INVALID;

  for (uint32_t leaf = 0; unmerged; leaf++, unmerged >>= 1) {
    if (unmerged & 1)
      out->nodes[out->count++] = 2 * leaf;
  }

  return FAITH_OK;
}

static faith_status_code_t _mls_tree_hash(const faith_mls_tree_t *tree, uint32_t node,
                                 uint32_t excluded,
                                 uint8_t  out[FAITH_MLS_KEY_SIZE]) {
  uint8_t  input[FH_MLS_LEAF_MAX_SIZE + 6];
  uint8_t *encoded = input;
  size_t   size = 0;

  if (!(node & 1)) {
    const uint8_t        leaf_node = 1;
    const uint32_t       leaf = node / 2;
    const faith_mls_leaf_t *value = &tree->leaves[leaf];
    const uint8_t present = value->size && !(excluded & (UINT32_C(1) << leaf));

    FAITH_APPEND_RETURN(encoded, sizeof(input), size, &leaf_node, 1);
    FAITH_ENCODE_U32_BE_RETURN(encoded, sizeof(input), size, leaf);
    FAITH_APPEND_RETURN(encoded, sizeof(input), size, &present, 1);
    if (present)
      FAITH_APPEND_RETURN(encoded, sizeof(input), size, value->wire,
                          value->size);

  } else {
    const faith_mls_parent_t *value = &tree->parents[node / 2];
    const uint8_t          parent_node = 2, present = value->present;
    uint8_t                left[FAITH_MLS_KEY_SIZE], right[FAITH_MLS_KEY_SIZE];

    _FH_CHECK_RETURN(_mls_tree_hash(tree, _mls_tree_left(node), excluded, left));
    _FH_CHECK_RETURN(_mls_tree_hash(tree, _mls_tree_right(node), excluded, right));
    FAITH_APPEND_RETURN(encoded, sizeof(input), size, &parent_node, 1);
    FAITH_APPEND_RETURN(encoded, sizeof(input), size, &present, 1);
    if (present)
      _FH_CHECK_RETURN(
          _mls_tree_append_parent(input, sizeof(input), &size, value, excluded));

    _FH_CHECK_RETURN(
        faith_mls_put_vector(input, sizeof(input), &size, left, sizeof(left)));
    _FH_CHECK_RETURN(
        faith_mls_put_vector(input, sizeof(input), &size, right, sizeof(right)));
  }

  return faith_mls_digest(input, size, out);
}

static bool _mls_tree_hash_child_matches(const faith_mls_tree_t *tree, uint32_t child,
                                uint32_t      unmerged,
                                const uint8_t expected[FAITH_MLS_KEY_SIZE]) {
  faith_mls_resolution_t resolution;
  if (faith_mls_tree_resolve(tree, child, &resolution) != FAITH_OK)
    return false;

  uint32_t       remaining = unmerged & _mls_tree_subtree_leaves(child);
  const uint8_t *found = NULL;

  for (size_t i = 0; i < resolution.count; i++) {
    uint32_t node = resolution.nodes[i];
    uint32_t bit = UINT32_C(1) << (node / 2);

    if (!(node & 1) && (remaining & bit)) {
      remaining &= ~bit;
      continue;
    }

    if (found)
      return false;

    if (node & 1) {
      const faith_mls_parent_t *p = &tree->parents[node / 2];

      if (p->parent_hash_size != FAITH_MLS_KEY_SIZE)
        return false;

      found = p->parent_hash;
    } else {
      const faith_mls_leaf_t *leaf = &tree->leaves[node / 2];

      if (leaf->source != FH_MLS_LEAF_COMMIT ||
          leaf->parent_hash_size != FAITH_MLS_KEY_SIZE)
        return false;

      found = leaf->wire + leaf->source_offset + 2;
    }
  }

  return !remaining && found && !memcmp(found, expected, FAITH_MLS_KEY_SIZE);
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

faith_status_code_t faith_mls_leaf_decode(const uint8_t *data, size_t size,
                                       size_t *offset, faith_mls_leaf_t *out) {
  if (!data || !offset || !out)
    return FAITH_ERR_INVALID;

  size_t         start = *offset, pos = start;
  const uint8_t *key, *value;
  size_t         len;
  _FH_CHECK_RETURN(_mls_tree_read_key(data, size, &pos, &key));
  _FH_CHECK_RETURN(_mls_tree_read_key(data, size, &pos, &key));

  uint16_t credential_type;
  FAITH_DECODE_U16_BE_RETURN(data, size, pos, credential_type);
  if (credential_type != 1)
    return FAITH_ERR_UNSUPPORTED_VER;

  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, value, len);
  size_t credential_offset = (size_t)(value - data) - start,
         credential_size = len;

  for (size_t i = 0; i < 5; i++) {
    FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, value, len);
    if (len % sizeof(uint16_t))
      return FAITH_ERR_INVALID;
  }

  size_t  source_offset = pos - start;
  uint8_t source;
  uint8_t parent_hash_size = 0;
  FAITH_DECODE_RETURN(data, size, pos, &source, 1);

  switch (source) {
  case FH_MLS_LEAF_KEYPACKAGE: {
    uint64_t not_before, not_after;
    FAITH_DECODE_U64_BE_RETURN(data, size, pos, not_before);
    FAITH_DECODE_U64_BE_RETURN(data, size, pos, not_after);
    if (not_before >= not_after)
      return FAITH_ERR_INVALID;
    break;
  }

  case FH_MLS_LEAF_UPDATE:
    break;

  case FH_MLS_LEAF_COMMIT:
    FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, value, len);
    if (len && len != FAITH_MLS_KEY_SIZE)
      return FAITH_ERR_INVALID;
    parent_hash_size = len;
    break;

  default:
    return FAITH_ERR_INVALID;
  }

  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, value, len);
  for (size_t ext = 0; ext < len;) {
    uint16_t       type;
    const uint8_t *extension;
    size_t         extension_size;
    FAITH_DECODE_U16_BE_RETURN(value, len, ext, type);
    FAITH_DECODE_MLS_VECTOR_RETURN(value, len, ext, extension, extension_size);
    (void)type;
    (void)extension;
    (void)extension_size;
  }

  const size_t tbs_size = pos - start;
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, value, len);

  if (len != FAITH_ED25519_SIGNATURE_SIZE || pos - start > sizeof(out->wire))
    return FAITH_ERR_INVALID;

  memset(out, 0, sizeof(*out));
  memcpy(out->wire, data + start, pos - start);
  out->size = pos - start;
  out->credential_offset = credential_offset;
  out->credential_size = credential_size;
  out->source_offset = source_offset;
  out->tbs_size = tbs_size;
  out->signature_offset = (size_t)(value - data) - start;
  out->source = source;
  out->parent_hash_size = parent_hash_size;
  *offset = pos;

  return FAITH_OK;
}

