#include "mls_tree.h"
#include "mls_crypto.h"
#include <still-proto/codec/helpers.h>
#include <string.h>

_Static_assert(ST_MLS_TREE_LEAVES == (1u << ST_MLS_TREE_DEPTH),
               "the tree limit must match its depth");
_Static_assert(ST_MLS_TREE_LEAVES <= 32, "unmerged leaves must fit in a mask");

static uint32_t _mls_tree_level_bit(uint32_t node);
static uint32_t _mls_tree_left(uint32_t parent);
static uint32_t _mls_tree_right(uint32_t parent);
static uint32_t _mls_tree_subtree_leaves(uint32_t node);
static uint32_t _mls_tree_width(const still_mls_tree_t *tree);
static bool     _mls_tree_valid_size(const still_mls_tree_t *tree);
static bool     _mls_tree_leaf_keys_unique(const still_mls_tree_t *tree,
                                           const still_mls_leaf_t *leaf,
                                           uint32_t except_signature);
static void _mls_tree_blank_ancestors(still_mls_tree_t *tree, uint32_t node);
static still_status_code_t _mls_tree_read_key(const uint8_t *data, size_t size,
                                              size_t         *offset,
                                              const uint8_t **key);
static still_status_code_t _mls_tree_read_parent(const uint8_t *data,
                                                 size_t size, size_t *offset,
                                                 still_mls_parent_t *out);
static still_status_code_t
_mls_tree_append_parent(uint8_t *out, size_t cap, size_t *offset,
                        const still_mls_parent_t *parent, uint32_t excluded);
static still_status_code_t _mls_tree_resolve(const still_mls_tree_t *tree,
                                             uint32_t                node,
                                             still_mls_resolution_t *out);
static still_status_code_t _mls_tree_hash(const still_mls_tree_t *tree,
                                          uint32_t node, uint32_t excluded,
                                          uint8_t out[STILL_MLS_KEY_SIZE]);
static bool
_mls_tree_hash_child_matches(const still_mls_tree_t *tree, uint32_t child,
                             uint32_t      unmerged,
                             const uint8_t expected[STILL_MLS_KEY_SIZE]);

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

static uint32_t _mls_tree_width(const still_mls_tree_t *tree) {
  return tree->leaf_count * 2 - 1;
}

static bool _mls_tree_valid_size(const still_mls_tree_t *tree) {
  return tree && tree->leaf_count && tree->leaf_count <= ST_MLS_TREE_LEAVES &&
         !(tree->leaf_count & (tree->leaf_count - 1));
}

static bool _mls_tree_leaf_keys_unique(const still_mls_tree_t *tree,
                                       const still_mls_leaf_t *leaf,
                                       uint32_t except_signature) {
  for (uint32_t node = 0; node < _mls_tree_width(tree); node++) {
    const uint8_t *key = still_mls_tree_key(tree, node);

    if (key && !memcmp(key, leaf->wire + 1, STILL_MLS_KEY_SIZE))
      return false;

    if (!(node & 1) && node / 2 != except_signature &&
        tree->leaves[node / 2].size &&
        !memcmp(still_mls_leaf_signature_key(&tree->leaves[node / 2]),
                still_mls_leaf_signature_key(leaf), STILL_MLS_KEY_SIZE))
      return false;
  }

  return true;
}

static void _mls_tree_blank_ancestors(still_mls_tree_t *tree, uint32_t node) {
  for (const uint32_t root = still_mls_tree_root(tree); node != root;) {
    node = still_mls_tree_parent(node);
    tree->parents[node / 2] = (still_mls_parent_t){0};
  }
}

static still_status_code_t _mls_tree_read_key(const uint8_t *data, size_t size,
                                              size_t         *offset,
                                              const uint8_t **key) {
  size_t len;
  STILL_DECODE_MLS_VECTOR_RETURN(data, size, *offset, *key, len);

  return len == STILL_MLS_KEY_SIZE ? STILL_OK : STILL_ERR_INVALID;
}

static still_status_code_t _mls_tree_read_parent(const uint8_t *data,
                                                 size_t size, size_t *offset,
                                                 still_mls_parent_t *out) {
  const uint8_t *key, *hash, *leaves;
  size_t         hash_size, leaves_size;
  _ST_CHECK_RETURN(_mls_tree_read_key(data, size, offset, &key));
  STILL_DECODE_MLS_VECTOR_RETURN(data, size, *offset, hash, hash_size);
  STILL_DECODE_MLS_VECTOR_RETURN(data, size, *offset, leaves, leaves_size);

  if ((hash_size && hash_size != STILL_MLS_KEY_SIZE) ||
      leaves_size % sizeof(uint32_t) ||
      leaves_size > ST_MLS_TREE_LEAVES * sizeof(uint32_t))
    return STILL_ERR_INVALID;

  uint32_t unmerged = 0;
  for (size_t pos = 0; pos < leaves_size;) {
    uint32_t leaf;
    STILL_DECODE_U32_BE_RETURN(leaves, leaves_size, pos, leaf);

    if (leaf >= ST_MLS_TREE_LEAVES || (unmerged >> leaf))
      return STILL_ERR_INVALID;

    unmerged |= UINT32_C(1) << leaf;
  }

  memcpy(out->key, key, STILL_MLS_KEY_SIZE);
  memcpy(out->parent_hash, hash, hash_size);
  out->parent_hash_size = hash_size;
  out->unmerged = unmerged;
  out->present = true;

  return STILL_OK;
}

static still_status_code_t
_mls_tree_append_parent(uint8_t *out, size_t cap, size_t *offset,
                        const still_mls_parent_t *parent, uint32_t excluded) {
  uint8_t  leaves[ST_MLS_TREE_LEAVES * sizeof(uint32_t)];
  uint8_t *encoded = leaves;
  size_t   size = 0;
  uint32_t unmerged = parent->unmerged & ~excluded;

  for (uint32_t leaf = 0; unmerged; leaf++, unmerged >>= 1) {
    if (unmerged & 1)
      STILL_ENCODE_U32_BE_RETURN(encoded, sizeof(leaves), size, leaf);
  }

  _ST_CHECK_RETURN(
      still_mls_put_vector(out, cap, offset, parent->key, sizeof(parent->key)));
  _ST_CHECK_RETURN(still_mls_put_vector(out, cap, offset, parent->parent_hash,
                                        parent->parent_hash_size));

  return still_mls_put_vector(out, cap, offset, leaves, size);
}

static still_status_code_t _mls_tree_resolve(const still_mls_tree_t *tree,
                                             uint32_t                node,
                                             still_mls_resolution_t *out) {
  if (!(node & 1)) {
    if (tree->leaves[node / 2].size)
      out->nodes[out->count++] = node;

    return STILL_OK;
  }

  const still_mls_parent_t *parent = &tree->parents[node / 2];

  if (!parent->present) {
    _ST_CHECK_RETURN(_mls_tree_resolve(tree, _mls_tree_left(node), out));

    return _mls_tree_resolve(tree, _mls_tree_right(node), out);
  }

  out->nodes[out->count++] = node;
  uint32_t unmerged = parent->unmerged;

  if (unmerged & ~_mls_tree_subtree_leaves(node))
    return STILL_ERR_INVALID;

  for (uint32_t leaf = 0; unmerged; leaf++, unmerged >>= 1) {
    if (unmerged & 1)
      out->nodes[out->count++] = 2 * leaf;
  }

  return STILL_OK;
}

static still_status_code_t _mls_tree_hash(const still_mls_tree_t *tree,
                                          uint32_t node, uint32_t excluded,
                                          uint8_t out[STILL_MLS_KEY_SIZE]) {
  uint8_t  input[ST_MLS_LEAF_MAX_SIZE + 6];
  uint8_t *encoded = input;
  size_t   size = 0;

  if (!(node & 1)) {
    const uint8_t           leaf_node = 1;
    const uint32_t          leaf = node / 2;
    const still_mls_leaf_t *value = &tree->leaves[leaf];
    const uint8_t present = value->size && !(excluded & (UINT32_C(1) << leaf));

    STILL_APPEND_RETURN(encoded, sizeof(input), size, &leaf_node, 1);
    STILL_ENCODE_U32_BE_RETURN(encoded, sizeof(input), size, leaf);
    STILL_APPEND_RETURN(encoded, sizeof(input), size, &present, 1);
    if (present)
      STILL_APPEND_RETURN(encoded, sizeof(input), size, value->wire,
                          value->size);

  } else {
    const still_mls_parent_t *value = &tree->parents[node / 2];
    const uint8_t             parent_node = 2, present = value->present;
    uint8_t left[STILL_MLS_KEY_SIZE], right[STILL_MLS_KEY_SIZE];

    _ST_CHECK_RETURN(
        _mls_tree_hash(tree, _mls_tree_left(node), excluded, left));
    _ST_CHECK_RETURN(
        _mls_tree_hash(tree, _mls_tree_right(node), excluded, right));
    STILL_APPEND_RETURN(encoded, sizeof(input), size, &parent_node, 1);
    STILL_APPEND_RETURN(encoded, sizeof(input), size, &present, 1);
    if (present)
      _ST_CHECK_RETURN(_mls_tree_append_parent(input, sizeof(input), &size,
                                               value, excluded));

    _ST_CHECK_RETURN(
        still_mls_put_vector(input, sizeof(input), &size, left, sizeof(left)));
    _ST_CHECK_RETURN(still_mls_put_vector(input, sizeof(input), &size, right,
                                          sizeof(right)));
  }

  return still_mls_digest(input, size, out);
}

static bool
_mls_tree_hash_child_matches(const still_mls_tree_t *tree, uint32_t child,
                             uint32_t      unmerged,
                             const uint8_t expected[STILL_MLS_KEY_SIZE]) {
  still_mls_resolution_t resolution;
  if (still_mls_tree_resolve(tree, child, &resolution) != STILL_OK)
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
      const still_mls_parent_t *p = &tree->parents[node / 2];

      if (p->parent_hash_size != STILL_MLS_KEY_SIZE)
        return false;

      found = p->parent_hash;
    } else {
      const still_mls_leaf_t *leaf = &tree->leaves[node / 2];

      if (leaf->source != ST_MLS_LEAF_COMMIT ||
          leaf->parent_hash_size != STILL_MLS_KEY_SIZE)
        return false;

      found = leaf->wire + leaf->source_offset + 2;
    }
  }

  return !remaining && found && !memcmp(found, expected, STILL_MLS_KEY_SIZE);
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t still_mls_leaf_decode(const uint8_t *data, size_t size,
                                          size_t           *offset,
                                          still_mls_leaf_t *out) {
  if (!data || !offset || !out)
    return STILL_ERR_INVALID;

  size_t         start = *offset, pos = start;
  const uint8_t *key, *value;
  size_t         len;
  _ST_CHECK_RETURN(_mls_tree_read_key(data, size, &pos, &key));
  _ST_CHECK_RETURN(_mls_tree_read_key(data, size, &pos, &key));

  uint16_t credential_type;
  STILL_DECODE_U16_BE_RETURN(data, size, pos, credential_type);
  if (credential_type != 1)
    return STILL_ERR_UNSUPPORTED_VER;

  STILL_DECODE_MLS_VECTOR_RETURN(data, size, pos, value, len);
  size_t credential_offset = (size_t)(value - data) - start,
         credential_size = len;

  const uint8_t *capabilities = NULL;
  size_t         capabilities_size = 0;
  for (size_t i = 0; i < 5; i++) {
    STILL_DECODE_MLS_VECTOR_RETURN(data, size, pos, value, len);
    if (len % sizeof(uint16_t))
      return STILL_ERR_INVALID;
    if (i == 2) {
      capabilities = value;
      capabilities_size = len;
    }
  }

  size_t  source_offset = pos - start;
  uint8_t source;
  uint8_t parent_hash_size = 0;
  STILL_DECODE_RETURN(data, size, pos, &source, 1);

  switch (source) {
  case ST_MLS_LEAF_KEYPACKAGE: {
    uint64_t not_before, not_after;
    STILL_DECODE_U64_BE_RETURN(data, size, pos, not_before);
    STILL_DECODE_U64_BE_RETURN(data, size, pos, not_after);
    if (not_before >= not_after)
      return STILL_ERR_INVALID;
    break;
  }

  case ST_MLS_LEAF_UPDATE:
    break;

  case ST_MLS_LEAF_COMMIT:
    STILL_DECODE_MLS_VECTOR_RETURN(data, size, pos, value, len);
    if (len && len != STILL_MLS_KEY_SIZE)
      return STILL_ERR_INVALID;
    parent_hash_size = len;
    break;

  default:
    return STILL_ERR_INVALID;
  }

  STILL_DECODE_MLS_VECTOR_RETURN(data, size, pos, value, len);
  _ST_CHECK_RETURN(still_mls_extensions_validate(value, len, capabilities,
                                                 capabilities_size));

  const size_t tbs_size = pos - start;
  STILL_DECODE_MLS_VECTOR_RETURN(data, size, pos, value, len);

  if (len != STILL_ED25519_SIGNATURE_SIZE || pos - start > sizeof(out->wire))
    return STILL_ERR_INVALID;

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

  return STILL_OK;
}

const uint8_t *still_mls_leaf_signature_key(const still_mls_leaf_t *leaf) {
  return leaf->wire + 2 + STILL_MLS_KEY_SIZE;
}

const uint8_t *still_mls_tree_key(const still_mls_tree_t *tree, uint32_t node) {

  if (!_mls_tree_valid_size(tree) || node >= _mls_tree_width(tree))
    return NULL;

  const bool     is_parent = (node % 2) != 0;
  const uint32_t index = node / 2;

  if (is_parent)
    return tree->parents[index].present ? tree->parents[index].key : NULL;

  return tree->leaves[index].size ? tree->leaves[index].wire + 1 : NULL;
}

still_status_code_t still_mls_tree_decode(const uint8_t *data, size_t size,
                                          still_mls_tree_t *out) {
  if (!data || !out)
    return STILL_ERR_INVALID;

  const uint8_t *nodes;
  size_t         offset = 0, len;
  STILL_DECODE_MLS_VECTOR_RETURN(data, size, offset, nodes, len);

  if (offset != size || !len)
    return STILL_ERR_INVALID;

  memset(out, 0, sizeof(*out));
  uint32_t node = 0;
  uint8_t  present = 0;

  for (size_t pos = 0; pos < len; node++) {
    if (node >= ST_MLS_TREE_NODES)
      return STILL_ERR_OVERFLOW;

    STILL_DECODE_RETURN(nodes, len, pos, &present, 1);
    if (!present)
      continue;

    uint8_t type;
    STILL_DECODE_RETURN(nodes, len, pos, &type, 1);

    if (present != 1 || type != 1 + (node & 1))
      return STILL_ERR_INVALID;

    if (node & 1) {
      _ST_CHECK_RETURN(
          _mls_tree_read_parent(nodes, len, &pos, &out->parents[node / 2]));
    } else {
      _ST_CHECK_RETURN(
          still_mls_leaf_decode(nodes, len, &pos, &out->leaves[node / 2]));
    }
  }

  if (!present)
    return STILL_ERR_INVALID;

  out->leaf_count = 1;
  while (_mls_tree_width(out) < node)
    out->leaf_count *= 2;

  return STILL_OK;
}

still_status_code_t still_mls_tree_encode(const still_mls_tree_t *tree,
                                          uint8_t *out, size_t cap,
                                          size_t *size) {
  if (!_mls_tree_valid_size(tree) || !out || !size)
    return STILL_ERR_INVALID;

  uint32_t width = _mls_tree_width(tree);

  while (width && !still_mls_tree_key(tree, width - 1))
    width--;

  if (!width)
    return STILL_ERR_INVALID;

  uint8_t  nodes[ST_MLS_TREE_MAX_WIRE_SIZE - 4];
  uint8_t *encoded = nodes;
  size_t   len = 0;

  for (uint32_t node = 0; node < width; node++) {
    const uint8_t present = still_mls_tree_key(tree, node) != NULL;
    STILL_APPEND_RETURN(encoded, sizeof(nodes), len, &present, 1);

    if (!present)
      continue;

    const uint8_t type = 1 + (node & 1);
    STILL_APPEND_RETURN(encoded, sizeof(nodes), len, &type, 1);
    if (type == 2) {
      _ST_CHECK_RETURN(_mls_tree_append_parent(nodes, sizeof(nodes), &len,
                                               &tree->parents[node / 2], 0));
    } else {
      const still_mls_leaf_t *leaf = &tree->leaves[node / 2];
      STILL_APPEND_RETURN(encoded, sizeof(nodes), len, leaf->wire, leaf->size);
    }
  }

  size_t offset = 0;
  _ST_CHECK_RETURN(still_mls_put_vector(out, cap, &offset, nodes, len));
  *size = offset;

  return STILL_OK;
}

still_status_code_t still_mls_tree_add(still_mls_tree_t       *tree,
                                       const still_mls_leaf_t *leaf,
                                       uint32_t               *index) {
  if (!tree || !leaf || !leaf->size || !index ||
      (tree->leaf_count && !_mls_tree_valid_size(tree)))
    return STILL_ERR_INVALID;

  /* verify uniqueness of all leaf node keys in the tree */
  if (tree->leaf_count && !_mls_tree_leaf_keys_unique(tree, leaf, UINT32_MAX))
    return STILL_ERR_INVALID;

  uint32_t i = 0;

  while (i < tree->leaf_count && tree->leaves[i].size)
    i++;

  if (i == tree->leaf_count) {
    if (i == ST_MLS_TREE_LEAVES)
      return STILL_ERR_OVERFLOW;

    tree->leaf_count = i ? i * 2 : 1;
  }

  tree->leaves[i] = *leaf;

  for (uint32_t node = 2 * i; node != still_mls_tree_root(tree);) {
    node = still_mls_tree_parent(node);
    still_mls_parent_t *parent = &tree->parents[node / 2];

    if (parent->present)
      parent->unmerged |= UINT32_C(1) << i;
  }

  *index = i;

  return STILL_OK;
}

still_status_code_t still_mls_tree_replace(still_mls_tree_t       *tree,
                                           uint32_t                index,
                                           const still_mls_leaf_t *leaf) {
  if (!_mls_tree_valid_size(tree) || index >= tree->leaf_count ||
      !tree->leaves[index].size || !leaf || !leaf->size ||
      !_mls_tree_leaf_keys_unique(tree, leaf, index))
    return STILL_ERR_INVALID;

  _mls_tree_blank_ancestors(tree, 2 * index);
  tree->leaves[index] = *leaf;

  return STILL_OK;
}

still_status_code_t still_mls_tree_remove(still_mls_tree_t *tree,
                                          uint32_t          index) {
  if (!_mls_tree_valid_size(tree) || index >= tree->leaf_count ||
      !tree->leaves[index].size)
    return STILL_ERR_INVALID;

  uint32_t last = tree->leaf_count;
  while (last && (last - 1 == index || !tree->leaves[last - 1].size))
    last--;

  if (!last)
    return STILL_ERR_INVALID;

  _mls_tree_blank_ancestors(tree, 2 * index);
  tree->leaves[index] = (still_mls_leaf_t){0};

  while (last <= tree->leaf_count / 2)
    tree->leaf_count /= 2;

  return STILL_OK;
}

still_status_code_t still_mls_tree_resolve(const still_mls_tree_t *tree,
                                           uint32_t                node,
                                           still_mls_resolution_t *out) {
  if (!_mls_tree_valid_size(tree) || node >= _mls_tree_width(tree) || !out)
    return STILL_ERR_INVALID;

  out->count = 0;

  return _mls_tree_resolve(tree, node, out);
}

still_status_code_t still_mls_tree_path(const still_mls_tree_t *tree,
                                        uint32_t leaf, still_mls_path_t *out) {
  if (!_mls_tree_valid_size(tree) || leaf >= tree->leaf_count ||
      !tree->leaves[leaf].size || !out)
    return STILL_ERR_INVALID;

  out->count = 0;
  for (uint32_t node = 2 * leaf; node != still_mls_tree_root(tree);) {
    uint32_t parent = still_mls_tree_parent(node);
    uint32_t sibling =
        node < parent ? _mls_tree_right(parent) : _mls_tree_left(parent);
    still_mls_path_step_t *step = &out->steps[out->count];
    _ST_CHECK_RETURN(still_mls_tree_resolve(tree, sibling, &step->resolution));

    if (step->resolution.count) {
      step->parent = parent;
      step->sibling = sibling;
      out->count++;
    }

    node = parent;
  }

  return STILL_OK;
}

still_status_code_t still_mls_tree_hash(const still_mls_tree_t *tree,
                                        uint32_t                node,
                                        uint8_t out[STILL_MLS_KEY_SIZE]) {
  if (!_mls_tree_valid_size(tree) || node >= _mls_tree_width(tree) || !out)
    return STILL_ERR_INVALID;

  return _mls_tree_hash(tree, node, 0, out);
}

still_status_code_t
still_mls_tree_parent_hash(const still_mls_tree_t   *tree,
                           const still_mls_parent_t *parent, uint32_t sibling,
                           uint8_t out[STILL_MLS_KEY_SIZE]) {
  if (!_mls_tree_valid_size(tree) || !parent || !parent->present ||
      parent->parent_hash_size > STILL_MLS_KEY_SIZE ||
      sibling >= _mls_tree_width(tree) || !out)
    return STILL_ERR_INVALID;

  uint8_t input[3 * (STILL_MLS_KEY_SIZE + 1)];
  uint8_t hash[STILL_MLS_KEY_SIZE];
  size_t  size = 0;
  _ST_CHECK_RETURN(_mls_tree_hash(tree, sibling, parent->unmerged, hash));
  _ST_CHECK_RETURN(still_mls_put_vector(input, sizeof(input), &size,
                                        parent->key, sizeof(parent->key)));
  _ST_CHECK_RETURN(still_mls_put_vector(input, sizeof(input), &size,
                                        parent->parent_hash,
                                        parent->parent_hash_size));
  _ST_CHECK_RETURN(
      still_mls_put_vector(input, sizeof(input), &size, hash, sizeof(hash)));

  return still_mls_digest(input, size, out);
}

still_status_code_t still_mls_tree_validate(const still_mls_tree_t *tree) {
  if (!_mls_tree_valid_size(tree))
    return STILL_ERR_INVALID;

  bool has_leaf = false;
  for (uint32_t node = 0; node < _mls_tree_width(tree); node++) {
    const uint8_t *key = still_mls_tree_key(tree, node);
    if (!key)
      continue;

    for (uint32_t other = 0; other < node; other++) {
      const uint8_t *prior = still_mls_tree_key(tree, other);

      if (prior && !memcmp(prior, key, STILL_MLS_KEY_SIZE))
        return STILL_ERR_INVALID;

      if (prior && !(node & 1) && !(other & 1) &&
          !memcmp(still_mls_leaf_signature_key(&tree->leaves[other / 2]),
                  still_mls_leaf_signature_key(&tree->leaves[node / 2]),
                  STILL_MLS_KEY_SIZE))
        return STILL_ERR_INVALID;
    }

    if (!(node & 1)) {
      has_leaf = true;
      continue;
    }

    const still_mls_parent_t *parent = &tree->parents[node / 2];
    if (parent->unmerged & ~_mls_tree_subtree_leaves(node))
      return STILL_ERR_INVALID;

    for (uint32_t leaf = 0; leaf < tree->leaf_count; leaf++) {
      uint32_t bit = UINT32_C(1) << leaf;
      if (!(parent->unmerged & bit))
        continue;

      if (!tree->leaves[leaf].size)
        return STILL_ERR_INVALID;

      for (uint32_t child = still_mls_tree_parent(2 * leaf); child != node;
           child = still_mls_tree_parent(child)) {
        const still_mls_parent_t *p = &tree->parents[child / 2];
        if (p->present && !(p->unmerged & bit))
          return STILL_ERR_INVALID;
      }
    }

    uint8_t left[STILL_MLS_KEY_SIZE], right[STILL_MLS_KEY_SIZE];
    _ST_CHECK_RETURN(
        still_mls_tree_parent_hash(tree, parent, _mls_tree_right(node), left));
    _ST_CHECK_RETURN(
        still_mls_tree_parent_hash(tree, parent, _mls_tree_left(node), right));
    bool left_matches = _mls_tree_hash_child_matches(tree, _mls_tree_left(node),
                                                     parent->unmerged, left);
    bool right_matches = _mls_tree_hash_child_matches(
        tree, _mls_tree_right(node), parent->unmerged, right);

    if (left_matches == right_matches)
      return STILL_ERR_INVALID;
  }

  return has_leaf ? STILL_OK : STILL_ERR_INVALID;
}

uint32_t still_mls_tree_parent(uint32_t node) {
  uint32_t bit = _mls_tree_level_bit(node);
  return (node | bit) & ~(bit << 1);
}

uint32_t still_mls_tree_root(const still_mls_tree_t *tree) {
  return tree->leaf_count - 1;
}

bool still_mls_tree_contains(uint32_t subtree, uint32_t node) {
  uint32_t bit = _mls_tree_level_bit(subtree);
  return node >= subtree + 1 - bit && node < subtree + bit;
}
