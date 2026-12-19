#include "mls_path.h"
#include <still-proto/codec/helpers.h>
#include <openssl/crypto.h>
#include <string.h>

static const still_mls_span_t empty;
static const char             encryption_label[] = "UpdatePathNode";

static still_status_code_t _mls_path_leaf_content(const uint8_t   *tbs,
                                                  size_t           size,
                                                  still_mls_span_t group_id,
                                                  uint32_t leaf, uint8_t source,
                                                  still_mls_buffer_t *out);
static still_status_code_t
_mls_path_sign_leaf(const still_mls_leaf_t *old, still_mls_span_t group_id,
                    uint32_t leaf, const uint8_t *signer, const uint8_t *key,
                    uint8_t source, still_mls_span_t hash,
                    still_mls_leaf_t *out);
static bool _mls_path_matches_key(const uint8_t *secret,
                                  const uint8_t *expected);
static bool _mls_path_new_key(const still_mls_tree_t *tree, const uint8_t *key);
static still_status_code_t
_mls_path_node_key(const uint8_t *path, uint8_t *secret, uint8_t *public_key);
static still_status_code_t
            _mls_path_install_key(const still_mls_tree_t *tree, uint32_t node,
                                  const uint8_t *path, still_mls_private_tree_t *local);
static void _mls_path_filter_added(still_mls_path_t *path, uint32_t added);
static still_status_code_t
_mls_path_parents(still_mls_tree_t *next, const still_mls_path_t *path,
                  const still_mls_update_path_t *update, uint8_t *hash);
static still_status_code_t _mls_path_ciphertexts(
    still_mls_span_t vector, const still_mls_resolution_t *resolution,
    const still_mls_private_tree_t *local, const uint8_t **secret,
    const uint8_t **enc, still_mls_span_t *ciphertext);
static still_status_code_t
_mls_path_merge_public(const still_mls_tree_t *tree, uint32_t sender,
                       still_mls_span_t               group_id,
                       const still_mls_update_path_t *update,
                       const still_mls_path_t *path, still_mls_tree_t *next);

static still_status_code_t _mls_path_leaf_content(const uint8_t   *tbs,
                                                  size_t           size,
                                                  still_mls_span_t group_id,
                                                  uint32_t leaf, uint8_t source,
                                                  still_mls_buffer_t *out) {
  STILL_APPEND_RETURN(out->data, sizeof(out->data), out->size, tbs, size);

  if (source == ST_MLS_LEAF_KEYPACKAGE)
    return STILL_OK;

  _ST_CHECK_RETURN(still_mls_put_vector(
      out->data, sizeof(out->data), &out->size, group_id.data, group_id.size));
  STILL_ENCODE_U32_BE_RETURN(out->data, sizeof(out->data), out->size, leaf);

  return STILL_OK;
}

static still_status_code_t
_mls_path_sign_leaf(const still_mls_leaf_t *old, still_mls_span_t group_id,
                    uint32_t leaf, const uint8_t *signer, const uint8_t *key,
                    uint8_t source, still_mls_span_t hash,
                    still_mls_leaf_t *out) {
  uint8_t  encoded[ST_MLS_LEAF_MAX_SIZE];
  uint8_t *data = encoded;
  size_t   size = 0;
  STILL_APPEND_RETURN(data, sizeof(encoded), size, old->wire,
                      old->source_offset);
  memcpy(data + 1, key, STILL_MLS_KEY_SIZE);

  STILL_APPEND_RETURN(data, sizeof(encoded), size, &source, 1);
  if (source == ST_MLS_LEAF_COMMIT)
    _ST_CHECK_RETURN(still_mls_put_vector(data, sizeof(encoded), &size,
                                          hash.data, hash.size));

  size_t ext = old->source_offset + 1;
  if (old->source == ST_MLS_LEAF_KEYPACKAGE) {
    ext += 2 * sizeof(uint64_t);
  } else if (old->source == ST_MLS_LEAF_COMMIT) {
    ext += 1 + old->parent_hash_size;
  }

  STILL_APPEND_RETURN(data, sizeof(encoded), size, old->wire + ext,
                      old->tbs_size - ext);

  still_mls_buffer_t content = {.size = 0};
  uint8_t            signature[STILL_ED25519_SIGNATURE_SIZE];
  _ST_CHECK_RETURN(
      _mls_path_leaf_content(data, size, group_id, leaf, source, &content));
  _ST_CHECK_RETURN(still_mls_sign(
      signer, "LeafNodeTBS", ((still_mls_span_t){content.data, content.size}),
      signature));
  _ST_CHECK_RETURN(still_mls_put_vector(data, sizeof(encoded), &size, signature,
                                        sizeof(signature)));

  size_t offset = 0;
  _ST_CHECK_RETURN(still_mls_leaf_decode(data, size, &offset, out));

  return still_mls_leaf_verify(out, group_id, leaf);
}

static bool _mls_path_matches_key(const uint8_t *secret,
                                  const uint8_t *expected) {
  uint8_t key[STILL_MLS_KEY_SIZE];

  return expected && still_mls_x25519_public(secret, key) == STILL_OK &&
         !memcmp(key, expected, sizeof(key));
}

static bool _mls_path_new_key(const still_mls_tree_t *tree,
                              const uint8_t          *key) {
  for (uint32_t node = 0; node < 2 * tree->leaf_count - 1; node++) {
    const uint8_t *prior = still_mls_tree_key(tree, node);

    if (prior && !memcmp(prior, key, STILL_MLS_KEY_SIZE))
      return false;
  }

  return true;
}

static still_status_code_t
_mls_path_node_key(const uint8_t *path, uint8_t *secret, uint8_t *public_key) {
  uint8_t             seed[STILL_MLS_KEY_SIZE];
  still_status_code_t _st_result = STILL_OK;
  _ST_CHECK_DEFER(still_mls_derive(path, "node", empty, seed, sizeof(seed)));
  _ST_CHECK_DEFER(still_mls_hpke_derive(seed, secret, public_key));

defer:
  OPENSSL_cleanse(seed, sizeof(seed));

  return _st_result;
}

static still_status_code_t
_mls_path_install_key(const still_mls_tree_t *tree, uint32_t node,
                      const uint8_t *path, still_mls_private_tree_t *local) {
  const uint8_t *expected = still_mls_tree_key(tree, node);
  if (!expected)
    return STILL_ERR_INVALID;

  uint8_t             key[STILL_MLS_KEY_SIZE], derived[STILL_MLS_KEY_SIZE];
  still_status_code_t _st_result = STILL_OK;
  _ST_CHECK_DEFER(_mls_path_node_key(path, key, derived));

  if (memcmp(derived, expected, sizeof(derived)))
    _ST_RETURN_DEFER(STILL_ERR_CRYPTO);

  memcpy(local->keys[node], key, sizeof(key));
  local->known |= UINT64_C(1) << node;

defer:
  OPENSSL_cleanse(key, sizeof(key));

  return _st_result;
}

static void _mls_path_filter_added(still_mls_path_t *path, uint32_t added) {
  for (size_t i = 0; i < path->count; i++) {
    still_mls_resolution_t *resolution = &path->steps[i].resolution;
    size_t                  count = 0;

    for (size_t j = 0; j < resolution->count; j++) {
      const uint8_t node = resolution->nodes[j];
      if ((node & 1) || !(added & (UINT32_C(1) << (node / 2))))
        resolution->nodes[count++] = node;
    }

    resolution->count = count;
  }
}

static still_status_code_t
_mls_path_parents(still_mls_tree_t *next, const still_mls_path_t *path,
                  const still_mls_update_path_t *update, uint8_t *hash) {
  bool have_hash = false;

  for (size_t i = path->count; i > 0; i--) {
    const still_mls_path_step_t *step = &path->steps[i - 1];
    still_mls_parent_t          *parent = &next->parents[step->parent / 2];
    *parent = (still_mls_parent_t){.present = true};
    memcpy(parent->key, update->nodes[i - 1].key, sizeof(parent->key));

    if (have_hash) {
      memcpy(parent->parent_hash, hash, sizeof(parent->parent_hash));
      parent->parent_hash_size = sizeof(parent->parent_hash);
    }

    _ST_CHECK_RETURN(
        still_mls_tree_parent_hash(next, parent, step->sibling, hash));
    have_hash = true;
  }

  return STILL_OK;
}

static still_status_code_t _mls_path_ciphertexts(
    still_mls_span_t vector, const still_mls_resolution_t *resolution,
    const still_mls_private_tree_t *local, const uint8_t **secret,
    const uint8_t **enc, still_mls_span_t *ciphertext) {
  size_t pos = 0;
  for (size_t i = 0; i < resolution->count; i++) {
    const uint8_t *kem, *data;
    size_t         kem_size, size;
    STILL_DECODE_MLS_VECTOR_RETURN(vector.data, vector.size, pos, kem,
                                   kem_size);
    STILL_DECODE_MLS_VECTOR_RETURN(vector.data, vector.size, pos, data, size);

    if (kem_size != STILL_MLS_KEY_SIZE ||
        size != STILL_MLS_KEY_SIZE + ST_MLS_TAG_SIZE)
      return STILL_ERR_INVALID;

    uint8_t node = resolution->nodes[i];
    if (local && (local->known & (UINT64_C(1) << node))) {
      if (*secret)
        return STILL_ERR_INVALID;

      *secret = local->keys[node];
      *enc = kem;
      *ciphertext = (still_mls_span_t){data, size};
    }
  }

  return pos == vector.size ? STILL_OK : STILL_ERR_INVALID;
}

static still_status_code_t
_mls_path_merge_public(const still_mls_tree_t *tree, uint32_t sender,
                       still_mls_span_t               group_id,
                       const still_mls_update_path_t *update,
                       const still_mls_path_t *path, still_mls_tree_t *next) {
  const still_mls_leaf_t *old = &tree->leaves[sender];
  if (old->credential_size != update->leaf.credential_size ||
      memcmp(old->wire + old->credential_offset,
             update->leaf.wire + update->leaf.credential_offset,
             old->credential_size) ||
      memcmp(still_mls_leaf_signature_key(old),
             still_mls_leaf_signature_key(&update->leaf), STILL_MLS_KEY_SIZE))
    return STILL_ERR_UNAUTHORIZED;

  for (size_t i = 0; i < path->count; i++) {
    const uint8_t *key = update->nodes[i].key;

    if (!key || !_mls_path_new_key(tree, key) ||
        !memcmp(key, update->leaf.wire + 1, STILL_MLS_KEY_SIZE))
      return STILL_ERR_INVALID;

    for (size_t j = 0; j < i; j++) {
      if (!memcmp(key, update->nodes[j].key, STILL_MLS_KEY_SIZE))
        return STILL_ERR_INVALID;
    }
  }

  *next = *tree;
  _ST_CHECK_RETURN(still_mls_tree_replace(next, sender, &update->leaf));
  uint8_t hash[STILL_MLS_KEY_SIZE];
  _ST_CHECK_RETURN(_mls_path_parents(next, path, update, hash));

  if (update->leaf.parent_hash_size != (path->count ? sizeof(hash) : 0) ||
      (path->count &&
       memcmp(hash, update->leaf.wire + update->leaf.source_offset + 2,
              sizeof(hash))))
    return STILL_ERR_CRYPTO;

  return still_mls_leaf_verify(&update->leaf, group_id, sender);
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t still_mls_leaf_verify(const still_mls_leaf_t *leaf,
                                          still_mls_span_t        group_id,
                                          uint32_t                index) {
  if (!leaf || !leaf->size)
    return STILL_ERR_INVALID;

  still_mls_buffer_t content = {.size = 0};
  _ST_CHECK_RETURN(_mls_path_leaf_content(leaf->wire, leaf->tbs_size, group_id,
                                          index, leaf->source, &content));

  return still_mls_verify(still_mls_leaf_signature_key(leaf), "LeafNodeTBS",
                          (still_mls_span_t){content.data, content.size},
                          leaf->wire + leaf->signature_offset);
}

still_status_code_t still_mls_leaf_update(
    const still_mls_tree_t *tree, uint32_t index, still_mls_span_t group_id,
    const uint8_t signing_key[STILL_MLS_KEY_SIZE],
    const uint8_t encryption_key[STILL_MLS_KEY_SIZE], still_mls_leaf_t *out) {
  if (!out || !signing_key || !encryption_key || index >= ST_MLS_TREE_LEAVES ||
      !still_mls_tree_key(tree, 2 * index))
    return STILL_ERR_INVALID;

  uint8_t key[STILL_MLS_KEY_SIZE];
  _ST_CHECK_RETURN(still_mls_x25519_public(encryption_key, key));

  if (!_mls_path_new_key(tree, key))
    return STILL_ERR_INVALID;

  return _mls_path_sign_leaf(&tree->leaves[index], group_id, index, signing_key,
                             key, ST_MLS_LEAF_UPDATE, empty, out);
}

still_status_code_t
still_mls_private_init(const still_mls_tree_t *tree, uint32_t leaf,
                       const uint8_t             key[STILL_MLS_KEY_SIZE],
                       still_mls_private_tree_t *out) {
  if (!tree || leaf >= tree->leaf_count || leaf >= ST_MLS_TREE_LEAVES || !key ||
      !out || !_mls_path_matches_key(key, still_mls_tree_key(tree, 2 * leaf)))
    return STILL_ERR_INVALID;

  memset(out, 0, sizeof(*out));
  memcpy(out->keys[2 * leaf], key, STILL_MLS_KEY_SIZE);
  out->known = UINT64_C(1) << (2 * leaf);
  out->leaf = leaf;

  return STILL_OK;
}

still_status_code_t
still_mls_private_join_path(const still_mls_tree_t *tree, uint32_t signer,
                            const uint8_t             path[STILL_MLS_KEY_SIZE],
                            still_mls_private_tree_t *local) {
  if (!tree || !local || !path || signer == local->leaf ||
      signer >= tree->leaf_count || local->leaf >= tree->leaf_count ||
      !still_mls_tree_key(tree, 2 * signer) ||
      !still_mls_tree_key(tree, 2 * local->leaf))
    return STILL_ERR_INVALID;

  uint32_t node = still_mls_tree_parent(2 * local->leaf);
  while (!still_mls_tree_contains(node, 2 * signer))
    node = still_mls_tree_parent(node);

  still_mls_private_tree_t staged = *local;
  uint8_t                  secret[STILL_MLS_KEY_SIZE];
  memcpy(secret, path, sizeof(secret));
  still_status_code_t _st_result = STILL_OK;
  _ST_CHECK_DEFER(_mls_path_install_key(tree, node, secret, &staged));

  while (node != still_mls_tree_root(tree)) {
    node = still_mls_tree_parent(node);
    if (!still_mls_tree_key(tree, node))
      continue;

    _ST_CHECK_DEFER(
        still_mls_derive(secret, "path", empty, secret, sizeof(secret)));
    _ST_CHECK_DEFER(_mls_path_install_key(tree, node, secret, &staged));
  }

  *local = staged;

defer:
  OPENSSL_cleanse(secret, sizeof(secret));
  OPENSSL_cleanse(&staged, sizeof(staged));

  return _st_result;
}

void still_mls_private_prune(const still_mls_tree_t   *before,
                             const still_mls_tree_t   *after,
                             still_mls_private_tree_t *local) {
  for (uint32_t node = 0; node < ST_MLS_TREE_NODES; node++) {
    const uint64_t bit = UINT64_C(1) << node;
    if (!(local->known & bit))
      continue;

    const uint8_t *old = still_mls_tree_key(before, node);
    const uint8_t *key = still_mls_tree_key(after, node);
    if (!old || !key || memcmp(old, key, STILL_MLS_KEY_SIZE)) {
      local->known &= ~bit;
      OPENSSL_cleanse(local->keys[node], STILL_MLS_KEY_SIZE);
    }
  }
}

still_status_code_t still_mls_path_stage(
    const still_mls_tree_t *tree, uint32_t sender, still_mls_span_t group_id,
    const uint8_t signing_key[STILL_MLS_KEY_SIZE],
    const uint8_t seed[STILL_MLS_KEY_SIZE], still_mls_tree_t *next,
    still_mls_private_tree_t *local, still_mls_path_secrets_t *secrets) {
  if (!next || next == tree || !local || !secrets || !seed || !signing_key)
    return STILL_ERR_INVALID;

  still_mls_path_t path;
  _ST_CHECK_RETURN(still_mls_tree_path(tree, sender, &path));

  still_mls_update_path_t  update = {.count = path.count};
  still_mls_private_tree_t private_tree = {.leaf = sender};
  uint8_t                  keys[ST_MLS_TREE_DEPTH][STILL_MLS_KEY_SIZE];
  uint8_t leaf_key[STILL_MLS_KEY_SIZE], hash[STILL_MLS_KEY_SIZE];
  uint8_t secret[STILL_MLS_KEY_SIZE];
  memcpy(secret, seed, sizeof(secret));
  still_status_code_t _st_result = STILL_OK;
  memset(secrets, 0, sizeof(*secrets));
  _ST_CHECK_DEFER(
      _mls_path_node_key(secret, private_tree.keys[2 * sender], leaf_key));
  private_tree.known |= UINT64_C(1) << (2 * sender);

  for (size_t i = 0; i < path.count; i++) {
    uint8_t node = path.steps[i].parent;
    _ST_CHECK_DEFER(
        still_mls_derive(secret, "path", empty, secret, sizeof(secret)));
    memcpy(secrets->path[i], secret, sizeof(secret));
    _ST_CHECK_DEFER(
        _mls_path_node_key(secret, private_tree.keys[node], keys[i]));
    private_tree.known |= UINT64_C(1) << node;
    update.nodes[i].key = keys[i];
  }

  _ST_CHECK_DEFER(still_mls_derive(secret, "path", empty, secrets->commit,
                                   sizeof(secrets->commit)));
  *next = *tree;
  _ST_CHECK_DEFER(_mls_path_parents(next, &path, &update, hash));
  _ST_CHECK_DEFER(_mls_path_sign_leaf(
      &tree->leaves[sender], group_id, sender, signing_key, leaf_key,
      ST_MLS_LEAF_COMMIT,
      ((still_mls_span_t){hash, path.count ? sizeof(hash) : 0}), &update.leaf));
  /* merge checks that these keys are new to the old tree too */
  _ST_CHECK_DEFER(
      _mls_path_merge_public(tree, sender, group_id, &update, &path, next));
  *local = private_tree;

defer:
  OPENSSL_cleanse(secret, sizeof(secret));
  OPENSSL_cleanse(&private_tree, sizeof(private_tree));
  if (_st_result != STILL_OK)
    OPENSSL_cleanse(secrets, sizeof(*secrets));

  return _st_result;
}

still_status_code_t
still_mls_path_encode(const still_mls_tree_t *tree,
                      const still_mls_tree_t *next, uint32_t sender,
                      uint32_t added, still_mls_span_t context,
                      const still_mls_path_secrets_t *secrets, uint8_t *out,
                      size_t cap, size_t *offset) {
  if (!next || !secrets || !out || !offset)
    return STILL_ERR_INVALID;

  still_mls_path_t path;
  _ST_CHECK_RETURN(still_mls_tree_path(tree, sender, &path));
  _mls_path_filter_added(&path, added);

  size_t                  pos = *offset;
  const still_mls_leaf_t *leaf = &next->leaves[sender];
  STILL_APPEND_RETURN(out, cap, pos, leaf->wire, leaf->size);

  still_mls_buffer_t nodes = {.size = 0};
  for (size_t i = 0; i < path.count; i++) {
    const still_mls_path_step_t *step = &path.steps[i];
    const uint8_t               *key = still_mls_tree_key(next, step->parent);
    if (!key)
      return STILL_ERR_INVALID;

    _ST_CHECK_RETURN(still_mls_put_vector(
        nodes.data, sizeof(nodes.data), &nodes.size, key, STILL_MLS_KEY_SIZE));

    still_mls_buffer_t ciphertexts = {.size = 0};
    for (size_t j = 0; j < step->resolution.count; j++) {
      uint8_t enc[STILL_MLS_KEY_SIZE], ct[STILL_MLS_KEY_SIZE + ST_MLS_TAG_SIZE];
      const uint8_t *recipient =
          still_mls_tree_key(tree, step->resolution.nodes[j]);

      if (!recipient)
        return STILL_ERR_INVALID;

      _ST_CHECK_RETURN(still_mls_hpke_seal(
          recipient, encryption_label, context,
          ((still_mls_span_t){secrets->path[i], STILL_MLS_KEY_SIZE}), enc, ct,
          sizeof(ct)));
      _ST_CHECK_RETURN(
          still_mls_put_vector(ciphertexts.data, sizeof(ciphertexts.data),
                               &ciphertexts.size, enc, sizeof(enc)));
      _ST_CHECK_RETURN(still_mls_put_vector(ciphertexts.data,
                                            sizeof(ciphertexts.data),
                                            &ciphertexts.size, ct, sizeof(ct)));
    }

    _ST_CHECK_RETURN(still_mls_put_vector(nodes.data, sizeof(nodes.data),
                                          &nodes.size, ciphertexts.data,
                                          ciphertexts.size));
  }

  _ST_CHECK_RETURN(
      still_mls_put_vector(out, cap, &pos, nodes.data, nodes.size));
  *offset = pos;

  return STILL_OK;
}

still_status_code_t still_mls_path_decode(const uint8_t *data, size_t size,
                                          size_t                  *offset,
                                          still_mls_update_path_t *out) {
  if (!data || !offset || !out)
    return STILL_ERR_INVALID;

  size_t pos = *offset;
  _ST_CHECK_RETURN(still_mls_leaf_decode(data, size, &pos, &out->leaf));
  if (out->leaf.source != ST_MLS_LEAF_COMMIT)
    return STILL_ERR_INVALID;

  const uint8_t *nodes;
  size_t         len;
  STILL_DECODE_MLS_VECTOR_RETURN(data, size, pos, nodes, len);

  out->count = 0;
  for (size_t index = 0; index < len;) {
    if (out->count == ST_MLS_TREE_DEPTH)
      return STILL_ERR_INVALID;

    still_mls_update_node_t *node = &out->nodes[out->count++];
    size_t                   key_size;
    STILL_DECODE_MLS_VECTOR_RETURN(nodes, len, index, node->key, key_size);
    if (key_size != STILL_MLS_KEY_SIZE)
      return STILL_ERR_INVALID;

    STILL_DECODE_MLS_VECTOR_RETURN(nodes, len, index, node->ciphertexts.data,
                                   node->ciphertexts.size);
  }

  *offset = pos;

  return STILL_OK;
}

still_status_code_t still_mls_path_merge(const still_mls_tree_t *tree,
                                         uint32_t sender, uint32_t added,
                                         still_mls_span_t group_id,
                                         const still_mls_update_path_t *update,
                                         still_mls_tree_t              *next) {
  if (!update || !next || next == tree ||
      update->leaf.source != ST_MLS_LEAF_COMMIT)
    return STILL_ERR_INVALID;

  still_mls_path_t path;
  _ST_CHECK_RETURN(still_mls_tree_path(tree, sender, &path));
  _mls_path_filter_added(&path, added);

  if (update->count != path.count)
    return STILL_ERR_INVALID;

  for (size_t i = 0; i < path.count; i++) {
    _ST_CHECK_RETURN(_mls_path_ciphertexts(update->nodes[i].ciphertexts,
                                           &path.steps[i].resolution, NULL,
                                           NULL, NULL, NULL));
  }

  return _mls_path_merge_public(tree, sender, group_id, update, &path, next);
}

still_status_code_t still_mls_path_open(const still_mls_tree_t *tree,
                                        const still_mls_tree_t *next,
                                        uint32_t sender, uint32_t added,
                                        still_mls_span_t                context,
                                        const still_mls_update_path_t  *update,
                                        const still_mls_private_tree_t *local,
                                        still_mls_private_tree_t       *out,
                                        uint8_t commit[STILL_MLS_KEY_SIZE]) {
  if (!tree || !next || !update || !local || !out || !commit ||
      local->leaf == sender || local->leaf >= tree->leaf_count ||
      local->leaf >= ST_MLS_TREE_LEAVES)
    return STILL_ERR_INVALID;

  const uint32_t local_node = 2 * local->leaf;
  if ((added & (UINT32_C(1) << local->leaf)) ||
      !(local->known & (UINT64_C(1) << local_node)) ||
      !_mls_path_matches_key(local->keys[local_node],
                             still_mls_tree_key(tree, local_node)))
    return STILL_ERR_UNAUTHORIZED;

  still_mls_path_t path;
  _ST_CHECK_RETURN(still_mls_tree_path(tree, sender, &path));
  _mls_path_filter_added(&path, added);
  if (path.count != update->count)
    return STILL_ERR_INVALID;

  size_t i = 0;
  while (i < path.count &&
         !still_mls_tree_contains(path.steps[i].sibling, local_node))
    i++;

  if (i == path.count)
    return STILL_ERR_UNAUTHORIZED;

  const uint8_t   *key = NULL, *enc = NULL;
  still_mls_span_t ciphertext = {0};
  _ST_CHECK_RETURN(_mls_path_ciphertexts(update->nodes[i].ciphertexts,
                                         &path.steps[i].resolution, local, &key,
                                         &enc, &ciphertext));
  if (!key)
    return STILL_ERR_UNAUTHORIZED;

  still_mls_private_tree_t staged = *local;
  still_mls_private_prune(tree, next, &staged);
  uint8_t             secret[STILL_MLS_KEY_SIZE];
  still_status_code_t _st_result = STILL_OK;
  _ST_CHECK_DEFER(still_mls_hpke_open(key, enc, encryption_label, context,
                                      ciphertext, secret, sizeof(secret)));

  for (; i < path.count; i++) {
    _ST_CHECK_DEFER(
        _mls_path_install_key(next, path.steps[i].parent, secret, &staged));
    _ST_CHECK_DEFER(
        still_mls_derive(secret, "path", empty, secret, sizeof(secret)));
  }

  memcpy(commit, secret, sizeof(secret));
  *out = staged;

defer:
  OPENSSL_cleanse(secret, sizeof(secret));
  OPENSSL_cleanse(&staged, sizeof(staged));

  return _st_result;
}

const uint8_t *still_mls_path_share(const still_mls_tree_t *tree,
                                    uint32_t sender, uint32_t to,
                                    const still_mls_path_secrets_t *secrets) {
  if (!tree || !secrets || sender == to || to >= tree->leaf_count)
    return NULL;

  still_mls_path_t path;
  if (still_mls_tree_path(tree, sender, &path) != STILL_OK)
    return NULL;

  for (size_t i = 0; i < path.count; i++) {
    if (still_mls_tree_contains(path.steps[i].sibling, 2 * to))
      return secrets->path[i];
  }

  return NULL;
}
