#include "mls_path.h"
#include <faith-proto/codec/helpers.h>
#include <openssl/crypto.h>
#include <string.h>

static const faith_mls_span_t empty;
static const char          encryption_label[] = "UpdatePathNode";

static faith_status_code_t _mls_path_leaf_content(const uint8_t *tbs, size_t size,
                                         faith_mls_span_t group_id, uint32_t leaf,
                                         uint8_t source, faith_mls_buffer_t *out);
static faith_status_code_t _mls_path_sign_leaf(const faith_mls_leaf_t *old,
                                      faith_mls_span_t group_id, uint32_t leaf,
                                      const uint8_t *signer, const uint8_t *key,
                                      uint8_t source, faith_mls_span_t hash,
                                      faith_mls_leaf_t *out);
static bool _mls_path_matches_key(const uint8_t *secret, const uint8_t *expected);
static bool _mls_path_new_key(const faith_mls_tree_t *tree, const uint8_t *key);
static faith_status_code_t _mls_path_node_key(const uint8_t *path, uint8_t *secret,
                                     uint8_t *public_key);
static faith_status_code_t _mls_path_install_key(const faith_mls_tree_t *tree,
                                        uint32_t node, const uint8_t *path,
                                        faith_mls_private_tree_t *local);
static void                _mls_path_filter_added(faith_mls_path_t *path, uint32_t added);
static faith_status_code_t _mls_path_parents(faith_mls_tree_t              *next,
                                    const faith_mls_path_t        *path,
                                    const faith_mls_update_path_t *update,
                                    uint8_t                    *hash);
static faith_status_code_t
_mls_path_ciphertexts(faith_mls_span_t vector, const faith_mls_resolution_t *resolution,
             const faith_mls_private_tree_t *local, const uint8_t **secret,
             const uint8_t **enc, faith_mls_span_t *ciphertext);
static faith_status_code_t
_mls_path_merge_public(const faith_mls_tree_t *tree, uint32_t sender,
              faith_mls_span_t group_id, const faith_mls_update_path_t *update,
              const faith_mls_path_t *path, faith_mls_tree_t *next);

static faith_status_code_t _mls_path_leaf_content(const uint8_t *tbs, size_t size,
                                         faith_mls_span_t group_id, uint32_t leaf,
                                         uint8_t source, faith_mls_buffer_t *out) {
  FAITH_APPEND_RETURN(out->data, sizeof(out->data), out->size, tbs, size);

  if (source == FH_MLS_LEAF_KEYPACKAGE)
    return FAITH_OK;

  _FH_CHECK_RETURN(faith_mls_put_vector(out->data, sizeof(out->data), &out->size,
                                     group_id.data, group_id.size));
  FAITH_ENCODE_U32_BE_RETURN(out->data, sizeof(out->data), out->size, leaf);

  return FAITH_OK;
}

static faith_status_code_t _mls_path_sign_leaf(const faith_mls_leaf_t *old,
                                      faith_mls_span_t group_id, uint32_t leaf,
                                      const uint8_t *signer, const uint8_t *key,
                                      uint8_t source, faith_mls_span_t hash,
                                      faith_mls_leaf_t *out) {
  uint8_t  encoded[FH_MLS_LEAF_MAX_SIZE];
  uint8_t *data = encoded;
  size_t   size = 0;
  FAITH_APPEND_RETURN(data, sizeof(encoded), size, old->wire,
                      old->source_offset);
  memcpy(data + 1, key, FAITH_MLS_KEY_SIZE);

  FAITH_APPEND_RETURN(data, sizeof(encoded), size, &source, 1);
  if (source == FH_MLS_LEAF_COMMIT)
    _FH_CHECK_RETURN(
        faith_mls_put_vector(data, sizeof(encoded), &size, hash.data, hash.size));

  size_t ext = old->source_offset + 1;
  if (old->source == FH_MLS_LEAF_KEYPACKAGE) {
    ext += 2 * sizeof(uint64_t);
  } else if (old->source == FH_MLS_LEAF_COMMIT) {
    ext += 1 + old->parent_hash_size;
  }

  FAITH_APPEND_RETURN(data, sizeof(encoded), size, old->wire + ext,
                      old->tbs_size - ext);

  faith_mls_buffer_t content = {.size = 0};
  uint8_t         signature[FAITH_ED25519_SIGNATURE_SIZE];
  _FH_CHECK_RETURN(_mls_path_leaf_content(data, size, group_id, leaf, source, &content));
  _FH_CHECK_RETURN(faith_mls_sign(signer, "LeafNodeTBS",
                               ((faith_mls_span_t){content.data, content.size}),
                               signature));
  _FH_CHECK_RETURN(faith_mls_put_vector(data, sizeof(encoded), &size, signature,
                                     sizeof(signature)));

  size_t offset = 0;
  _FH_CHECK_RETURN(faith_mls_leaf_decode(data, size, &offset, out));

  return faith_mls_leaf_verify(out, group_id, leaf);
}

static bool _mls_path_matches_key(const uint8_t *secret, const uint8_t *expected) {
  uint8_t key[FAITH_MLS_KEY_SIZE];

  return expected && faith_mls_x25519_public(secret, key) == FAITH_OK &&
         !memcmp(key, expected, sizeof(key));
}

static bool _mls_path_new_key(const faith_mls_tree_t *tree, const uint8_t *key) {
  for (uint32_t node = 0; node < 2 * tree->leaf_count - 1; node++) {
    const uint8_t *prior = faith_mls_tree_key(tree, node);

    if (prior && !memcmp(prior, key, FAITH_MLS_KEY_SIZE))
      return false;
  }

  return true;
}

static faith_status_code_t _mls_path_node_key(const uint8_t *path, uint8_t *secret,
                                     uint8_t *public_key) {
  uint8_t             seed[FAITH_MLS_KEY_SIZE];
  faith_status_code_t _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(faith_mls_derive(path, "node", empty, seed, sizeof(seed)));
  _FH_CHECK_DEFER(faith_mls_hpke_derive(seed, secret, public_key));

defer:
  OPENSSL_cleanse(seed, sizeof(seed));

  return _fh_result;
}

static faith_status_code_t _mls_path_install_key(const faith_mls_tree_t *tree,
                                        uint32_t node, const uint8_t *path,
                                        faith_mls_private_tree_t *local) {
  const uint8_t *expected = faith_mls_tree_key(tree, node);
  if (!expected)
    return FAITH_ERR_INVALID;

  uint8_t             key[FAITH_MLS_KEY_SIZE], derived[FAITH_MLS_KEY_SIZE];
  faith_status_code_t _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(_mls_path_node_key(path, key, derived));

  if (memcmp(derived, expected, sizeof(derived)))
    _FH_RETURN_DEFER(FAITH_ERR_CRYPTO);

  memcpy(local->keys[node], key, sizeof(key));
  local->known |= UINT64_C(1) << node;

defer:
  OPENSSL_cleanse(key, sizeof(key));

  return _fh_result;
}

static void _mls_path_filter_added(faith_mls_path_t *path, uint32_t added) {
  for (size_t i = 0; i < path->count; i++) {
    faith_mls_resolution_t *resolution = &path->steps[i].resolution;
    size_t               count = 0;

    for (size_t j = 0; j < resolution->count; j++) {
      const uint8_t node = resolution->nodes[j];
      if ((node & 1) || !(added & (UINT32_C(1) << (node / 2))))
        resolution->nodes[count++] = node;
    }

    resolution->count = count;
  }
}

static faith_status_code_t _mls_path_parents(faith_mls_tree_t              *next,
                                    const faith_mls_path_t        *path,
                                    const faith_mls_update_path_t *update,
                                    uint8_t                    *hash) {
  bool have_hash = false;

  for (size_t i = path->count; i > 0; i--) {
    const faith_mls_path_step_t *step = &path->steps[i - 1];
    faith_mls_parent_t          *parent = &next->parents[step->parent / 2];
    *parent = (faith_mls_parent_t){.present = true};
    memcpy(parent->key, update->nodes[i - 1].key, sizeof(parent->key));

    if (have_hash) {
      memcpy(parent->parent_hash, hash, sizeof(parent->parent_hash));
      parent->parent_hash_size = sizeof(parent->parent_hash);
    }

    _FH_CHECK_RETURN(
        faith_mls_tree_parent_hash(next, parent, step->sibling, hash));
    have_hash = true;
  }

  return FAITH_OK;
}

static faith_status_code_t
_mls_path_ciphertexts(faith_mls_span_t vector, const faith_mls_resolution_t *resolution,
             const faith_mls_private_tree_t *local, const uint8_t **secret,
             const uint8_t **enc, faith_mls_span_t *ciphertext) {
  size_t pos = 0;
  for (size_t i = 0; i < resolution->count; i++) {
    const uint8_t *kem, *data;
    size_t         kem_size, size;
    FAITH_DECODE_MLS_VECTOR_RETURN(vector.data, vector.size, pos, kem,
                                   kem_size);
    FAITH_DECODE_MLS_VECTOR_RETURN(vector.data, vector.size, pos, data, size);

    if (kem_size != FAITH_MLS_KEY_SIZE ||
        size != FAITH_MLS_KEY_SIZE + FH_MLS_TAG_SIZE)
      return FAITH_ERR_INVALID;

    uint8_t node = resolution->nodes[i];
    if (local && (local->known & (UINT64_C(1) << node))) {
      if (*secret)
        return FAITH_ERR_INVALID;

      *secret = local->keys[node];
      *enc = kem;
      *ciphertext = (faith_mls_span_t){data, size};
    }
  }

  return pos == vector.size ? FAITH_OK : FAITH_ERR_INVALID;
}

static faith_status_code_t
_mls_path_merge_public(const faith_mls_tree_t *tree, uint32_t sender,
              faith_mls_span_t group_id, const faith_mls_update_path_t *update,
              const faith_mls_path_t *path, faith_mls_tree_t *next) {
  const faith_mls_leaf_t *old = &tree->leaves[sender];
  if (old->credential_size != update->leaf.credential_size ||
      memcmp(old->wire + old->credential_offset,
             update->leaf.wire + update->leaf.credential_offset,
             old->credential_size) ||
      memcmp(faith_mls_leaf_signature_key(old),
             faith_mls_leaf_signature_key(&update->leaf), FAITH_MLS_KEY_SIZE))
    return FAITH_ERR_UNAUTHORIZED;

  for (size_t i = 0; i < path->count; i++) {
    const uint8_t *key = update->nodes[i].key;

    if (!key || !_mls_path_new_key(tree, key) ||
        !memcmp(key, update->leaf.wire + 1, FAITH_MLS_KEY_SIZE))
      return FAITH_ERR_INVALID;

    for (size_t j = 0; j < i; j++) {
      if (!memcmp(key, update->nodes[j].key, FAITH_MLS_KEY_SIZE))
        return FAITH_ERR_INVALID;
    }
  }

  *next = *tree;
  _FH_CHECK_RETURN(faith_mls_tree_replace(next, sender, &update->leaf));
  uint8_t hash[FAITH_MLS_KEY_SIZE];
  _FH_CHECK_RETURN(_mls_path_parents(next, path, update, hash));

  if (update->leaf.parent_hash_size != (path->count ? sizeof(hash) : 0) ||
      (path->count &&
       memcmp(hash, update->leaf.wire + update->leaf.source_offset + 2,
              sizeof(hash))))
    return FAITH_ERR_CRYPTO;

  return faith_mls_leaf_verify(&update->leaf, group_id, sender);
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

faith_status_code_t faith_mls_leaf_verify(const faith_mls_leaf_t *leaf,
                                       faith_mls_span_t group_id, uint32_t index) {
  if (!leaf || !leaf->size)
    return FAITH_ERR_INVALID;

  faith_mls_buffer_t content = {.size = 0};
  _FH_CHECK_RETURN(_mls_path_leaf_content(leaf->wire, leaf->tbs_size, group_id, index,
                                 leaf->source, &content));

  return faith_mls_verify(faith_mls_leaf_signature_key(leaf), "LeafNodeTBS",
                       (faith_mls_span_t){content.data, content.size},
                       leaf->wire + leaf->signature_offset);
}

faith_status_code_t faith_mls_leaf_update(
    const faith_mls_tree_t *tree, uint32_t index, faith_mls_span_t group_id,
    const uint8_t signing_key[FAITH_MLS_KEY_SIZE],
    const uint8_t encryption_key[FAITH_MLS_KEY_SIZE], faith_mls_leaf_t *out) {
  if (!out || !signing_key || !encryption_key || index >= FH_MLS_TREE_LEAVES ||
      !faith_mls_tree_key(tree, 2 * index))
    return FAITH_ERR_INVALID;

  uint8_t key[FAITH_MLS_KEY_SIZE];
  _FH_CHECK_RETURN(faith_mls_x25519_public(encryption_key, key));

  if (!_mls_path_new_key(tree, key))
    return FAITH_ERR_INVALID;

  return _mls_path_sign_leaf(&tree->leaves[index], group_id, index, signing_key, key,
                    FH_MLS_LEAF_UPDATE, empty, out);
}

faith_status_code_t faith_mls_private_init(const faith_mls_tree_t *tree,
                                        uint32_t             leaf,
                                        const uint8_t key[FAITH_MLS_KEY_SIZE],
                                        faith_mls_private_tree_t *out) {
  if (!tree || leaf >= tree->leaf_count || leaf >= FH_MLS_TREE_LEAVES || !key ||
      !out || !_mls_path_matches_key(key, faith_mls_tree_key(tree, 2 * leaf)))
    return FAITH_ERR_INVALID;

  memset(out, 0, sizeof(*out));
  memcpy(out->keys[2 * leaf], key, FAITH_MLS_KEY_SIZE);
  out->known = UINT64_C(1) << (2 * leaf);
  out->leaf = leaf;

  return FAITH_OK;
}

faith_status_code_t
faith_mls_private_join_path(const faith_mls_tree_t *tree, uint32_t signer,
                         const uint8_t          path[FAITH_MLS_KEY_SIZE],
                         faith_mls_private_tree_t *local) {
  if (!tree || !local || !path || signer == local->leaf ||
      signer >= tree->leaf_count || local->leaf >= tree->leaf_count ||
      !faith_mls_tree_key(tree, 2 * signer) ||
      !faith_mls_tree_key(tree, 2 * local->leaf))
    return FAITH_ERR_INVALID;

  uint32_t node = faith_mls_tree_parent(2 * local->leaf);
  while (!faith_mls_tree_contains(node, 2 * signer))
    node = faith_mls_tree_parent(node);

  faith_mls_private_tree_t staged = *local;
  uint8_t               secret[FAITH_MLS_KEY_SIZE];
  memcpy(secret, path, sizeof(secret));
  faith_status_code_t _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(_mls_path_install_key(tree, node, secret, &staged));

  while (node != faith_mls_tree_root(tree)) {
    node = faith_mls_tree_parent(node);
    if (!faith_mls_tree_key(tree, node))
      continue;

    _FH_CHECK_DEFER(
        faith_mls_derive(secret, "path", empty, secret, sizeof(secret)));
    _FH_CHECK_DEFER(_mls_path_install_key(tree, node, secret, &staged));
  }

  *local = staged;

defer:
  OPENSSL_cleanse(secret, sizeof(secret));
  OPENSSL_cleanse(&staged, sizeof(staged));

  return _fh_result;
}

void faith_mls_private_prune(const faith_mls_tree_t   *before,
                          const faith_mls_tree_t   *after,
                          faith_mls_private_tree_t *local) {
  for (uint32_t node = 0; node < FH_MLS_TREE_NODES; node++) {
    const uint64_t bit = UINT64_C(1) << node;
    if (!(local->known & bit))
      continue;

    const uint8_t *old = faith_mls_tree_key(before, node);
    const uint8_t *key = faith_mls_tree_key(after, node);
    if (!old || !key || memcmp(old, key, FAITH_MLS_KEY_SIZE)) {
      local->known &= ~bit;
      OPENSSL_cleanse(local->keys[node], FAITH_MLS_KEY_SIZE);
    }
  }
}

faith_status_code_t faith_mls_path_stage(
    const faith_mls_tree_t *tree, uint32_t sender, faith_mls_span_t group_id,
    const uint8_t signing_key[FAITH_MLS_KEY_SIZE],
    const uint8_t seed[FAITH_MLS_KEY_SIZE], faith_mls_tree_t *next,
    faith_mls_private_tree_t *local, faith_mls_path_secrets_t *secrets) {
  if (!next || next == tree || !local || !secrets || !seed || !signing_key)
    return FAITH_ERR_INVALID;

  faith_mls_path_t path;
  _FH_CHECK_RETURN(faith_mls_tree_path(tree, sender, &path));

  faith_mls_update_path_t  update = {.count = path.count};
  faith_mls_private_tree_t private_tree = {.leaf = sender};
  uint8_t               keys[FH_MLS_TREE_DEPTH][FAITH_MLS_KEY_SIZE];
  uint8_t               leaf_key[FAITH_MLS_KEY_SIZE], hash[FAITH_MLS_KEY_SIZE];
  uint8_t               secret[FAITH_MLS_KEY_SIZE];
  memcpy(secret, seed, sizeof(secret));
  faith_status_code_t _fh_result = FAITH_OK;
  memset(secrets, 0, sizeof(*secrets));
  _FH_CHECK_DEFER(_mls_path_node_key(secret, private_tree.keys[2 * sender], leaf_key));
  private_tree.known |= UINT64_C(1) << (2 * sender);

  for (size_t i = 0; i < path.count; i++) {
    uint8_t node = path.steps[i].parent;
    _FH_CHECK_DEFER(
        faith_mls_derive(secret, "path", empty, secret, sizeof(secret)));
    memcpy(secrets->path[i], secret, sizeof(secret));
    _FH_CHECK_DEFER(_mls_path_node_key(secret, private_tree.keys[node], keys[i]));
    private_tree.known |= UINT64_C(1) << node;
    update.nodes[i].key = keys[i];
  }

  _FH_CHECK_DEFER(faith_mls_derive(secret, "path", empty, secrets->commit,
                                sizeof(secrets->commit)));
  *next = *tree;
  _FH_CHECK_DEFER(_mls_path_parents(next, &path, &update, hash));
  _FH_CHECK_DEFER(_mls_path_sign_leaf(
      &tree->leaves[sender], group_id, sender, signing_key, leaf_key,
      FH_MLS_LEAF_COMMIT,
      ((faith_mls_span_t){hash, path.count ? sizeof(hash) : 0}), &update.leaf));
  /* merge checks that these keys are new to the old tree too */
  _FH_CHECK_DEFER(_mls_path_merge_public(tree, sender, group_id, &update, &path, next));
  *local = private_tree;

defer:
  OPENSSL_cleanse(secret, sizeof(secret));
  OPENSSL_cleanse(&private_tree, sizeof(private_tree));
  if (_fh_result != FAITH_OK)
    OPENSSL_cleanse(secrets, sizeof(*secrets));

  return _fh_result;
}

faith_status_code_t
faith_mls_path_encode(const faith_mls_tree_t *tree, const faith_mls_tree_t *next,
                   uint32_t sender, uint32_t added, faith_mls_span_t context,
                   const faith_mls_path_secrets_t *secrets, uint8_t *out,
                   size_t cap, size_t *offset) {
  if (!next || !secrets || !out || !offset)
    return FAITH_ERR_INVALID;

  faith_mls_path_t path;
  _FH_CHECK_RETURN(faith_mls_tree_path(tree, sender, &path));
  _mls_path_filter_added(&path, added);

  size_t               pos = *offset;
  const faith_mls_leaf_t *leaf = &next->leaves[sender];
  FAITH_APPEND_RETURN(out, cap, pos, leaf->wire, leaf->size);

  faith_mls_buffer_t nodes = {.size = 0};
  for (size_t i = 0; i < path.count; i++) {
    const faith_mls_path_step_t *step = &path.steps[i];
    const uint8_t            *key = faith_mls_tree_key(next, step->parent);
    if (!key)
      return FAITH_ERR_INVALID;

    _FH_CHECK_RETURN(faith_mls_put_vector(nodes.data, sizeof(nodes.data),
                                       &nodes.size, key, FAITH_MLS_KEY_SIZE));

    faith_mls_buffer_t ciphertexts = {.size = 0};
    for (size_t j = 0; j < step->resolution.count; j++) {
      uint8_t enc[FAITH_MLS_KEY_SIZE], ct[FAITH_MLS_KEY_SIZE + FH_MLS_TAG_SIZE];
      const uint8_t *recipient =
          faith_mls_tree_key(tree, step->resolution.nodes[j]);

      if (!recipient)
        return FAITH_ERR_INVALID;

      _FH_CHECK_RETURN(faith_mls_hpke_seal(
          recipient, encryption_label, context,
          ((faith_mls_span_t){secrets->path[i], FAITH_MLS_KEY_SIZE}), enc, ct,
          sizeof(ct)));
      _FH_CHECK_RETURN(faith_mls_put_vector(ciphertexts.data,
                                         sizeof(ciphertexts.data),
                                         &ciphertexts.size, enc, sizeof(enc)));
      _FH_CHECK_RETURN(faith_mls_put_vector(ciphertexts.data,
                                         sizeof(ciphertexts.data),
                                         &ciphertexts.size, ct, sizeof(ct)));
    }

    _FH_CHECK_RETURN(faith_mls_put_vector(nodes.data, sizeof(nodes.data),
                                       &nodes.size, ciphertexts.data,
                                       ciphertexts.size));
  }

  _FH_CHECK_RETURN(faith_mls_put_vector(out, cap, &pos, nodes.data, nodes.size));
  *offset = pos;

  return FAITH_OK;
}

faith_status_code_t faith_mls_path_decode(const uint8_t *data, size_t size,
                                       size_t               *offset,
                                       faith_mls_update_path_t *out) {
  if (!data || !offset || !out)
    return FAITH_ERR_INVALID;

  size_t pos = *offset;
  _FH_CHECK_RETURN(faith_mls_leaf_decode(data, size, &pos, &out->leaf));
  if (out->leaf.source != FH_MLS_LEAF_COMMIT)
    return FAITH_ERR_INVALID;

  const uint8_t *nodes;
  size_t         len;
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, nodes, len);

  out->count = 0;
  for (size_t index = 0; index < len;) {
    if (out->count == FH_MLS_TREE_DEPTH)
      return FAITH_ERR_INVALID;

    faith_mls_update_node_t *node = &out->nodes[out->count++];
    size_t                key_size;
    FAITH_DECODE_MLS_VECTOR_RETURN(nodes, len, index, node->key, key_size);
    if (key_size != FAITH_MLS_KEY_SIZE)
      return FAITH_ERR_INVALID;

    FAITH_DECODE_MLS_VECTOR_RETURN(nodes, len, index, node->ciphertexts.data,
                                   node->ciphertexts.size);
  }

  *offset = pos;

  return FAITH_OK;
}

faith_status_code_t faith_mls_path_merge(const faith_mls_tree_t *tree,
                                      uint32_t sender, uint32_t added,
                                      faith_mls_span_t               group_id,
                                      const faith_mls_update_path_t *update,
                                      faith_mls_tree_t              *next) {
  if (!update || !next || next == tree ||
      update->leaf.source != FH_MLS_LEAF_COMMIT)
    return FAITH_ERR_INVALID;

  faith_mls_path_t path;
  _FH_CHECK_RETURN(faith_mls_tree_path(tree, sender, &path));
  _mls_path_filter_added(&path, added);

  if (update->count != path.count)
    return FAITH_ERR_INVALID;

  for (size_t i = 0; i < path.count; i++) {
    _FH_CHECK_RETURN(_mls_path_ciphertexts(update->nodes[i].ciphertexts,
                                  &path.steps[i].resolution, NULL, NULL, NULL,
                                  NULL));
  }

  return _mls_path_merge_public(tree, sender, group_id, update, &path, next);
}

faith_status_code_t faith_mls_path_open(const faith_mls_tree_t *tree,
                                     const faith_mls_tree_t *next, uint32_t sender,
                                     uint32_t added, faith_mls_span_t context,
                                     const faith_mls_update_path_t  *update,
                                     const faith_mls_private_tree_t *local,
                                     faith_mls_private_tree_t       *out,
                                     uint8_t commit[FAITH_MLS_KEY_SIZE]) {
  if (!tree || !next || !update || !local || !out || !commit ||
      local->leaf == sender || local->leaf >= tree->leaf_count ||
      local->leaf >= FH_MLS_TREE_LEAVES)
    return FAITH_ERR_INVALID;

  const uint32_t local_node = 2 * local->leaf;
  if ((added & (UINT32_C(1) << local->leaf)) ||
      !(local->known & (UINT64_C(1) << local_node)) ||
      !_mls_path_matches_key(local->keys[local_node], faith_mls_tree_key(tree, local_node)))
    return FAITH_ERR_UNAUTHORIZED;

  faith_mls_path_t path;
  _FH_CHECK_RETURN(faith_mls_tree_path(tree, sender, &path));
  _mls_path_filter_added(&path, added);
  if (path.count != update->count)
    return FAITH_ERR_INVALID;

  size_t i = 0;
  while (i < path.count &&
         !faith_mls_tree_contains(path.steps[i].sibling, local_node))
    i++;

  if (i == path.count)
    return FAITH_ERR_UNAUTHORIZED;

  const uint8_t *key = NULL, *enc = NULL;
  faith_mls_span_t  ciphertext = {0};
  _FH_CHECK_RETURN(_mls_path_ciphertexts(update->nodes[i].ciphertexts,
                                &path.steps[i].resolution, local, &key, &enc,
                                &ciphertext));
  if (!key)
    return FAITH_ERR_UNAUTHORIZED;

  faith_mls_private_tree_t staged = *local;
  faith_mls_private_prune(tree, next, &staged);
  uint8_t             secret[FAITH_MLS_KEY_SIZE];
  faith_status_code_t _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(faith_mls_hpke_open(key, enc, encryption_label, context,
                                   ciphertext, secret, sizeof(secret)));

  for (; i < path.count; i++) {
    _FH_CHECK_DEFER(_mls_path_install_key(next, path.steps[i].parent, secret, &staged));
    _FH_CHECK_DEFER(
        faith_mls_derive(secret, "path", empty, secret, sizeof(secret)));
  }

  memcpy(commit, secret, sizeof(secret));
  *out = staged;

defer:
  OPENSSL_cleanse(secret, sizeof(secret));
  OPENSSL_cleanse(&staged, sizeof(staged));

  return _fh_result;
}

const uint8_t *faith_mls_path_share(const faith_mls_tree_t *tree, uint32_t sender,
                                 uint32_t                     to,
                                 const faith_mls_path_secrets_t *secrets) {
  if (!tree || !secrets || sender == to || to >= tree->leaf_count)
    return NULL;

  faith_mls_path_t path;
  if (faith_mls_tree_path(tree, sender, &path) != FAITH_OK)
    return NULL;

  for (size_t i = 0; i < path.count; i++) {
    if (faith_mls_tree_contains(path.steps[i].sibling, 2 * to))
      return secrets->path[i];
  }

  return NULL;
}
