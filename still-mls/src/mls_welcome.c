#include "mls_group.h"
#include <still-proto/codec/helpers.h>
#include <openssl/crypto.h>
#include <string.h>

#define ST_MLS_RATCHET_TREE_EXTENSION 2u

static const uint8_t          zero[STILL_MLS_KEY_SIZE];
static const still_mls_span_t empty;

static still_status_code_t _mls_welcome_protect_info(bool             seal,
                                                     const uint8_t   *welcome,
                                                     still_mls_span_t info,
                                                     still_mls_buffer_t *out);
static still_status_code_t
_mls_welcome_encode_info(const still_mls_group_t *group,
                         const uint8_t *confirmation, still_mls_buffer_t *out);
static still_status_code_t
_mls_welcome_entry(const still_mls_proposal_t *proposal,
                   still_mls_span_t encrypted_info, const uint8_t *joiner,
                   const uint8_t *path, still_mls_buffer_t *out);
static still_status_code_t _mls_welcome_decode(still_mls_span_t  welcome,
                                               const uint8_t    *wanted,
                                               still_mls_span_t *info,
                                               const uint8_t   **kem,
                                               still_mls_span_t *ciphertext);
static still_status_code_t _mls_welcome_decode_secrets(still_mls_span_t plain,
                                                       const uint8_t  **joiner,
                                                       const uint8_t  **path);
static still_status_code_t _mls_welcome_read_tree(still_mls_span_t  extensions,
                                                  still_mls_tree_t *out);
static still_status_code_t
_mls_welcome_verify_leaves(const still_mls_tree_t *tree,
                           still_mls_span_t        group_id);
static still_status_code_t
_mls_welcome_read_info(const still_conversation_id_t *id,
                       const still_auth_id_t *inviter, still_mls_span_t info,
                       const uint8_t *joiner, uint32_t *signer,
                       still_mls_group_t *out);
static still_status_code_t
_mls_welcome_select_leaf(const still_mls_tree_t     *tree,
                         const still_mls_join_key_t *key, uint32_t *out);

static still_status_code_t _mls_welcome_protect_info(bool             seal,
                                                     const uint8_t   *welcome,
                                                     still_mls_span_t info,
                                                     still_mls_buffer_t *out) {
  uint8_t             key[ST_MLS_AEAD_KEY_SIZE], nonce[ST_MLS_NONCE_SIZE];
  still_status_code_t _st_result = STILL_OK;
  _ST_CHECK_DEFER(still_mls_derive(welcome, "key", empty, key, sizeof(key)));
  _ST_CHECK_DEFER(
      still_mls_derive(welcome, "nonce", empty, nonce, sizeof(nonce)));
  _ST_CHECK_DEFER(
      still_mls_aead(seal, key, nonce, info, out->data, sizeof(out->data)));
  out->size = seal ? info.size + ST_MLS_TAG_SIZE : info.size - ST_MLS_TAG_SIZE;

defer:
  OPENSSL_cleanse(key, sizeof(key));
  OPENSSL_cleanse(nonce, sizeof(nonce));

  return _st_result;
}

static still_status_code_t
_mls_welcome_encode_info(const still_mls_group_t *group,
                         const uint8_t *confirmation, still_mls_buffer_t *out) {
  still_mls_buffer_t tree, extensions;
  _ST_CHECK_RETURN(still_mls_tree_encode(&group->tree, tree.data,
                                         sizeof(tree.data), &tree.size));

  extensions.size = 0;
  STILL_ENCODE_U16_BE_RETURN(extensions.data, sizeof(extensions.data),
                             extensions.size, ST_MLS_RATCHET_TREE_EXTENSION);
  _ST_CHECK_RETURN(
      still_mls_put_vector(extensions.data, sizeof(extensions.data),
                           &extensions.size, tree.data, tree.size));

  _ST_CHECK_RETURN(still_mls_group_context(group, group->epoch, out));
  _ST_CHECK_RETURN(still_mls_put_vector(out->data, sizeof(out->data),
                                        &out->size, extensions.data,
                                        extensions.size));
  _ST_CHECK_RETURN(still_mls_put_vector(out->data, sizeof(out->data),
                                        &out->size, confirmation,
                                        STILL_MLS_KEY_SIZE));
  STILL_ENCODE_U32_BE_RETURN(out->data, sizeof(out->data), out->size,
                             group->local.leaf);

  const still_mls_span_t tbs = {out->data, out->size};
  uint8_t                signature[STILL_ED25519_SIGNATURE_SIZE];
  _ST_CHECK_RETURN(
      still_mls_sign(group->signing, "GroupInfoTBS", tbs, signature));

  return still_mls_put_vector(out->data, sizeof(out->data), &out->size,
                              signature, sizeof(signature));
}

static still_status_code_t
_mls_welcome_entry(const still_mls_proposal_t *proposal,
                   still_mls_span_t encrypted_info, const uint8_t *joiner,
                   const uint8_t *path, still_mls_buffer_t *out) {
  uint8_t reference[STILL_MLS_KEYPACKAGE_REF_SIZE], kem[STILL_MLS_KEY_SIZE];
  uint8_t plain[2 * (1 + STILL_MLS_KEY_SIZE) + 2],
      encrypted[sizeof(plain) + ST_MLS_TAG_SIZE];
  uint8_t               *data = plain;
  size_t                 size = 0;
  const uint8_t          has_path = path != NULL, no_psks = 0;
  const uint8_t         *package = proposal->body.package;
  still_mls_keypackage_t kp;
  _ST_CHECK_RETURN(
      still_mls_keypackage_decode(package, proposal->package_size, &kp));
  _ST_CHECK_RETURN(still_mls_keypackage_reference(
      package, proposal->package_size, reference));
  still_status_code_t _st_result = STILL_OK;
  _ST_CHECK_DEFER(still_mls_put_vector(data, sizeof(plain), &size, joiner,
                                       STILL_MLS_KEY_SIZE));
  if (size >= sizeof(plain))
    _ST_RETURN_DEFER(STILL_ERR_OVERFLOW);
  data[size++] = has_path;

  if (path)
    _ST_CHECK_DEFER(still_mls_put_vector(data, sizeof(plain), &size, path,
                                         STILL_MLS_KEY_SIZE));

  if (size >= sizeof(plain))
    _ST_RETURN_DEFER(STILL_ERR_OVERFLOW);
  data[size++] = no_psks;

  _ST_CHECK_DEFER(still_mls_hpke_seal(kp.init_key, "Welcome", encrypted_info,
                                      ((still_mls_span_t){data, size}), kem,
                                      encrypted, sizeof(encrypted)));
  _ST_CHECK_DEFER(still_mls_put_vector(out->data, sizeof(out->data), &out->size,
                                       reference, sizeof(reference)));
  _ST_CHECK_DEFER(still_mls_put_vector(out->data, sizeof(out->data), &out->size,
                                       kem, sizeof(kem)));
  _ST_CHECK_DEFER(still_mls_put_vector(out->data, sizeof(out->data), &out->size,
                                       encrypted, size + ST_MLS_TAG_SIZE));

defer:
  OPENSSL_cleanse(plain, sizeof(plain));

  return _st_result;
}

static still_status_code_t _mls_welcome_decode(still_mls_span_t  welcome,
                                               const uint8_t    *wanted,
                                               still_mls_span_t *info,
                                               const uint8_t   **kem,
                                               still_mls_span_t *ciphertext) {
  if (welcome.size > STILL_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX)
    return STILL_ERR_OVERFLOW;

  size_t   pos = 0;
  uint16_t version, format, suite;
  STILL_DECODE_U16_BE_RETURN(welcome.data, welcome.size, pos, version);
  STILL_DECODE_U16_BE_RETURN(welcome.data, welcome.size, pos, format);
  STILL_DECODE_U16_BE_RETURN(welcome.data, welcome.size, pos, suite);
  if (version != STILL_MLS_VERSION || format != 3 ||
      suite != STILL_MLS_CIPHER_SUITE)
    return STILL_ERR_INVALID;

  still_mls_span_t entries;
  STILL_DECODE_MLS_VECTOR_RETURN(welcome.data, welcome.size, pos, entries.data,
                                 entries.size);
  STILL_DECODE_MLS_VECTOR_RETURN(welcome.data, welcome.size, pos, info->data,
                                 info->size);
  if (pos != welcome.size || info->size <= ST_MLS_TAG_SIZE)
    return STILL_ERR_INVALID;

  unsigned       count = 0;
  const uint8_t *seen[STILL_MLS_PROPOSALS_MAX];

  for (size_t offset = 0; offset < entries.size;) {
    still_mls_span_t ref, enc, payload;
    STILL_DECODE_MLS_VECTOR_RETURN(entries.data, entries.size, offset, ref.data,
                                   ref.size);
    STILL_DECODE_MLS_VECTOR_RETURN(entries.data, entries.size, offset, enc.data,
                                   enc.size);
    STILL_DECODE_MLS_VECTOR_RETURN(entries.data, entries.size, offset,
                                   payload.data, payload.size);
    if (ref.size != STILL_MLS_KEYPACKAGE_REF_SIZE ||
        enc.size != STILL_MLS_KEY_SIZE || payload.size <= ST_MLS_TAG_SIZE ||
        count == STILL_MLS_PROPOSALS_MAX)
      return STILL_ERR_INVALID;

    for (unsigned i = 0; i < count; i++) {
      if (!memcmp(ref.data, seen[i], ref.size))
        return STILL_ERR_INVALID;
    }

    seen[count++] = ref.data;
    if (!memcmp(ref.data, wanted, ref.size)) {
      *kem = enc.data;
      *ciphertext = payload;
    }
  }

  return *kem ? STILL_OK : STILL_ERR_NOT_FOUND;
}

static still_status_code_t _mls_welcome_decode_secrets(still_mls_span_t plain,
                                                       const uint8_t  **joiner,
                                                       const uint8_t  **path) {
  size_t pos = 0, len;
  STILL_DECODE_MLS_VECTOR_RETURN(plain.data, plain.size, pos, *joiner, len);
  if (len != STILL_MLS_KEY_SIZE)
    return STILL_ERR_INVALID;

  uint8_t has_path;
  STILL_DECODE_RETURN(plain.data, plain.size, pos, &has_path, 1);
  if (has_path > 1)
    return STILL_ERR_INVALID;

  if (has_path) {
    STILL_DECODE_MLS_VECTOR_RETURN(plain.data, plain.size, pos, *path, len);
    if (len != STILL_MLS_KEY_SIZE)
      return STILL_ERR_INVALID;
  }

  const uint8_t *psks;
  STILL_DECODE_MLS_VECTOR_RETURN(plain.data, plain.size, pos, psks, len);
  (void)psks;

  return !len && pos == plain.size ? STILL_OK : STILL_ERR_INVALID;
}

static still_status_code_t _mls_welcome_read_tree(still_mls_span_t  extensions,
                                                  still_mls_tree_t *out) {
  _ST_CHECK_RETURN(
      still_mls_extensions_validate(extensions.data, extensions.size, NULL, 0));
  still_mls_span_t tree = {0};
  for (size_t pos = 0; pos < extensions.size;) {
    uint16_t         kind;
    still_mls_span_t value;
    STILL_DECODE_U16_BE_RETURN(extensions.data, extensions.size, pos, kind);
    STILL_DECODE_MLS_VECTOR_RETURN(extensions.data, extensions.size, pos,
                                   value.data, value.size);

    if (kind != ST_MLS_RATCHET_TREE_EXTENSION)
      continue;

    tree = value;
  }

  if (!tree.data)
    return STILL_ERR_NOT_FOUND;

  return still_mls_tree_decode(tree.data, tree.size, out);
}

static still_status_code_t
_mls_welcome_verify_leaves(const still_mls_tree_t *tree,
                           still_mls_span_t        group_id) {
  for (uint32_t i = 0; i < tree->leaf_count; i++) {
    const still_mls_leaf_t *leaf = &tree->leaves[i];
    if (!leaf->size)
      continue;

    if (leaf->credential_size != STILL_MLS_CREDENTIAL_IDENTITY_SIZE)
      return STILL_ERR_INVALID;

    for (uint32_t j = 0; j < i; j++) {
      const still_mls_leaf_t *prior = &tree->leaves[j];
      if (prior->size &&
          !memcmp(leaf->wire + leaf->credential_offset,
                  prior->wire + prior->credential_offset, STILL_AUTH_ID_SIZE))
        return STILL_ERR_INVALID;
    }

    _ST_CHECK_RETURN(still_mls_leaf_verify(leaf, group_id, i));
  }

  return STILL_OK;
}

static still_status_code_t
_mls_welcome_read_info(const still_conversation_id_t *id,
                       const still_auth_id_t *inviter, still_mls_span_t info,
                       const uint8_t *joiner, uint32_t *signer,
                       still_mls_group_t *out) {
  size_t              pos = 0;
  still_mls_context_t context;
  _ST_CHECK_RETURN(
      still_mls_context_decode(info.data, info.size, &pos, &context));

  if (context.group_id.size != sizeof(id->bytes) ||
      memcmp(context.group_id.data, id->bytes, sizeof(id->bytes)) ||
      !context.epoch || context.epoch > INT64_MAX || context.extensions.size ||
      context.confirmed.size != STILL_MLS_KEY_SIZE)
    return STILL_ERR_INVALID;

  const size_t     context_end = pos;
  still_mls_span_t extensions, confirmation, signature;
  STILL_DECODE_MLS_VECTOR_RETURN(info.data, info.size, pos, extensions.data,
                                 extensions.size);
  STILL_DECODE_MLS_VECTOR_RETURN(info.data, info.size, pos, confirmation.data,
                                 confirmation.size);
  STILL_DECODE_U32_BE_RETURN(info.data, info.size, pos, *signer);
  const size_t tbs_end = pos;
  STILL_DECODE_MLS_VECTOR_RETURN(info.data, info.size, pos, signature.data,
                                 signature.size);

  if (pos != info.size || confirmation.size != STILL_MLS_KEY_SIZE ||
      signature.size != STILL_ED25519_SIGNATURE_SIZE)
    return STILL_ERR_INVALID;

  _ST_CHECK_RETURN(_mls_welcome_read_tree(extensions, &out->tree));
  if (*signer >= out->tree.leaf_count)
    return STILL_ERR_INVALID;

  const still_mls_leaf_t *leaf = &out->tree.leaves[*signer];
  if (!leaf->size ||
      leaf->credential_size != STILL_MLS_CREDENTIAL_IDENTITY_SIZE ||
      memcmp(leaf->wire + leaf->credential_offset, inviter->bytes,
             STILL_AUTH_ID_SIZE))
    return STILL_ERR_UNAUTHORIZED;

  const still_mls_span_t tbs = {info.data, tbs_end};
  _ST_CHECK_RETURN(still_mls_verify(still_mls_leaf_signature_key(leaf),
                                    "GroupInfoTBS", tbs, signature.data));

  uint8_t digest[STILL_MLS_KEY_SIZE];
  _ST_CHECK_RETURN(
      still_mls_tree_hash(&out->tree, still_mls_tree_root(&out->tree), digest));
  if (memcmp(digest, context.tree_hash.data, sizeof(digest)))
    return STILL_ERR_CRYPTO;

  _ST_CHECK_RETURN(still_mls_tree_validate(&out->tree));
  _ST_CHECK_RETURN(_mls_welcome_verify_leaves(&out->tree, context.group_id));
  const still_mls_span_t encoded_context = {info.data, context_end};
  uint8_t                epoch[STILL_MLS_KEY_SIZE];
  still_status_code_t    _st_result = STILL_OK;
  _ST_CHECK_DEFER(
      still_mls_epoch_secrets(joiner, zero, encoded_context, epoch, NULL));
  _ST_CHECK_DEFER(still_mls_confirmation(epoch, context.confirmed, digest));

  if (CRYPTO_memcmp(digest, confirmation.data, sizeof(digest)))
    _ST_RETURN_DEFER(STILL_ERR_CRYPTO);

  out->id = *id;
  out->epoch = context.epoch;
  memcpy(out->confirmed, context.confirmed.data, sizeof(out->confirmed));
  _ST_CHECK_DEFER(still_mls_interim_hash(context.confirmed, confirmation.data,
                                         out->interim));
  _ST_CHECK_DEFER(still_mls_group_set_epoch_keys(out, epoch));

defer:
  OPENSSL_cleanse(epoch, sizeof(epoch));

  return _st_result;
}

static still_status_code_t
_mls_welcome_select_leaf(const still_mls_tree_t     *tree,
                         const still_mls_join_key_t *key, uint32_t *out) {
  still_mls_leaf_t pending;
  _ST_CHECK_RETURN(still_mls_package_leaf(
      ((still_mls_span_t){key->package, sizeof(key->package)}), &pending));

  for (uint32_t i = 0; i < tree->leaf_count; i++) {
    const still_mls_leaf_t *leaf = &tree->leaves[i];
    if (leaf->size == pending.size &&
        !memcmp(leaf->wire, pending.wire, pending.size)) {
      *out = i;

      return STILL_OK;
    }
  }

  return STILL_ERR_NOT_FOUND;
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t still_mls_welcome_build(
    const still_mls_group_t *next, const still_mls_tree_t *proposed,
    const still_mls_proposal_t *proposals, size_t count,
    const still_mls_proposal_result_t *changes,
    const uint8_t                      joiner[STILL_MLS_KEY_SIZE],
    const uint8_t                      welcome[STILL_MLS_KEY_SIZE],
    const uint8_t                      confirmation[STILL_MLS_KEY_SIZE],
    const still_mls_path_secrets_t *path, still_mls_buffer_t *out) {
  still_mls_buffer_t info, encrypted, entries;
  _ST_CHECK_RETURN(_mls_welcome_encode_info(next, confirmation, &info));
  _ST_CHECK_RETURN(_mls_welcome_protect_info(
      true, welcome, ((still_mls_span_t){info.data, info.size}), &encrypted));

  const still_mls_span_t context = {encrypted.data, encrypted.size};
  entries.size = 0;

  for (size_t i = 0; i < count; i++) {
    if (proposals[i].type != ST_MLS_PROPOSAL_ADD)
      continue;

    const uint8_t *shared = NULL;
    if (path) {
      shared = still_mls_path_share(proposed, next->local.leaf,
                                    changes->added_leaf[i], path);
      if (!shared)
        return STILL_ERR_INVALID;
    }

    _ST_CHECK_RETURN(
        _mls_welcome_entry(&proposals[i], context, joiner, shared, &entries));
  }

  size_t       pos = 0;
  const size_t cap = STILL_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX;
  STILL_ENCODE_U16_BE_RETURN(out->data, cap, pos, STILL_MLS_VERSION);
  STILL_ENCODE_U16_BE_RETURN(out->data, cap, pos, 3);
  STILL_ENCODE_U16_BE_RETURN(out->data, cap, pos, STILL_MLS_CIPHER_SUITE);
  _ST_CHECK_RETURN(
      still_mls_put_vector(out->data, cap, &pos, entries.data, entries.size));
  _ST_CHECK_RETURN(still_mls_put_vector(out->data, cap, &pos, encrypted.data,
                                        encrypted.size));
  out->size = pos;

  return STILL_OK;
}

still_status_code_t still_mls_group_join(const still_conversation_id_t *id,
                                         const still_auth_id_t         *inviter,
                                         const still_mls_join_key_t    *key,
                                         still_mls_span_t               welcome,
                                         still_mls_group_t             *out) {
  if (!id || !inviter || !key || !out)
    return STILL_ERR_INVALID;

  uint8_t ref[STILL_MLS_KEYPACKAGE_REF_SIZE];
  _ST_CHECK_RETURN(
      still_mls_keypackage_reference(key->package, sizeof(key->package), ref));
  still_mls_span_t encrypted, entry;
  const uint8_t   *kem = NULL;
  _ST_CHECK_RETURN(_mls_welcome_decode(welcome, ref, &encrypted, &kem, &entry));

  uint8_t             plain[2 * (1 + STILL_MLS_KEY_SIZE) + 2];
  uint8_t             secret[STILL_MLS_KEY_SIZE];
  const uint8_t      *joiner, *path = NULL;
  still_mls_group_t   staged;
  still_mls_buffer_t  info;
  still_status_code_t _st_result = STILL_OK;
  _ST_CHECK_DEFER(still_mls_hpke_open(key->init, kem, "Welcome", encrypted,
                                      entry, plain, sizeof(plain)));
  _ST_CHECK_DEFER(_mls_welcome_decode_secrets(
      ((still_mls_span_t){plain, entry.size - ST_MLS_TAG_SIZE}), &joiner,
      &path));
  _ST_CHECK_DEFER(still_mls_epoch_secrets(joiner, zero, empty, NULL, secret));
  _ST_CHECK_DEFER(_mls_welcome_protect_info(false, secret, encrypted, &info));

  uint32_t signer, leaf;
  _ST_CHECK_DEFER(_mls_welcome_read_info(
      id, inviter, ((still_mls_span_t){info.data, info.size}), joiner, &signer,
      &staged));
  _ST_CHECK_DEFER(_mls_welcome_select_leaf(&staged.tree, key, &leaf));

  if (leaf == signer)
    _ST_RETURN_DEFER(STILL_ERR_INVALID);

  _ST_CHECK_DEFER(
      still_mls_private_init(&staged.tree, leaf, key->leaf, &staged.local));
  if (path)
    _ST_CHECK_DEFER(
        still_mls_private_join_path(&staged.tree, signer, path, &staged.local));

  memcpy(staged.signing, key->signing, sizeof(staged.signing));
  *out = staged;

defer:
  OPENSSL_cleanse(plain, sizeof(plain));
  OPENSSL_cleanse(secret, sizeof(secret));
  OPENSSL_cleanse(&staged, sizeof(staged));

  return _st_result;
}
