#include "mls_group.h"
#include <faith-proto/codec/helpers.h>
#include <openssl/crypto.h>
#include <string.h>

#define FH_MLS_RATCHET_TREE_EXTENSION 2u

static const uint8_t          zero[FAITH_MLS_KEY_SIZE];
static const faith_mls_span_t empty;

static faith_status_code_t _mls_welcome_protect_info(bool             seal,
                                                     const uint8_t   *welcome,
                                                     faith_mls_span_t info,
                                                     faith_mls_buffer_t *out);
static faith_status_code_t
_mls_welcome_encode_info(const faith_mls_group_t *group,
                         const uint8_t *confirmation, faith_mls_buffer_t *out);
static faith_status_code_t
_mls_welcome_entry(const faith_mls_proposal_t *proposal,
                   faith_mls_span_t encrypted_info, const uint8_t *joiner,
                   const uint8_t *path, faith_mls_buffer_t *out);
static faith_status_code_t _mls_welcome_decode(faith_mls_span_t  welcome,
                                               const uint8_t    *wanted,
                                               faith_mls_span_t *info,
                                               const uint8_t   **kem,
                                               faith_mls_span_t *ciphertext);
static faith_status_code_t _mls_welcome_decode_secrets(faith_mls_span_t plain,
                                                       const uint8_t  **joiner,
                                                       const uint8_t  **path);
static faith_status_code_t _mls_welcome_read_tree(faith_mls_span_t  extensions,
                                                  faith_mls_tree_t *out);
static faith_status_code_t
_mls_welcome_verify_leaves(const faith_mls_tree_t *tree,
                           faith_mls_span_t        group_id);
static faith_status_code_t
_mls_welcome_read_info(const faith_conversation_id_t *id,
                       const faith_auth_id_t *inviter, faith_mls_span_t info,
                       const uint8_t *joiner, uint32_t *signer,
                       faith_mls_group_t *out);
static faith_status_code_t
_mls_welcome_select_leaf(const faith_mls_tree_t     *tree,
                         const faith_mls_join_key_t *key, uint32_t *out);

static faith_status_code_t _mls_welcome_protect_info(bool             seal,
                                                     const uint8_t   *welcome,
                                                     faith_mls_span_t info,
                                                     faith_mls_buffer_t *out) {
  uint8_t             key[FH_MLS_AEAD_KEY_SIZE], nonce[FH_MLS_NONCE_SIZE];
  faith_status_code_t _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(faith_mls_derive(welcome, "key", empty, key, sizeof(key)));
  _FH_CHECK_DEFER(
      faith_mls_derive(welcome, "nonce", empty, nonce, sizeof(nonce)));
  _FH_CHECK_DEFER(
      faith_mls_aead(seal, key, nonce, info, out->data, sizeof(out->data)));
  out->size = seal ? info.size + FH_MLS_TAG_SIZE : info.size - FH_MLS_TAG_SIZE;

defer:
  OPENSSL_cleanse(key, sizeof(key));
  OPENSSL_cleanse(nonce, sizeof(nonce));

  return _fh_result;
}

static faith_status_code_t
_mls_welcome_encode_info(const faith_mls_group_t *group,
                         const uint8_t *confirmation, faith_mls_buffer_t *out) {
  faith_mls_buffer_t tree, extensions;
  _FH_CHECK_RETURN(faith_mls_tree_encode(&group->tree, tree.data,
                                         sizeof(tree.data), &tree.size));

  extensions.size = 0;
  FAITH_ENCODE_U16_BE_RETURN(extensions.data, sizeof(extensions.data),
                             extensions.size, FH_MLS_RATCHET_TREE_EXTENSION);
  _FH_CHECK_RETURN(
      faith_mls_put_vector(extensions.data, sizeof(extensions.data),
                           &extensions.size, tree.data, tree.size));

  _FH_CHECK_RETURN(faith_mls_group_context(group, group->epoch, out));
  _FH_CHECK_RETURN(faith_mls_put_vector(out->data, sizeof(out->data),
                                        &out->size, extensions.data,
                                        extensions.size));
  _FH_CHECK_RETURN(faith_mls_put_vector(out->data, sizeof(out->data),
                                        &out->size, confirmation,
                                        FAITH_MLS_KEY_SIZE));
  FAITH_ENCODE_U32_BE_RETURN(out->data, sizeof(out->data), out->size,
                             group->local.leaf);

  const faith_mls_span_t tbs = {out->data, out->size};
  uint8_t                signature[FAITH_ED25519_SIGNATURE_SIZE];
  _FH_CHECK_RETURN(
      faith_mls_sign(group->signing, "GroupInfoTBS", tbs, signature));

  return faith_mls_put_vector(out->data, sizeof(out->data), &out->size,
                              signature, sizeof(signature));
}

static faith_status_code_t
_mls_welcome_entry(const faith_mls_proposal_t *proposal,
                   faith_mls_span_t encrypted_info, const uint8_t *joiner,
                   const uint8_t *path, faith_mls_buffer_t *out) {
  uint8_t reference[FAITH_MLS_KEYPACKAGE_REF_SIZE], kem[FAITH_MLS_KEY_SIZE];
  uint8_t plain[2 * (1 + FAITH_MLS_KEY_SIZE) + 2],
      encrypted[sizeof(plain) + FH_MLS_TAG_SIZE];
  uint8_t               *data = plain;
  size_t                 size = 0;
  const uint8_t          has_path = path != NULL, no_psks = 0;
  const uint8_t         *package = proposal->body.package;
  faith_mls_keypackage_t kp;
  _FH_CHECK_RETURN(
      faith_mls_keypackage_decode(package, proposal->package_size, &kp));
  _FH_CHECK_RETURN(faith_mls_keypackage_reference(
      package, proposal->package_size, reference));
  faith_status_code_t _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(faith_mls_put_vector(data, sizeof(plain), &size, joiner,
                                       FAITH_MLS_KEY_SIZE));
  if (size >= sizeof(plain))
    _FH_RETURN_DEFER(FAITH_ERR_OVERFLOW);
  data[size++] = has_path;

  if (path)
    _FH_CHECK_DEFER(faith_mls_put_vector(data, sizeof(plain), &size, path,
                                         FAITH_MLS_KEY_SIZE));

  if (size >= sizeof(plain))
    _FH_RETURN_DEFER(FAITH_ERR_OVERFLOW);
  data[size++] = no_psks;

  _FH_CHECK_DEFER(faith_mls_hpke_seal(kp.init_key, "Welcome", encrypted_info,
                                      ((faith_mls_span_t){data, size}), kem,
                                      encrypted, sizeof(encrypted)));
  _FH_CHECK_DEFER(faith_mls_put_vector(out->data, sizeof(out->data), &out->size,
                                       reference, sizeof(reference)));
  _FH_CHECK_DEFER(faith_mls_put_vector(out->data, sizeof(out->data), &out->size,
                                       kem, sizeof(kem)));
  _FH_CHECK_DEFER(faith_mls_put_vector(out->data, sizeof(out->data), &out->size,
                                       encrypted, size + FH_MLS_TAG_SIZE));

defer:
  OPENSSL_cleanse(plain, sizeof(plain));

  return _fh_result;
}

static faith_status_code_t _mls_welcome_decode(faith_mls_span_t  welcome,
                                               const uint8_t    *wanted,
                                               faith_mls_span_t *info,
                                               const uint8_t   **kem,
                                               faith_mls_span_t *ciphertext) {
  if (welcome.size > FAITH_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX)
    return FAITH_ERR_OVERFLOW;

  size_t   pos = 0;
  uint16_t version, format, suite;
  FAITH_DECODE_U16_BE_RETURN(welcome.data, welcome.size, pos, version);
  FAITH_DECODE_U16_BE_RETURN(welcome.data, welcome.size, pos, format);
  FAITH_DECODE_U16_BE_RETURN(welcome.data, welcome.size, pos, suite);
  if (version != FAITH_MLS_VERSION || format != 3 ||
      suite != FAITH_MLS_CIPHER_SUITE)
    return FAITH_ERR_INVALID;

  faith_mls_span_t entries;
  FAITH_DECODE_MLS_VECTOR_RETURN(welcome.data, welcome.size, pos, entries.data,
                                 entries.size);
  FAITH_DECODE_MLS_VECTOR_RETURN(welcome.data, welcome.size, pos, info->data,
                                 info->size);
  if (pos != welcome.size || info->size <= FH_MLS_TAG_SIZE)
    return FAITH_ERR_INVALID;

  unsigned       count = 0;
  const uint8_t *seen[FAITH_MLS_PROPOSALS_MAX];

  for (size_t offset = 0; offset < entries.size;) {
    faith_mls_span_t ref, enc, payload;
    FAITH_DECODE_MLS_VECTOR_RETURN(entries.data, entries.size, offset, ref.data,
                                   ref.size);
    FAITH_DECODE_MLS_VECTOR_RETURN(entries.data, entries.size, offset, enc.data,
                                   enc.size);
    FAITH_DECODE_MLS_VECTOR_RETURN(entries.data, entries.size, offset,
                                   payload.data, payload.size);
    if (ref.size != FAITH_MLS_KEYPACKAGE_REF_SIZE ||
        enc.size != FAITH_MLS_KEY_SIZE || payload.size <= FH_MLS_TAG_SIZE ||
        count == FAITH_MLS_PROPOSALS_MAX)
      return FAITH_ERR_INVALID;

    for (unsigned i = 0; i < count; i++) {
      if (!memcmp(ref.data, seen[i], ref.size))
        return FAITH_ERR_INVALID;
    }

    seen[count++] = ref.data;
    if (!memcmp(ref.data, wanted, ref.size)) {
      *kem = enc.data;
      *ciphertext = payload;
    }
  }

  return *kem ? FAITH_OK : FAITH_ERR_NOT_FOUND;
}

static faith_status_code_t _mls_welcome_decode_secrets(faith_mls_span_t plain,
                                                       const uint8_t  **joiner,
                                                       const uint8_t  **path) {
  size_t pos = 0, len;
  FAITH_DECODE_MLS_VECTOR_RETURN(plain.data, plain.size, pos, *joiner, len);
  if (len != FAITH_MLS_KEY_SIZE)
    return FAITH_ERR_INVALID;

  uint8_t has_path;
  FAITH_DECODE_RETURN(plain.data, plain.size, pos, &has_path, 1);
  if (has_path > 1)
    return FAITH_ERR_INVALID;

  if (has_path) {
    FAITH_DECODE_MLS_VECTOR_RETURN(plain.data, plain.size, pos, *path, len);
    if (len != FAITH_MLS_KEY_SIZE)
      return FAITH_ERR_INVALID;
  }

  const uint8_t *psks;
  FAITH_DECODE_MLS_VECTOR_RETURN(plain.data, plain.size, pos, psks, len);
  (void)psks;

  return !len && pos == plain.size ? FAITH_OK : FAITH_ERR_INVALID;
}

static faith_status_code_t _mls_welcome_read_tree(faith_mls_span_t  extensions,
                                                  faith_mls_tree_t *out) {
  _FH_CHECK_RETURN(
      faith_mls_extensions_validate(extensions.data, extensions.size, NULL, 0));
  faith_mls_span_t tree = {0};
  for (size_t pos = 0; pos < extensions.size;) {
    uint16_t         kind;
    faith_mls_span_t value;
    FAITH_DECODE_U16_BE_RETURN(extensions.data, extensions.size, pos, kind);
    FAITH_DECODE_MLS_VECTOR_RETURN(extensions.data, extensions.size, pos,
                                   value.data, value.size);

    if (kind != FH_MLS_RATCHET_TREE_EXTENSION)
      continue;

    tree = value;
  }

  if (!tree.data)
    return FAITH_ERR_NOT_FOUND;

  return faith_mls_tree_decode(tree.data, tree.size, out);
}

static faith_status_code_t
_mls_welcome_verify_leaves(const faith_mls_tree_t *tree,
                           faith_mls_span_t        group_id) {
  for (uint32_t i = 0; i < tree->leaf_count; i++) {
    const faith_mls_leaf_t *leaf = &tree->leaves[i];
    if (!leaf->size)
      continue;

    if (leaf->credential_size != FAITH_MLS_CREDENTIAL_IDENTITY_SIZE)
      return FAITH_ERR_INVALID;

    for (uint32_t j = 0; j < i; j++) {
      const faith_mls_leaf_t *prior = &tree->leaves[j];
      if (prior->size &&
          !memcmp(leaf->wire + leaf->credential_offset,
                  prior->wire + prior->credential_offset, FAITH_AUTH_ID_SIZE))
        return FAITH_ERR_INVALID;
    }

    _FH_CHECK_RETURN(faith_mls_leaf_verify(leaf, group_id, i));
  }

  return FAITH_OK;
}

static faith_status_code_t
_mls_welcome_read_info(const faith_conversation_id_t *id,
                       const faith_auth_id_t *inviter, faith_mls_span_t info,
                       const uint8_t *joiner, uint32_t *signer,
                       faith_mls_group_t *out) {
  size_t              pos = 0;
  faith_mls_context_t context;
  _FH_CHECK_RETURN(
      faith_mls_context_decode(info.data, info.size, &pos, &context));

  if (context.group_id.size != sizeof(id->bytes) ||
      memcmp(context.group_id.data, id->bytes, sizeof(id->bytes)) ||
      !context.epoch || context.epoch > INT64_MAX || context.extensions.size ||
      context.confirmed.size != FAITH_MLS_KEY_SIZE)
    return FAITH_ERR_INVALID;

  const size_t     context_end = pos;
  faith_mls_span_t extensions, confirmation, signature;
  FAITH_DECODE_MLS_VECTOR_RETURN(info.data, info.size, pos, extensions.data,
                                 extensions.size);
  FAITH_DECODE_MLS_VECTOR_RETURN(info.data, info.size, pos, confirmation.data,
                                 confirmation.size);
  FAITH_DECODE_U32_BE_RETURN(info.data, info.size, pos, *signer);
  const size_t tbs_end = pos;
  FAITH_DECODE_MLS_VECTOR_RETURN(info.data, info.size, pos, signature.data,
                                 signature.size);

  if (pos != info.size || confirmation.size != FAITH_MLS_KEY_SIZE ||
      signature.size != FAITH_ED25519_SIGNATURE_SIZE)
    return FAITH_ERR_INVALID;

  _FH_CHECK_RETURN(_mls_welcome_read_tree(extensions, &out->tree));
  if (*signer >= out->tree.leaf_count)
    return FAITH_ERR_INVALID;

  const faith_mls_leaf_t *leaf = &out->tree.leaves[*signer];
  if (!leaf->size ||
      leaf->credential_size != FAITH_MLS_CREDENTIAL_IDENTITY_SIZE ||
      memcmp(leaf->wire + leaf->credential_offset, inviter->bytes,
             FAITH_AUTH_ID_SIZE))
    return FAITH_ERR_UNAUTHORIZED;

  const faith_mls_span_t tbs = {info.data, tbs_end};
  _FH_CHECK_RETURN(faith_mls_verify(faith_mls_leaf_signature_key(leaf),
                                    "GroupInfoTBS", tbs, signature.data));

  uint8_t digest[FAITH_MLS_KEY_SIZE];
  _FH_CHECK_RETURN(
      faith_mls_tree_hash(&out->tree, faith_mls_tree_root(&out->tree), digest));
  if (memcmp(digest, context.tree_hash.data, sizeof(digest)))
    return FAITH_ERR_CRYPTO;

  _FH_CHECK_RETURN(faith_mls_tree_validate(&out->tree));
  _FH_CHECK_RETURN(_mls_welcome_verify_leaves(&out->tree, context.group_id));
  const faith_mls_span_t encoded_context = {info.data, context_end};
  uint8_t                epoch[FAITH_MLS_KEY_SIZE];
  faith_status_code_t    _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(
      faith_mls_epoch_secrets(joiner, zero, encoded_context, epoch, NULL));
  _FH_CHECK_DEFER(faith_mls_confirmation(epoch, context.confirmed, digest));

  if (CRYPTO_memcmp(digest, confirmation.data, sizeof(digest)))
    _FH_RETURN_DEFER(FAITH_ERR_CRYPTO);

  out->id = *id;
  out->epoch = context.epoch;
  memcpy(out->confirmed, context.confirmed.data, sizeof(out->confirmed));
  _FH_CHECK_DEFER(faith_mls_interim_hash(context.confirmed, confirmation.data,
                                         out->interim));
  _FH_CHECK_DEFER(faith_mls_group_set_epoch_keys(out, epoch));

defer:
  OPENSSL_cleanse(epoch, sizeof(epoch));

  return _fh_result;
}

static faith_status_code_t
_mls_welcome_select_leaf(const faith_mls_tree_t     *tree,
                         const faith_mls_join_key_t *key, uint32_t *out) {
  faith_mls_leaf_t pending;
  _FH_CHECK_RETURN(faith_mls_package_leaf(
      ((faith_mls_span_t){key->package, sizeof(key->package)}), &pending));

  for (uint32_t i = 0; i < tree->leaf_count; i++) {
    const faith_mls_leaf_t *leaf = &tree->leaves[i];
    if (leaf->size == pending.size &&
        !memcmp(leaf->wire, pending.wire, pending.size)) {
      *out = i;

      return FAITH_OK;
    }
  }

  return FAITH_ERR_NOT_FOUND;
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

faith_status_code_t faith_mls_welcome_build(
    const faith_mls_group_t *next, const faith_mls_tree_t *proposed,
    const faith_mls_proposal_t *proposals, size_t count,
    const faith_mls_proposal_result_t *changes,
    const uint8_t                      joiner[FAITH_MLS_KEY_SIZE],
    const uint8_t                      welcome[FAITH_MLS_KEY_SIZE],
    const uint8_t                      confirmation[FAITH_MLS_KEY_SIZE],
    const faith_mls_path_secrets_t *path, faith_mls_buffer_t *out) {
  faith_mls_buffer_t info, encrypted, entries;
  _FH_CHECK_RETURN(_mls_welcome_encode_info(next, confirmation, &info));
  _FH_CHECK_RETURN(_mls_welcome_protect_info(
      true, welcome, ((faith_mls_span_t){info.data, info.size}), &encrypted));

  const faith_mls_span_t context = {encrypted.data, encrypted.size};
  entries.size = 0;

  for (size_t i = 0; i < count; i++) {
    if (proposals[i].type != FH_MLS_PROPOSAL_ADD)
      continue;

    const uint8_t *shared = NULL;
    if (path) {
      shared = faith_mls_path_share(proposed, next->local.leaf,
                                    changes->added_leaf[i], path);
      if (!shared)
        return FAITH_ERR_INVALID;
    }

    _FH_CHECK_RETURN(
        _mls_welcome_entry(&proposals[i], context, joiner, shared, &entries));
  }

  size_t       pos = 0;
  const size_t cap = FAITH_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX;
  FAITH_ENCODE_U16_BE_RETURN(out->data, cap, pos, FAITH_MLS_VERSION);
  FAITH_ENCODE_U16_BE_RETURN(out->data, cap, pos, 3);
  FAITH_ENCODE_U16_BE_RETURN(out->data, cap, pos, FAITH_MLS_CIPHER_SUITE);
  _FH_CHECK_RETURN(
      faith_mls_put_vector(out->data, cap, &pos, entries.data, entries.size));
  _FH_CHECK_RETURN(faith_mls_put_vector(out->data, cap, &pos, encrypted.data,
                                        encrypted.size));
  out->size = pos;

  return FAITH_OK;
}

faith_status_code_t faith_mls_group_join(const faith_conversation_id_t *id,
                                         const faith_auth_id_t         *inviter,
                                         const faith_mls_join_key_t    *key,
                                         faith_mls_span_t               welcome,
                                         faith_mls_group_t             *out) {
  if (!id || !inviter || !key || !out)
    return FAITH_ERR_INVALID;

  uint8_t ref[FAITH_MLS_KEYPACKAGE_REF_SIZE];
  _FH_CHECK_RETURN(
      faith_mls_keypackage_reference(key->package, sizeof(key->package), ref));
  faith_mls_span_t encrypted, entry;
  const uint8_t   *kem = NULL;
  _FH_CHECK_RETURN(_mls_welcome_decode(welcome, ref, &encrypted, &kem, &entry));

  uint8_t             plain[2 * (1 + FAITH_MLS_KEY_SIZE) + 2];
  uint8_t             secret[FAITH_MLS_KEY_SIZE];
  const uint8_t      *joiner, *path = NULL;
  faith_mls_group_t   staged;
  faith_mls_buffer_t  info;
  faith_status_code_t _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(faith_mls_hpke_open(key->init, kem, "Welcome", encrypted,
                                      entry, plain, sizeof(plain)));
  _FH_CHECK_DEFER(_mls_welcome_decode_secrets(
      ((faith_mls_span_t){plain, entry.size - FH_MLS_TAG_SIZE}), &joiner,
      &path));
  _FH_CHECK_DEFER(faith_mls_epoch_secrets(joiner, zero, empty, NULL, secret));
  _FH_CHECK_DEFER(_mls_welcome_protect_info(false, secret, encrypted, &info));

  uint32_t signer, leaf;
  _FH_CHECK_DEFER(_mls_welcome_read_info(
      id, inviter, ((faith_mls_span_t){info.data, info.size}), joiner, &signer,
      &staged));
  _FH_CHECK_DEFER(_mls_welcome_select_leaf(&staged.tree, key, &leaf));

  if (leaf == signer)
    _FH_RETURN_DEFER(FAITH_ERR_INVALID);

  _FH_CHECK_DEFER(
      faith_mls_private_init(&staged.tree, leaf, key->leaf, &staged.local));
  if (path)
    _FH_CHECK_DEFER(
        faith_mls_private_join_path(&staged.tree, signer, path, &staged.local));

  memcpy(staged.signing, key->signing, sizeof(staged.signing));
  *out = staged;

defer:
  OPENSSL_cleanse(plain, sizeof(plain));
  OPENSSL_cleanse(secret, sizeof(secret));
  OPENSSL_cleanse(&staged, sizeof(staged));

  return _fh_result;
}
