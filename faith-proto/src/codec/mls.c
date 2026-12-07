#include "codec/mls.h"
#include "codec/helpers.h"
#include "core/crypto.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <string.h>

typedef struct {
  faith_mls_keypackage_t package;
  size_t                 leaf_start;
  size_t                 leaf_tbs_end;
  size_t                 package_tbs_end;
} faith_mls_keypackage_fields_t;

static faith_status_code_t _mls_label_prefix(uint8_t *out, size_t cap,
                                             size_t *offset, const char *label,
                                             size_t size);
static faith_status_code_t
_mls_ref_hash(const char *label, const uint8_t *data, size_t size,
              uint8_t out[FAITH_MLS_KEYPACKAGE_REF_SIZE]);
static faith_status_code_t _mls_field(const uint8_t *data, size_t size,
                                      size_t *offset, size_t expected);
static faith_status_code_t _mls_hpke_ciphertext(const uint8_t *data,
                                                size_t size, size_t *offset);
static faith_status_code_t _mls_leaf_identity(const uint8_t *data, size_t size,
                                              size_t *offset,
                                              uint8_t expected_source,
                                              faith_mls_delivery_t *out);
static faith_status_code_t _mls_change(const uint8_t *data, size_t size,
                                       size_t *offset, faith_mls_change_t *out,
                                       faith_mls_delivery_t *delivery);
static faith_status_code_t _mls_welcome(const uint8_t *data, size_t size,
                                        size_t                offset,
                                        faith_mls_delivery_t *out);
static faith_status_code_t _mls_update_path(const uint8_t *data, size_t size,
                                            size_t               *offset,
                                            faith_mls_delivery_t *out);
static bool _mls_capability(const uint8_t *list, size_t size, uint16_t wanted);
static faith_status_code_t _mls_extensions(const uint8_t *data, size_t size,
                                           const uint8_t *capabilities,
                                           size_t         capabilities_size);
static faith_status_code_t
_mls_keypackage_body(const uint8_t *data, size_t size, size_t *offset,
                     faith_mls_keypackage_fields_t *fields);
static faith_status_code_t
_mls_keypackage_envelope(const uint8_t *data, size_t size,
                         faith_mls_keypackage_fields_t *fields);
static faith_status_code_t _mls_keypackage_sign_input(const uint8_t *data,
                                                      size_t size, bool leaf,
                                                      uint8_t *out, size_t cap,
                                                      size_t *out_size);
static faith_status_code_t
_mls_check_hpke_keys(const faith_mls_keypackage_t *kp);

static faith_status_code_t _mls_label_prefix(uint8_t *out, size_t cap,
                                             size_t *offset, const char *label,
                                             size_t size) {
  const uint8_t label_size = strlen(label);
  FAITH_APPEND_RETURN(out, cap, *offset, &label_size, 1);
  FAITH_APPEND_RETURN(out, cap, *offset, label, label_size);

  if (size < 64) {
    const uint8_t short_size = size;
    FAITH_APPEND_RETURN(out, cap, *offset, &short_size, 1);
  } else if (size < 16384) {
    FAITH_ENCODE_U16_BE_RETURN(out, cap, *offset, 0x4000 | size);
  } else {
    return FAITH_ERR_OVERFLOW;
  }

  return FAITH_OK;
}

static faith_status_code_t
_mls_ref_hash(const char *label, const uint8_t *data, size_t size,
              uint8_t out[FAITH_MLS_KEYPACKAGE_REF_SIZE]) {
  uint8_t prefix[64];
  size_t  offset = 0;
  _FH_CHECK_RETURN(
      _mls_label_prefix(prefix, sizeof(prefix), &offset, label, size));

  EVP_MD_CTX  *ctx = EVP_MD_CTX_new();
  unsigned int digest_size = 0;
  bool         ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
            EVP_DigestUpdate(ctx, prefix, offset) == 1 &&
            EVP_DigestUpdate(ctx, data, size) == 1 &&
            EVP_DigestFinal_ex(ctx, out, &digest_size) == 1 &&
            digest_size == FAITH_MLS_KEYPACKAGE_REF_SIZE;
  EVP_MD_CTX_free(ctx);

  return ok ? FAITH_OK : FAITH_ERR_SSL;
}

static faith_status_code_t _mls_field(const uint8_t *data, size_t size,
                                      size_t *offset, size_t expected) {
  const uint8_t *view;
  size_t         length;
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, *offset, view, length);
  (void)view;

  return expected == SIZE_MAX || length == expected ? FAITH_OK
                                                    : FAITH_ERR_INVALID;
}

static faith_status_code_t _mls_hpke_ciphertext(const uint8_t *data,
                                                size_t size, size_t *offset) {
  _FH_CHECK_RETURN(_mls_field(data, size, offset, FAITH_MLS_KEY_SIZE));
  const uint8_t *view;
  size_t         length;
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, *offset, view, length);
  (void)view;

  return length > 16 ? FAITH_OK : FAITH_ERR_INVALID;
}

static faith_status_code_t _mls_leaf_identity(const uint8_t *data, size_t size,
                                              size_t *offset,
                                              uint8_t expected_source,
                                              faith_mls_delivery_t *out) {
  _FH_CHECK_RETURN(_mls_field(data, size, offset, FAITH_MLS_KEY_SIZE));
  _FH_CHECK_RETURN(_mls_field(data, size, offset, FAITH_MLS_KEY_SIZE));
  uint16_t credential;
  FAITH_DECODE_U16_BE_RETURN(data, size, *offset, credential);

  if (credential != 1)
    return FAITH_ERR_INVALID;

  const uint8_t *identity;
  size_t         identity_size;
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, *offset, identity, identity_size);

  if (identity_size != FAITH_AUTH_ID_SIZE + FAITH_DEVICE_ID_SIZE)
    return FAITH_ERR_INVALID;

  size_t identity_offset = 0;
  FAITH_DECODE_RETURN(identity, identity_size, identity_offset,
                      out->path_auth.bytes, FAITH_AUTH_ID_SIZE);
  FAITH_DECODE_RETURN(identity, identity_size, identity_offset,
                      out->path_device.bytes, FAITH_DEVICE_ID_SIZE);

  for (size_t i = 0; i < 5; i++)
    _FH_CHECK_RETURN(_mls_field(data, size, offset, SIZE_MAX));

  uint8_t source;
  FAITH_DECODE_RETURN(data, size, *offset, &source, 1);

  if (source != expected_source)
    return FAITH_ERR_INVALID;

  if (source == 3) {
    const uint8_t *parent_hash;
    size_t         length;
    FAITH_DECODE_MLS_VECTOR_RETURN(data, size, *offset, parent_hash, length);
    (void)parent_hash;

    if (length && length != FAITH_MLS_KEY_SIZE)
      return FAITH_ERR_INVALID;
  }

  _FH_CHECK_RETURN(_mls_field(data, size, offset, SIZE_MAX));

  return _mls_field(data, size, offset, FAITH_ED25519_SIGNATURE_SIZE);
}

static faith_status_code_t _mls_change(const uint8_t *data, size_t size,
                                       size_t *offset, faith_mls_change_t *out,
                                       faith_mls_delivery_t *delivery) {
  uint16_t proposal_type;
  FAITH_DECODE_U16_BE_RETURN(data, size, *offset, proposal_type);

  if (proposal_type == 3) {
    out->kind = FAITH_MLS_REMOVE;
    FAITH_DECODE_U32_BE_RETURN(data, size, *offset, out->leaf);

    return FAITH_OK;
  }

  if (proposal_type == 2 && delivery) {
    out->kind = FAITH_MLS_UPDATE;
    out->leaf = delivery->sender_leaf;

    return _mls_leaf_identity(data, size, offset, 2, delivery);
  }

  if (proposal_type != 1)
    return FAITH_ERR_INVALID;

  const size_t start = *offset;
  _FH_CHECK_RETURN(faith_mls_keypackage_body_end(data, size, offset));
  out->kind = FAITH_MLS_ADD;

  return _mls_ref_hash("MLS 1.0 KeyPackage Reference", data + start,
                       *offset - start, out->ref);
}

static faith_status_code_t _mls_welcome(const uint8_t *data, size_t size,
                                        size_t                offset,
                                        faith_mls_delivery_t *out) {
  uint16_t suite;
  FAITH_DECODE_U16_BE_RETURN(data, size, offset, suite);

  if (suite != FAITH_MLS_CIPHER_SUITE)
    return FAITH_ERR_INVALID;

  const uint8_t *entries;
  size_t         entries_size;
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, offset, entries, entries_size);

  for (size_t pos = 0; pos < entries_size;) {
    if (out->count == FAITH_MLS_PROPOSALS_MAX)
      return FAITH_ERR_INVALID;

    const uint8_t *ref;
    size_t         length;
    FAITH_DECODE_MLS_VECTOR_RETURN(entries, entries_size, pos, ref, length);

    if (length != FAITH_MLS_KEYPACKAGE_REF_SIZE)
      return FAITH_ERR_INVALID;

    for (size_t i = 0; i < out->count; i++)
      if (!memcmp(out->changes[i].ref, ref, length))
        return FAITH_ERR_INVALID;

    size_t              ref_offset = 0;
    faith_mls_change_t *change = &out->changes[out->count++];
    change->kind = FAITH_MLS_ADD;
    FAITH_DECODE_RETURN(ref, length, ref_offset, change->ref, length);
    _FH_CHECK_RETURN(_mls_hpke_ciphertext(entries, entries_size, &pos));
  }

  const uint8_t *group_info;
  size_t         length;
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, offset, group_info, length);
  (void)group_info;

  return out->count && length > 16 && offset == size ? FAITH_OK
                                                     : FAITH_ERR_INVALID;
}

static faith_status_code_t _mls_update_path(const uint8_t *data, size_t size,
                                            size_t               *offset,
                                            faith_mls_delivery_t *out) {
  _FH_CHECK_RETURN(_mls_leaf_identity(data, size, offset, 3, out));

  const uint8_t *nodes;
  size_t         nodes_size;
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, *offset, nodes, nodes_size);

  for (size_t pos = 0; pos < nodes_size;) {
    _FH_CHECK_RETURN(_mls_field(nodes, nodes_size, &pos, FAITH_MLS_KEY_SIZE));
    const uint8_t *secrets;
    size_t         secrets_size;
    FAITH_DECODE_MLS_VECTOR_RETURN(nodes, nodes_size, pos, secrets,
                                   secrets_size);

    for (size_t i = 0; i < secrets_size;)
      _FH_CHECK_RETURN(_mls_hpke_ciphertext(secrets, secrets_size, &i));
  }

  return FAITH_OK;
}

static bool _mls_capability(const uint8_t *list, size_t size, uint16_t wanted) {
  for (size_t pos = 0; pos < size; pos += sizeof(uint16_t))
    if (faith_read_u16_be(list + pos) == wanted)
      return true;

  return false;
}

static faith_status_code_t _mls_extensions(const uint8_t *data, size_t size,
                                           const uint8_t *capabilities,
                                           size_t         capabilities_size) {
  uint64_t seen[1024] = {0};
  for (size_t pos = 0; pos < size;) {
    uint16_t type;
    FAITH_DECODE_U16_BE_RETURN(data, size, pos, type);
    _FH_CHECK_RETURN(_mls_field(data, size, &pos, SIZE_MAX));

    uint64_t bit = UINT64_C(1) << (type % 64);
    if ((seen[type / 64] & bit) ||
        (type > 5 && capabilities &&
         !_mls_capability(capabilities, capabilities_size, type)))
      return FAITH_ERR_INVALID;

    seen[type / 64] |= bit;
  }

  return FAITH_OK;
}

static faith_status_code_t
_mls_keypackage_body(const uint8_t *data, size_t size, size_t *offset,
                     faith_mls_keypackage_fields_t *fields) {
  size_t                  pos = *offset, start = pos;
  faith_mls_keypackage_t *kp = &fields->package;
  uint16_t                version, suite, credential;
  FAITH_DECODE_U16_BE_RETURN(data, size, pos, version);
  FAITH_DECODE_U16_BE_RETURN(data, size, pos, suite);
  if (version != FAITH_MLS_VERSION || suite != FAITH_MLS_CIPHER_SUITE)
    return FAITH_ERR_BAD_ENVELOPE;

  uint8_t *keys[] = {kp->init_key, kp->encryption_key, kp->signature_key};
  for (size_t i = 0; i < sizeof(keys) / sizeof(*keys); i++) {
    const uint8_t *key;
    size_t         length;
    FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, key, length);
    if (length != FAITH_MLS_KEY_SIZE)
      return FAITH_ERR_BAD_ENVELOPE;

    memcpy(keys[i], key, length);
    if (i == 0)
      fields->leaf_start = pos;
  }

  FAITH_DECODE_U16_BE_RETURN(data, size, pos, credential);
  const uint8_t *identity;
  size_t         length;
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, identity, length);
  if (credential != 1 || length != FAITH_AUTH_ID_SIZE + FAITH_DEVICE_ID_SIZE)
    return FAITH_ERR_BAD_ENVELOPE;

  memcpy(kp->auth_id.bytes, identity, FAITH_AUTH_ID_SIZE);
  memcpy(kp->device_id.bytes, identity + FAITH_AUTH_ID_SIZE,
         FAITH_DEVICE_ID_SIZE);

  const uint8_t *capabilities[5];
  size_t         lengths[5];
  for (size_t i = 0; i < 5; i++) {
    FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, capabilities[i],
                                   lengths[i]);
    if (lengths[i] % sizeof(uint16_t))
      return FAITH_ERR_BAD_ENVELOPE;
  }

  if (!_mls_capability(capabilities[0], lengths[0], version) ||
      !_mls_capability(capabilities[1], lengths[1], suite) ||
      !_mls_capability(capabilities[4], lengths[4], credential))
    return FAITH_ERR_BAD_ENVELOPE;

  uint8_t source;
  FAITH_DECODE_RETURN(data, size, pos, &source, 1);
  if (source != 1)
    return FAITH_ERR_BAD_ENVELOPE;

  FAITH_DECODE_U64_BE_RETURN(data, size, pos, kp->not_before);
  FAITH_DECODE_U64_BE_RETURN(data, size, pos, kp->not_after);
  if (kp->not_before >= kp->not_after)
    return FAITH_ERR_BAD_ENVELOPE;

  const uint8_t *extensions, *sig;
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, extensions, length);
  _FH_CHECK_RETURN(faith_mls_extensions_validate(extensions, length,
                                                 capabilities[2], lengths[2]));

  fields->leaf_tbs_end = pos;
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, sig, length);
  if (length != FAITH_ED25519_SIGNATURE_SIZE ||
      pos - fields->leaf_start > FAITH_MLS_LEAF_MAX_SIZE)
    return FAITH_ERR_BAD_ENVELOPE;

  memcpy(kp->leaf_signature, sig, length);
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, extensions, length);
  _FH_CHECK_RETURN(faith_mls_extensions_validate(extensions, length, NULL, 0));
  fields->package_tbs_end = pos;
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, sig, length);
  if (length != FAITH_ED25519_SIGNATURE_SIZE ||
      pos - start > FAITH_MLS_KEYPACKAGE_MAX_SIZE - 4)
    return FAITH_ERR_BAD_ENVELOPE;

  memcpy(kp->signature, sig, length);
  *offset = pos;

  return FAITH_OK;
}

static faith_status_code_t
_mls_keypackage_envelope(const uint8_t *data, size_t size,
                         faith_mls_keypackage_fields_t *fields) {
  if (!data)
    return FAITH_ERR_INVALID;

  if (size < FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE ||
      size > FAITH_MLS_KEYPACKAGE_MAX_SIZE)
    return FAITH_ERR_BAD_ENVELOPE;

  size_t   pos = 0;
  uint16_t version, format;
  FAITH_DECODE_U16_BE_RETURN(data, size, pos, version);
  FAITH_DECODE_U16_BE_RETURN(data, size, pos, format);
  if (version != FAITH_MLS_VERSION || format != 5 ||
      _mls_keypackage_body(data, size, &pos, fields) != FAITH_OK || pos != size)
    return FAITH_ERR_BAD_ENVELOPE;

  return FAITH_OK;
}

static faith_status_code_t _mls_keypackage_sign_input(const uint8_t *data,
                                                      size_t size, bool leaf,
                                                      uint8_t *out, size_t cap,
                                                      size_t *out_size) {
  const char *label = leaf ? "MLS 1.0 LeafNodeTBS" : "MLS 1.0 KeyPackageTBS";
  size_t      offset = 0;
  _FH_CHECK_RETURN(_mls_label_prefix(out, cap, &offset, label, size));
  FAITH_APPEND_RETURN(out, cap, offset, data, size);
  *out_size = offset;

  return FAITH_OK;
}

static faith_status_code_t
_mls_check_hpke_keys(const faith_mls_keypackage_t *kp) {
  EVP_PKEY_CTX       *generator = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
  EVP_PKEY           *private_key = NULL;
  faith_status_code_t rc = FAITH_ERR_SSL;

  if (!generator || EVP_PKEY_keygen_init(generator) != 1 ||
      EVP_PKEY_keygen(generator, &private_key) != 1)
    goto cleanup;

  for (size_t i = 0; i < 2; i++) {
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(
        EVP_PKEY_X25519, NULL, i == 0 ? kp->init_key : kp->encryption_key, 32);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(private_key, NULL);
    uint8_t       shared[32];
    size_t        size = sizeof(shared);
    /* let OpenSSL catch low-order keys; we never use this secret */
    int ok = peer && ctx && EVP_PKEY_derive_init(ctx) == 1 &&
             EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
             EVP_PKEY_derive(ctx, shared, &size) == 1 && size == sizeof(shared);
    OPENSSL_cleanse(shared, sizeof(shared));
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);

    if (!ok) {
      ERR_clear_error();
      rc = FAITH_ERR_INVALID;
      goto cleanup;
    }
  }

  rc = FAITH_OK;

cleanup:
  EVP_PKEY_free(private_key);
  EVP_PKEY_CTX_free(generator);

  return rc;
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

faith_status_code_t faith_mls_extensions_validate(const uint8_t *data,
                                                  size_t         size,
                                                  const uint8_t *capabilities,
                                                  size_t capabilities_size) {
  if (capabilities_size % sizeof(uint16_t) ||
      (capabilities_size && !capabilities))
    return FAITH_ERR_INVALID;

  return size ? _mls_extensions(data, size, capabilities, capabilities_size)
              : FAITH_OK;
}

faith_status_code_t
faith_mls_message_wrapper_encode(uint8_t *out, size_t cap,
                                 faith_body_size_t                 *out_size,
                                 const faith_mls_message_wrapper_t *wrapper) {
  if (!out || !out_size || !wrapper || !wrapper->message ||
      !wrapper->message_size ||
      wrapper->message_size > FAITH_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX)
    return FAITH_ERR_INVALID;

  const faith_body_size_t size =
      FAITH_CONVERSATION_ID_SIZE + wrapper->message_size;

  if (cap < size)
    return FAITH_ERR_OVERFLOW;

  size_t offset = 0;
  FAITH_APPEND_RETURN(out, cap, offset, wrapper->conversation_id.bytes,
                      FAITH_CONVERSATION_ID_SIZE);
  FAITH_APPEND_RETURN(out, cap, offset, wrapper->message,
                      wrapper->message_size);
  *out_size = offset;

  return FAITH_OK;
}

faith_status_code_t
faith_mls_message_wrapper_decode(const uint8_t *data, faith_body_size_t size,
                                 faith_mls_message_wrapper_t *out) {
  if (!data || !out || size <= FAITH_CONVERSATION_ID_SIZE ||
      size > FAITH_COMMAND_PAYLOAD_SIZE_MAX)
    return FAITH_ERR_INVALID;

  size_t offset = 0;
  FAITH_DECODE_RETURN(data, size, offset, out->conversation_id.bytes,
                      FAITH_CONVERSATION_ID_SIZE);
  out->message_size = size - offset;
  FAITH_DECODE_VIEW_RETURN(data, size, offset, out->message_size, out->message);

  return FAITH_OK;
}

faith_status_code_t
faith_mls_delivery_decode(const faith_mls_message_wrapper_t *wrapper,
                          faith_command_type_t               type,
                          faith_mls_delivery_t              *out) {
  if (!wrapper || !wrapper->message || !out ||
      wrapper->message_size > FAITH_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX)
    return FAITH_ERR_INVALID;

  out->count = 0;
  out->has_path = false;
  const uint8_t *data = wrapper->message;
  const size_t   size = wrapper->message_size;
  size_t         offset = 0;
  uint16_t       version, format;
  FAITH_DECODE_U16_BE_RETURN(data, size, offset, version);
  const size_t authenticated_start = offset;
  FAITH_DECODE_U16_BE_RETURN(data, size, offset, format);

  if (version != FAITH_MLS_VERSION)
    return FAITH_ERR_INVALID;

  if (type == FAITH_COMMAND_MLS_WELCOME)
    return format == 3 ? _mls_welcome(data, size, offset, out)
                       : FAITH_ERR_INVALID;

  if (type == FAITH_COMMAND_MLS_GROUP_INFO) {
    uint16_t context_version, suite;
    FAITH_DECODE_U16_BE_RETURN(data, size, offset, context_version);
    FAITH_DECODE_U16_BE_RETURN(data, size, offset, suite);

    if (format != 4 || context_version != version ||
        suite != FAITH_MLS_CIPHER_SUITE)
      return FAITH_ERR_INVALID;

  } else if (type == FAITH_COMMAND_MLS_APPLICATION
                 ? format != 2
                 : format != 1 || (type != FAITH_COMMAND_MLS_PROPOSAL &&
                                   type != FAITH_COMMAND_MLS_COMMIT)) {
    return FAITH_ERR_INVALID;
  }

  const uint8_t *group_id;
  size_t         group_id_size;
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, offset, group_id, group_id_size);

  if (group_id_size != FAITH_CONVERSATION_ID_SIZE ||
      memcmp(group_id, wrapper->conversation_id.bytes, group_id_size))
    return FAITH_ERR_INVALID;

  FAITH_DECODE_U64_BE_RETURN(data, size, offset, out->epoch);

  if (out->epoch > INT64_MAX)
    return FAITH_ERR_INVALID;

  if (type == FAITH_COMMAND_MLS_GROUP_INFO) {
    _FH_CHECK_RETURN(_mls_field(data, size, &offset, FAITH_MLS_KEY_SIZE));
    _FH_CHECK_RETURN(
        _mls_field(data, size, &offset, out->epoch ? FAITH_MLS_KEY_SIZE : 0));
    _FH_CHECK_RETURN(_mls_field(data, size, &offset, SIZE_MAX));
    _FH_CHECK_RETURN(_mls_field(data, size, &offset, SIZE_MAX));
    _FH_CHECK_RETURN(_mls_field(data, size, &offset, FAITH_MLS_KEY_SIZE));
    FAITH_DECODE_U32_BE_RETURN(data, size, offset, out->sender_leaf);
    _FH_CHECK_RETURN(
        _mls_field(data, size, &offset, FAITH_ED25519_SIGNATURE_SIZE));

    return offset == size ? FAITH_OK : FAITH_ERR_INVALID;
  }

  if (type == FAITH_COMMAND_MLS_APPLICATION) {
    uint8_t content;
    FAITH_DECODE_RETURN(data, size, offset, &content, 1);

    if (content != 1)
      return FAITH_ERR_INVALID;

    _FH_CHECK_RETURN(_mls_field(data, size, &offset, SIZE_MAX));
    _FH_CHECK_RETURN(_mls_field(data, size, &offset, 28));
    const uint8_t *ciphertext;
    size_t         length;
    FAITH_DECODE_MLS_VECTOR_RETURN(data, size, offset, ciphertext, length);
    (void)ciphertext;

    return length > 16 && offset == size ? FAITH_OK : FAITH_ERR_INVALID;
  }

  uint8_t sender, content;
  FAITH_DECODE_RETURN(data, size, offset, &sender, 1);
  FAITH_DECODE_U32_BE_RETURN(data, size, offset, out->sender_leaf);

  if (sender != 1)
    return FAITH_ERR_INVALID;

  _FH_CHECK_RETURN(_mls_field(data, size, &offset, SIZE_MAX));
  FAITH_DECODE_RETURN(data, size, offset, &content, 1);

  if (type == FAITH_COMMAND_MLS_PROPOSAL) {
    if (content != 2)
      return FAITH_ERR_INVALID;

    _FH_CHECK_RETURN(_mls_change(data, size, &offset, &out->changes[0], out));
    out->count = 1;
  } else {
    if (content != 3)
      return FAITH_ERR_INVALID;

    const uint8_t *proposals;
    size_t         proposals_size;
    FAITH_DECODE_MLS_VECTOR_RETURN(data, size, offset, proposals,
                                   proposals_size);

    for (size_t pos = 0; pos < proposals_size;) {
      if (out->count == FAITH_MLS_PROPOSALS_MAX)
        return FAITH_ERR_INVALID;

      uint8_t kind;
      FAITH_DECODE_RETURN(proposals, proposals_size, pos, &kind, 1);
      faith_mls_change_t *change = &out->changes[out->count++];

      if (kind == 1) {
        _FH_CHECK_RETURN(
            _mls_change(proposals, proposals_size, &pos, change, NULL));
      } else {
        const uint8_t *ref;
        size_t         length;

        if (kind != 2)
          return FAITH_ERR_INVALID;

        FAITH_DECODE_MLS_VECTOR_RETURN(proposals, proposals_size, pos, ref,
                                       length);

        if (length != FAITH_MLS_KEYPACKAGE_REF_SIZE)
          return FAITH_ERR_INVALID;

        size_t ref_pos = 0;
        change->kind = FAITH_MLS_PROPOSAL_REFERENCE;
        FAITH_DECODE_RETURN(ref, length, ref_pos, change->ref, length);
      }
    }

    uint8_t path;
    FAITH_DECODE_RETURN(data, size, offset, &path, 1);

    if (path > 1 || (!path && !out->count))
      return FAITH_ERR_INVALID;

    out->has_path = path != 0;

    if (out->has_path)
      _FH_CHECK_RETURN(_mls_update_path(data, size, &offset, out));
  }

  _FH_CHECK_RETURN(
      _mls_field(data, size, &offset, FAITH_ED25519_SIGNATURE_SIZE));

  if (type == FAITH_COMMAND_MLS_COMMIT)
    _FH_CHECK_RETURN(_mls_field(data, size, &offset, FAITH_MLS_KEY_SIZE));

  const size_t authenticated_end = offset;
  _FH_CHECK_RETURN(_mls_field(data, size, &offset, FAITH_MLS_KEY_SIZE));

  if (offset != size)
    return FAITH_ERR_INVALID;

  if (type == FAITH_COMMAND_MLS_PROPOSAL) {
    /* hash just the proposal body, without its version or membership tag */
    _FH_CHECK_RETURN(_mls_ref_hash(
        "MLS 1.0 Proposal Reference", data + authenticated_start,
        authenticated_end - authenticated_start, out->proposal_ref));
  }

  return FAITH_OK;
}

faith_status_code_t
faith_mls_keypackage_encode(uint8_t *out, size_t cap, size_t *out_size,
                            const faith_mls_keypackage_t *kp) {
  if (!out_size)
    return FAITH_ERR_INVALID;

  *out_size = 0;

  if (!out || !kp || kp->not_before >= kp->not_after)
    return FAITH_ERR_INVALID;

  if (cap < FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE)
    return FAITH_ERR_OVERFLOW;

  size_t        offset = 0;
  const uint8_t vector32 = 32;
  const uint8_t signature_size[] = {0x40, 0x40};
  const uint8_t capabilities_and_source[] = {2, 0, 1, 2, 0, 1,
                                             0, 0, 2, 0, 1, 1};
  const uint8_t empty = 0;

  FAITH_ENCODE_U16_BE_RETURN(out, cap, offset, FAITH_MLS_VERSION);
  FAITH_ENCODE_U16_BE_RETURN(out, cap, offset, 5);
  FAITH_ENCODE_U16_BE_RETURN(out, cap, offset, FAITH_MLS_VERSION);
  FAITH_ENCODE_U16_BE_RETURN(out, cap, offset, FAITH_MLS_CIPHER_SUITE);
  FAITH_APPEND_RETURN(out, cap, offset, &vector32, 1);
  FAITH_APPEND_RETURN(out, cap, offset, kp->init_key, 32);
  FAITH_APPEND_RETURN(out, cap, offset, &vector32, 1);
  FAITH_APPEND_RETURN(out, cap, offset, kp->encryption_key, 32);
  FAITH_APPEND_RETURN(out, cap, offset, &vector32, 1);
  FAITH_APPEND_RETURN(out, cap, offset, kp->signature_key, 32);
  FAITH_ENCODE_U16_BE_RETURN(out, cap, offset, 1);
  FAITH_APPEND_RETURN(out, cap, offset, &vector32, 1);
  FAITH_APPEND_RETURN(out, cap, offset, kp->auth_id.bytes, FAITH_AUTH_ID_SIZE);
  FAITH_APPEND_RETURN(out, cap, offset, kp->device_id.bytes,
                      FAITH_DEVICE_ID_SIZE);
  FAITH_APPEND_RETURN(out, cap, offset, capabilities_and_source,
                      sizeof(capabilities_and_source));
  FAITH_ENCODE_U64_BE_RETURN(out, cap, offset, kp->not_before);
  FAITH_ENCODE_U64_BE_RETURN(out, cap, offset, kp->not_after);
  FAITH_APPEND_RETURN(out, cap, offset, &empty, 1);
  FAITH_APPEND_RETURN(out, cap, offset, signature_size, sizeof(signature_size));
  FAITH_APPEND_RETURN(out, cap, offset, kp->leaf_signature, 64);
  FAITH_APPEND_RETURN(out, cap, offset, &empty, 1);
  FAITH_APPEND_RETURN(out, cap, offset, signature_size, sizeof(signature_size));
  FAITH_APPEND_RETURN(out, cap, offset, kp->signature, 64);
  *out_size = offset;

  return FAITH_OK;
}

faith_status_code_t faith_mls_keypackage_decode(const uint8_t          *data,
                                                size_t                  size,
                                                faith_mls_keypackage_t *out) {
  if (!out)
    return FAITH_ERR_INVALID;

  faith_mls_keypackage_fields_t fields = {0};
  _FH_CHECK_RETURN(_mls_keypackage_envelope(data, size, &fields));
  *out = fields.package;

  return FAITH_OK;
}

faith_status_code_t faith_mls_keypackage_body_end(const uint8_t *data,
                                                  size_t size, size_t *offset) {
  if (!data || !offset)
    return FAITH_ERR_INVALID;

  faith_mls_keypackage_fields_t fields;

  return _mls_keypackage_body(data, size, offset, &fields);
}

faith_status_code_t
faith_mls_keypackage_sign_content(const faith_mls_keypackage_t *kp, bool leaf,
                                  uint8_t *out, size_t cap, size_t *out_size) {
  if (!out_size)
    return FAITH_ERR_INVALID;

  *out_size = 0;

  if (!out || !kp)
    return FAITH_ERR_INVALID;

  uint8_t envelope[FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE];
  size_t  envelope_size = 0;
  _FH_CHECK_RETURN(faith_mls_keypackage_encode(envelope, sizeof(envelope),
                                               &envelope_size, kp));

  return _mls_keypackage_sign_input(envelope + (leaf ? 41 : 4),
                                    leaf ? 130 : 234, leaf, out, cap, out_size);
}

faith_status_code_t faith_mls_keypackage_verify(
    const uint8_t *data, size_t size, const faith_auth_id_t *expected_auth,
    const faith_device_id_t *expected_device, uint64_t now) {
  if (!expected_auth || !expected_device)
    return FAITH_ERR_INVALID;

  faith_mls_keypackage_fields_t fields;
  _FH_CHECK_RETURN(_mls_keypackage_envelope(data, size, &fields));
  const faith_mls_keypackage_t *kp = &fields.package;

  if (memcmp(kp->auth_id.bytes, expected_auth->bytes, FAITH_AUTH_ID_SIZE) ||
      memcmp(kp->device_id.bytes, expected_device->bytes, FAITH_DEVICE_ID_SIZE))
    return FAITH_ERR_UNAUTHORIZED;

  if (now < kp->not_before || now > kp->not_after)
    return FAITH_ERR_EXPIRED;

  if (!CRYPTO_memcmp(kp->init_key, kp->encryption_key, FAITH_MLS_KEY_SIZE))
    return FAITH_ERR_INVALID;

  uint8_t content[FAITH_MLS_KEYPACKAGE_MAX_SIZE];
  for (size_t i = 0; i < 2; i++) {
    const bool   leaf = i == 0;
    const size_t start = leaf ? fields.leaf_start : 4;
    const size_t end = leaf ? fields.leaf_tbs_end : fields.package_tbs_end;
    size_t       content_size;
    _FH_CHECK_RETURN(_mls_keypackage_sign_input(data + start, end - start, leaf,
                                                content, sizeof(content),
                                                &content_size));

    if (faith_verify_signature_raw_pubkey(
            kp->signature_key, content, content_size,
            leaf ? kp->leaf_signature : kp->signature,
            FAITH_ED25519_SIGNATURE_SIZE) != FAITH_OK)
      return FAITH_ERR_UNAUTHORIZED;
  }

  return _mls_check_hpke_keys(kp);
}

faith_status_code_t
faith_mls_keypackage_reference(const uint8_t *data, size_t size,
                               uint8_t out[FAITH_MLS_KEYPACKAGE_REF_SIZE]) {
  if (!out)
    return FAITH_ERR_INVALID;

  faith_mls_keypackage_t kp;
  _FH_CHECK_RETURN(faith_mls_keypackage_decode(data, size, &kp));

  return _mls_ref_hash("MLS 1.0 KeyPackage Reference", data + 4, size - 4, out);
}
