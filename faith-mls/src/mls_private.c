#include "mls_group.h"
#include <faith-proto/codec/helpers.h>
#include <openssl/crypto.h>
#include <string.h>

#define FH_MLS_PRIVATE_FORMAT 2u
#define FH_MLS_CONTENT_APP    1u
#define FH_MLS_SENDER_SIZE    12u
#define FH_MLS_REUSE_GUARD    4u
#define FH_MLS_GENERATION_GAP 128u

typedef struct {
  faith_mls_span_t sender_aad;
  faith_mls_span_t content_aad;
  faith_mls_span_t authenticated_data;
  faith_mls_span_t sender_data;
  faith_mls_span_t ciphertext;
} faith_mls_private_frame_t;

static faith_status_code_t
_mls_private_leaf_secret(faith_mls_application_state_t *state, uint32_t leaf);
static faith_status_code_t
            _mls_private_derive_keys(const uint8_t            secret[FAITH_MLS_KEY_SIZE],
                                     faith_mls_span_t         context,
                                     faith_mls_message_key_t *keys);
static void _mls_private_cache(faith_mls_application_state_t *state,
                               uint32_t leaf, uint32_t generation,
                               const faith_mls_message_key_t *keys);
static faith_status_code_t
_mls_private_ratchet(faith_mls_application_state_t *state, uint32_t leaf,
                     uint32_t generation, faith_mls_message_key_t *keys);
static faith_status_code_t _mls_private_tbs(const faith_mls_group_t *group,
                                            uint32_t leaf, faith_mls_span_t aad,
                                            faith_mls_span_t    content,
                                            faith_mls_buffer_t *tbs);
static faith_status_code_t _mls_private_frame(const faith_mls_group_t   *group,
                                              faith_mls_span_t           wire,
                                              faith_mls_private_frame_t *frame);
static faith_status_code_t
_mls_private_sender_data(bool seal, const faith_mls_application_state_t *state,
                         faith_mls_span_t ciphertext, faith_mls_span_t aad,
                         faith_mls_span_t input, uint8_t *out, size_t cap);
static faith_status_code_t
_mls_private_protect(const faith_mls_group_t             *group,
                     const faith_mls_application_state_t *state,
                     uint32_t generation, const faith_mls_message_key_t *keys,
                     faith_mls_span_t plain, faith_mls_buffer_t *out);
static faith_status_code_t
_mls_private_verify(const faith_mls_group_t         *group,
                    const faith_mls_private_frame_t *frame, uint32_t leaf,
                    faith_mls_span_t plain, faith_mls_private_content_t *out);

static faith_status_code_t
_mls_private_leaf_secret(faith_mls_application_state_t *state, uint32_t leaf) {
  uint32_t path[FH_MLS_TREE_DEPTH + 1] = {2 * leaf};
  size_t   depth = 0;
  while (!(state->nodes & (UINT64_C(1) << path[depth]))) {
    if (depth == FH_MLS_TREE_DEPTH)
      return FAITH_ERR_INVALID;

    path[depth + 1] = faith_mls_tree_parent(path[depth]);
    depth++;
  }

  while (depth) {
    const uint32_t parent = path[depth--];
    const uint32_t step = ((parent + 1) & ~parent) >> 1;
    const uint32_t left = parent - step, right = parent + step;
    _FH_CHECK_RETURN(
        faith_mls_derive(state->secrets[parent], "tree",
                         ((faith_mls_span_t){(const uint8_t *)"left", 4}),
                         state->secrets[left], FAITH_MLS_KEY_SIZE));
    _FH_CHECK_RETURN(
        faith_mls_derive(state->secrets[parent], "tree",
                         ((faith_mls_span_t){(const uint8_t *)"right", 5}),
                         state->secrets[right], FAITH_MLS_KEY_SIZE));
    OPENSSL_cleanse(state->secrets[parent], FAITH_MLS_KEY_SIZE);
    state->nodes &= ~(UINT64_C(1) << parent);
    state->nodes |= (UINT64_C(1) << left) | (UINT64_C(1) << right);
  }

  const uint32_t node = path[0];
  _FH_CHECK_RETURN(faith_mls_derive(
      state->secrets[node], "application", ((faith_mls_span_t){0}),
      state->ratchets[leaf].secret, FAITH_MLS_KEY_SIZE));
  OPENSSL_cleanse(state->secrets[node], FAITH_MLS_KEY_SIZE);
  state->nodes &= ~(UINT64_C(1) << node);
  state->senders |= UINT32_C(1) << leaf;

  return FAITH_OK;
}

static faith_status_code_t
_mls_private_derive_keys(const uint8_t            secret[FAITH_MLS_KEY_SIZE],
                         faith_mls_span_t         context,
                         faith_mls_message_key_t *keys) {
  _FH_CHECK_RETURN(
      faith_mls_derive(secret, "key", context, keys->key, sizeof(keys->key)));

  return faith_mls_derive(secret, "nonce", context, keys->nonce,
                          sizeof(keys->nonce));
}

static void _mls_private_cache(faith_mls_application_state_t *state,
                               uint32_t leaf, uint32_t generation,
                               const faith_mls_message_key_t *keys) {
  /* keep a bounded window for messages that arrive out of order */
  const uint32_t index = state->skipped_next;
  state->skipped[index] = (faith_mls_skipped_key_t){
      .keys = *keys, .generation = generation, .leaf = leaf, .present = true};
  state->skipped_next = (index + 1) % FH_MLS_SKIPPED_KEYS;
}

static faith_status_code_t
_mls_private_ratchet(faith_mls_application_state_t *state, uint32_t leaf,
                     uint32_t generation, faith_mls_message_key_t *keys) {
  faith_mls_sender_ratchet_t *ratchet = &state->ratchets[leaf];
  if (generation < ratchet->generation) {
    for (size_t i = 0; i < FH_MLS_SKIPPED_KEYS; i++) {
      faith_mls_skipped_key_t *skip = &state->skipped[i];
      if (skip->present && skip->leaf == leaf &&
          skip->generation == generation) {
        *keys = skip->keys;
        OPENSSL_cleanse(skip, sizeof(*skip));
        return FAITH_OK;
      }
    }

    return FAITH_ERR_EXPIRED;
  }

  if (generation - ratchet->generation > FH_MLS_GENERATION_GAP)
    return FAITH_ERR_INVALID;

  if (!(state->senders & (UINT32_C(1) << leaf)))
    _FH_CHECK_RETURN(_mls_private_leaf_secret(state, leaf));

  while (ratchet->generation <= generation) {
    uint8_t  counter[4];
    uint8_t *encoded = counter;
    size_t   pos = 0;
    FAITH_ENCODE_U32_BE_RETURN(encoded, sizeof(counter), pos,
                               ratchet->generation);
    const faith_mls_span_t context = {counter, sizeof(counter)};
    _FH_CHECK_RETURN(_mls_private_derive_keys(ratchet->secret, context, keys));
    _FH_CHECK_RETURN(faith_mls_derive(ratchet->secret, "secret", context,
                                      ratchet->secret,
                                      sizeof(ratchet->secret)));
    if (ratchet->generation < generation)
      _mls_private_cache(state, leaf, ratchet->generation, keys);

    ratchet->generation++;
  }

  return FAITH_OK;
}

static faith_status_code_t _mls_private_tbs(const faith_mls_group_t *group,
                                            uint32_t leaf, faith_mls_span_t aad,
                                            faith_mls_span_t    content,
                                            faith_mls_buffer_t *tbs) {
  faith_mls_public_header_t header = {
      .group_id = {group->id.bytes, sizeof(group->id.bytes)},
      .epoch = group->epoch,
      .sender = leaf,
      .aad = aad,
      .type = FH_MLS_CONTENT_APP};
  tbs->size = 0;
  _FH_CHECK_RETURN(faith_mls_frame_encode(FH_MLS_PRIVATE_FORMAT, &header, tbs));
  _FH_CHECK_RETURN(faith_mls_put_vector(
      tbs->data, sizeof(tbs->data), &tbs->size, content.data, content.size));
  faith_mls_buffer_t context;
  _FH_CHECK_RETURN(faith_mls_group_context(group, group->epoch, &context));
  FAITH_APPEND_RETURN(tbs->data, sizeof(tbs->data), tbs->size, context.data,
                      context.size);

  return FAITH_OK;
}

static faith_status_code_t
_mls_private_frame(const faith_mls_group_t *group, faith_mls_span_t wire,
                   faith_mls_private_frame_t *frame) {
  uint16_t version, format;
  size_t   pos = 0;
  FAITH_DECODE_U16_BE_RETURN(wire.data, wire.size, pos, version);
  FAITH_DECODE_U16_BE_RETURN(wire.data, wire.size, pos, format);
  if (version != FAITH_MLS_VERSION || format != FH_MLS_PRIVATE_FORMAT)
    return FAITH_ERR_INVALID;

  const size_t     start = pos;
  faith_mls_span_t id;
  uint64_t         epoch;
  uint8_t          type;
  FAITH_DECODE_MLS_VECTOR_RETURN(wire.data, wire.size, pos, id.data, id.size);
  FAITH_DECODE_U64_BE_RETURN(wire.data, wire.size, pos, epoch);
  FAITH_DECODE_RETURN(wire.data, wire.size, pos, &type, 1);
  if (type != FH_MLS_CONTENT_APP || id.size != sizeof(group->id.bytes) ||
      memcmp(id.data, group->id.bytes, id.size) || epoch != group->epoch)
    return FAITH_ERR_INVALID;

  frame->sender_aad = (faith_mls_span_t){wire.data + start, pos - start};
  FAITH_DECODE_MLS_VECTOR_RETURN(wire.data, wire.size, pos,
                                 frame->authenticated_data.data,
                                 frame->authenticated_data.size);
  frame->content_aad = (faith_mls_span_t){wire.data + start, pos - start};
  FAITH_DECODE_MLS_VECTOR_RETURN(wire.data, wire.size, pos,
                                 frame->sender_data.data,
                                 frame->sender_data.size);
  FAITH_DECODE_MLS_VECTOR_RETURN(wire.data, wire.size, pos,
                                 frame->ciphertext.data,
                                 frame->ciphertext.size);

  return frame->sender_data.size == FH_MLS_SENDER_SIZE + FH_MLS_TAG_SIZE &&
                 frame->ciphertext.size > FH_MLS_TAG_SIZE && pos == wire.size
             ? FAITH_OK
             : FAITH_ERR_INVALID;
}

static faith_status_code_t
_mls_private_sender_data(bool seal, const faith_mls_application_state_t *state,
                         faith_mls_span_t ciphertext, faith_mls_span_t aad,
                         faith_mls_span_t input, uint8_t *out, size_t cap) {
  const faith_mls_span_t  sample = {ciphertext.data,
                                   ciphertext.size < FAITH_MLS_KEY_SIZE
                                        ? ciphertext.size
                                        : FAITH_MLS_KEY_SIZE};
  faith_mls_message_key_t keys;
  faith_status_code_t     _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(_mls_private_derive_keys(state->sender_data, sample, &keys));
  _FH_CHECK_DEFER(faith_mls_aead_with_aad(seal, keys.key, keys.nonce, aad,
                                          input, out, cap));

defer:
  OPENSSL_cleanse(&keys, sizeof(keys));

  return _fh_result;
}

static faith_status_code_t
_mls_private_protect(const faith_mls_group_t             *group,
                     const faith_mls_application_state_t *state,
                     uint32_t generation, const faith_mls_message_key_t *keys,
                     faith_mls_span_t plain, faith_mls_buffer_t *out) {
  const uint8_t type = FH_MLS_CONTENT_APP;
  const uint8_t empty_aad = 0;
  out->size = 0;
  FAITH_ENCODE_U16_BE_RETURN(out->data, sizeof(out->data), out->size,
                             FAITH_MLS_VERSION);
  FAITH_ENCODE_U16_BE_RETURN(out->data, sizeof(out->data), out->size,
                             FH_MLS_PRIVATE_FORMAT);
  const size_t start = out->size;
  _FH_CHECK_RETURN(faith_mls_put_vector(out->data, sizeof(out->data),
                                        &out->size, group->id.bytes,
                                        sizeof(group->id.bytes)));
  FAITH_ENCODE_U64_BE_RETURN(out->data, sizeof(out->data), out->size,
                             group->epoch);
  FAITH_APPEND_RETURN(out->data, sizeof(out->data), out->size, &type, 1);
  const faith_mls_span_t sender_aad = {out->data + start, out->size - start};
  FAITH_APPEND_RETURN(out->data, sizeof(out->data), out->size, &empty_aad, 1);
  const faith_mls_span_t content_aad = {out->data + start, out->size - start};

  uint8_t  sender[FH_MLS_SENDER_SIZE];
  uint8_t *encoded = sender;
  size_t   pos = 0;
  FAITH_ENCODE_U32_BE_RETURN(encoded, sizeof(sender), pos, group->local.leaf);
  FAITH_ENCODE_U32_BE_RETURN(encoded, sizeof(sender), pos, generation);
  _FH_CHECK_RETURN(faith_random_bytes(sender + pos, FH_MLS_REUSE_GUARD));

  uint8_t nonce[FH_MLS_NONCE_SIZE];
  memcpy(nonce, keys->nonce, sizeof(nonce));
  for (size_t i = 0; i < FH_MLS_REUSE_GUARD; i++)
    nonce[i] ^= sender[pos + i];

  uint8_t             ciphertext[FH_MLS_PRIVATE_PLAIN_MAX + FH_MLS_TAG_SIZE];
  faith_status_code_t rc =
      faith_mls_aead_with_aad(true, keys->key, nonce, content_aad, plain,
                              ciphertext, sizeof(ciphertext));
  OPENSSL_cleanse(nonce, sizeof(nonce));
  _FH_CHECK_RETURN(rc);

  uint8_t                sender_data[FH_MLS_SENDER_SIZE + FH_MLS_TAG_SIZE];
  const faith_mls_span_t encrypted = {ciphertext, plain.size + FH_MLS_TAG_SIZE};
  _FH_CHECK_RETURN(
      _mls_private_sender_data(true, state, encrypted, sender_aad,
                               ((faith_mls_span_t){sender, sizeof(sender)}),
                               sender_data, sizeof(sender_data)));
  _FH_CHECK_RETURN(faith_mls_put_vector(out->data, sizeof(out->data),
                                        &out->size, sender_data,
                                        sizeof(sender_data)));

  return faith_mls_put_vector(out->data, sizeof(out->data), &out->size,
                              encrypted.data, encrypted.size);
}

static faith_status_code_t
_mls_private_verify(const faith_mls_group_t         *group,
                    const faith_mls_private_frame_t *frame, uint32_t leaf,
                    faith_mls_span_t plain, faith_mls_private_content_t *out) {
  faith_mls_span_t content, signature;
  size_t           pos = 0;
  FAITH_DECODE_MLS_VECTOR_RETURN(plain.data, plain.size, pos, content.data,
                                 content.size);
  FAITH_DECODE_MLS_VECTOR_RETURN(plain.data, plain.size, pos, signature.data,
                                 signature.size);
  if (signature.size != FAITH_ED25519_SIGNATURE_SIZE ||
      content.size > FH_MLS_APPLICATION_MAX)
    return FAITH_ERR_INVALID;

  for (size_t i = pos; i < plain.size; i++)
    if (plain.data[i])
      return FAITH_ERR_INVALID;

  faith_mls_buffer_t  tbs;
  faith_status_code_t _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(
      _mls_private_tbs(group, leaf, frame->authenticated_data, content, &tbs));
  _FH_CHECK_DEFER(faith_mls_verify(
      faith_mls_leaf_signature_key(&group->tree.leaves[leaf]),
      "FramedContentTBS", ((faith_mls_span_t){tbs.data, tbs.size}),
      signature.data));
  out->sender = leaf;
  out->size = content.size;
  memcpy(out->data, content.data, content.size);

defer:
  OPENSSL_cleanse(tbs.data, tbs.size);

  return _fh_result;
}

faith_status_code_t
faith_mls_secret_tree_init(faith_mls_application_state_t *state,
                           const faith_mls_tree_t        *tree,
                           const uint8_t epoch[FAITH_MLS_KEY_SIZE]) {
  const uint32_t root = faith_mls_tree_root(tree);
  if (root >= FH_MLS_TREE_NODES)
    return FAITH_ERR_INVALID;

  OPENSSL_cleanse(state, sizeof(*state));
  state->nodes = UINT64_C(1) << root;
  const faith_mls_span_t empty = {0};
  _FH_CHECK_RETURN(faith_mls_derive(epoch, "sender data", empty,
                                    state->sender_data,
                                    sizeof(state->sender_data)));

  return faith_mls_derive(epoch, "encryption", empty, state->secrets[root],
                          FAITH_MLS_KEY_SIZE);
}

faith_status_code_t faith_mls_private_seal(const faith_mls_group_t       *group,
                                           faith_mls_application_state_t *state,
                                           faith_mls_span_t    application,
                                           faith_mls_buffer_t *out) {
  if (!faith_mls_group_active(group) || !state || !application.data ||
      application.size > FH_MLS_APPLICATION_MAX || !out)
    return FAITH_ERR_INVALID;

  const uint64_t generation = state->ratchets[group->local.leaf].generation;
  if (generation > UINT32_MAX)
    return FAITH_ERR_EXPIRED;

  faith_mls_buffer_t      tbs;
  faith_mls_message_key_t keys;
  uint8_t                 plain[FH_MLS_PRIVATE_PLAIN_MAX],
      signature[FAITH_ED25519_SIGNATURE_SIZE];
  size_t              size = 0;
  faith_status_code_t _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(_mls_private_tbs(group, group->local.leaf,
                                   ((faith_mls_span_t){0}), application, &tbs));
  _FH_CHECK_DEFER(faith_mls_sign(group->signing, "FramedContentTBS",
                                 ((faith_mls_span_t){tbs.data, tbs.size}),
                                 signature));
  _FH_CHECK_DEFER(faith_mls_put_vector(plain, sizeof(plain), &size,
                                       application.data, application.size));
  _FH_CHECK_DEFER(faith_mls_put_vector(plain, sizeof(plain), &size, signature,
                                       sizeof(signature)));
  _FH_CHECK_DEFER(
      _mls_private_ratchet(state, group->local.leaf, generation, &keys));
  _FH_CHECK_DEFER(_mls_private_protect(group, state, generation, &keys,
                                       ((faith_mls_span_t){plain, size}), out));

defer:
  OPENSSL_cleanse(&keys, sizeof(keys));
  OPENSSL_cleanse(plain, size);
  OPENSSL_cleanse(tbs.data, tbs.size);

  return _fh_result;
}

faith_status_code_t faith_mls_private_open(const faith_mls_group_t       *group,
                                           faith_mls_application_state_t *state,
                                           faith_mls_span_t               wire,
                                           faith_mls_private_content_t   *out) {
  if (!faith_mls_group_active(group) || !state || !out || !wire.data ||
      wire.size > FAITH_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX)
    return FAITH_ERR_INVALID;

  faith_mls_private_frame_t frame;
  _FH_CHECK_RETURN(_mls_private_frame(group, wire, &frame));

  uint8_t        sender[FH_MLS_SENDER_SIZE];
  const uint8_t *encoded = sender;
  _FH_CHECK_RETURN(_mls_private_sender_data(false, state, frame.ciphertext,
                                            frame.sender_aad, frame.sender_data,
                                            sender, sizeof(sender)));
  size_t   pos = 0;
  uint32_t leaf, generation;
  FAITH_DECODE_U32_BE_RETURN(encoded, sizeof(sender), pos, leaf);
  FAITH_DECODE_U32_BE_RETURN(encoded, sizeof(sender), pos, generation);
  if (leaf >= group->tree.leaf_count || !group->tree.leaves[leaf].size)
    return FAITH_ERR_INVALID;

  faith_mls_message_key_t keys;
  faith_mls_buffer_t      plain;
  plain.size = frame.ciphertext.size - FH_MLS_TAG_SIZE;
  faith_status_code_t _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(_mls_private_ratchet(state, leaf, generation, &keys));
  for (size_t i = 0; i < FH_MLS_REUSE_GUARD; i++)
    keys.nonce[i] ^= sender[pos + i];

  _FH_CHECK_DEFER(faith_mls_aead_with_aad(false, keys.key, keys.nonce,
                                          frame.content_aad, frame.ciphertext,
                                          plain.data, sizeof(plain.data)));
  _FH_CHECK_DEFER(_mls_private_verify(
      group, &frame, leaf, ((faith_mls_span_t){plain.data, plain.size}), out));

defer:
  OPENSSL_cleanse(&keys, sizeof(keys));
  OPENSSL_cleanse(plain.data, plain.size);

  return _fh_result;
}
