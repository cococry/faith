#include "mls_group.h"
#include <still-proto/codec/helpers.h>
#include <openssl/crypto.h>
#include <string.h>

#define ST_MLS_PRIVATE_FORMAT 2u
#define ST_MLS_CONTENT_APP    1u
#define ST_MLS_SENDER_SIZE    12u
#define ST_MLS_REUSE_GUARD    4u
#define ST_MLS_GENERATION_GAP 128u

typedef struct {
  still_mls_span_t sender_aad;
  still_mls_span_t content_aad;
  still_mls_span_t authenticated_data;
  still_mls_span_t sender_data;
  still_mls_span_t ciphertext;
} still_mls_private_frame_t;

static still_status_code_t
_mls_private_leaf_secret(still_mls_application_state_t *state, uint32_t leaf);
static still_status_code_t
            _mls_private_derive_keys(const uint8_t            secret[STILL_MLS_KEY_SIZE],
                                     still_mls_span_t         context,
                                     still_mls_message_key_t *keys);
static void _mls_private_cache(still_mls_application_state_t *state,
                               uint32_t leaf, uint32_t generation,
                               const still_mls_message_key_t *keys);
static still_status_code_t
_mls_private_ratchet(still_mls_application_state_t *state, uint32_t leaf,
                     uint32_t generation, still_mls_message_key_t *keys);
static still_status_code_t _mls_private_tbs(const still_mls_group_t *group,
                                            uint32_t leaf, still_mls_span_t aad,
                                            still_mls_span_t    content,
                                            still_mls_buffer_t *tbs);
static still_status_code_t _mls_private_frame(const still_mls_group_t   *group,
                                              still_mls_span_t           wire,
                                              still_mls_private_frame_t *frame);
static still_status_code_t
_mls_private_sender_data(bool seal, const still_mls_application_state_t *state,
                         still_mls_span_t ciphertext, still_mls_span_t aad,
                         still_mls_span_t input, uint8_t *out, size_t cap);
static still_status_code_t
_mls_private_protect(const still_mls_group_t             *group,
                     const still_mls_application_state_t *state,
                     uint32_t generation, const still_mls_message_key_t *keys,
                     still_mls_span_t plain, still_mls_buffer_t *out);
static still_status_code_t
_mls_private_verify(const still_mls_group_t         *group,
                    const still_mls_private_frame_t *frame, uint32_t leaf,
                    still_mls_span_t plain, still_mls_private_content_t *out);

static still_status_code_t
_mls_private_leaf_secret(still_mls_application_state_t *state, uint32_t leaf) {
  uint32_t path[ST_MLS_TREE_DEPTH + 1] = {2 * leaf};
  size_t   depth = 0;
  while (!(state->nodes & (UINT64_C(1) << path[depth]))) {
    if (depth == ST_MLS_TREE_DEPTH)
      return STILL_ERR_INVALID;

    path[depth + 1] = still_mls_tree_parent(path[depth]);
    depth++;
  }

  while (depth) {
    const uint32_t parent = path[depth--];
    const uint32_t step = ((parent + 1) & ~parent) >> 1;
    const uint32_t left = parent - step, right = parent + step;
    _ST_CHECK_RETURN(
        still_mls_derive(state->secrets[parent], "tree",
                         ((still_mls_span_t){(const uint8_t *)"left", 4}),
                         state->secrets[left], STILL_MLS_KEY_SIZE));
    _ST_CHECK_RETURN(
        still_mls_derive(state->secrets[parent], "tree",
                         ((still_mls_span_t){(const uint8_t *)"right", 5}),
                         state->secrets[right], STILL_MLS_KEY_SIZE));
    OPENSSL_cleanse(state->secrets[parent], STILL_MLS_KEY_SIZE);
    state->nodes &= ~(UINT64_C(1) << parent);
    state->nodes |= (UINT64_C(1) << left) | (UINT64_C(1) << right);
  }

  const uint32_t node = path[0];
  _ST_CHECK_RETURN(still_mls_derive(
      state->secrets[node], "application", ((still_mls_span_t){0}),
      state->ratchets[leaf].secret, STILL_MLS_KEY_SIZE));
  OPENSSL_cleanse(state->secrets[node], STILL_MLS_KEY_SIZE);
  state->nodes &= ~(UINT64_C(1) << node);
  state->senders |= UINT32_C(1) << leaf;

  return STILL_OK;
}

static still_status_code_t
_mls_private_derive_keys(const uint8_t            secret[STILL_MLS_KEY_SIZE],
                         still_mls_span_t         context,
                         still_mls_message_key_t *keys) {
  _ST_CHECK_RETURN(
      still_mls_derive(secret, "key", context, keys->key, sizeof(keys->key)));

  return still_mls_derive(secret, "nonce", context, keys->nonce,
                          sizeof(keys->nonce));
}

static void _mls_private_cache(still_mls_application_state_t *state,
                               uint32_t leaf, uint32_t generation,
                               const still_mls_message_key_t *keys) {
  /* keep a bounded window for messages that arrive out of order */
  const uint32_t index = state->skipped_next;
  state->skipped[index] = (still_mls_skipped_key_t){
      .keys = *keys, .generation = generation, .leaf = leaf, .present = true};
  state->skipped_next = (index + 1) % ST_MLS_SKIPPED_KEYS;
}

static still_status_code_t
_mls_private_ratchet(still_mls_application_state_t *state, uint32_t leaf,
                     uint32_t generation, still_mls_message_key_t *keys) {
  still_mls_sender_ratchet_t *ratchet = &state->ratchets[leaf];
  if (generation < ratchet->generation) {
    for (size_t i = 0; i < ST_MLS_SKIPPED_KEYS; i++) {
      still_mls_skipped_key_t *skip = &state->skipped[i];
      if (skip->present && skip->leaf == leaf &&
          skip->generation == generation) {
        *keys = skip->keys;
        OPENSSL_cleanse(skip, sizeof(*skip));
        return STILL_OK;
      }
    }

    return STILL_ERR_EXPIRED;
  }

  if (generation - ratchet->generation > ST_MLS_GENERATION_GAP)
    return STILL_ERR_INVALID;

  if (!(state->senders & (UINT32_C(1) << leaf)))
    _ST_CHECK_RETURN(_mls_private_leaf_secret(state, leaf));

  while (ratchet->generation <= generation) {
    uint8_t  counter[4];
    uint8_t *encoded = counter;
    size_t   pos = 0;
    STILL_ENCODE_U32_BE_RETURN(encoded, sizeof(counter), pos,
                               ratchet->generation);
    const still_mls_span_t context = {counter, sizeof(counter)};
    _ST_CHECK_RETURN(_mls_private_derive_keys(ratchet->secret, context, keys));
    _ST_CHECK_RETURN(still_mls_derive(ratchet->secret, "secret", context,
                                      ratchet->secret,
                                      sizeof(ratchet->secret)));
    if (ratchet->generation < generation)
      _mls_private_cache(state, leaf, ratchet->generation, keys);

    ratchet->generation++;
  }

  return STILL_OK;
}

static still_status_code_t _mls_private_tbs(const still_mls_group_t *group,
                                            uint32_t leaf, still_mls_span_t aad,
                                            still_mls_span_t    content,
                                            still_mls_buffer_t *tbs) {
  still_mls_public_header_t header = {
      .group_id = {group->id.bytes, sizeof(group->id.bytes)},
      .epoch = group->epoch,
      .sender = leaf,
      .aad = aad,
      .type = ST_MLS_CONTENT_APP};
  tbs->size = 0;
  _ST_CHECK_RETURN(still_mls_frame_encode(ST_MLS_PRIVATE_FORMAT, &header, tbs));
  _ST_CHECK_RETURN(still_mls_put_vector(
      tbs->data, sizeof(tbs->data), &tbs->size, content.data, content.size));
  still_mls_buffer_t context;
  _ST_CHECK_RETURN(still_mls_group_context(group, group->epoch, &context));
  STILL_APPEND_RETURN(tbs->data, sizeof(tbs->data), tbs->size, context.data,
                      context.size);

  return STILL_OK;
}

static still_status_code_t
_mls_private_frame(const still_mls_group_t *group, still_mls_span_t wire,
                   still_mls_private_frame_t *frame) {
  uint16_t version, format;
  size_t   pos = 0;
  STILL_DECODE_U16_BE_RETURN(wire.data, wire.size, pos, version);
  STILL_DECODE_U16_BE_RETURN(wire.data, wire.size, pos, format);
  if (version != STILL_MLS_VERSION || format != ST_MLS_PRIVATE_FORMAT)
    return STILL_ERR_INVALID;

  const size_t     start = pos;
  still_mls_span_t id;
  uint64_t         epoch;
  uint8_t          type;
  STILL_DECODE_MLS_VECTOR_RETURN(wire.data, wire.size, pos, id.data, id.size);
  STILL_DECODE_U64_BE_RETURN(wire.data, wire.size, pos, epoch);
  STILL_DECODE_RETURN(wire.data, wire.size, pos, &type, 1);
  if (type != ST_MLS_CONTENT_APP || id.size != sizeof(group->id.bytes) ||
      memcmp(id.data, group->id.bytes, id.size) || epoch != group->epoch)
    return STILL_ERR_INVALID;

  frame->sender_aad = (still_mls_span_t){wire.data + start, pos - start};
  STILL_DECODE_MLS_VECTOR_RETURN(wire.data, wire.size, pos,
                                 frame->authenticated_data.data,
                                 frame->authenticated_data.size);
  frame->content_aad = (still_mls_span_t){wire.data + start, pos - start};
  STILL_DECODE_MLS_VECTOR_RETURN(wire.data, wire.size, pos,
                                 frame->sender_data.data,
                                 frame->sender_data.size);
  STILL_DECODE_MLS_VECTOR_RETURN(wire.data, wire.size, pos,
                                 frame->ciphertext.data,
                                 frame->ciphertext.size);

  return frame->sender_data.size == ST_MLS_SENDER_SIZE + ST_MLS_TAG_SIZE &&
                 frame->ciphertext.size > ST_MLS_TAG_SIZE && pos == wire.size
             ? STILL_OK
             : STILL_ERR_INVALID;
}

static still_status_code_t
_mls_private_sender_data(bool seal, const still_mls_application_state_t *state,
                         still_mls_span_t ciphertext, still_mls_span_t aad,
                         still_mls_span_t input, uint8_t *out, size_t cap) {
  const still_mls_span_t  sample = {ciphertext.data,
                                   ciphertext.size < STILL_MLS_KEY_SIZE
                                        ? ciphertext.size
                                        : STILL_MLS_KEY_SIZE};
  still_mls_message_key_t keys;
  still_status_code_t     _st_result = STILL_OK;
  _ST_CHECK_DEFER(_mls_private_derive_keys(state->sender_data, sample, &keys));
  _ST_CHECK_DEFER(still_mls_aead_with_aad(seal, keys.key, keys.nonce, aad,
                                          input, out, cap));

defer:
  OPENSSL_cleanse(&keys, sizeof(keys));

  return _st_result;
}

static still_status_code_t
_mls_private_protect(const still_mls_group_t             *group,
                     const still_mls_application_state_t *state,
                     uint32_t generation, const still_mls_message_key_t *keys,
                     still_mls_span_t plain, still_mls_buffer_t *out) {
  const uint8_t type = ST_MLS_CONTENT_APP;
  const uint8_t empty_aad = 0;
  out->size = 0;
  STILL_ENCODE_U16_BE_RETURN(out->data, sizeof(out->data), out->size,
                             STILL_MLS_VERSION);
  STILL_ENCODE_U16_BE_RETURN(out->data, sizeof(out->data), out->size,
                             ST_MLS_PRIVATE_FORMAT);
  const size_t start = out->size;
  _ST_CHECK_RETURN(still_mls_put_vector(out->data, sizeof(out->data),
                                        &out->size, group->id.bytes,
                                        sizeof(group->id.bytes)));
  STILL_ENCODE_U64_BE_RETURN(out->data, sizeof(out->data), out->size,
                             group->epoch);
  STILL_APPEND_RETURN(out->data, sizeof(out->data), out->size, &type, 1);
  const still_mls_span_t sender_aad = {out->data + start, out->size - start};
  STILL_APPEND_RETURN(out->data, sizeof(out->data), out->size, &empty_aad, 1);
  const still_mls_span_t content_aad = {out->data + start, out->size - start};

  uint8_t  sender[ST_MLS_SENDER_SIZE];
  uint8_t *encoded = sender;
  size_t   pos = 0;
  STILL_ENCODE_U32_BE_RETURN(encoded, sizeof(sender), pos, group->local.leaf);
  STILL_ENCODE_U32_BE_RETURN(encoded, sizeof(sender), pos, generation);
  _ST_CHECK_RETURN(still_random_bytes(sender + pos, ST_MLS_REUSE_GUARD));

  uint8_t nonce[ST_MLS_NONCE_SIZE];
  memcpy(nonce, keys->nonce, sizeof(nonce));
  for (size_t i = 0; i < ST_MLS_REUSE_GUARD; i++)
    nonce[i] ^= sender[pos + i];

  uint8_t             ciphertext[ST_MLS_PRIVATE_PLAIN_MAX + ST_MLS_TAG_SIZE];
  still_status_code_t rc =
      still_mls_aead_with_aad(true, keys->key, nonce, content_aad, plain,
                              ciphertext, sizeof(ciphertext));
  OPENSSL_cleanse(nonce, sizeof(nonce));
  _ST_CHECK_RETURN(rc);

  uint8_t                sender_data[ST_MLS_SENDER_SIZE + ST_MLS_TAG_SIZE];
  const still_mls_span_t encrypted = {ciphertext, plain.size + ST_MLS_TAG_SIZE};
  _ST_CHECK_RETURN(
      _mls_private_sender_data(true, state, encrypted, sender_aad,
                               ((still_mls_span_t){sender, sizeof(sender)}),
                               sender_data, sizeof(sender_data)));
  _ST_CHECK_RETURN(still_mls_put_vector(out->data, sizeof(out->data),
                                        &out->size, sender_data,
                                        sizeof(sender_data)));

  return still_mls_put_vector(out->data, sizeof(out->data), &out->size,
                              encrypted.data, encrypted.size);
}

static still_status_code_t
_mls_private_verify(const still_mls_group_t         *group,
                    const still_mls_private_frame_t *frame, uint32_t leaf,
                    still_mls_span_t plain, still_mls_private_content_t *out) {
  still_mls_span_t content, signature;
  size_t           pos = 0;
  STILL_DECODE_MLS_VECTOR_RETURN(plain.data, plain.size, pos, content.data,
                                 content.size);
  STILL_DECODE_MLS_VECTOR_RETURN(plain.data, plain.size, pos, signature.data,
                                 signature.size);
  if (signature.size != STILL_ED25519_SIGNATURE_SIZE ||
      content.size > ST_MLS_APPLICATION_MAX)
    return STILL_ERR_INVALID;

  for (size_t i = pos; i < plain.size; i++)
    if (plain.data[i])
      return STILL_ERR_INVALID;

  still_mls_buffer_t  tbs;
  still_status_code_t _st_result = STILL_OK;
  _ST_CHECK_DEFER(
      _mls_private_tbs(group, leaf, frame->authenticated_data, content, &tbs));
  _ST_CHECK_DEFER(still_mls_verify(
      still_mls_leaf_signature_key(&group->tree.leaves[leaf]),
      "FramedContentTBS", ((still_mls_span_t){tbs.data, tbs.size}),
      signature.data));
  out->sender = leaf;
  out->size = content.size;
  memcpy(out->data, content.data, content.size);

defer:
  OPENSSL_cleanse(tbs.data, tbs.size);

  return _st_result;
}

still_status_code_t
still_mls_secret_tree_init(still_mls_application_state_t *state,
                           const still_mls_tree_t        *tree,
                           const uint8_t epoch[STILL_MLS_KEY_SIZE]) {
  const uint32_t root = still_mls_tree_root(tree);
  if (root >= ST_MLS_TREE_NODES)
    return STILL_ERR_INVALID;

  OPENSSL_cleanse(state, sizeof(*state));
  state->nodes = UINT64_C(1) << root;
  const still_mls_span_t empty = {0};
  _ST_CHECK_RETURN(still_mls_derive(epoch, "sender data", empty,
                                    state->sender_data,
                                    sizeof(state->sender_data)));

  return still_mls_derive(epoch, "encryption", empty, state->secrets[root],
                          STILL_MLS_KEY_SIZE);
}

still_status_code_t still_mls_private_seal(const still_mls_group_t       *group,
                                           still_mls_application_state_t *state,
                                           still_mls_span_t    application,
                                           still_mls_buffer_t *out) {
  if (!still_mls_group_active(group) || !state || !application.data ||
      application.size > ST_MLS_APPLICATION_MAX || !out)
    return STILL_ERR_INVALID;

  const uint64_t generation = state->ratchets[group->local.leaf].generation;
  if (generation > UINT32_MAX)
    return STILL_ERR_EXPIRED;

  still_mls_buffer_t      tbs;
  still_mls_message_key_t keys;
  uint8_t                 plain[ST_MLS_PRIVATE_PLAIN_MAX],
      signature[STILL_ED25519_SIGNATURE_SIZE];
  size_t              size = 0;
  still_status_code_t _st_result = STILL_OK;
  _ST_CHECK_DEFER(_mls_private_tbs(group, group->local.leaf,
                                   ((still_mls_span_t){0}), application, &tbs));
  _ST_CHECK_DEFER(still_mls_sign(group->signing, "FramedContentTBS",
                                 ((still_mls_span_t){tbs.data, tbs.size}),
                                 signature));
  _ST_CHECK_DEFER(still_mls_put_vector(plain, sizeof(plain), &size,
                                       application.data, application.size));
  _ST_CHECK_DEFER(still_mls_put_vector(plain, sizeof(plain), &size, signature,
                                       sizeof(signature)));
  _ST_CHECK_DEFER(
      _mls_private_ratchet(state, group->local.leaf, generation, &keys));
  _ST_CHECK_DEFER(_mls_private_protect(group, state, generation, &keys,
                                       ((still_mls_span_t){plain, size}), out));

defer:
  OPENSSL_cleanse(&keys, sizeof(keys));
  OPENSSL_cleanse(plain, size);
  OPENSSL_cleanse(tbs.data, tbs.size);

  return _st_result;
}

still_status_code_t still_mls_private_open(const still_mls_group_t       *group,
                                           still_mls_application_state_t *state,
                                           still_mls_span_t               wire,
                                           still_mls_private_content_t   *out) {
  if (!still_mls_group_active(group) || !state || !out || !wire.data ||
      wire.size > STILL_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX)
    return STILL_ERR_INVALID;

  still_mls_private_frame_t frame;
  _ST_CHECK_RETURN(_mls_private_frame(group, wire, &frame));

  uint8_t        sender[ST_MLS_SENDER_SIZE];
  const uint8_t *encoded = sender;
  _ST_CHECK_RETURN(_mls_private_sender_data(false, state, frame.ciphertext,
                                            frame.sender_aad, frame.sender_data,
                                            sender, sizeof(sender)));
  size_t   pos = 0;
  uint32_t leaf, generation;
  STILL_DECODE_U32_BE_RETURN(encoded, sizeof(sender), pos, leaf);
  STILL_DECODE_U32_BE_RETURN(encoded, sizeof(sender), pos, generation);
  if (leaf >= group->tree.leaf_count || !group->tree.leaves[leaf].size)
    return STILL_ERR_INVALID;

  still_mls_message_key_t keys;
  still_mls_buffer_t      plain;
  plain.size = frame.ciphertext.size - ST_MLS_TAG_SIZE;
  still_status_code_t _st_result = STILL_OK;
  _ST_CHECK_DEFER(_mls_private_ratchet(state, leaf, generation, &keys));
  for (size_t i = 0; i < ST_MLS_REUSE_GUARD; i++)
    keys.nonce[i] ^= sender[pos + i];

  _ST_CHECK_DEFER(still_mls_aead_with_aad(false, keys.key, keys.nonce,
                                          frame.content_aad, frame.ciphertext,
                                          plain.data, sizeof(plain.data)));
  _ST_CHECK_DEFER(_mls_private_verify(
      group, &frame, leaf, ((still_mls_span_t){plain.data, plain.size}), out));

defer:
  OPENSSL_cleanse(&keys, sizeof(keys));
  OPENSSL_cleanse(plain.data, plain.size);

  return _st_result;
}
