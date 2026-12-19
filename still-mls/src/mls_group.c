#include "mls_group.h"
#include <still-proto/codec/helpers.h>
#include <openssl/crypto.h>
#include <string.h>

#define ST_MLS_CONTENT_PROPOSAL 2u
#define ST_MLS_CONTENT_COMMIT   3u

static const uint8_t          zero[STILL_MLS_KEY_SIZE];
static const still_mls_span_t empty;

static still_mls_span_t    _mls_group_id(const still_mls_group_t *group);
static still_mls_span_t    _mls_group_confirmed(const still_mls_group_t *group);
static still_mls_span_t    _mls_group_buf(const still_mls_buffer_t *buffer);
static still_status_code_t _mls_group_context(const still_mls_group_t *old,
                                              const still_mls_tree_t  *tree,
                                              uint64_t                 epoch,
                                              still_mls_buffer_t      *out);
static still_status_code_t _mls_group_frame(const still_mls_group_t *group,
                                            uint8_t                  type,
                                            still_mls_buffer_t      *out);
static still_status_code_t _mls_group_read_frame(const still_mls_group_t *group,
                                                 still_mls_span_t         wire,
                                                 uint8_t type, size_t *pos,
                                                 uint32_t *sender);
static still_status_code_t _mls_group_auth(const still_mls_group_t *group,
                                           still_mls_span_t wire, uint8_t type,
                                           size_t body_end, uint32_t sender,
                                           still_mls_public_auth_t *out);
static still_status_code_t
_mls_group_valid_proposal(const still_mls_group_t    *group,
                          const still_mls_proposal_t *proposal, uint64_t now);
static still_status_code_t
_mls_group_proposal_wire(const still_mls_group_t    *group,
                         const still_mls_proposal_t *proposal,
                         still_mls_buffer_t *out, uint8_t *reference);
static still_status_code_t
_mls_group_list_encode(const still_mls_proposal_t *proposals, size_t count,
                       uint32_t references, uint32_t sender,
                       still_mls_buffer_t *out);
static still_status_code_t
            _mls_group_list_decode(still_mls_span_t list, uint32_t sender,
                                   const still_mls_proposal_t *cache, size_t cache_count,
                                   still_mls_proposal_t *out, size_t *out_count);
static bool _mls_group_requires_path(const still_mls_proposal_t *proposals,
                                     size_t                      count);
static still_status_code_t
_mls_group_advance(const still_mls_group_t *old, still_mls_span_t frame,
                   const uint8_t *signature, const uint8_t *commit,
                   still_mls_group_t *next, uint8_t *joiner, uint8_t *welcome,
                   uint8_t *confirmation);
static still_status_code_t
_mls_group_use_local_update(const still_mls_tree_t     *tree,
                            const still_mls_proposal_t *proposals, size_t count,
                            const still_mls_local_update_t *update,
                            still_mls_private_tree_t       *local);

static still_mls_span_t _mls_group_id(const still_mls_group_t *group) {
  return (still_mls_span_t){group->id.bytes, sizeof(group->id.bytes)};
}

static still_mls_span_t _mls_group_confirmed(const still_mls_group_t *group) {
  return (still_mls_span_t){group->confirmed,
                            group->epoch ? STILL_MLS_KEY_SIZE : 0};
}

static still_mls_span_t _mls_group_buf(const still_mls_buffer_t *buffer) {
  return (still_mls_span_t){buffer->data, buffer->size};
}

static still_status_code_t _mls_group_context(const still_mls_group_t *old,
                                              const still_mls_tree_t  *tree,
                                              uint64_t                 epoch,
                                              still_mls_buffer_t      *out) {
  uint8_t hash[STILL_MLS_KEY_SIZE];
  _ST_CHECK_RETURN(still_mls_tree_hash(tree, still_mls_tree_root(tree), hash));

  const still_mls_context_t context = {.group_id = _mls_group_id(old),
                                       .epoch = epoch,
                                       .tree_hash = {hash, sizeof(hash)},
                                       .confirmed = _mls_group_confirmed(old)};
  out->size = 0;

  return still_mls_context_encode(&context, out);
}

static still_status_code_t _mls_group_frame(const still_mls_group_t *group,
                                            uint8_t                  type,
                                            still_mls_buffer_t      *out) {
  const still_mls_public_header_t header = {.group_id = _mls_group_id(group),
                                            .epoch = group->epoch,
                                            .sender = group->local.leaf,
                                            .type = type};
  out->size = 0;

  return still_mls_public_header_encode(&header, out);
}

static still_status_code_t _mls_group_read_frame(const still_mls_group_t *group,
                                                 still_mls_span_t         wire,
                                                 uint8_t type, size_t *pos,
                                                 uint32_t *sender) {
  if (wire.size > STILL_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX)
    return STILL_ERR_OVERFLOW;

  still_mls_public_header_t header;
  _ST_CHECK_RETURN(
      still_mls_public_header_decode(wire.data, wire.size, pos, &header));

  if (header.type != type || header.group_id.size != sizeof(group->id.bytes) ||
      memcmp(header.group_id.data, group->id.bytes, sizeof(group->id.bytes)) ||
      header.epoch != group->epoch || header.sender >= group->tree.leaf_count ||
      !group->tree.leaves[header.sender].size)
    return STILL_ERR_INVALID;

  *sender = header.sender;

  return STILL_OK;
}

static still_status_code_t _mls_group_auth(const still_mls_group_t *group,
                                           still_mls_span_t wire, uint8_t type,
                                           size_t body_end, uint32_t sender,
                                           still_mls_public_auth_t *out) {
  still_mls_buffer_t context;
  _ST_CHECK_RETURN(still_mls_group_context(group, group->epoch, &context));

  return still_mls_public_auth_verify(
      wire.data, wire.size, body_end, type, _mls_group_buf(&context),
      group->membership,
      still_mls_leaf_signature_key(&group->tree.leaves[sender]), out);
}

static still_status_code_t
_mls_group_valid_proposal(const still_mls_group_t    *group,
                          const still_mls_proposal_t *proposal, uint64_t now) {
  uint32_t target = UINT32_MAX;
  if (proposal->type == ST_MLS_PROPOSAL_UPDATE) {
    target = proposal->sender;
  } else if (proposal->type == ST_MLS_PROPOSAL_REMOVE) {
    target = proposal->body.remove;
  }

  /* another member can update or remove this leaf */
  uint32_t committer = 0;
  while (committer < group->tree.leaf_count &&
         (committer == target || !group->tree.leaves[committer].size))
    committer++;

  if (committer == group->tree.leaf_count)
    return STILL_ERR_INVALID;

  still_mls_tree_t            unused;
  still_mls_proposal_result_t changes;

  return still_mls_apply_proposals(&group->tree, _mls_group_id(group),
                                   committer, proposal, 1, now, &unused,
                                   &changes);
}

static still_status_code_t
_mls_group_proposal_wire(const still_mls_group_t    *group,
                         const still_mls_proposal_t *proposal,
                         still_mls_buffer_t *out, uint8_t *reference) {
  still_mls_buffer_t context;
  uint8_t            signature[STILL_ED25519_SIGNATURE_SIZE];
  _ST_CHECK_RETURN(still_mls_group_context(group, group->epoch, &context));
  _ST_CHECK_RETURN(_mls_group_frame(group, ST_MLS_CONTENT_PROPOSAL, out));
  _ST_CHECK_RETURN(still_mls_proposal_encode(proposal, out));
  _ST_CHECK_RETURN(still_mls_public_sign(_mls_group_buf(out),
                                         _mls_group_buf(&context),
                                         group->signing, signature));
  _ST_CHECK_RETURN(still_mls_public_auth_encode(
      out, _mls_group_buf(&context), group->membership, signature, NULL));

  if (reference) {
    const still_mls_span_t authenticated = {
        out->data + 2, out->size - 2 - (1 + STILL_MLS_KEY_SIZE)};
    _ST_CHECK_RETURN(still_mls_proposal_ref(authenticated, reference));
  }

  return STILL_OK;
}

static still_status_code_t
_mls_group_list_encode(const still_mls_proposal_t *proposals, size_t count,
                       uint32_t references, uint32_t sender,
                       still_mls_buffer_t *out) {
  still_mls_buffer_t list;
  list.size = 0;

  for (size_t i = 0; i < count; i++) {
    const still_mls_proposal_t *proposal = &proposals[i];
    const uint8_t               kind = references & (UINT32_C(1) << i) ? 2 : 1;
    STILL_APPEND_RETURN(list.data, sizeof(list.data), list.size, &kind, 1);

    if (kind == 2) {
      if (!memcmp(proposal->reference, zero, sizeof(proposal->reference)))
        return STILL_ERR_INVALID;

      _ST_CHECK_RETURN(still_mls_put_vector(list.data, sizeof(list.data),
                                            &list.size, proposal->reference,
                                            sizeof(proposal->reference)));
    } else {
      if (proposal->sender != sender ||
          proposal->type == ST_MLS_PROPOSAL_UPDATE)
        return STILL_ERR_INVALID;

      _ST_CHECK_RETURN(still_mls_proposal_encode(proposal, &list));
    }
  }

  return still_mls_put_vector(out->data, sizeof(out->data), &out->size,
                              list.data, list.size);
}

static still_status_code_t
_mls_group_list_decode(still_mls_span_t list, uint32_t sender,
                       const still_mls_proposal_t *cache, size_t cache_count,
                       still_mls_proposal_t *out, size_t *out_count) {
  size_t count = 0;
  for (size_t pos = 0; pos < list.size; count++) {
    if (count == STILL_MLS_PROPOSALS_MAX)
      return STILL_ERR_OVERFLOW;

    uint8_t kind;
    STILL_DECODE_RETURN(list.data, list.size, pos, &kind, 1);

    if (kind == 1) {
      _ST_CHECK_RETURN(still_mls_proposal_decode(list.data, list.size, &pos,
                                                 sender, &out[count]));

      if (out[count].type == ST_MLS_PROPOSAL_UPDATE)
        return STILL_ERR_INVALID;

      continue;
    }

    if (kind != 2)
      return STILL_ERR_INVALID;

    const uint8_t *reference;
    size_t         len;
    STILL_DECODE_MLS_VECTOR_RETURN(list.data, list.size, pos, reference, len);

    if (len != STILL_MLS_KEYPACKAGE_REF_SIZE)
      return STILL_ERR_INVALID;

    size_t found = 0;
    while (found < cache_count &&
           memcmp(reference, cache[found].reference, len))
      found++;

    if (found == cache_count)
      return STILL_ERR_NOT_FOUND;

    out[count] = cache[found];
  }

  *out_count = count;

  return STILL_OK;
}

static bool _mls_group_requires_path(const still_mls_proposal_t *proposals,
                                     size_t                      count) {
  if (!count)
    return true;

  for (size_t i = 0; i < count; i++) {
    if (proposals[i].type != ST_MLS_PROPOSAL_ADD)
      return true;
  }

  return false;
}

static still_status_code_t
_mls_group_advance(const still_mls_group_t *old, still_mls_span_t frame,
                   const uint8_t *signature, const uint8_t *commit,
                   still_mls_group_t *next, uint8_t *joiner, uint8_t *welcome,
                   uint8_t *confirmation) {
  const still_mls_span_t prior = {old->interim, sizeof(old->interim)};
  next->epoch = old->epoch + 1;
  _ST_CHECK_RETURN(
      still_mls_confirmed_hash(prior, frame, signature, next->confirmed));

  still_mls_buffer_t context;
  _ST_CHECK_RETURN(
      _mls_group_context(next, &next->tree, next->epoch, &context));
  uint8_t             epoch[STILL_MLS_KEY_SIZE];
  still_status_code_t _st_result = STILL_OK;
  _ST_CHECK_DEFER(still_mls_joiner_secret(old->init_secret, commit,
                                          _mls_group_buf(&context), joiner));
  _ST_CHECK_DEFER(still_mls_epoch_secrets(
      joiner, zero, _mls_group_buf(&context), epoch, welcome));
  _ST_CHECK_DEFER(
      still_mls_confirmation(epoch, _mls_group_confirmed(next), confirmation));
  _ST_CHECK_DEFER(still_mls_interim_hash(_mls_group_confirmed(next),
                                         confirmation, next->interim));
  _ST_CHECK_DEFER(still_mls_group_set_epoch_keys(next, epoch));

defer:
  OPENSSL_cleanse(epoch, sizeof(epoch));

  return _st_result;
}

static still_status_code_t
_mls_group_use_local_update(const still_mls_tree_t     *tree,
                            const still_mls_proposal_t *proposals, size_t count,
                            const still_mls_local_update_t *update,
                            still_mls_private_tree_t       *local) {
  for (size_t i = 0; i < count; i++) {
    if (proposals[i].type != ST_MLS_PROPOSAL_UPDATE ||
        proposals[i].sender != local->leaf)
      continue;

    if (!update || memcmp(update->reference, proposals[i].reference,
                          sizeof(update->reference)))
      return STILL_ERR_NOT_FOUND;

    return still_mls_private_init(tree, local->leaf, update->private_key,
                                  local);
  }

  return STILL_OK;
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t
still_mls_group_set_epoch_keys(still_mls_group_t *group,
                               const uint8_t      epoch[STILL_MLS_KEY_SIZE]) {
  _ST_CHECK_RETURN(still_mls_derive(epoch, "init", empty, group->init_secret,
                                    sizeof(group->init_secret)));
  _ST_CHECK_RETURN(still_mls_derive(epoch, "membership", empty,
                                    group->membership,
                                    sizeof(group->membership)));

  _ST_CHECK_RETURN(still_mls_tree_hash(
      &group->tree, still_mls_tree_root(&group->tree), group->tree_hash));

  return still_mls_secret_tree_init(&group->application, &group->tree, epoch);
}

still_status_code_t still_mls_group_create(const still_conversation_id_t *id,
                                           const still_mls_join_key_t    *key,
                                           still_mls_group_t             *out) {
  if (!id || !key || !out)
    return STILL_ERR_INVALID;

  still_mls_group_t   staged = {.id = *id};
  still_mls_leaf_t    leaf;
  uint32_t            index;
  uint8_t             tag[STILL_MLS_KEY_SIZE], epoch[STILL_MLS_KEY_SIZE];
  still_status_code_t _st_result = STILL_OK;
  _ST_CHECK_DEFER(still_mls_package_leaf(
      ((still_mls_span_t){key->package, sizeof(key->package)}), &leaf));
  _ST_CHECK_DEFER(still_mls_leaf_verify(&leaf, _mls_group_id(&staged), 0));
  _ST_CHECK_DEFER(still_mls_tree_add(&staged.tree, &leaf, &index));
  _ST_CHECK_DEFER(
      still_mls_private_init(&staged.tree, index, key->leaf, &staged.local));
  _ST_CHECK_DEFER(still_random_bytes(epoch, sizeof(epoch)));
  _ST_CHECK_DEFER(still_mls_confirmation(epoch, empty, tag));
  _ST_CHECK_DEFER(still_mls_interim_hash(empty, tag, staged.interim));
  _ST_CHECK_DEFER(still_mls_group_set_epoch_keys(&staged, epoch));
  memcpy(staged.signing, key->signing, sizeof(staged.signing));
  *out = staged;

defer:
  OPENSSL_cleanse(epoch, sizeof(epoch));
  OPENSSL_cleanse(&staged, sizeof(staged));

  return _st_result;
}

still_status_code_t still_mls_group_context(const still_mls_group_t *group,
                                            uint64_t                 epoch,
                                            still_mls_buffer_t      *out) {
  if (!group || !out || !group->tree.leaf_count)
    return STILL_ERR_INVALID;

  const still_mls_context_t context = {
      .group_id = _mls_group_id(group),
      .epoch = epoch,
      .tree_hash = {group->tree_hash, sizeof(group->tree_hash)},
      .confirmed = _mls_group_confirmed(group)};
  out->size = 0;

  return still_mls_context_encode(&context, out);
}

bool still_mls_group_active(const still_mls_group_t *group) {
  return group && group->local.leaf < ST_MLS_TREE_LEAVES &&
         (group->local.known & (UINT64_C(1) << (2 * group->local.leaf))) &&
         still_mls_tree_key(&group->tree, 2 * group->local.leaf);
}

still_status_code_t
still_mls_group_update_proposal(const still_mls_group_t  *group,
                                still_mls_buffer_t       *out,
                                still_mls_local_update_t *update) {
  if (!still_mls_group_active(group) || !out || !update)
    return STILL_ERR_INVALID;

  still_mls_local_update_t pending;
  still_mls_proposal_t     proposal = {.type = ST_MLS_PROPOSAL_UPDATE,
                                       .sender = group->local.leaf};
  still_status_code_t      _st_result = STILL_OK;
  _ST_CHECK_DEFER(
      still_random_bytes(pending.private_key, sizeof(pending.private_key)));
  _ST_CHECK_DEFER(still_mls_leaf_update(
      &group->tree, proposal.sender, _mls_group_id(group), group->signing,
      pending.private_key, &proposal.body.update));
  _ST_CHECK_DEFER(
      _mls_group_proposal_wire(group, &proposal, out, pending.reference));
  *update = pending;

defer:
  OPENSSL_cleanse(&pending, sizeof(pending));

  return _st_result;
}

still_status_code_t
still_mls_group_read_proposal(const still_mls_group_t *group,
                              still_mls_span_t message, uint64_t now,
                              still_mls_proposal_t *out) {
  if (!still_mls_group_active(group) || !out)
    return STILL_ERR_INVALID;

  size_t               pos = 0;
  uint32_t             sender;
  still_mls_proposal_t proposal;
  _ST_CHECK_RETURN(_mls_group_read_frame(
      group, message, ST_MLS_CONTENT_PROPOSAL, &pos, &sender));
  _ST_CHECK_RETURN(still_mls_proposal_decode(message.data, message.size, &pos,
                                             sender, &proposal));
  still_mls_public_auth_t auth;
  _ST_CHECK_RETURN(_mls_group_auth(group, message, ST_MLS_CONTENT_PROPOSAL, pos,
                                   sender, &auth));
  _ST_CHECK_RETURN(_mls_group_valid_proposal(group, &proposal, now));

  const still_mls_span_t authenticated = {message.data + 2,
                                          pos - 2 + auth.serialized.size};
  _ST_CHECK_RETURN(still_mls_proposal_ref(authenticated, proposal.reference));
  *out = proposal;

  return STILL_OK;
}

still_status_code_t still_mls_group_commit(
    const still_mls_group_t *group, const still_mls_proposal_t *proposals,
    size_t count, uint32_t references, uint64_t now, still_mls_commit_t *out) {
  if (!still_mls_group_active(group) || !out || group == &out->next ||
      group->epoch >= INT64_MAX || count > STILL_MLS_PROPOSALS_MAX ||
      (count && !proposals) || (references >> count))
    return STILL_ERR_INVALID;

  still_mls_tree_t            proposed;
  still_mls_proposal_result_t changes;
  const uint32_t              sender = group->local.leaf;
  _ST_CHECK_RETURN(still_mls_apply_proposals(&group->tree, _mls_group_id(group),
                                             sender, proposals, count, now,
                                             &proposed, &changes));
  out->next = *group;
  out->welcome.size = 0;
  still_mls_path_secrets_t path;
  uint8_t                  seed[STILL_MLS_KEY_SIZE], joiner[STILL_MLS_KEY_SIZE],
      welcome[STILL_MLS_KEY_SIZE];
  uint8_t confirmation[STILL_MLS_KEY_SIZE],
      signature[STILL_ED25519_SIGNATURE_SIZE];

  still_mls_buffer_t  context;
  still_status_code_t _st_result = STILL_OK;
  _ST_CHECK_DEFER(_mls_group_frame(group, ST_MLS_CONTENT_COMMIT, &out->commit));
  _ST_CHECK_DEFER(_mls_group_list_encode(proposals, count, references, sender,
                                         &out->commit));
  still_mls_buffer_t *frame = &out->commit;
  const uint8_t       have_path = 1;
  STILL_APPEND_RETURN(frame->data, sizeof(frame->data), frame->size, &have_path,
                      1);
  _ST_CHECK_DEFER(still_random_bytes(seed, sizeof(seed)));
  _ST_CHECK_DEFER(still_mls_path_stage(&proposed, sender, _mls_group_id(group),
                                       group->signing, seed, &out->next.tree,
                                       &out->next.local, &path));

  /* build the path against the proposed tree and prior transcript */
  _ST_CHECK_DEFER(
      _mls_group_context(group, &out->next.tree, group->epoch + 1, &context));
  _ST_CHECK_DEFER(still_mls_path_encode(&proposed, &out->next.tree, sender,
                                        changes.added, _mls_group_buf(&context),
                                        &path, frame->data, sizeof(frame->data),
                                        &frame->size));
  _ST_CHECK_DEFER(still_mls_group_context(group, group->epoch, &context));
  _ST_CHECK_DEFER(still_mls_public_sign(_mls_group_buf(frame),
                                        _mls_group_buf(&context),
                                        group->signing, signature));
  _ST_CHECK_DEFER(_mls_group_advance(
      group, ((still_mls_span_t){frame->data + 2, frame->size - 2}), signature,
      path.commit, &out->next, joiner, welcome, confirmation));
  _ST_CHECK_DEFER(still_mls_public_auth_encode(frame, _mls_group_buf(&context),
                                               group->membership, signature,
                                               confirmation));

  if (frame->size > STILL_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX)
    _ST_RETURN_DEFER(STILL_ERR_OVERFLOW);

  if (changes.added) {
    _ST_CHECK_DEFER(still_mls_welcome_build(
        &out->next, &proposed, proposals, count, &changes, joiner, welcome,
        confirmation, &path, &out->welcome));
  }

defer:
  OPENSSL_cleanse(seed, sizeof(seed));
  OPENSSL_cleanse(joiner, sizeof(joiner));
  OPENSSL_cleanse(welcome, sizeof(welcome));
  OPENSSL_cleanse(&path, sizeof(path));
  if (_st_result != STILL_OK)
    OPENSSL_cleanse(out, sizeof(*out));

  return _st_result;
}

still_status_code_t still_mls_group_apply_commit(
    const still_mls_group_t *group, still_mls_span_t message,
    const still_mls_proposal_t *cache, size_t cache_count,
    const still_mls_local_update_t *update, uint64_t now,
    still_mls_group_t *out) {
  if (!still_mls_group_active(group) || !out || out == group ||
      group->epoch >= INT64_MAX || (cache_count && !cache))
    return STILL_ERR_INVALID;

  size_t   pos = 0;
  uint32_t sender;
  _ST_CHECK_RETURN(_mls_group_read_frame(group, message, ST_MLS_CONTENT_COMMIT,
                                         &pos, &sender));

  if (sender == group->local.leaf)
    return STILL_ERR_ALREADY_EXISTS;

  still_mls_span_t list;
  STILL_DECODE_MLS_VECTOR_RETURN(message.data, message.size, pos, list.data,
                                 list.size);
  uint8_t have_path;
  STILL_DECODE_RETURN(message.data, message.size, pos, &have_path, 1);
  if (have_path > 1)
    return STILL_ERR_INVALID;

  still_mls_update_path_t path;
  if (have_path)
    _ST_CHECK_RETURN(
        still_mls_path_decode(message.data, message.size, &pos, &path));

  still_mls_public_auth_t auth;
  _ST_CHECK_RETURN(_mls_group_auth(group, message, ST_MLS_CONTENT_COMMIT, pos,
                                   sender, &auth));

  still_mls_proposal_t proposals[STILL_MLS_PROPOSALS_MAX];
  size_t               count;
  _ST_CHECK_RETURN(_mls_group_list_decode(list, sender, cache, cache_count,
                                          proposals, &count));
  if (!have_path && _mls_group_requires_path(proposals, count))
    return STILL_ERR_INVALID;

  still_mls_tree_t            proposed;
  still_mls_proposal_result_t changes;
  _ST_CHECK_RETURN(still_mls_apply_proposals(&group->tree, _mls_group_id(group),
                                             sender, proposals, count, now,
                                             &proposed, &changes));

  still_mls_group_t        next = *group;
  still_mls_private_tree_t local = group->local;
  uint8_t commit[STILL_MLS_KEY_SIZE] = {0}, joiner[STILL_MLS_KEY_SIZE],
          confirmed_tag[STILL_MLS_KEY_SIZE];
  const still_mls_span_t framed = {message.data + 2, pos - 2};
  still_status_code_t    _st_result = STILL_OK;

  if (have_path) {
    _ST_CHECK_DEFER(still_mls_path_merge(&proposed, sender, changes.added,
                                         _mls_group_id(group), &path,
                                         &next.tree));
  } else {
    next.tree = proposed;
  }

  if (changes.removed & (UINT32_C(1) << local.leaf)) {
    /* removed members can read the Commit before erasing their state */
    OPENSSL_cleanse(&next.local, sizeof(next.local));
    OPENSSL_cleanse(next.init_secret, sizeof(next.init_secret));
    OPENSSL_cleanse(next.membership, sizeof(next.membership));
    OPENSSL_cleanse(&next.application, sizeof(next.application));
    OPENSSL_cleanse(next.signing, sizeof(next.signing));
    next.epoch++;
    _ST_CHECK_DEFER(still_mls_confirmed_hash(
        ((still_mls_span_t){group->interim, sizeof(group->interim)}), framed,
        auth.signature, next.confirmed));
    _ST_CHECK_DEFER(still_mls_interim_hash(_mls_group_confirmed(&next),
                                           auth.confirmation, next.interim));
  } else {
    still_mls_private_prune(&group->tree, &proposed, &local);
    _ST_CHECK_DEFER(_mls_group_use_local_update(&proposed, proposals, count,
                                                update, &local));

    if (have_path) {
      still_mls_buffer_t context;
      _ST_CHECK_DEFER(
          _mls_group_context(group, &next.tree, group->epoch + 1, &context));
      _ST_CHECK_DEFER(still_mls_path_open(
          &proposed, &next.tree, sender, changes.added,
          _mls_group_buf(&context), &path, &local, &next.local, commit));
    } else {
      next.local = local;
    }

    _ST_CHECK_DEFER(_mls_group_advance(group, framed, auth.signature, commit,
                                       &next, joiner, NULL, confirmed_tag));
    if (CRYPTO_memcmp(confirmed_tag, auth.confirmation, sizeof(confirmed_tag)))
      _ST_RETURN_DEFER(STILL_ERR_CRYPTO);
  }

  *out = next;

defer:
  OPENSSL_cleanse(commit, sizeof(commit));
  OPENSSL_cleanse(joiner, sizeof(joiner));
  OPENSSL_cleanse(&next, sizeof(next));
  OPENSSL_cleanse(&local, sizeof(local));

  return _st_result;
}
