#include "mls_group.h"
#include <faith-proto/codec/helpers.h>
#include <openssl/crypto.h>
#include <string.h>

#define FH_MLS_CONTENT_PROPOSAL 2u
#define FH_MLS_CONTENT_COMMIT   3u

static const uint8_t       zero[FAITH_MLS_KEY_SIZE];
static const faith_mls_span_t empty;

static faith_mls_span_t       _mls_group_group_id(const faith_mls_group_t *group);
static faith_mls_span_t       _mls_group_confirmed(const faith_mls_group_t *group);
static faith_mls_span_t       _mls_group_buf(const faith_mls_buffer_t *buffer);
static faith_status_code_t _mls_group_context(const faith_mls_group_t *old,
                                    const faith_mls_tree_t *tree, uint64_t epoch,
                                    faith_mls_buffer_t *out);
static faith_status_code_t _mls_group_frame(const faith_mls_group_t *group, uint8_t type,
                                  faith_mls_buffer_t *out);
static faith_status_code_t _mls_group_read_frame(const faith_mls_group_t *group,
                                       faith_mls_span_t wire, uint8_t type,
                                       size_t *pos, uint32_t *sender);
static faith_status_code_t _mls_group_auth(const faith_mls_group_t *group,
                                 faith_mls_span_t wire, uint8_t type,
                                 size_t body_end, uint32_t sender,
                                 faith_mls_public_auth_t *out);
static faith_status_code_t _mls_group_valid_proposal(const faith_mls_group_t    *group,
                                           const faith_mls_proposal_t *proposal,
                                           uint64_t                 now);
static faith_status_code_t _mls_group_proposal_wire(const faith_mls_group_t    *group,
                                          const faith_mls_proposal_t *proposal,
                                          faith_mls_buffer_t         *out,
                                          uint8_t                 *reference);
static faith_status_code_t _mls_group_list_encode(const faith_mls_proposal_t *proposals,
                                        size_t count, uint32_t references,
                                        uint32_t sender, faith_mls_buffer_t *out);
static faith_status_code_t _mls_group_list_decode(faith_mls_span_t list, uint32_t sender,
                                        const faith_mls_proposal_t *cache,
                                        size_t                   cache_count,
                                        faith_mls_proposal_t       *out,
                                        size_t                  *out_count);
static bool _mls_group_requires_path(const faith_mls_proposal_t *proposals, size_t count);
static faith_status_code_t
_mls_group_advance(const faith_mls_group_t *old, faith_mls_span_t frame,
         const uint8_t *signature, const uint8_t *commit, faith_mls_group_t *next,
         uint8_t *joiner, uint8_t *welcome, uint8_t *confirmation);
static faith_status_code_t
_mls_group_use_local_update(const faith_mls_tree_t *tree, const faith_mls_proposal_t *proposals,
                  size_t count, const faith_mls_local_update_t *update,
                  faith_mls_private_tree_t *local);

static faith_mls_span_t _mls_group_group_id(const faith_mls_group_t *group) {
  return (faith_mls_span_t){group->id.bytes, sizeof(group->id.bytes)};
}

static faith_mls_span_t _mls_group_confirmed(const faith_mls_group_t *group) {
  return (faith_mls_span_t){group->confirmed,
                         group->epoch ? FAITH_MLS_KEY_SIZE : 0};
}

static faith_mls_span_t _mls_group_buf(const faith_mls_buffer_t *buffer) {
  return (faith_mls_span_t){buffer->data, buffer->size};
}

static faith_status_code_t _mls_group_context(const faith_mls_group_t *old,
                                    const faith_mls_tree_t *tree, uint64_t epoch,
                                    faith_mls_buffer_t *out) {
  uint8_t hash[FAITH_MLS_KEY_SIZE];
  _FH_CHECK_RETURN(faith_mls_tree_hash(tree, faith_mls_tree_root(tree), hash));

  const faith_mls_context_t context = {.group_id = _mls_group_group_id(old),
                                    .epoch = epoch,
                                    .tree_hash = {hash, sizeof(hash)},
                                    .confirmed = _mls_group_confirmed(old)};
  out->size = 0;

  return faith_mls_context_encode(&context, out);
}

static faith_status_code_t _mls_group_frame(const faith_mls_group_t *group, uint8_t type,
                                  faith_mls_buffer_t *out) {
  const faith_mls_public_header_t header = {.group_id = _mls_group_group_id(group),
                                         .epoch = group->epoch,
                                         .sender = group->local.leaf,
                                         .type = type};
  out->size = 0;

  return faith_mls_public_header_encode(&header, out);
}

static faith_status_code_t _mls_group_read_frame(const faith_mls_group_t *group,
                                       faith_mls_span_t wire, uint8_t type,
                                       size_t *pos, uint32_t *sender) {
  if (wire.size > FAITH_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX)
    return FAITH_ERR_OVERFLOW;

  faith_mls_public_header_t header;
  _FH_CHECK_RETURN(
      faith_mls_public_header_decode(wire.data, wire.size, pos, &header));

  if (header.type != type || header.group_id.size != sizeof(group->id.bytes) ||
      memcmp(header.group_id.data, group->id.bytes, sizeof(group->id.bytes)) ||
      header.epoch != group->epoch || header.sender >= group->tree.leaf_count ||
      !group->tree.leaves[header.sender].size)
    return FAITH_ERR_INVALID;

  *sender = header.sender;

  return FAITH_OK;
}

static faith_status_code_t _mls_group_auth(const faith_mls_group_t *group,
                                 faith_mls_span_t wire, uint8_t type,
                                 size_t body_end, uint32_t sender,
                                 faith_mls_public_auth_t *out) {
  faith_mls_buffer_t context;
  _FH_CHECK_RETURN(faith_mls_group_context(group, group->epoch, &context));

  return faith_mls_public_auth_verify(
      wire.data, wire.size, body_end, type, _mls_group_buf(&context), group->secret,
      faith_mls_leaf_signature_key(&group->tree.leaves[sender]), out);
}

static faith_status_code_t _mls_group_valid_proposal(const faith_mls_group_t    *group,
                                           const faith_mls_proposal_t *proposal,
                                           uint64_t                 now) {
  uint32_t target = UINT32_MAX;
  if (proposal->type == FH_MLS_PROPOSAL_UPDATE) {
    target = proposal->sender;
  } else if (proposal->type == FH_MLS_PROPOSAL_REMOVE) {
    target = proposal->body.remove;
  }

  /* another member can update or remove this leaf */
  uint32_t committer = 0;
  while (committer < group->tree.leaf_count &&
         (committer == target || !group->tree.leaves[committer].size))
    committer++;

  if (committer == group->tree.leaf_count)
    return FAITH_ERR_INVALID;

  faith_mls_tree_t            unused;
  faith_mls_proposal_result_t changes;

  return faith_mls_apply_proposals(&group->tree, _mls_group_group_id(group), committer,
                                proposal, 1, now, &unused, &changes);
}

static faith_status_code_t _mls_group_proposal_wire(const faith_mls_group_t    *group,
                                          const faith_mls_proposal_t *proposal,
                                          faith_mls_buffer_t         *out,
                                          uint8_t                 *reference) {
  faith_mls_buffer_t context;
  uint8_t         signature[FAITH_ED25519_SIGNATURE_SIZE];
  _FH_CHECK_RETURN(faith_mls_group_context(group, group->epoch, &context));
  _FH_CHECK_RETURN(_mls_group_frame(group, FH_MLS_CONTENT_PROPOSAL, out));
  _FH_CHECK_RETURN(faith_mls_proposal_encode(proposal, out));
  _FH_CHECK_RETURN(
      faith_mls_public_sign(_mls_group_buf(out), _mls_group_buf(&context), group->signing, signature));
  _FH_CHECK_RETURN(faith_mls_public_auth_encode(out, _mls_group_buf(&context), group->secret,
                                             signature, NULL));

  if (reference) {
    const faith_mls_span_t authenticated = {
        out->data + 2, out->size - 2 - (1 + FAITH_MLS_KEY_SIZE)};
    _FH_CHECK_RETURN(faith_mls_proposal_ref(authenticated, reference));
  }

  return FAITH_OK;
}

static faith_status_code_t _mls_group_list_encode(const faith_mls_proposal_t *proposals,
                                        size_t count, uint32_t references,
                                        uint32_t sender, faith_mls_buffer_t *out) {
  faith_mls_buffer_t list;
  list.size = 0;

  for (size_t i = 0; i < count; i++) {
    const faith_mls_proposal_t *proposal = &proposals[i];
    const uint8_t            kind = references & (UINT32_C(1) << i) ? 2 : 1;
    FAITH_APPEND_RETURN(list.data, sizeof(list.data), list.size, &kind, 1);

    if (kind == 2) {
      if (!memcmp(proposal->reference, zero, sizeof(proposal->reference)))
        return FAITH_ERR_INVALID;

      _FH_CHECK_RETURN(faith_mls_put_vector(list.data, sizeof(list.data),
                                         &list.size, proposal->reference,
                                         sizeof(proposal->reference)));
    } else {
      if (proposal->sender != sender ||
          proposal->type == FH_MLS_PROPOSAL_UPDATE)
        return FAITH_ERR_INVALID;

      _FH_CHECK_RETURN(faith_mls_proposal_encode(proposal, &list));
    }
  }

  return faith_mls_put_vector(out->data, sizeof(out->data), &out->size, list.data,
                           list.size);
}

static faith_status_code_t _mls_group_list_decode(faith_mls_span_t list, uint32_t sender,
                                        const faith_mls_proposal_t *cache,
                                        size_t                   cache_count,
                                        faith_mls_proposal_t       *out,
                                        size_t                  *out_count) {
  size_t count = 0;
  for (size_t pos = 0; pos < list.size; count++) {
    if (count == FAITH_MLS_PROPOSALS_MAX)
      return FAITH_ERR_OVERFLOW;

    uint8_t kind;
    FAITH_DECODE_RETURN(list.data, list.size, pos, &kind, 1);

    if (kind == 1) {
      _FH_CHECK_RETURN(faith_mls_proposal_decode(list.data, list.size, &pos,
                                              sender, &out[count]));

      if (out[count].type == FH_MLS_PROPOSAL_UPDATE)
        return FAITH_ERR_INVALID;

      continue;
    }

    if (kind != 2)
      return FAITH_ERR_INVALID;

    const uint8_t *reference;
    size_t         len;
    FAITH_DECODE_MLS_VECTOR_RETURN(list.data, list.size, pos, reference, len);

    if (len != FAITH_MLS_KEYPACKAGE_REF_SIZE)
      return FAITH_ERR_INVALID;

    size_t found = 0;
    while (found < cache_count &&
           memcmp(reference, cache[found].reference, len))
      found++;

    if (found == cache_count)
      return FAITH_ERR_NOT_FOUND;

    out[count] = cache[found];
  }

  *out_count = count;

  return FAITH_OK;
}

static bool _mls_group_requires_path(const faith_mls_proposal_t *proposals, size_t count) {
  if (!count)
    return true;

  for (size_t i = 0; i < count; i++) {
    if (proposals[i].type != FH_MLS_PROPOSAL_ADD)
      return true;
  }

  return false;
}

static faith_status_code_t
_mls_group_advance(const faith_mls_group_t *old, faith_mls_span_t frame,
         const uint8_t *signature, const uint8_t *commit, faith_mls_group_t *next,
         uint8_t *joiner, uint8_t *welcome, uint8_t *confirmation) {
  const faith_mls_span_t prior = {old->interim, sizeof(old->interim)};
  next->epoch = old->epoch + 1;
  _FH_CHECK_RETURN(
      faith_mls_confirmed_hash(prior, frame, signature, next->confirmed));

  faith_mls_buffer_t context;
  _FH_CHECK_RETURN(faith_mls_group_context(next, next->epoch, &context));
  uint8_t             init[FAITH_MLS_KEY_SIZE];
  faith_status_code_t _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(
      faith_mls_derive(old->secret, "init", empty, init, sizeof(init)));
  _FH_CHECK_DEFER(faith_mls_joiner_secret(init, commit, _mls_group_buf(&context), joiner));
  _FH_CHECK_DEFER(faith_mls_epoch_secrets(joiner, zero, _mls_group_buf(&context),
                                       next->secret, welcome));
  _FH_CHECK_DEFER(
      faith_mls_confirmation(next->secret, _mls_group_confirmed(next), confirmation));
  _FH_CHECK_DEFER(
      faith_mls_interim_hash(_mls_group_confirmed(next), confirmation, next->interim));

defer:
  OPENSSL_cleanse(init, sizeof(init));

  return _fh_result;
}

static faith_status_code_t
_mls_group_use_local_update(const faith_mls_tree_t *tree, const faith_mls_proposal_t *proposals,
                  size_t count, const faith_mls_local_update_t *update,
                  faith_mls_private_tree_t *local) {
  for (size_t i = 0; i < count; i++) {
    if (proposals[i].type != FH_MLS_PROPOSAL_UPDATE ||
        proposals[i].sender != local->leaf)
      continue;

    if (!update || memcmp(update->reference, proposals[i].reference,
                          sizeof(update->reference)))
      return FAITH_ERR_NOT_FOUND;

    return faith_mls_private_init(tree, local->leaf, update->private_key, local);
  }

  return FAITH_OK;
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

faith_status_code_t faith_mls_group_create(const faith_conversation_id_t *id,
                                        const faith_mls_join_key_t       *key,
                                        faith_mls_group_t                *out) {
  if (!id || !key || !out)
    return FAITH_ERR_INVALID;

  faith_mls_group_t      staged = {.id = *id};
  faith_mls_leaf_t       leaf;
  uint32_t            index;
  uint8_t             tag[FAITH_MLS_KEY_SIZE];
  faith_status_code_t _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(faith_mls_package_leaf(key->package, &leaf));
  _FH_CHECK_DEFER(faith_mls_leaf_verify(&leaf, _mls_group_group_id(&staged), 0));
  _FH_CHECK_DEFER(faith_mls_tree_add(&staged.tree, &leaf, &index));
  _FH_CHECK_DEFER(
      faith_mls_private_init(&staged.tree, index, key->leaf, &staged.local));
  _FH_CHECK_DEFER(faith_random_bytes(staged.secret, sizeof(staged.secret)));
  _FH_CHECK_DEFER(faith_mls_confirmation(staged.secret, empty, tag));
  _FH_CHECK_DEFER(faith_mls_interim_hash(empty, tag, staged.interim));
  memcpy(staged.signing, key->signing, sizeof(staged.signing));
  *out = staged;

defer:
  OPENSSL_cleanse(&staged, sizeof(staged));

  return _fh_result;
}

faith_status_code_t faith_mls_group_context(const faith_mls_group_t *group,
                                         uint64_t epoch, faith_mls_buffer_t *out) {
  if (!group || !out || !group->tree.leaf_count)
    return FAITH_ERR_INVALID;

  return _mls_group_context(group, &group->tree, epoch, out);
}

bool faith_mls_group_active(const faith_mls_group_t *group) {
  return group && group->local.leaf < FH_MLS_TREE_LEAVES &&
         (group->local.known & (UINT64_C(1) << (2 * group->local.leaf))) &&
         faith_mls_tree_key(&group->tree, 2 * group->local.leaf);
}

faith_status_code_t
faith_mls_group_send_proposal(const faith_mls_group_t    *group,
                           const faith_mls_proposal_t *proposal, uint64_t now,
                           faith_mls_buffer_t *out) {
  if (!faith_mls_group_active(group) || !proposal || !out ||
      proposal->sender != group->local.leaf)
    return FAITH_ERR_INVALID;

  _FH_CHECK_RETURN(_mls_group_valid_proposal(group, proposal, now));

  return _mls_group_proposal_wire(group, proposal, out, NULL);
}

faith_status_code_t
faith_mls_group_update_proposal(const faith_mls_group_t *group, faith_mls_buffer_t *out,
                             faith_mls_local_update_t *update) {
  if (!faith_mls_group_active(group) || !out || !update)
    return FAITH_ERR_INVALID;

  faith_mls_local_update_t pending;
  faith_mls_proposal_t     proposal = {.type = FH_MLS_PROPOSAL_UPDATE,
                                    .sender = group->local.leaf};
  faith_status_code_t   _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(
      faith_random_bytes(pending.private_key, sizeof(pending.private_key)));
  _FH_CHECK_DEFER(faith_mls_leaf_update(
      &group->tree, proposal.sender, _mls_group_group_id(group), group->signing,
      pending.private_key, &proposal.body.update));
  _FH_CHECK_DEFER(_mls_group_proposal_wire(group, &proposal, out, pending.reference));
  *update = pending;

defer:
  OPENSSL_cleanse(&pending, sizeof(pending));

  return _fh_result;
}

faith_status_code_t faith_mls_group_read_proposal(const faith_mls_group_t *group,
