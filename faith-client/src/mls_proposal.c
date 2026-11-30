#include "mls_proposal.h"
#include <faith-proto/codec/helpers.h>
#include <string.h>

static const uint8_t package_header[] = {0, FAITH_MLS_VERSION, 0, 5};

static bool _mls_proposal_same_credential(const faith_mls_leaf_t *a, const faith_mls_leaf_t *b);
static faith_status_code_t _mls_proposal_batch_targets(const faith_mls_tree_t      *tree,
                                          uint32_t                  committer,
                                          const faith_mls_proposal_t  *proposals,
                                          size_t                    count,
                                          faith_mls_proposal_result_t *result);
static faith_status_code_t _mls_proposal_add(faith_mls_tree_t           *tree,
                                const faith_mls_proposal_t *proposal, uint64_t now,
                                uint32_t *index);
static faith_status_code_t _mls_proposal_update(faith_mls_tree_t *tree, faith_mls_span_t group_id,
                                   const faith_mls_proposal_t *proposal);

static bool _mls_proposal_same_credential(const faith_mls_leaf_t *a, const faith_mls_leaf_t *b) {
  return a->credential_size == b->credential_size &&
         !memcmp(a->wire + a->credential_offset, b->wire + b->credential_offset,
                 a->credential_size);
}

static faith_status_code_t _mls_proposal_batch_targets(const faith_mls_tree_t      *tree,
                                          uint32_t                  committer,
                                          const faith_mls_proposal_t  *proposals,
                                          size_t                    count,
                                          faith_mls_proposal_result_t *result) {
  for (size_t i = 0; i < count; i++) {
    uint32_t *mask, leaf;

    switch (proposals[i].type) {
    case FH_MLS_PROPOSAL_ADD:
      continue;

    case FH_MLS_PROPOSAL_UPDATE:
      mask = &result->updated;
      leaf = proposals[i].sender;
      break;

    case FH_MLS_PROPOSAL_REMOVE:
      mask = &result->removed;
      leaf = proposals[i].body.remove;
      break;

    default:
      return FAITH_ERR_INVALID;
    }

    if (leaf == committer || leaf >= tree->leaf_count ||
        !tree->leaves[leaf].size)
      return FAITH_ERR_INVALID;

    uint32_t bit = UINT32_C(1) << leaf;
    if ((result->removed | result->updated) & bit)
      return FAITH_ERR_INVALID;

    *mask |= bit;
  }

  return FAITH_OK;
}

static faith_status_code_t _mls_proposal_add(faith_mls_tree_t           *tree,
                                const faith_mls_proposal_t *proposal, uint64_t now,
                                uint32_t *index) {
  const uint8_t         *data = proposal->body.package;
  const size_t           size = sizeof(proposal->body.package);
  faith_mls_keypackage_t package;
  _FH_CHECK_RETURN(faith_mls_keypackage_decode(data, size, &package));
  _FH_CHECK_RETURN(faith_mls_keypackage_verify(data, size, &package.auth_id,
                                               &package.device_id, now));

  for (uint32_t leaf = 0; leaf < tree->leaf_count; leaf++) {
    const faith_mls_leaf_t *prior = &tree->leaves[leaf];

    if (!prior->size)
      continue;

    if (prior->credential_size != FAITH_MLS_CREDENTIAL_IDENTITY_SIZE ||
        !memcmp(prior->wire + prior->credential_offset, package.auth_id.bytes,
                FAITH_AUTH_ID_SIZE))
      return FAITH_ERR_UNAUTHORIZED;
  }

  faith_mls_leaf_t leaf;
  _FH_CHECK_RETURN(faith_mls_package_leaf(data, &leaf));

  return faith_mls_tree_add(tree, &leaf, index);
}

static faith_status_code_t _mls_proposal_update(faith_mls_tree_t *tree, faith_mls_span_t group_id,
                                   const faith_mls_proposal_t *proposal) {
  uint32_t             index = proposal->sender;
  const faith_mls_leaf_t *old = &tree->leaves[index],
                      *leaf = &proposal->body.update;

  if (leaf->source != FH_MLS_LEAF_UPDATE || !_mls_proposal_same_credential(old, leaf) ||
      memcmp(faith_mls_leaf_signature_key(old), faith_mls_leaf_signature_key(leaf),
             FAITH_MLS_KEY_SIZE))
    return FAITH_ERR_UNAUTHORIZED;

  _FH_CHECK_RETURN(faith_mls_leaf_verify(leaf, group_id, index));

  return faith_mls_tree_replace(tree, index, leaf);
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

faith_status_code_t faith_mls_proposal_encode(const faith_mls_proposal_t *proposal,
                                           faith_mls_buffer_t         *out) {
  if (!proposal || !out)
    return FAITH_ERR_INVALID;

  FAITH_ENCODE_U16_BE_RETURN(out->data, sizeof(out->data), out->size,
                             proposal->type);

  switch (proposal->type) {
  case FH_MLS_PROPOSAL_ADD:
    if (memcmp(proposal->body.package, package_header, sizeof(package_header)))
      return FAITH_ERR_INVALID;

    FAITH_APPEND_RETURN(out->data, sizeof(out->data), out->size,
                        proposal->body.package + sizeof(package_header),
                        sizeof(proposal->body.package) -
                            sizeof(package_header));
    break;

  case FH_MLS_PROPOSAL_UPDATE:
    if (proposal->body.update.source != FH_MLS_LEAF_UPDATE)
      return FAITH_ERR_INVALID;

    FAITH_APPEND_RETURN(out->data, sizeof(out->data), out->size,
                        proposal->body.update.wire, proposal->body.update.size);
    break;

  case FH_MLS_PROPOSAL_REMOVE:
    FAITH_ENCODE_U32_BE_RETURN(out->data, sizeof(out->data), out->size,
                               proposal->body.remove);
    break;

  default:
    return FAITH_ERR_INVALID;
  }

  return FAITH_OK;
}

faith_status_code_t faith_mls_proposal_decode(const uint8_t *data, size_t size,
                                           size_t *offset, uint32_t sender,
                                           faith_mls_proposal_t *out) {
  if (!data || !offset || !out)
    return FAITH_ERR_INVALID;

  size_t            pos = *offset;
  faith_mls_proposal_t proposal = {.sender = sender};
  FAITH_DECODE_U16_BE_RETURN(data, size, pos, proposal.type);

  switch (proposal.type) {
  case FH_MLS_PROPOSAL_ADD:
    memcpy(proposal.body.package, package_header, sizeof(package_header));
    FAITH_DECODE_RETURN(data, size, pos,
                        proposal.body.package + sizeof(package_header),
                        sizeof(proposal.body.package) - sizeof(package_header));
    break;

  case FH_MLS_PROPOSAL_UPDATE:
    _FH_CHECK_RETURN(
        faith_mls_leaf_decode(data, size, &pos, &proposal.body.update));

    if (proposal.body.update.source != FH_MLS_LEAF_UPDATE)
      return FAITH_ERR_INVALID;

    break;

  case FH_MLS_PROPOSAL_REMOVE:
    FAITH_DECODE_U32_BE_RETURN(data, size, pos, proposal.body.remove);
    break;

  default:
    return FAITH_ERR_INVALID;
  }

  *out = proposal;
  *offset = pos;

  return FAITH_OK;
}

faith_status_code_t
faith_mls_proposal_ref(faith_mls_span_t authenticated,
                    uint8_t       out[FAITH_MLS_KEYPACKAGE_REF_SIZE]) {
  const char      label[] = "MLS 1.0 Proposal Reference";
  faith_mls_buffer_t input;
  input.size = 0;
  _FH_CHECK_RETURN(faith_mls_put_vector(input.data, sizeof(input.data),
                                     &input.size, label, sizeof(label) - 1));
  _FH_CHECK_RETURN(faith_mls_put_vector(input.data, sizeof(input.data),
                                     &input.size, authenticated.data,
                                     authenticated.size));

  return faith_mls_digest(input.data, input.size, out);
}

faith_status_code_t
faith_mls_package_leaf(const uint8_t  package[FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE],
                    faith_mls_leaf_t *leaf) {
  if (!package || !leaf ||
      memcmp(package, package_header, sizeof(package_header)))
    return FAITH_ERR_INVALID;

  const size_t size = FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE;
  size_t       pos = sizeof(package_header);
  uint16_t     version, suite;
  FAITH_DECODE_U16_BE_RETURN(package, size, pos, version);
  FAITH_DECODE_U16_BE_RETURN(package, size, pos, suite);
  if (version != FAITH_MLS_VERSION || suite != FAITH_MLS_CIPHER_SUITE)
    return FAITH_ERR_UNSUPPORTED_VER;

  const uint8_t *init_key;
  size_t         key_size;
  FAITH_DECODE_MLS_VECTOR_RETURN(package, size, pos, init_key, key_size);
  (void)init_key;
  if (key_size != FAITH_MLS_KEY_SIZE)
    return FAITH_ERR_INVALID;

  return faith_mls_leaf_decode(package, size, &pos, leaf);
}

faith_status_code_t
faith_mls_apply_proposals(const faith_mls_tree_t *tree, faith_mls_span_t group_id,
                       uint32_t committer, const faith_mls_proposal_t *proposals,
                       size_t count, uint64_t now, faith_mls_tree_t *out,
                       faith_mls_proposal_result_t *result) {
  if (!tree || committer >= FH_MLS_TREE_LEAVES ||
      !faith_mls_tree_key(tree, 2 * committer) || !out || out == tree || !result ||
      count > FAITH_MLS_PROPOSALS_MAX || (count && !proposals))
    return FAITH_ERR_INVALID;

  faith_mls_proposal_result_t changed = {0};
  _FH_CHECK_RETURN(_mls_proposal_batch_targets(tree, committer, proposals, count, &changed));

  *out = *tree;

  for (size_t i = 0; i < count; i++) {
    if (proposals[i].type == FH_MLS_PROPOSAL_UPDATE)
      _FH_CHECK_RETURN(_mls_proposal_update(out, group_id, &proposals[i]));
  }

  for (size_t i = 0; i < count; i++) {
    if (proposals[i].type == FH_MLS_PROPOSAL_REMOVE)
      _FH_CHECK_RETURN(faith_mls_tree_remove(out, proposals[i].body.remove));
  }

  for (size_t i = 0; i < count; i++) {
    if (proposals[i].type == FH_MLS_PROPOSAL_ADD) {
      uint32_t index;
      _FH_CHECK_RETURN(_mls_proposal_add(out, &proposals[i], now, &index));
      changed.added |= UINT32_C(1) << index;
      changed.added_leaf[i] = index;
    }
  }

  *result = changed;

  return FAITH_OK;
}
