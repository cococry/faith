#include "mls_proposal.h"
#include <still-proto/codec/helpers.h>
#include <string.h>

static const uint8_t package_header[] = {0, STILL_MLS_VERSION, 0, 5};

static bool _mls_proposal_same_credential(const still_mls_leaf_t *a,
                                          const still_mls_leaf_t *b);
static still_status_code_t
_mls_proposal_batch_targets(const still_mls_tree_t *tree, uint32_t committer,
                            const still_mls_proposal_t *proposals, size_t count,
                            still_mls_proposal_result_t *result);
static still_status_code_t
_mls_proposal_add(still_mls_tree_t *tree, const still_mls_proposal_t *proposal,
                  uint64_t now, uint32_t *index);
static still_status_code_t
_mls_proposal_update(still_mls_tree_t *tree, still_mls_span_t group_id,
                     const still_mls_proposal_t *proposal);

static bool _mls_proposal_same_credential(const still_mls_leaf_t *a,
                                          const still_mls_leaf_t *b) {
  return a->credential_size == b->credential_size &&
         !memcmp(a->wire + a->credential_offset, b->wire + b->credential_offset,
                 a->credential_size);
}

static still_status_code_t
_mls_proposal_batch_targets(const still_mls_tree_t *tree, uint32_t committer,
                            const still_mls_proposal_t *proposals, size_t count,
                            still_mls_proposal_result_t *result) {
  for (size_t i = 0; i < count; i++) {
    uint32_t *mask, leaf;

    switch (proposals[i].type) {
    case ST_MLS_PROPOSAL_ADD:
      continue;

    case ST_MLS_PROPOSAL_UPDATE:
      mask = &result->updated;
      leaf = proposals[i].sender;
      break;

    case ST_MLS_PROPOSAL_REMOVE:
      mask = &result->removed;
      leaf = proposals[i].body.remove;
      break;

    default:
      return STILL_ERR_INVALID;
    }

    if (leaf == committer || leaf >= tree->leaf_count ||
        !tree->leaves[leaf].size)
      return STILL_ERR_INVALID;

    uint32_t bit = UINT32_C(1) << leaf;
    if ((result->removed | result->updated) & bit)
      return STILL_ERR_INVALID;

    *mask |= bit;
  }

  return STILL_OK;
}

static still_status_code_t
_mls_proposal_add(still_mls_tree_t *tree, const still_mls_proposal_t *proposal,
                  uint64_t now, uint32_t *index) {
  const uint8_t         *data = proposal->body.package;
  const size_t           size = proposal->package_size;
  still_mls_keypackage_t package;
  if (size > sizeof(proposal->body.package))
    return STILL_ERR_INVALID;

  _ST_CHECK_RETURN(still_mls_keypackage_decode(data, size, &package));
  _ST_CHECK_RETURN(still_mls_keypackage_verify(data, size, &package.auth_id,
                                               &package.device_id, now));

  for (uint32_t leaf = 0; leaf < tree->leaf_count; leaf++) {
    const still_mls_leaf_t *prior = &tree->leaves[leaf];

    if (!prior->size)
      continue;

    if (prior->credential_size != STILL_MLS_CREDENTIAL_IDENTITY_SIZE ||
        !memcmp(prior->wire + prior->credential_offset, package.auth_id.bytes,
                STILL_AUTH_ID_SIZE))
      return STILL_ERR_UNAUTHORIZED;
  }

  still_mls_leaf_t leaf;
  _ST_CHECK_RETURN(
      still_mls_package_leaf(((still_mls_span_t){data, size}), &leaf));

  return still_mls_tree_add(tree, &leaf, index);
}

static still_status_code_t
_mls_proposal_update(still_mls_tree_t *tree, still_mls_span_t group_id,
                     const still_mls_proposal_t *proposal) {
  uint32_t                index = proposal->sender;
  const still_mls_leaf_t *old = &tree->leaves[index],
                         *leaf = &proposal->body.update;

  if (leaf->source != ST_MLS_LEAF_UPDATE ||
      !_mls_proposal_same_credential(old, leaf) ||
      memcmp(still_mls_leaf_signature_key(old),
             still_mls_leaf_signature_key(leaf), STILL_MLS_KEY_SIZE))
    return STILL_ERR_UNAUTHORIZED;

  _ST_CHECK_RETURN(still_mls_leaf_verify(leaf, group_id, index));

  return still_mls_tree_replace(tree, index, leaf);
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t
still_mls_proposal_encode(const still_mls_proposal_t *proposal,
                          still_mls_buffer_t         *out) {
  if (!proposal || !out)
    return STILL_ERR_INVALID;

  STILL_ENCODE_U16_BE_RETURN(out->data, sizeof(out->data), out->size,
                             proposal->type);

  switch (proposal->type) {
  case ST_MLS_PROPOSAL_ADD:
    if (proposal->package_size < STILL_MLS_KEYPACKAGE_ENVELOPE_SIZE ||
        proposal->package_size > sizeof(proposal->body.package) ||
        memcmp(proposal->body.package, package_header, sizeof(package_header)))
      return STILL_ERR_INVALID;

    STILL_APPEND_RETURN(out->data, sizeof(out->data), out->size,
                        proposal->body.package + sizeof(package_header),
                        proposal->package_size - sizeof(package_header));
    break;

  case ST_MLS_PROPOSAL_UPDATE:
    if (proposal->body.update.source != ST_MLS_LEAF_UPDATE)
      return STILL_ERR_INVALID;

    STILL_APPEND_RETURN(out->data, sizeof(out->data), out->size,
                        proposal->body.update.wire, proposal->body.update.size);
    break;

  case ST_MLS_PROPOSAL_REMOVE:
    STILL_ENCODE_U32_BE_RETURN(out->data, sizeof(out->data), out->size,
                               proposal->body.remove);
    break;

  default:
    return STILL_ERR_INVALID;
  }

  return STILL_OK;
}

still_status_code_t still_mls_proposal_decode(const uint8_t *data, size_t size,
                                              size_t *offset, uint32_t sender,
                                              still_mls_proposal_t *out) {
  if (!data || !offset || !out)
    return STILL_ERR_INVALID;

  size_t               pos = *offset;
  still_mls_proposal_t proposal = {.sender = sender};
  STILL_DECODE_U16_BE_RETURN(data, size, pos, proposal.type);

  switch (proposal.type) {
  case ST_MLS_PROPOSAL_ADD: {
    const size_t start = pos;
    _ST_CHECK_RETURN(still_mls_keypackage_body_end(data, size, &pos));
    proposal.package_size = sizeof(package_header) + pos - start;
    memcpy(proposal.body.package, package_header, sizeof(package_header));
    memcpy(proposal.body.package + sizeof(package_header), data + start,
           pos - start);
    break;
  }

  case ST_MLS_PROPOSAL_UPDATE:
    _ST_CHECK_RETURN(
        still_mls_leaf_decode(data, size, &pos, &proposal.body.update));

    if (proposal.body.update.source != ST_MLS_LEAF_UPDATE)
      return STILL_ERR_INVALID;

    break;

  case ST_MLS_PROPOSAL_REMOVE:
    STILL_DECODE_U32_BE_RETURN(data, size, pos, proposal.body.remove);
    break;

  default:
    return STILL_ERR_INVALID;
  }

  *out = proposal;
  *offset = pos;

  return STILL_OK;
}

still_status_code_t
still_mls_proposal_ref(still_mls_span_t authenticated,
                       uint8_t          out[STILL_MLS_KEYPACKAGE_REF_SIZE]) {
  const char         label[] = "MLS 1.0 Proposal Reference";
  still_mls_buffer_t input;
  input.size = 0;
  _ST_CHECK_RETURN(still_mls_put_vector(input.data, sizeof(input.data),
                                        &input.size, label, sizeof(label) - 1));
  _ST_CHECK_RETURN(still_mls_put_vector(input.data, sizeof(input.data),
                                        &input.size, authenticated.data,
                                        authenticated.size));

  return still_mls_digest(input.data, input.size, out);
}

still_status_code_t still_mls_package_leaf(still_mls_span_t  package,
                                           still_mls_leaf_t *leaf) {
  if (!package.data || package.size < sizeof(package_header) || !leaf ||
      memcmp(package.data, package_header, sizeof(package_header)))
    return STILL_ERR_INVALID;

  size_t   pos = sizeof(package_header);
  uint16_t version, suite;
  STILL_DECODE_U16_BE_RETURN(package.data, package.size, pos, version);
  STILL_DECODE_U16_BE_RETURN(package.data, package.size, pos, suite);
  if (version != STILL_MLS_VERSION || suite != STILL_MLS_CIPHER_SUITE)
    return STILL_ERR_UNSUPPORTED_VER;

  const uint8_t *init_key;
  size_t         key_size;
  STILL_DECODE_MLS_VECTOR_RETURN(package.data, package.size, pos, init_key,
                                 key_size);
  (void)init_key;
  if (key_size != STILL_MLS_KEY_SIZE)
    return STILL_ERR_INVALID;

  return still_mls_leaf_decode(package.data, package.size, &pos, leaf);
}

still_status_code_t still_mls_apply_proposals(
    const still_mls_tree_t *tree, still_mls_span_t group_id, uint32_t committer,
    const still_mls_proposal_t *proposals, size_t count, uint64_t now,
    still_mls_tree_t *out, still_mls_proposal_result_t *result) {
  if (!tree || committer >= ST_MLS_TREE_LEAVES ||
      !still_mls_tree_key(tree, 2 * committer) || !out || out == tree ||
      !result || count > STILL_MLS_PROPOSALS_MAX || (count && !proposals))
    return STILL_ERR_INVALID;

  still_mls_proposal_result_t changed = {0};
  _ST_CHECK_RETURN(
      _mls_proposal_batch_targets(tree, committer, proposals, count, &changed));

  *out = *tree;

  for (size_t i = 0; i < count; i++) {
    if (proposals[i].type == ST_MLS_PROPOSAL_UPDATE)
      _ST_CHECK_RETURN(_mls_proposal_update(out, group_id, &proposals[i]));
  }

  for (size_t i = 0; i < count; i++) {
    if (proposals[i].type == ST_MLS_PROPOSAL_REMOVE)
      _ST_CHECK_RETURN(still_mls_tree_remove(out, proposals[i].body.remove));
  }

  for (size_t i = 0; i < count; i++) {
    if (proposals[i].type == ST_MLS_PROPOSAL_ADD) {
      uint32_t index;
      _ST_CHECK_RETURN(_mls_proposal_add(out, &proposals[i], now, &index));
      changed.added |= UINT32_C(1) << index;
      changed.added_leaf[i] = index;
    }
  }

  *result = changed;

  return STILL_OK;
}
