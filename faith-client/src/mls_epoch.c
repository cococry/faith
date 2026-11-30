#include "mls_epoch.h"
#include <faith-proto/codec/helpers.h>
#include <openssl/crypto.h>

static const faith_mls_span_t empty;

static bool                _mls_epoch_context_valid(const faith_mls_context_t *context);
static faith_status_code_t _mls_epoch_membership(faith_mls_span_t frame,
                                       faith_mls_span_t context,
                                       faith_mls_span_t auth,
                                       const uint8_t epoch[FAITH_MLS_KEY_SIZE],
                                       uint8_t       out[FAITH_MLS_KEY_SIZE]);

static bool _mls_epoch_context_valid(const faith_mls_context_t *context) {
  return context->group_id.size &&
         context->tree_hash.size == FAITH_MLS_KEY_SIZE &&
         (context->confirmed.size == 0 ||
          context->confirmed.size == FAITH_MLS_KEY_SIZE);
}

static faith_status_code_t _mls_epoch_membership(faith_mls_span_t frame,
                                       faith_mls_span_t context,
                                       faith_mls_span_t auth,
                                       const uint8_t epoch[FAITH_MLS_KEY_SIZE],
                                       uint8_t       out[FAITH_MLS_KEY_SIZE]) {
  faith_mls_buffer_t content;
  content.size = 0;
  FAITH_APPEND_RETURN(content.data, sizeof(content.data), content.size,
                      frame.data, frame.size);
  FAITH_APPEND_RETURN(content.data, sizeof(content.data), content.size,
                      context.data, context.size);
  FAITH_APPEND_RETURN(content.data, sizeof(content.data), content.size,
                      auth.data, auth.size);

  uint8_t             key[FAITH_MLS_KEY_SIZE];
  faith_status_code_t _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(faith_mls_derive(epoch, "membership", empty, key, sizeof(key)));
  _FH_CHECK_DEFER(
      faith_mls_hmac(key, ((faith_mls_span_t){content.data, content.size}), out));

defer:
  OPENSSL_cleanse(key, sizeof(key));

  return _fh_result;
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

faith_status_code_t faith_mls_context_encode(const faith_mls_context_t *context,
                                          faith_mls_buffer_t        *out) {
  if (!context || !_mls_epoch_context_valid(context) || !out)
    return FAITH_ERR_INVALID;

  FAITH_ENCODE_U16_BE_RETURN(out->data, sizeof(out->data), out->size,
                             FAITH_MLS_VERSION);
  FAITH_ENCODE_U16_BE_RETURN(out->data, sizeof(out->data), out->size,
                             FAITH_MLS_CIPHER_SUITE);
  _FH_CHECK_RETURN(faith_mls_put_vector(out->data, sizeof(out->data), &out->size,
                                     context->group_id.data,
                                     context->group_id.size));
  FAITH_ENCODE_U64_BE_RETURN(out->data, sizeof(out->data), out->size,
                             context->epoch);
  _FH_CHECK_RETURN(faith_mls_put_vector(out->data, sizeof(out->data), &out->size,
                                     context->tree_hash.data,
                                     context->tree_hash.size));
  _FH_CHECK_RETURN(faith_mls_put_vector(out->data, sizeof(out->data), &out->size,
                                     context->confirmed.data,
                                     context->confirmed.size));

  return faith_mls_put_vector(out->data, sizeof(out->data), &out->size,
                           context->extensions.data, context->extensions.size);
}

faith_status_code_t faith_mls_context_decode(const uint8_t *data, size_t size,
                                          size_t           *offset,
                                          faith_mls_context_t *out) {
  if (!data || !offset || !out)
    return FAITH_ERR_INVALID;

  size_t   pos = *offset;
  uint16_t version, suite;
  FAITH_DECODE_U16_BE_RETURN(data, size, pos, version);
  FAITH_DECODE_U16_BE_RETURN(data, size, pos, suite);

  if (version != FAITH_MLS_VERSION || suite != FAITH_MLS_CIPHER_SUITE)
    return FAITH_ERR_UNSUPPORTED_VER;

  faith_mls_context_t context;
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, context.group_id.data,
                                 context.group_id.size);
  FAITH_DECODE_U64_BE_RETURN(data, size, pos, context.epoch);
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, context.tree_hash.data,
                                 context.tree_hash.size);
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, context.confirmed.data,
                                 context.confirmed.size);
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, context.extensions.data,
                                 context.extensions.size);

  if (!_mls_epoch_context_valid(&context))
    return FAITH_ERR_INVALID;

  *offset = pos;
  *out = context;

  return FAITH_OK;
}

faith_status_code_t
faith_mls_joiner_secret(const uint8_t init[FAITH_MLS_KEY_SIZE],
                     const uint8_t commit[FAITH_MLS_KEY_SIZE],
                     faith_mls_span_t context, uint8_t out[FAITH_MLS_KEY_SIZE]) {
  uint8_t             extracted[FAITH_MLS_KEY_SIZE];
  faith_status_code_t _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(faith_mls_hmac(
      init, ((faith_mls_span_t){commit, FAITH_MLS_KEY_SIZE}), extracted));
  _FH_CHECK_DEFER(
      faith_mls_derive(extracted, "joiner", context, out, FAITH_MLS_KEY_SIZE));

defer:
  OPENSSL_cleanse(extracted, sizeof(extracted));

  return _fh_result;
}

faith_status_code_t
faith_mls_epoch_secrets(const uint8_t joiner[FAITH_MLS_KEY_SIZE],
                     const uint8_t psk[FAITH_MLS_KEY_SIZE],
                     faith_mls_span_t context, uint8_t epoch[FAITH_MLS_KEY_SIZE],
                     uint8_t welcome[FAITH_MLS_KEY_SIZE]) {
  uint8_t             member[FAITH_MLS_KEY_SIZE];
  faith_status_code_t _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(
      faith_mls_hmac(joiner, ((faith_mls_span_t){psk, FAITH_MLS_KEY_SIZE}), member));
  if (epoch)
    _FH_CHECK_DEFER(
        faith_mls_derive(member, "epoch", context, epoch, FAITH_MLS_KEY_SIZE));

  if (welcome)
    _FH_CHECK_DEFER(
        faith_mls_derive(member, "welcome", empty, welcome, FAITH_MLS_KEY_SIZE));

defer:
  OPENSSL_cleanse(member, sizeof(member));

  return _fh_result;
}

faith_status_code_t faith_mls_confirmation(const uint8_t epoch[FAITH_MLS_KEY_SIZE],
                                        faith_mls_span_t confirmed,
                                        uint8_t       out[FAITH_MLS_KEY_SIZE]) {
  uint8_t             key[FAITH_MLS_KEY_SIZE];
  faith_status_code_t _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(faith_mls_derive(epoch, "confirm", empty, key, sizeof(key)));
  _FH_CHECK_DEFER(faith_mls_hmac(key, confirmed, out));

defer:
  OPENSSL_cleanse(key, sizeof(key));

  return _fh_result;
}

faith_status_code_t
faith_mls_confirmed_hash(faith_mls_span_t interim, faith_mls_span_t framed,
                      const uint8_t signature[FAITH_ED25519_SIGNATURE_SIZE],
                      uint8_t       out[FAITH_MLS_KEY_SIZE]) {
  faith_mls_buffer_t content;
  content.size = 0;
  FAITH_APPEND_RETURN(content.data, sizeof(content.data), content.size,
                      interim.data, interim.size);
  FAITH_APPEND_RETURN(content.data, sizeof(content.data), content.size,
                      framed.data, framed.size);
  _FH_CHECK_RETURN(faith_mls_put_vector(content.data, sizeof(content.data),
                                     &content.size, signature,
                                     FAITH_ED25519_SIGNATURE_SIZE));

  return faith_mls_digest(content.data, content.size, out);
}

faith_status_code_t faith_mls_interim_hash(faith_mls_span_t confirmed,
                                        const uint8_t tag[FAITH_MLS_KEY_SIZE],
                                        uint8_t       out[FAITH_MLS_KEY_SIZE]) {
  if (confirmed.size && confirmed.size != FAITH_MLS_KEY_SIZE)
    return FAITH_ERR_INVALID;

  uint8_t  bytes[2 * FAITH_MLS_KEY_SIZE + 1];
  uint8_t *input = bytes;
  size_t   size = 0;
  FAITH_APPEND_RETURN(input, sizeof(bytes), size, confirmed.data,
                      confirmed.size);
  _FH_CHECK_RETURN(
      faith_mls_put_vector(input, sizeof(bytes), &size, tag, FAITH_MLS_KEY_SIZE));

  return faith_mls_digest(input, size, out);
}

faith_status_code_t
faith_mls_public_header_encode(const faith_mls_public_header_t *header,
                            faith_mls_buffer_t              *out) {
  if (!header || !out || !header->group_id.size ||
      (header->type != 2 && header->type != 3))
    return FAITH_ERR_INVALID;

  FAITH_ENCODE_U16_BE_RETURN(out->data, sizeof(out->data), out->size,
                             FAITH_MLS_VERSION);
  FAITH_ENCODE_U16_BE_RETURN(out->data, sizeof(out->data), out->size, 1);
  _FH_CHECK_RETURN(faith_mls_put_vector(out->data, sizeof(out->data), &out->size,
                                     header->group_id.data,
                                     header->group_id.size));
  FAITH_ENCODE_U64_BE_RETURN(out->data, sizeof(out->data), out->size,
                             header->epoch);
  const uint8_t member = 1;
  FAITH_APPEND_RETURN(out->data, sizeof(out->data), out->size, &member, 1);
  FAITH_ENCODE_U32_BE_RETURN(out->data, sizeof(out->data), out->size,
                             header->sender);
  _FH_CHECK_RETURN(faith_mls_put_vector(out->data, sizeof(out->data), &out->size,
                                     header->aad.data, header->aad.size));
  FAITH_APPEND_RETURN(out->data, sizeof(out->data), out->size, &header->type,
                      1);

  return FAITH_OK;
}

faith_status_code_t faith_mls_public_header_decode(const uint8_t *data,
                                                size_t size, size_t *offset,
                                                faith_mls_public_header_t *out) {
  if (!data || !offset || !out)
    return FAITH_ERR_INVALID;

  size_t   pos = *offset;
  uint16_t version, format;
  FAITH_DECODE_U16_BE_RETURN(data, size, pos, version);
  FAITH_DECODE_U16_BE_RETURN(data, size, pos, format);

  if (version != FAITH_MLS_VERSION || format != 1)
    return FAITH_ERR_INVALID;

  faith_mls_public_header_t header;
  uint8_t                member;
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, header.group_id.data,
                                 header.group_id.size);
  FAITH_DECODE_U64_BE_RETURN(data, size, pos, header.epoch);
  FAITH_DECODE_RETURN(data, size, pos, &member, 1);

  if (member != 1 || !header.group_id.size)
    return FAITH_ERR_INVALID;

  FAITH_DECODE_U32_BE_RETURN(data, size, pos, header.sender);
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, header.aad.data,
                                 header.aad.size);
  FAITH_DECODE_RETURN(data, size, pos, &header.type, 1);

  if (header.type != 2 && header.type != 3)
    return FAITH_ERR_INVALID;

  *offset = pos;
  *out = header;

  return FAITH_OK;
}

faith_status_code_t
faith_mls_public_sign(faith_mls_span_t frame, faith_mls_span_t context,
                   const uint8_t signer[FAITH_MLS_KEY_SIZE],
                   uint8_t       signature[FAITH_ED25519_SIGNATURE_SIZE]) {
  faith_mls_buffer_t tbs;
  tbs.size = 0;
  FAITH_APPEND_RETURN(tbs.data, sizeof(tbs.data), tbs.size, frame.data,
                      frame.size);
  FAITH_APPEND_RETURN(tbs.data, sizeof(tbs.data), tbs.size, context.data,
                      context.size);

  return faith_mls_sign(signer, "FramedContentTBS",
                     (faith_mls_span_t){tbs.data, tbs.size}, signature);
}

faith_status_code_t
faith_mls_public_auth_encode(faith_mls_buffer_t *frame, faith_mls_span_t context,
                          const uint8_t epoch[FAITH_MLS_KEY_SIZE],
                          const uint8_t signature[FAITH_ED25519_SIGNATURE_SIZE],
                          const uint8_t *confirmation) {
  const size_t tbs_size = frame->size;
  _FH_CHECK_RETURN(faith_mls_put_vector(frame->data, sizeof(frame->data),
                                     &frame->size, signature,
                                     FAITH_ED25519_SIGNATURE_SIZE));

  if (confirmation)
    _FH_CHECK_RETURN(faith_mls_put_vector(frame->data, sizeof(frame->data),
                                       &frame->size, confirmation,
                                       FAITH_MLS_KEY_SIZE));

  uint8_t             tag[FAITH_MLS_KEY_SIZE];
  const faith_mls_span_t auth = {frame->data + tbs_size, frame->size - tbs_size};
  _FH_CHECK_RETURN(_mls_epoch_membership(((faith_mls_span_t){frame->data, tbs_size}),
                               context, auth, epoch, tag));

  return faith_mls_put_vector(frame->data, sizeof(frame->data), &frame->size, tag,
                           sizeof(tag));
}

faith_status_code_t faith_mls_public_auth_verify(
    const uint8_t *data, size_t size, size_t auth_offset, uint8_t type,
    faith_mls_span_t context, const uint8_t epoch[FAITH_MLS_KEY_SIZE],
    const uint8_t signer[FAITH_MLS_KEY_SIZE], faith_mls_public_auth_t *out) {
  if (!data || !epoch || !signer || !out || (type != 2 && type != 3))
    return FAITH_ERR_INVALID;

  size_t               pos = auth_offset, len;
  faith_mls_public_auth_t auth = {0};
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, auth.signature, len);
  if (len != FAITH_ED25519_SIGNATURE_SIZE)
    return FAITH_ERR_INVALID;

  if (type == 3) {
    FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, auth.confirmation, len);
    if (len != FAITH_MLS_KEY_SIZE)
      return FAITH_ERR_INVALID;
  }

  auth.serialized = (faith_mls_span_t){data + auth_offset, pos - auth_offset};
  FAITH_DECODE_MLS_VECTOR_RETURN(data, size, pos, auth.membership, len);
  if (len != FAITH_MLS_KEY_SIZE || pos != size)
    return FAITH_ERR_INVALID;

  uint8_t tag[FAITH_MLS_KEY_SIZE];
  _FH_CHECK_RETURN(_mls_epoch_membership(((faith_mls_span_t){data, auth_offset}), context,
                               auth.serialized, epoch, tag));
  if (CRYPTO_memcmp(tag, auth.membership, sizeof(tag)))
    return FAITH_ERR_CRYPTO;

  faith_mls_buffer_t tbs;
  tbs.size = 0;
  FAITH_APPEND_RETURN(tbs.data, sizeof(tbs.data), tbs.size, data, auth_offset);
  FAITH_APPEND_RETURN(tbs.data, sizeof(tbs.data), tbs.size, context.data,
                      context.size);
  _FH_CHECK_RETURN(faith_mls_verify(signer, "FramedContentTBS",
                                 ((faith_mls_span_t){tbs.data, tbs.size}),
                                 auth.signature));
  *out = auth;

  return FAITH_OK;
}
