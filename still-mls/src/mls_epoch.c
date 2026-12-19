#include "mls_epoch.h"
#include <still-proto/codec/helpers.h>
#include <openssl/crypto.h>

static const still_mls_span_t empty;

static bool _mls_epoch_context_valid(const still_mls_context_t *context);
static still_status_code_t _mls_epoch_membership(
    still_mls_span_t frame, still_mls_span_t context, still_mls_span_t auth,
    const uint8_t key[STILL_MLS_KEY_SIZE], uint8_t out[STILL_MLS_KEY_SIZE]);

static bool _mls_epoch_context_valid(const still_mls_context_t *context) {
  return context->group_id.size &&
         context->tree_hash.size == STILL_MLS_KEY_SIZE &&
         (context->confirmed.size == 0 ||
          context->confirmed.size == STILL_MLS_KEY_SIZE);
}

static still_status_code_t _mls_epoch_membership(
    still_mls_span_t frame, still_mls_span_t context, still_mls_span_t auth,
    const uint8_t key[STILL_MLS_KEY_SIZE], uint8_t out[STILL_MLS_KEY_SIZE]) {
  still_mls_buffer_t content;
  content.size = 0;
  STILL_APPEND_RETURN(content.data, sizeof(content.data), content.size,
                      frame.data, frame.size);
  STILL_APPEND_RETURN(content.data, sizeof(content.data), content.size,
                      context.data, context.size);
  STILL_APPEND_RETURN(content.data, sizeof(content.data), content.size,
                      auth.data, auth.size);

  return still_mls_hmac(key, (still_mls_span_t){content.data, content.size},
                        out);
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t still_mls_context_encode(const still_mls_context_t *context,
                                             still_mls_buffer_t        *out) {
  if (!context || !_mls_epoch_context_valid(context) || !out)
    return STILL_ERR_INVALID;

  STILL_ENCODE_U16_BE_RETURN(out->data, sizeof(out->data), out->size,
                             STILL_MLS_VERSION);
  STILL_ENCODE_U16_BE_RETURN(out->data, sizeof(out->data), out->size,
                             STILL_MLS_CIPHER_SUITE);
  _ST_CHECK_RETURN(still_mls_put_vector(out->data, sizeof(out->data),
                                        &out->size, context->group_id.data,
                                        context->group_id.size));
  STILL_ENCODE_U64_BE_RETURN(out->data, sizeof(out->data), out->size,
                             context->epoch);
  _ST_CHECK_RETURN(still_mls_put_vector(out->data, sizeof(out->data),
                                        &out->size, context->tree_hash.data,
                                        context->tree_hash.size));
  _ST_CHECK_RETURN(still_mls_put_vector(out->data, sizeof(out->data),
                                        &out->size, context->confirmed.data,
                                        context->confirmed.size));

  return still_mls_put_vector(out->data, sizeof(out->data), &out->size,
                              context->extensions.data,
                              context->extensions.size);
}

still_status_code_t still_mls_context_decode(const uint8_t *data, size_t size,
                                             size_t              *offset,
                                             still_mls_context_t *out) {
  if (!data || !offset || !out)
    return STILL_ERR_INVALID;

  size_t   pos = *offset;
  uint16_t version, suite;
  STILL_DECODE_U16_BE_RETURN(data, size, pos, version);
  STILL_DECODE_U16_BE_RETURN(data, size, pos, suite);

  if (version != STILL_MLS_VERSION || suite != STILL_MLS_CIPHER_SUITE)
    return STILL_ERR_UNSUPPORTED_VER;

  still_mls_context_t context;
  STILL_DECODE_MLS_VECTOR_RETURN(data, size, pos, context.group_id.data,
                                 context.group_id.size);
  STILL_DECODE_U64_BE_RETURN(data, size, pos, context.epoch);
  STILL_DECODE_MLS_VECTOR_RETURN(data, size, pos, context.tree_hash.data,
                                 context.tree_hash.size);
  STILL_DECODE_MLS_VECTOR_RETURN(data, size, pos, context.confirmed.data,
                                 context.confirmed.size);
  STILL_DECODE_MLS_VECTOR_RETURN(data, size, pos, context.extensions.data,
                                 context.extensions.size);

  if (!_mls_epoch_context_valid(&context))
    return STILL_ERR_INVALID;

  *offset = pos;
  *out = context;

  return STILL_OK;
}

still_status_code_t
still_mls_joiner_secret(const uint8_t    init[STILL_MLS_KEY_SIZE],
                        const uint8_t    commit[STILL_MLS_KEY_SIZE],
                        still_mls_span_t context,
                        uint8_t          out[STILL_MLS_KEY_SIZE]) {
  uint8_t             extracted[STILL_MLS_KEY_SIZE];
  still_status_code_t _st_result = STILL_OK;
  _ST_CHECK_DEFER(still_mls_hmac(
      init, ((still_mls_span_t){commit, STILL_MLS_KEY_SIZE}), extracted));
  _ST_CHECK_DEFER(
      still_mls_derive(extracted, "joiner", context, out, STILL_MLS_KEY_SIZE));

defer:
  OPENSSL_cleanse(extracted, sizeof(extracted));

  return _st_result;
}

still_status_code_t still_mls_epoch_secrets(
    const uint8_t joiner[STILL_MLS_KEY_SIZE],
    const uint8_t psk[STILL_MLS_KEY_SIZE], still_mls_span_t context,
    uint8_t epoch[STILL_MLS_KEY_SIZE], uint8_t welcome[STILL_MLS_KEY_SIZE]) {
  uint8_t             member[STILL_MLS_KEY_SIZE];
  still_status_code_t _st_result = STILL_OK;
  _ST_CHECK_DEFER(still_mls_hmac(
      joiner, ((still_mls_span_t){psk, STILL_MLS_KEY_SIZE}), member));
  if (epoch)
    _ST_CHECK_DEFER(
        still_mls_derive(member, "epoch", context, epoch, STILL_MLS_KEY_SIZE));

  if (welcome)
    _ST_CHECK_DEFER(still_mls_derive(member, "welcome", empty, welcome,
                                     STILL_MLS_KEY_SIZE));

defer:
  OPENSSL_cleanse(member, sizeof(member));

  return _st_result;
}

still_status_code_t
still_mls_confirmation(const uint8_t    epoch[STILL_MLS_KEY_SIZE],
                       still_mls_span_t confirmed,
                       uint8_t          out[STILL_MLS_KEY_SIZE]) {
  uint8_t             key[STILL_MLS_KEY_SIZE];
  still_status_code_t _st_result = STILL_OK;
  _ST_CHECK_DEFER(still_mls_derive(epoch, "confirm", empty, key, sizeof(key)));
  _ST_CHECK_DEFER(still_mls_hmac(key, confirmed, out));

defer:
  OPENSSL_cleanse(key, sizeof(key));

  return _st_result;
}

still_status_code_t
still_mls_confirmed_hash(still_mls_span_t interim, still_mls_span_t framed,
                         const uint8_t signature[STILL_ED25519_SIGNATURE_SIZE],
                         uint8_t       out[STILL_MLS_KEY_SIZE]) {
  still_mls_buffer_t content;
  content.size = 0;
  STILL_APPEND_RETURN(content.data, sizeof(content.data), content.size,
                      interim.data, interim.size);
  STILL_APPEND_RETURN(content.data, sizeof(content.data), content.size,
                      framed.data, framed.size);
  _ST_CHECK_RETURN(still_mls_put_vector(content.data, sizeof(content.data),
                                        &content.size, signature,
                                        STILL_ED25519_SIGNATURE_SIZE));

  return still_mls_digest(content.data, content.size, out);
}

still_status_code_t
still_mls_interim_hash(still_mls_span_t confirmed,
                       const uint8_t    tag[STILL_MLS_KEY_SIZE],
                       uint8_t          out[STILL_MLS_KEY_SIZE]) {
  if (confirmed.size && confirmed.size != STILL_MLS_KEY_SIZE)
    return STILL_ERR_INVALID;

  uint8_t  bytes[2 * STILL_MLS_KEY_SIZE + 1];
  uint8_t *input = bytes;
  size_t   size = 0;
  STILL_APPEND_RETURN(input, sizeof(bytes), size, confirmed.data,
                      confirmed.size);
  _ST_CHECK_RETURN(still_mls_put_vector(input, sizeof(bytes), &size, tag,
                                        STILL_MLS_KEY_SIZE));

  return still_mls_digest(input, size, out);
}

still_status_code_t
still_mls_public_header_encode(const still_mls_public_header_t *header,
                               still_mls_buffer_t              *out) {
  if (!header || !out || !header->group_id.size ||
      (header->type != 2 && header->type != 3))
    return STILL_ERR_INVALID;

  return still_mls_frame_encode(1, header, out);
}

still_status_code_t
still_mls_frame_encode(uint16_t format, const still_mls_public_header_t *header,
                       still_mls_buffer_t *out) {
  STILL_ENCODE_U16_BE_RETURN(out->data, sizeof(out->data), out->size,
                             STILL_MLS_VERSION);
  STILL_ENCODE_U16_BE_RETURN(out->data, sizeof(out->data), out->size, format);
  _ST_CHECK_RETURN(still_mls_put_vector(out->data, sizeof(out->data),
                                        &out->size, header->group_id.data,
                                        header->group_id.size));
  STILL_ENCODE_U64_BE_RETURN(out->data, sizeof(out->data), out->size,
                             header->epoch);
  const uint8_t member = 1;
  STILL_APPEND_RETURN(out->data, sizeof(out->data), out->size, &member, 1);
  STILL_ENCODE_U32_BE_RETURN(out->data, sizeof(out->data), out->size,
                             header->sender);
  _ST_CHECK_RETURN(still_mls_put_vector(out->data, sizeof(out->data),
                                        &out->size, header->aad.data,
                                        header->aad.size));
  STILL_APPEND_RETURN(out->data, sizeof(out->data), out->size, &header->type,
                      1);

  return STILL_OK;
}

still_status_code_t
still_mls_public_header_decode(const uint8_t *data, size_t size, size_t *offset,
                               still_mls_public_header_t *out) {
  if (!data || !offset || !out)
    return STILL_ERR_INVALID;

  size_t   pos = *offset;
  uint16_t version, format;
  STILL_DECODE_U16_BE_RETURN(data, size, pos, version);
  STILL_DECODE_U16_BE_RETURN(data, size, pos, format);

  if (version != STILL_MLS_VERSION || format != 1)
    return STILL_ERR_INVALID;

  still_mls_public_header_t header;
  uint8_t                   member;
  STILL_DECODE_MLS_VECTOR_RETURN(data, size, pos, header.group_id.data,
                                 header.group_id.size);
  STILL_DECODE_U64_BE_RETURN(data, size, pos, header.epoch);
  STILL_DECODE_RETURN(data, size, pos, &member, 1);

  if (member != 1 || !header.group_id.size)
    return STILL_ERR_INVALID;

  STILL_DECODE_U32_BE_RETURN(data, size, pos, header.sender);
  STILL_DECODE_MLS_VECTOR_RETURN(data, size, pos, header.aad.data,
                                 header.aad.size);
  STILL_DECODE_RETURN(data, size, pos, &header.type, 1);

  if (header.type != 2 && header.type != 3)
    return STILL_ERR_INVALID;

  *offset = pos;
  *out = header;

  return STILL_OK;
}

still_status_code_t
still_mls_public_sign(still_mls_span_t frame, still_mls_span_t context,
                      const uint8_t signer[STILL_MLS_KEY_SIZE],
                      uint8_t       signature[STILL_ED25519_SIGNATURE_SIZE]) {
  still_mls_buffer_t tbs;
  tbs.size = 0;
  STILL_APPEND_RETURN(tbs.data, sizeof(tbs.data), tbs.size, frame.data,
                      frame.size);
  STILL_APPEND_RETURN(tbs.data, sizeof(tbs.data), tbs.size, context.data,
                      context.size);

  return still_mls_sign(signer, "FramedContentTBS",
                        (still_mls_span_t){tbs.data, tbs.size}, signature);
}

still_status_code_t still_mls_public_auth_encode(
    still_mls_buffer_t *frame, still_mls_span_t context,
    const uint8_t  key[STILL_MLS_KEY_SIZE],
    const uint8_t  signature[STILL_ED25519_SIGNATURE_SIZE],
    const uint8_t *confirmation) {
  const size_t tbs_size = frame->size;
  _ST_CHECK_RETURN(still_mls_put_vector(frame->data, sizeof(frame->data),
                                        &frame->size, signature,
                                        STILL_ED25519_SIGNATURE_SIZE));

  if (confirmation)
    _ST_CHECK_RETURN(still_mls_put_vector(frame->data, sizeof(frame->data),
                                          &frame->size, confirmation,
                                          STILL_MLS_KEY_SIZE));

  uint8_t                tag[STILL_MLS_KEY_SIZE];
  const still_mls_span_t auth = {frame->data + tbs_size,
                                 frame->size - tbs_size};
  _ST_CHECK_RETURN(_mls_epoch_membership(
      ((still_mls_span_t){frame->data, tbs_size}), context, auth, key, tag));

  return still_mls_put_vector(frame->data, sizeof(frame->data), &frame->size,
                              tag, sizeof(tag));
}

still_status_code_t still_mls_public_auth_verify(
    const uint8_t *data, size_t size, size_t auth_offset, uint8_t type,
    still_mls_span_t context, const uint8_t key[STILL_MLS_KEY_SIZE],
    const uint8_t signer[STILL_MLS_KEY_SIZE], still_mls_public_auth_t *out) {
  if (!data || !key || !signer || !out || (type != 2 && type != 3))
    return STILL_ERR_INVALID;

  size_t                  pos = auth_offset, len;
  still_mls_public_auth_t auth = {0};
  STILL_DECODE_MLS_VECTOR_RETURN(data, size, pos, auth.signature, len);
  if (len != STILL_ED25519_SIGNATURE_SIZE)
    return STILL_ERR_INVALID;

  if (type == 3) {
    STILL_DECODE_MLS_VECTOR_RETURN(data, size, pos, auth.confirmation, len);
    if (len != STILL_MLS_KEY_SIZE)
      return STILL_ERR_INVALID;
  }

  auth.serialized = (still_mls_span_t){data + auth_offset, pos - auth_offset};
  STILL_DECODE_MLS_VECTOR_RETURN(data, size, pos, auth.membership, len);
  if (len != STILL_MLS_KEY_SIZE || pos != size)
    return STILL_ERR_INVALID;

  uint8_t tag[STILL_MLS_KEY_SIZE];
  _ST_CHECK_RETURN(
      _mls_epoch_membership(((still_mls_span_t){data, auth_offset}), context,
                            auth.serialized, key, tag));
  if (CRYPTO_memcmp(tag, auth.membership, sizeof(tag)))
    return STILL_ERR_CRYPTO;

  still_mls_buffer_t tbs;
  tbs.size = 0;
  STILL_APPEND_RETURN(tbs.data, sizeof(tbs.data), tbs.size, data, auth_offset);
  STILL_APPEND_RETURN(tbs.data, sizeof(tbs.data), tbs.size, context.data,
                      context.size);
  _ST_CHECK_RETURN(still_mls_verify(signer, "FramedContentTBS",
                                    ((still_mls_span_t){tbs.data, tbs.size}),
                                    auth.signature));
  *out = auth;

  return STILL_OK;
}
