#pragma once

#include "mls_crypto.h"

typedef struct {
  faith_mls_span_t group_id;
  uint64_t         epoch;
  faith_mls_span_t tree_hash;
  faith_mls_span_t confirmed;
  faith_mls_span_t extensions;
} faith_mls_context_t;

typedef struct {
  faith_mls_span_t group_id;
  uint64_t         epoch;
  uint32_t         sender;
  faith_mls_span_t aad;
  uint8_t          type;
} faith_mls_public_header_t;

typedef struct {
  const uint8_t   *signature;
  const uint8_t   *confirmation;
  const uint8_t   *membership;
  faith_mls_span_t serialized;
} faith_mls_public_auth_t;

faith_status_code_t faith_mls_context_encode(const faith_mls_context_t *context,
                                             faith_mls_buffer_t        *out);

faith_status_code_t faith_mls_context_decode(const uint8_t *data, size_t size,
                                             size_t              *offset,
                                             faith_mls_context_t *out);

faith_status_code_t
faith_mls_joiner_secret(const uint8_t    init[FAITH_MLS_KEY_SIZE],
                        const uint8_t    commit[FAITH_MLS_KEY_SIZE],
                        faith_mls_span_t context,
                        uint8_t          out[FAITH_MLS_KEY_SIZE]);

faith_status_code_t faith_mls_epoch_secrets(
    const uint8_t joiner[FAITH_MLS_KEY_SIZE],
    const uint8_t psk[FAITH_MLS_KEY_SIZE], faith_mls_span_t context,
    uint8_t epoch[FAITH_MLS_KEY_SIZE], uint8_t welcome[FAITH_MLS_KEY_SIZE]);

faith_status_code_t
faith_mls_confirmation(const uint8_t    epoch[FAITH_MLS_KEY_SIZE],
                       faith_mls_span_t confirmed,
                       uint8_t          out[FAITH_MLS_KEY_SIZE]);

faith_status_code_t
faith_mls_confirmed_hash(faith_mls_span_t interim, faith_mls_span_t framed,
                         const uint8_t signature[FAITH_ED25519_SIGNATURE_SIZE],
                         uint8_t       out[FAITH_MLS_KEY_SIZE]);

faith_status_code_t
faith_mls_interim_hash(faith_mls_span_t confirmed,
                       const uint8_t    tag[FAITH_MLS_KEY_SIZE],
                       uint8_t          out[FAITH_MLS_KEY_SIZE]);

faith_status_code_t
faith_mls_frame_encode(uint16_t format, const faith_mls_public_header_t *header,
                       faith_mls_buffer_t *out);

faith_status_code_t
faith_mls_public_header_encode(const faith_mls_public_header_t *header,
                               faith_mls_buffer_t              *out);

faith_status_code_t
faith_mls_public_header_decode(const uint8_t *data, size_t size, size_t *offset,
                               faith_mls_public_header_t *out);

faith_status_code_t
faith_mls_public_sign(faith_mls_span_t frame, faith_mls_span_t context,
                      const uint8_t signer[FAITH_MLS_KEY_SIZE],
                      uint8_t       signature[FAITH_ED25519_SIGNATURE_SIZE]);

faith_status_code_t faith_mls_public_auth_encode(
    faith_mls_buffer_t *frame, faith_mls_span_t context,
    const uint8_t  epoch[FAITH_MLS_KEY_SIZE],
    const uint8_t  signature[FAITH_ED25519_SIGNATURE_SIZE],
    const uint8_t *confirmation);

faith_status_code_t faith_mls_public_auth_verify(
    const uint8_t *data, size_t size, size_t auth_offset, uint8_t type,
    faith_mls_span_t context, const uint8_t epoch[FAITH_MLS_KEY_SIZE],
    const uint8_t signer[FAITH_MLS_KEY_SIZE], faith_mls_public_auth_t *out);
