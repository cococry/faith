#pragma once

#include "mls_crypto.h"

typedef struct {
  still_mls_span_t group_id;
  uint64_t         epoch;
  still_mls_span_t tree_hash;
  still_mls_span_t confirmed;
  still_mls_span_t extensions;
} still_mls_context_t;

typedef struct {
  still_mls_span_t group_id;
  uint64_t         epoch;
  uint32_t         sender;
  still_mls_span_t aad;
  uint8_t          type;
} still_mls_public_header_t;

typedef struct {
  const uint8_t   *signature;
  const uint8_t   *confirmation;
  const uint8_t   *membership;
  still_mls_span_t serialized;
} still_mls_public_auth_t;

still_status_code_t still_mls_context_encode(const still_mls_context_t *context,
                                             still_mls_buffer_t        *out);

still_status_code_t still_mls_context_decode(const uint8_t *data, size_t size,
                                             size_t              *offset,
                                             still_mls_context_t *out);

still_status_code_t
still_mls_joiner_secret(const uint8_t    init[STILL_MLS_KEY_SIZE],
                        const uint8_t    commit[STILL_MLS_KEY_SIZE],
                        still_mls_span_t context,
                        uint8_t          out[STILL_MLS_KEY_SIZE]);

still_status_code_t still_mls_epoch_secrets(
    const uint8_t joiner[STILL_MLS_KEY_SIZE],
    const uint8_t psk[STILL_MLS_KEY_SIZE], still_mls_span_t context,
    uint8_t epoch[STILL_MLS_KEY_SIZE], uint8_t welcome[STILL_MLS_KEY_SIZE]);

still_status_code_t
still_mls_confirmation(const uint8_t    epoch[STILL_MLS_KEY_SIZE],
                       still_mls_span_t confirmed,
                       uint8_t          out[STILL_MLS_KEY_SIZE]);

still_status_code_t
still_mls_confirmed_hash(still_mls_span_t interim, still_mls_span_t framed,
                         const uint8_t signature[STILL_ED25519_SIGNATURE_SIZE],
                         uint8_t       out[STILL_MLS_KEY_SIZE]);

still_status_code_t
still_mls_interim_hash(still_mls_span_t confirmed,
                       const uint8_t    tag[STILL_MLS_KEY_SIZE],
                       uint8_t          out[STILL_MLS_KEY_SIZE]);

still_status_code_t
still_mls_frame_encode(uint16_t format, const still_mls_public_header_t *header,
                       still_mls_buffer_t *out);

still_status_code_t
still_mls_public_header_encode(const still_mls_public_header_t *header,
                               still_mls_buffer_t              *out);

still_status_code_t
still_mls_public_header_decode(const uint8_t *data, size_t size, size_t *offset,
                               still_mls_public_header_t *out);

still_status_code_t
still_mls_public_sign(still_mls_span_t frame, still_mls_span_t context,
                      const uint8_t signer[STILL_MLS_KEY_SIZE],
                      uint8_t       signature[STILL_ED25519_SIGNATURE_SIZE]);

still_status_code_t still_mls_public_auth_encode(
    still_mls_buffer_t *frame, still_mls_span_t context,
    const uint8_t  key[STILL_MLS_KEY_SIZE],
    const uint8_t  signature[STILL_ED25519_SIGNATURE_SIZE],
    const uint8_t *confirmation);

still_status_code_t still_mls_public_auth_verify(
    const uint8_t *data, size_t size, size_t auth_offset, uint8_t type,
    still_mls_span_t context, const uint8_t key[STILL_MLS_KEY_SIZE],
    const uint8_t signer[STILL_MLS_KEY_SIZE], still_mls_public_auth_t *out);
