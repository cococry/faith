#pragma once

#include <still-client/mls.h>

#define ST_MLS_AEAD_KEY_SIZE 16
#define ST_MLS_NONCE_SIZE    12
#define ST_MLS_TAG_SIZE      16

typedef struct {
  const uint8_t *data;
  size_t         size;
} still_mls_span_t;

typedef struct {
  uint8_t data[STILL_COMMAND_PAYLOAD_SIZE_MAX];
  size_t  size;
} still_mls_buffer_t;

still_status_code_t still_mls_put_vector(uint8_t *out, size_t cap,
                                         size_t *offset, const void *data,
                                         size_t size);

still_status_code_t still_mls_digest(const uint8_t *data, size_t size,
                                     uint8_t out[STILL_MLS_KEY_SIZE]);

still_status_code_t still_mls_hmac(const uint8_t    key[STILL_MLS_KEY_SIZE],
                                   still_mls_span_t input,
                                   uint8_t          out[STILL_MLS_KEY_SIZE]);

still_status_code_t still_mls_derive(const uint8_t    key[STILL_MLS_KEY_SIZE],
                                     const char      *label,
                                     still_mls_span_t context, uint8_t *out,
                                     size_t size);

still_status_code_t
still_mls_sign(const uint8_t secret[STILL_MLS_KEY_SIZE], const char *label,
               still_mls_span_t content,
               uint8_t          signature[STILL_ED25519_SIGNATURE_SIZE]);

still_status_code_t
still_mls_verify(const uint8_t key[STILL_MLS_KEY_SIZE], const char *label,
                 still_mls_span_t content,
                 const uint8_t    signature[STILL_ED25519_SIGNATURE_SIZE]);

still_status_code_t
still_mls_x25519_public(const uint8_t secret[STILL_MLS_KEY_SIZE],
                        uint8_t       public_key[STILL_MLS_KEY_SIZE]);

still_status_code_t
still_mls_hpke_derive(const uint8_t seed[STILL_MLS_KEY_SIZE],
                      uint8_t       secret[STILL_MLS_KEY_SIZE],
                      uint8_t       public_key[STILL_MLS_KEY_SIZE]);

still_status_code_t
still_mls_hpke_seal(const uint8_t key[STILL_MLS_KEY_SIZE], const char *label,
                    still_mls_span_t context, still_mls_span_t plaintext,
                    uint8_t enc[STILL_MLS_KEY_SIZE], uint8_t *out, size_t cap);

still_status_code_t
still_mls_hpke_open(const uint8_t secret[STILL_MLS_KEY_SIZE],
                    const uint8_t enc[STILL_MLS_KEY_SIZE], const char *label,
                    still_mls_span_t context, still_mls_span_t ciphertext,
                    uint8_t *out, size_t cap);

still_status_code_t still_mls_aead(bool             seal,
                                   const uint8_t    key[ST_MLS_AEAD_KEY_SIZE],
                                   const uint8_t    nonce[ST_MLS_NONCE_SIZE],
                                   still_mls_span_t input, uint8_t *out,
                                   size_t cap);

still_status_code_t
still_mls_aead_with_aad(bool seal, const uint8_t key[ST_MLS_AEAD_KEY_SIZE],
                        const uint8_t    nonce[ST_MLS_NONCE_SIZE],
                        still_mls_span_t aad, still_mls_span_t input,
                        uint8_t *out, size_t cap);
