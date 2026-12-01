#pragma once

#include <faith-client/mls.h>

#define FH_MLS_AEAD_KEY_SIZE 16
#define FH_MLS_NONCE_SIZE    12
#define FH_MLS_TAG_SIZE      16

typedef struct {
  const uint8_t *data;
  size_t         size;
} faith_mls_span_t;

typedef struct {
  uint8_t data[FAITH_COMMAND_PAYLOAD_SIZE_MAX];
  size_t  size;
} faith_mls_buffer_t;

faith_status_code_t faith_mls_put_vector(uint8_t *out, size_t cap,
                                         size_t *offset, const void *data,
                                         size_t size);

faith_status_code_t faith_mls_digest(const uint8_t *data, size_t size,
                                     uint8_t out[FAITH_MLS_KEY_SIZE]);

faith_status_code_t faith_mls_hmac(const uint8_t    key[FAITH_MLS_KEY_SIZE],
                                   faith_mls_span_t input,
                                   uint8_t          out[FAITH_MLS_KEY_SIZE]);

faith_status_code_t faith_mls_derive(const uint8_t    key[FAITH_MLS_KEY_SIZE],
                                     const char      *label,
                                     faith_mls_span_t context, uint8_t *out,
                                     size_t size);

faith_status_code_t
faith_mls_sign(const uint8_t secret[FAITH_MLS_KEY_SIZE], const char *label,
               faith_mls_span_t content,
               uint8_t          signature[FAITH_ED25519_SIGNATURE_SIZE]);

faith_status_code_t
faith_mls_verify(const uint8_t key[FAITH_MLS_KEY_SIZE], const char *label,
                 faith_mls_span_t content,
                 const uint8_t    signature[FAITH_ED25519_SIGNATURE_SIZE]);

faith_status_code_t
faith_mls_x25519_public(const uint8_t secret[FAITH_MLS_KEY_SIZE],
                        uint8_t       public_key[FAITH_MLS_KEY_SIZE]);

faith_status_code_t
faith_mls_hpke_derive(const uint8_t seed[FAITH_MLS_KEY_SIZE],
                      uint8_t       secret[FAITH_MLS_KEY_SIZE],
                      uint8_t       public_key[FAITH_MLS_KEY_SIZE]);

faith_status_code_t
faith_mls_hpke_seal(const uint8_t key[FAITH_MLS_KEY_SIZE], const char *label,
                    faith_mls_span_t context, faith_mls_span_t plaintext,
                    uint8_t enc[FAITH_MLS_KEY_SIZE], uint8_t *out, size_t cap);

faith_status_code_t
faith_mls_hpke_open(const uint8_t secret[FAITH_MLS_KEY_SIZE],
                    const uint8_t enc[FAITH_MLS_KEY_SIZE], const char *label,
                    faith_mls_span_t context, faith_mls_span_t ciphertext,
                    uint8_t *out, size_t cap);

faith_status_code_t faith_mls_aead(bool             seal,
                                   const uint8_t    key[FH_MLS_AEAD_KEY_SIZE],
                                   const uint8_t    nonce[FH_MLS_NONCE_SIZE],
                                   faith_mls_span_t input, uint8_t *out,
                                   size_t cap);

faith_status_code_t
faith_mls_aead_with_aad(bool seal, const uint8_t key[FH_MLS_AEAD_KEY_SIZE],
                        const uint8_t    nonce[FH_MLS_NONCE_SIZE],
                        faith_mls_span_t aad, faith_mls_span_t input,
                        uint8_t *out, size_t cap);
