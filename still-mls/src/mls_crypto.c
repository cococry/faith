#include "mls_crypto.h"
#include <still-proto/codec/helpers.h>
#include <still-proto/core/crypto.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <string.h>

static const char    kem_suite[] = "KEM\000\040";
static const char    hpke_suite[] = "HPKE\000\040\000\001\000\001";
static const uint8_t empty_salt[STILL_MLS_KEY_SIZE];

static still_status_code_t _mls_crypto_encode_label(still_mls_buffer_t *out,
                                                    const char         *label,
                                                    still_mls_span_t content);
static still_status_code_t _mls_crypto_dh(const uint8_t *secret,
                                          const uint8_t *public_key,
                                          uint8_t out[STILL_MLS_KEY_SIZE]);
static still_status_code_t
_mls_crypto_hpke_extract(const char *suite, size_t suite_size,
                         const uint8_t *salt, const char *label,
                         still_mls_span_t ikm, uint8_t *out);
static still_status_code_t
_mls_crypto_hpke_expand(const char *suite, size_t suite_size,
                        const uint8_t *key, const char *label,
                        still_mls_span_t info, uint8_t *out, uint16_t length);
static still_status_code_t
_mls_crypto_hpke(bool seal, const uint8_t *secret, const uint8_t *peer,
                 const uint8_t *enc, const uint8_t *recipient,
                 const char *label, still_mls_span_t context,
                 still_mls_span_t input, uint8_t *out, size_t cap);

static still_status_code_t _mls_crypto_encode_label(still_mls_buffer_t *out,
                                                    const char         *label,
                                                    still_mls_span_t content) {
  char      full[64];
  const int len = snprintf(full, sizeof(full), "MLS 1.0 %s", label);

  if (len < 0 || (size_t)len >= sizeof(full))
    return STILL_ERR_INVALID;

  _ST_CHECK_RETURN(still_mls_put_vector(out->data, sizeof(out->data),
                                        &out->size, full, len));

  return still_mls_put_vector(out->data, sizeof(out->data), &out->size,
                              content.data, content.size);
}

static still_status_code_t _mls_crypto_dh(const uint8_t *secret,
                                          const uint8_t *public_key,
                                          uint8_t out[STILL_MLS_KEY_SIZE]) {
  EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, secret,
                                               STILL_MLS_KEY_SIZE);
  EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL,
                                               public_key, STILL_MLS_KEY_SIZE);
  EVP_PKEY_CTX *ctx = key ? EVP_PKEY_CTX_new(key, NULL) : NULL;
  size_t        size = STILL_MLS_KEY_SIZE;
  bool          ok = ctx && peer && EVP_PKEY_derive_init(ctx) == 1 &&
            EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
            EVP_PKEY_derive(ctx, out, &size) == 1 && size == STILL_MLS_KEY_SIZE;
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(peer);
  EVP_PKEY_free(key);

  return ok ? STILL_OK : STILL_ERR_CRYPTO;
}

static still_status_code_t
_mls_crypto_hpke_extract(const char *suite, size_t suite_size,
                         const uint8_t *salt, const char *label,
                         still_mls_span_t ikm, uint8_t *out) {
  still_mls_buffer_t input = {.size = 0};
  uint8_t           *bytes = input.data;

  STILL_APPEND_RETURN(bytes, sizeof(input.data), input.size, "HPKE-v1", 7);
  STILL_APPEND_RETURN(bytes, sizeof(input.data), input.size, suite, suite_size);
  STILL_APPEND_RETURN(bytes, sizeof(input.data), input.size, label,
                      strlen(label));
  STILL_APPEND_RETURN(bytes, sizeof(input.data), input.size, ikm.data,
                      ikm.size);
  still_status_code_t rc =
      still_mls_hmac(salt, (still_mls_span_t){bytes, input.size}, out);
  OPENSSL_cleanse(bytes, input.size);

  return rc;
}

static still_status_code_t
_mls_crypto_hpke_expand(const char *suite, size_t suite_size,
                        const uint8_t *key, const char *label,
                        still_mls_span_t info, uint8_t *out, uint16_t length) {
  still_mls_buffer_t input = {.size = 0};
  uint8_t           *bytes = input.data;
  const uint8_t      block = 1;

  STILL_ENCODE_U16_BE_RETURN(bytes, sizeof(input.data), input.size, length);
  STILL_APPEND_RETURN(bytes, sizeof(input.data), input.size, "HPKE-v1", 7);
  STILL_APPEND_RETURN(bytes, sizeof(input.data), input.size, suite, suite_size);
  STILL_APPEND_RETURN(bytes, sizeof(input.data), input.size, label,
                      strlen(label));
  STILL_APPEND_RETURN(bytes, sizeof(input.data), input.size, info.data,
                      info.size);
  STILL_APPEND_RETURN(bytes, sizeof(input.data), input.size, &block, 1);

  uint8_t             result[STILL_MLS_KEY_SIZE];
  still_status_code_t rc =
      still_mls_hmac(key, (still_mls_span_t){bytes, input.size}, result);
  if (rc == STILL_OK)
    memcpy(out, result, length);

  OPENSSL_cleanse(result, sizeof(result));

  return rc;
}

static still_status_code_t
_mls_crypto_hpke(bool seal, const uint8_t *secret, const uint8_t *peer,
                 const uint8_t *enc, const uint8_t *recipient,
                 const char *label, still_mls_span_t context,
                 still_mls_span_t input, uint8_t *out, size_t cap) {
  uint8_t                schedule_context[1 + 2 * STILL_MLS_KEY_SIZE] = {0};
  uint8_t                kem_context[2 * STILL_MLS_KEY_SIZE];
  uint8_t                dh[STILL_MLS_KEY_SIZE], prk[STILL_MLS_KEY_SIZE];
  uint8_t                shared[STILL_MLS_KEY_SIZE], hs[STILL_MLS_KEY_SIZE];
  uint8_t                key[ST_MLS_AEAD_KEY_SIZE], nonce[ST_MLS_NONCE_SIZE];
  still_mls_buffer_t     info = {.size = 0};
  const still_mls_span_t empty = {0};
  still_status_code_t    _st_result = STILL_OK;

  memcpy(kem_context, enc, STILL_MLS_KEY_SIZE);
  memcpy(kem_context + STILL_MLS_KEY_SIZE, recipient, STILL_MLS_KEY_SIZE);
  _ST_CHECK_DEFER(_mls_crypto_dh(secret, peer, dh));
  _ST_CHECK_DEFER(_mls_crypto_hpke_extract(
      kem_suite, sizeof(kem_suite) - 1, empty_salt, "eae_prk",
      ((still_mls_span_t){dh, sizeof(dh)}), prk));
  _ST_CHECK_DEFER(_mls_crypto_hpke_expand(
      kem_suite, sizeof(kem_suite) - 1, prk, "shared_secret",
      ((still_mls_span_t){kem_context, sizeof(kem_context)}), shared,
      sizeof(shared)));
  _ST_CHECK_DEFER(_mls_crypto_encode_label(&info, label, context));
  _ST_CHECK_DEFER(_mls_crypto_hpke_extract(hpke_suite, sizeof(hpke_suite) - 1,
                                           empty_salt, "psk_id_hash", empty,
                                           schedule_context + 1));
  _ST_CHECK_DEFER(_mls_crypto_hpke_extract(
      hpke_suite, sizeof(hpke_suite) - 1, empty_salt, "info_hash",
      ((still_mls_span_t){info.data, info.size}),
      schedule_context + 1 + STILL_MLS_KEY_SIZE));
  _ST_CHECK_DEFER(_mls_crypto_hpke_extract(hpke_suite, sizeof(hpke_suite) - 1,
                                           shared, "secret", empty, hs));

  const still_mls_span_t schedule = {schedule_context,
                                     sizeof(schedule_context)};
  _ST_CHECK_DEFER(_mls_crypto_hpke_expand(hpke_suite, sizeof(hpke_suite) - 1,
                                          hs, "key", schedule, key,
                                          sizeof(key)));
  _ST_CHECK_DEFER(_mls_crypto_hpke_expand(hpke_suite, sizeof(hpke_suite) - 1,
                                          hs, "base_nonce", schedule, nonce,
                                          sizeof(nonce)));
  _ST_CHECK_DEFER(still_mls_aead(seal, key, nonce, input, out, cap));

defer:
  OPENSSL_cleanse(dh, sizeof(dh));
  OPENSSL_cleanse(prk, sizeof(prk));
  OPENSSL_cleanse(shared, sizeof(shared));
  OPENSSL_cleanse(hs, sizeof(hs));
  OPENSSL_cleanse(key, sizeof(key));
  OPENSSL_cleanse(nonce, sizeof(nonce));

  return _st_result;
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t still_mls_put_vector(uint8_t *out, size_t cap,
                                         size_t *offset, const void *data,
                                         size_t size) {
  if (size >= (UINT32_C(1) << 30))
    return STILL_ERR_OVERFLOW;

  if (size < 64) {
    const uint8_t length = size;
    STILL_APPEND_RETURN(out, cap, *offset, &length, 1);
  } else if (size < 16384) {
    STILL_ENCODE_U16_BE_RETURN(out, cap, *offset, 0x4000 | size);
  } else {
    STILL_ENCODE_U32_BE_RETURN(out, cap, *offset, 0x80000000 | size);
  }

  STILL_APPEND_RETURN(out, cap, *offset, data, size);

  return STILL_OK;
}

still_status_code_t still_mls_digest(const uint8_t *data, size_t size,
                                     uint8_t out[STILL_MLS_KEY_SIZE]) {
  unsigned int length;
  return EVP_Digest(data, size, out, &length, EVP_sha256(), NULL) == 1 &&
                 length == STILL_MLS_KEY_SIZE
             ? STILL_OK
             : STILL_ERR_CRYPTO;
}

still_status_code_t still_mls_hmac(const uint8_t    key[STILL_MLS_KEY_SIZE],
                                   still_mls_span_t input,
                                   uint8_t          out[STILL_MLS_KEY_SIZE]) {
  unsigned int length;
  return HMAC(EVP_sha256(), key, STILL_MLS_KEY_SIZE, input.data, input.size,
              out, &length) &&
                 length == STILL_MLS_KEY_SIZE
             ? STILL_OK
             : STILL_ERR_CRYPTO;
}

still_status_code_t still_mls_derive(const uint8_t    key[STILL_MLS_KEY_SIZE],
                                     const char      *label,
                                     still_mls_span_t context, uint8_t *out,
                                     size_t size) {
  if (!size || size > STILL_MLS_KEY_SIZE)
    return STILL_ERR_INVALID;

  still_mls_buffer_t input;
  input.size = 0;
  uint8_t      *bytes = input.data;
  const uint8_t block = 1;
  STILL_ENCODE_U16_BE_RETURN(bytes, sizeof(input.data), input.size, size);
  _ST_CHECK_RETURN(_mls_crypto_encode_label(&input, label, context));
  STILL_APPEND_RETURN(bytes, sizeof(input.data), input.size, &block, 1);

  uint8_t             result[STILL_MLS_KEY_SIZE];
  still_status_code_t rc =
      still_mls_hmac(key, (still_mls_span_t){bytes, input.size}, result);
  if (rc == STILL_OK)
    memcpy(out, result, size);

  OPENSSL_cleanse(result, sizeof(result));

  return rc;
}

still_status_code_t
still_mls_sign(const uint8_t secret[STILL_MLS_KEY_SIZE], const char *label,
               still_mls_span_t content,
               uint8_t          signature[STILL_ED25519_SIGNATURE_SIZE]) {
  still_mls_buffer_t input;
  input.size = 0;
  _ST_CHECK_RETURN(_mls_crypto_encode_label(&input, label, content));

  EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, secret,
                                               STILL_MLS_KEY_SIZE);
  size_t    size = 0;
  still_status_code_t rc =
      key ? still_gen_signature(key, signature, &size, input.data, input.size)
          : STILL_ERR_CRYPTO;
  EVP_PKEY_free(key);
  OPENSSL_cleanse(input.data, input.size);

  return rc;
}

still_status_code_t
still_mls_verify(const uint8_t key[STILL_MLS_KEY_SIZE], const char *label,
                 still_mls_span_t content,
                 const uint8_t    signature[STILL_ED25519_SIGNATURE_SIZE]) {
  still_mls_buffer_t input;
  input.size = 0;
  _ST_CHECK_RETURN(_mls_crypto_encode_label(&input, label, content));

  still_status_code_t rc = still_verify_signature_raw_pubkey(
      key, input.data, input.size, signature, STILL_ED25519_SIGNATURE_SIZE);
  OPENSSL_cleanse(input.data, input.size);

  return rc;
}

still_status_code_t
still_mls_x25519_public(const uint8_t secret[STILL_MLS_KEY_SIZE],
                        uint8_t       public_key[STILL_MLS_KEY_SIZE]) {
  EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, secret,
                                               STILL_MLS_KEY_SIZE);
  size_t    size = STILL_MLS_KEY_SIZE;
  bool ok = key && EVP_PKEY_get_raw_public_key(key, public_key, &size) == 1 &&
            size == STILL_MLS_KEY_SIZE;
  EVP_PKEY_free(key);

  return ok ? STILL_OK : STILL_ERR_CRYPTO;
}

still_status_code_t
still_mls_hpke_derive(const uint8_t seed[STILL_MLS_KEY_SIZE],
                      uint8_t       secret[STILL_MLS_KEY_SIZE],
                      uint8_t       public_key[STILL_MLS_KEY_SIZE]) {
  uint8_t                prk[STILL_MLS_KEY_SIZE];
  still_status_code_t    _st_result = STILL_OK;
  const still_mls_span_t ikm = {seed, STILL_MLS_KEY_SIZE}, empty = {0};
  _ST_CHECK_DEFER(_mls_crypto_hpke_extract(kem_suite, sizeof(kem_suite) - 1,
                                           empty_salt, "dkp_prk", ikm, prk));
  _ST_CHECK_DEFER(_mls_crypto_hpke_expand(kem_suite, sizeof(kem_suite) - 1, prk,
                                          "sk", empty, secret,
                                          STILL_MLS_KEY_SIZE));
  _ST_CHECK_DEFER(still_mls_x25519_public(secret, public_key));

defer:
  OPENSSL_cleanse(prk, sizeof(prk));
  if (_st_result != STILL_OK)
    OPENSSL_cleanse(secret, STILL_MLS_KEY_SIZE);

  return _st_result;
}

still_status_code_t
still_mls_hpke_seal(const uint8_t key[STILL_MLS_KEY_SIZE], const char *label,
                    still_mls_span_t context, still_mls_span_t plaintext,
                    uint8_t enc[STILL_MLS_KEY_SIZE], uint8_t *out, size_t cap) {
  uint8_t             ephemeral[STILL_MLS_KEY_SIZE];
  still_status_code_t _st_result = STILL_OK;
  _ST_CHECK_DEFER(still_random_bytes(ephemeral, sizeof(ephemeral)));
  _ST_CHECK_DEFER(still_mls_x25519_public(ephemeral, enc));
  _ST_CHECK_DEFER(_mls_crypto_hpke(true, ephemeral, key, enc, key, label,
                                   context, plaintext, out, cap));

defer:
  OPENSSL_cleanse(ephemeral, sizeof(ephemeral));

  return _st_result;
}

still_status_code_t
still_mls_hpke_open(const uint8_t secret[STILL_MLS_KEY_SIZE],
                    const uint8_t enc[STILL_MLS_KEY_SIZE], const char *label,
                    still_mls_span_t context, still_mls_span_t ciphertext,
                    uint8_t *out, size_t cap) {
  uint8_t recipient[STILL_MLS_KEY_SIZE];
  _ST_CHECK_RETURN(still_mls_x25519_public(secret, recipient));

  return _mls_crypto_hpke(false, secret, enc, enc, recipient, label, context,
                          ciphertext, out, cap);
}

still_status_code_t still_mls_aead(bool             seal,
                                   const uint8_t    key[ST_MLS_AEAD_KEY_SIZE],
                                   const uint8_t    nonce[ST_MLS_NONCE_SIZE],
                                   still_mls_span_t input, uint8_t *out,
                                   size_t cap) {
  return still_mls_aead_with_aad(seal, key, nonce, (still_mls_span_t){0}, input,
                                 out, cap);
}

still_status_code_t
still_mls_aead_with_aad(bool seal, const uint8_t key[ST_MLS_AEAD_KEY_SIZE],
                        const uint8_t    nonce[ST_MLS_NONCE_SIZE],
                        still_mls_span_t aad, still_mls_span_t input,
                        uint8_t *out, size_t cap) {
  if (!input.data || !out || input.size > INT_MAX || aad.size > INT_MAX ||
      (!seal && input.size < ST_MLS_TAG_SIZE))
    return STILL_ERR_INVALID;

  size_t text_size = seal ? input.size : input.size - ST_MLS_TAG_SIZE;
  if (cap < (seal ? text_size + ST_MLS_TAG_SIZE : text_size))
    return STILL_ERR_OVERFLOW;

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  int             written = 0, tail = 0;
  bool ok = ctx && EVP_CipherInit_ex(ctx, EVP_aes_128_gcm(), NULL, key, nonce,
                                     seal) == 1;

  if (ok && !seal)
    ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, ST_MLS_TAG_SIZE,
                             (void *)(input.data + text_size)) == 1;

  if (ok && aad.size)
    ok = EVP_CipherUpdate(ctx, NULL, &written, aad.data, aad.size) == 1;

  if (ok)
    ok = EVP_CipherUpdate(ctx, out, &written, input.data, text_size) == 1 &&
         EVP_CipherFinal_ex(ctx, out + written, &tail) == 1 &&
         (size_t)(written + tail) == text_size;

  if (ok && seal)
    ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, ST_MLS_TAG_SIZE,
                             out + text_size) == 1;

  EVP_CIPHER_CTX_free(ctx);

  if (!ok && !seal)
    OPENSSL_cleanse(out, text_size);

  return ok ? STILL_OK : STILL_ERR_CRYPTO;
}
