#include "mls_crypto.h"
#include <faith-proto/codec/helpers.h>
#include <faith-proto/core/crypto.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <string.h>

static const char    kem_suite[] = "KEM\000\040";
static const char    hpke_suite[] = "HPKE\000\040\000\001\000\001";
static const uint8_t empty_salt[FAITH_MLS_KEY_SIZE];

static faith_status_code_t _mls_crypto_encode_label(faith_mls_buffer_t *out,
                                                    const char         *label,
                                                    faith_mls_span_t    content);
static faith_status_code_t _mls_crypto_dh(const uint8_t *secret,
                                          const uint8_t *public_key,
                                          uint8_t out[FAITH_MLS_KEY_SIZE]);
static faith_status_code_t
_mls_crypto_hpke_extract(const char *suite, size_t suite_size,
                         const uint8_t *salt, const char *label,
                         faith_mls_span_t ikm, uint8_t *out);
static faith_status_code_t
_mls_crypto_hpke_expand(const char *suite, size_t suite_size,
                        const uint8_t *key, const char *label,
                        faith_mls_span_t info, uint8_t *out, uint16_t length);
static faith_status_code_t
_mls_crypto_hpke(bool seal, const uint8_t *secret, const uint8_t *peer,
                 const uint8_t *enc, const uint8_t *recipient,
                 const char *label, faith_mls_span_t context,
                 faith_mls_span_t input, uint8_t *out, size_t cap);

static faith_status_code_t _mls_crypto_encode_label(faith_mls_buffer_t *out,
                                                    const char         *label,
                                                    faith_mls_span_t    content) {
  char      full[64];
  const int len = snprintf(full, sizeof(full), "MLS 1.0 %s", label);

  if (len < 0 || (size_t)len >= sizeof(full))
    return FAITH_ERR_INVALID;

  _FH_CHECK_RETURN(faith_mls_put_vector(out->data, sizeof(out->data),
                                        &out->size, full, len));

  return faith_mls_put_vector(out->data, sizeof(out->data), &out->size,
                              content.data, content.size);
}

static faith_status_code_t _mls_crypto_dh(const uint8_t *secret,
                                          const uint8_t *public_key,
                                          uint8_t out[FAITH_MLS_KEY_SIZE]) {
  EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, secret,
                                               FAITH_MLS_KEY_SIZE);
  EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL,
                                               public_key, FAITH_MLS_KEY_SIZE);
  EVP_PKEY_CTX *ctx = key ? EVP_PKEY_CTX_new(key, NULL) : NULL;
  size_t        size = FAITH_MLS_KEY_SIZE;
  bool          ok = ctx && peer && EVP_PKEY_derive_init(ctx) == 1 &&
            EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
            EVP_PKEY_derive(ctx, out, &size) == 1 && size == FAITH_MLS_KEY_SIZE;
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(peer);
  EVP_PKEY_free(key);

  return ok ? FAITH_OK : FAITH_ERR_CRYPTO;
}

static faith_status_code_t
_mls_crypto_hpke_extract(const char *suite, size_t suite_size,
                         const uint8_t *salt, const char *label,
                         faith_mls_span_t ikm, uint8_t *out) {
  faith_mls_buffer_t input = {.size = 0};
  uint8_t           *bytes = input.data;

  FAITH_APPEND_RETURN(bytes, sizeof(input.data), input.size, "HPKE-v1", 7);
  FAITH_APPEND_RETURN(bytes, sizeof(input.data), input.size, suite, suite_size);
  FAITH_APPEND_RETURN(bytes, sizeof(input.data), input.size, label,
                      strlen(label));
  FAITH_APPEND_RETURN(bytes, sizeof(input.data), input.size, ikm.data,
                      ikm.size);
  faith_status_code_t rc =
      faith_mls_hmac(salt, (faith_mls_span_t){bytes, input.size}, out);
  OPENSSL_cleanse(bytes, input.size);

  return rc;
}

static faith_status_code_t
_mls_crypto_hpke_expand(const char *suite, size_t suite_size,
                        const uint8_t *key, const char *label,
                        faith_mls_span_t info, uint8_t *out, uint16_t length) {
  faith_mls_buffer_t input = {.size = 0};
  uint8_t           *bytes = input.data;
  const uint8_t      block = 1;

  FAITH_ENCODE_U16_BE_RETURN(bytes, sizeof(input.data), input.size, length);
  FAITH_APPEND_RETURN(bytes, sizeof(input.data), input.size, "HPKE-v1", 7);
  FAITH_APPEND_RETURN(bytes, sizeof(input.data), input.size, suite, suite_size);
  FAITH_APPEND_RETURN(bytes, sizeof(input.data), input.size, label,
                      strlen(label));
  FAITH_APPEND_RETURN(bytes, sizeof(input.data), input.size, info.data,
                      info.size);
  FAITH_APPEND_RETURN(bytes, sizeof(input.data), input.size, &block, 1);

  uint8_t             result[FAITH_MLS_KEY_SIZE];
  faith_status_code_t rc =
      faith_mls_hmac(key, (faith_mls_span_t){bytes, input.size}, result);
  if (rc == FAITH_OK)
    memcpy(out, result, length);

  OPENSSL_cleanse(result, sizeof(result));

  return rc;
}

static faith_status_code_t
_mls_crypto_hpke(bool seal, const uint8_t *secret, const uint8_t *peer,
                 const uint8_t *enc, const uint8_t *recipient,
                 const char *label, faith_mls_span_t context,
                 faith_mls_span_t input, uint8_t *out, size_t cap) {
  uint8_t                schedule_context[1 + 2 * FAITH_MLS_KEY_SIZE] = {0};
  uint8_t                kem_context[2 * FAITH_MLS_KEY_SIZE];
  uint8_t                dh[FAITH_MLS_KEY_SIZE], prk[FAITH_MLS_KEY_SIZE];
  uint8_t                shared[FAITH_MLS_KEY_SIZE], hs[FAITH_MLS_KEY_SIZE];
  uint8_t                key[FH_MLS_AEAD_KEY_SIZE], nonce[FH_MLS_NONCE_SIZE];
  faith_mls_buffer_t     info = {.size = 0};
  const faith_mls_span_t empty = {0};
  faith_status_code_t    _fh_result = FAITH_OK;

  memcpy(kem_context, enc, FAITH_MLS_KEY_SIZE);
  memcpy(kem_context + FAITH_MLS_KEY_SIZE, recipient, FAITH_MLS_KEY_SIZE);
  _FH_CHECK_DEFER(_mls_crypto_dh(secret, peer, dh));
  _FH_CHECK_DEFER(_mls_crypto_hpke_extract(
      kem_suite, sizeof(kem_suite) - 1, empty_salt, "eae_prk",
      ((faith_mls_span_t){dh, sizeof(dh)}), prk));
  _FH_CHECK_DEFER(_mls_crypto_hpke_expand(
      kem_suite, sizeof(kem_suite) - 1, prk, "shared_secret",
      ((faith_mls_span_t){kem_context, sizeof(kem_context)}), shared,
      sizeof(shared)));
  _FH_CHECK_DEFER(_mls_crypto_encode_label(&info, label, context));
  _FH_CHECK_DEFER(_mls_crypto_hpke_extract(hpke_suite, sizeof(hpke_suite) - 1,
                                           empty_salt, "psk_id_hash", empty,
                                           schedule_context + 1));
  _FH_CHECK_DEFER(_mls_crypto_hpke_extract(
      hpke_suite, sizeof(hpke_suite) - 1, empty_salt, "info_hash",
      ((faith_mls_span_t){info.data, info.size}),
      schedule_context + 1 + FAITH_MLS_KEY_SIZE));
  _FH_CHECK_DEFER(_mls_crypto_hpke_extract(hpke_suite, sizeof(hpke_suite) - 1,
                                           shared, "secret", empty, hs));

  const faith_mls_span_t schedule = {schedule_context,
                                     sizeof(schedule_context)};
  _FH_CHECK_DEFER(_mls_crypto_hpke_expand(hpke_suite, sizeof(hpke_suite) - 1,
                                          hs, "key", schedule, key,
                                          sizeof(key)));
  _FH_CHECK_DEFER(_mls_crypto_hpke_expand(hpke_suite, sizeof(hpke_suite) - 1,
                                          hs, "base_nonce", schedule, nonce,
                                          sizeof(nonce)));
  _FH_CHECK_DEFER(faith_mls_aead(seal, key, nonce, input, out, cap));

defer:
  OPENSSL_cleanse(dh, sizeof(dh));
  OPENSSL_cleanse(prk, sizeof(prk));
  OPENSSL_cleanse(shared, sizeof(shared));
  OPENSSL_cleanse(hs, sizeof(hs));
  OPENSSL_cleanse(key, sizeof(key));
  OPENSSL_cleanse(nonce, sizeof(nonce));

  return _fh_result;
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

faith_status_code_t faith_mls_put_vector(uint8_t *out, size_t cap,
                                         size_t *offset, const void *data,
                                         size_t size) {
  if (size >= (UINT32_C(1) << 30))
    return FAITH_ERR_OVERFLOW;

  if (size < 64) {
    const uint8_t length = size;
    FAITH_APPEND_RETURN(out, cap, *offset, &length, 1);
  } else if (size < 16384) {
    FAITH_ENCODE_U16_BE_RETURN(out, cap, *offset, 0x4000 | size);
  } else {
    FAITH_ENCODE_U32_BE_RETURN(out, cap, *offset, 0x80000000 | size);
  }

  FAITH_APPEND_RETURN(out, cap, *offset, data, size);

  return FAITH_OK;
}

faith_status_code_t faith_mls_digest(const uint8_t *data, size_t size,
                                     uint8_t out[FAITH_MLS_KEY_SIZE]) {
  unsigned int length;
  return EVP_Digest(data, size, out, &length, EVP_sha256(), NULL) == 1 &&
                 length == FAITH_MLS_KEY_SIZE
             ? FAITH_OK
             : FAITH_ERR_CRYPTO;
}

faith_status_code_t faith_mls_hmac(const uint8_t    key[FAITH_MLS_KEY_SIZE],
                                   faith_mls_span_t input,
                                   uint8_t          out[FAITH_MLS_KEY_SIZE]) {
  unsigned int length;
  return HMAC(EVP_sha256(), key, FAITH_MLS_KEY_SIZE, input.data, input.size,
              out, &length) &&
                 length == FAITH_MLS_KEY_SIZE
             ? FAITH_OK
             : FAITH_ERR_CRYPTO;
}

faith_status_code_t faith_mls_derive(const uint8_t    key[FAITH_MLS_KEY_SIZE],
                                     const char      *label,
                                     faith_mls_span_t context, uint8_t *out,
                                     size_t size) {
  if (!size || size > FAITH_MLS_KEY_SIZE)
    return FAITH_ERR_INVALID;

  faith_mls_buffer_t input;
  input.size = 0;
  uint8_t           *bytes = input.data;
  const uint8_t      block = 1;
  FAITH_ENCODE_U16_BE_RETURN(bytes, sizeof(input.data), input.size, size);
  _FH_CHECK_RETURN(_mls_crypto_encode_label(&input, label, context));
  FAITH_APPEND_RETURN(bytes, sizeof(input.data), input.size, &block, 1);

  uint8_t             result[FAITH_MLS_KEY_SIZE];
  faith_status_code_t rc =
      faith_mls_hmac(key, (faith_mls_span_t){bytes, input.size}, result);
  if (rc == FAITH_OK)
    memcpy(out, result, size);

  OPENSSL_cleanse(result, sizeof(result));

  return rc;
}

faith_status_code_t
faith_mls_sign(const uint8_t secret[FAITH_MLS_KEY_SIZE], const char *label,
               faith_mls_span_t content,
               uint8_t          signature[FAITH_ED25519_SIGNATURE_SIZE]) {
  faith_mls_buffer_t input;
  input.size = 0;
  _FH_CHECK_RETURN(_mls_crypto_encode_label(&input, label, content));

  EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, secret,
                                               FAITH_MLS_KEY_SIZE);
  size_t    size = 0;
  faith_status_code_t rc =
      key ? faith_gen_signature(key, signature, &size, input.data, input.size)
          : FAITH_ERR_CRYPTO;
  EVP_PKEY_free(key);
  OPENSSL_cleanse(input.data, input.size);

  return rc;
}

faith_status_code_t
faith_mls_verify(const uint8_t key[FAITH_MLS_KEY_SIZE], const char *label,
                 faith_mls_span_t content,
                 const uint8_t    signature[FAITH_ED25519_SIGNATURE_SIZE]) {
  faith_mls_buffer_t input;
  input.size = 0;
  _FH_CHECK_RETURN(_mls_crypto_encode_label(&input, label, content));

  faith_status_code_t rc = faith_verify_signature_raw_pubkey(
      key, input.data, input.size, signature, FAITH_ED25519_SIGNATURE_SIZE);
  OPENSSL_cleanse(input.data, input.size);

  return rc;
}

faith_status_code_t
faith_mls_x25519_public(const uint8_t secret[FAITH_MLS_KEY_SIZE],
                        uint8_t       public_key[FAITH_MLS_KEY_SIZE]) {
  EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, secret,
                                               FAITH_MLS_KEY_SIZE);
  size_t    size = FAITH_MLS_KEY_SIZE;
  bool ok = key && EVP_PKEY_get_raw_public_key(key, public_key, &size) == 1 &&
            size == FAITH_MLS_KEY_SIZE;
  EVP_PKEY_free(key);

  return ok ? FAITH_OK : FAITH_ERR_CRYPTO;
}

faith_status_code_t
faith_mls_hpke_derive(const uint8_t seed[FAITH_MLS_KEY_SIZE],
                      uint8_t       secret[FAITH_MLS_KEY_SIZE],
                      uint8_t       public_key[FAITH_MLS_KEY_SIZE]) {
  uint8_t                prk[FAITH_MLS_KEY_SIZE];
  faith_status_code_t    _fh_result = FAITH_OK;
  const faith_mls_span_t ikm = {seed, FAITH_MLS_KEY_SIZE}, empty = {0};
  _FH_CHECK_DEFER(_mls_crypto_hpke_extract(kem_suite, sizeof(kem_suite) - 1,
                                           empty_salt, "dkp_prk", ikm, prk));
  _FH_CHECK_DEFER(_mls_crypto_hpke_expand(kem_suite, sizeof(kem_suite) - 1, prk,
                                          "sk", empty, secret,
                                          FAITH_MLS_KEY_SIZE));
  _FH_CHECK_DEFER(faith_mls_x25519_public(secret, public_key));

defer:
  OPENSSL_cleanse(prk, sizeof(prk));
  if (_fh_result != FAITH_OK)
    OPENSSL_cleanse(secret, FAITH_MLS_KEY_SIZE);

  return _fh_result;
}

faith_status_code_t
faith_mls_hpke_seal(const uint8_t key[FAITH_MLS_KEY_SIZE], const char *label,
                    faith_mls_span_t context, faith_mls_span_t plaintext,
                    uint8_t enc[FAITH_MLS_KEY_SIZE], uint8_t *out, size_t cap) {
  uint8_t             ephemeral[FAITH_MLS_KEY_SIZE];
  faith_status_code_t _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(faith_random_bytes(ephemeral, sizeof(ephemeral)));
  _FH_CHECK_DEFER(faith_mls_x25519_public(ephemeral, enc));
  _FH_CHECK_DEFER(_mls_crypto_hpke(true, ephemeral, key, enc, key, label,
                                   context, plaintext, out, cap));

defer:
  OPENSSL_cleanse(ephemeral, sizeof(ephemeral));

  return _fh_result;
}

faith_status_code_t
faith_mls_hpke_open(const uint8_t secret[FAITH_MLS_KEY_SIZE],
                    const uint8_t enc[FAITH_MLS_KEY_SIZE], const char *label,
                    faith_mls_span_t context, faith_mls_span_t ciphertext,
                    uint8_t *out, size_t cap) {
  uint8_t recipient[FAITH_MLS_KEY_SIZE];
  _FH_CHECK_RETURN(faith_mls_x25519_public(secret, recipient));

  return _mls_crypto_hpke(false, secret, enc, enc, recipient, label, context,
                          ciphertext, out, cap);
}

faith_status_code_t faith_mls_aead(bool             seal,
                                   const uint8_t    key[FH_MLS_AEAD_KEY_SIZE],
                                   const uint8_t    nonce[FH_MLS_NONCE_SIZE],
                                   faith_mls_span_t input, uint8_t *out,
                                   size_t cap) {
  return faith_mls_aead_with_aad(seal, key, nonce, (faith_mls_span_t){0}, input,
                                 out, cap);
}

faith_status_code_t
faith_mls_aead_with_aad(bool seal, const uint8_t key[FH_MLS_AEAD_KEY_SIZE],
                        const uint8_t    nonce[FH_MLS_NONCE_SIZE],
                        faith_mls_span_t aad, faith_mls_span_t input,
                        uint8_t *out, size_t cap) {
  if (!input.data || !out || input.size > INT_MAX || aad.size > INT_MAX ||
      (!seal && input.size < FH_MLS_TAG_SIZE))
    return FAITH_ERR_INVALID;

  size_t text_size = seal ? input.size : input.size - FH_MLS_TAG_SIZE;
  if (cap < (seal ? text_size + FH_MLS_TAG_SIZE : text_size))
    return FAITH_ERR_OVERFLOW;

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  int             written = 0, tail = 0;
  bool ok = ctx && EVP_CipherInit_ex(ctx, EVP_aes_128_gcm(), NULL, key, nonce,
                                     seal) == 1;

  if (ok && !seal)
    ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, FH_MLS_TAG_SIZE,
                             (void *)(input.data + text_size)) == 1;

  if (ok && aad.size)
    ok = EVP_CipherUpdate(ctx, NULL, &written, aad.data, aad.size) == 1;

  if (ok)
    ok = EVP_CipherUpdate(ctx, out, &written, input.data, text_size) == 1 &&
         EVP_CipherFinal_ex(ctx, out + written, &tail) == 1 &&
         (size_t)(written + tail) == text_size;

  if (ok && seal)
    ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, FH_MLS_TAG_SIZE,
                             out + text_size) == 1;

  EVP_CIPHER_CTX_free(ctx);

  if (!ok && !seal)
    OPENSSL_cleanse(out, text_size);

  return ok ? FAITH_OK : FAITH_ERR_CRYPTO;
}
