#include "codec/mls.h"
#include "codec/helpers.h"
#include "core/crypto.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <string.h>

static faith_status_code_t _check_hpke_keys(const faith_mls_keypackage_t *kp);

static faith_status_code_t _check_hpke_keys(const faith_mls_keypackage_t *kp) {
  EVP_PKEY_CTX *generator = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
  EVP_PKEY *private_key = NULL;
  faith_status_code_t rc = FAITH_ERR_SSL;

  if (!generator || EVP_PKEY_keygen_init(generator) != 1 ||
      EVP_PKEY_keygen(generator, &private_key) != 1)
    goto cleanup;

  for (size_t i = 0; i < 2; i++) {
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(
        EVP_PKEY_X25519, NULL, i == 0 ? kp->init_key : kp->encryption_key, 32);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(private_key, NULL);
    uint8_t shared[32];
    size_t size = sizeof(shared);
    /* let OpenSSL reject low-order public keys; this secret is never used */
    int ok = peer && ctx && EVP_PKEY_derive_init(ctx) == 1 &&
             EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
             EVP_PKEY_derive(ctx, shared, &size) == 1 && size == sizeof(shared);
    OPENSSL_cleanse(shared, sizeof(shared));
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);

    if (!ok) {
      ERR_clear_error();
      rc = FAITH_ERR_INVALID;
      goto cleanup;
    }
  }

  rc = FAITH_OK;

cleanup:
  EVP_PKEY_free(private_key);
  EVP_PKEY_CTX_free(generator);

  return rc;
}

faith_status_code_t
faith_mls_command_wrapper_encode(uint8_t *out, size_t cap,
                                 faith_body_size_t *out_size,
                                 const faith_mls_command_wrapper_t *wrapper) {
  if (!out || !out_size || !wrapper || !wrapper->message ||
      !wrapper->message_size ||
      wrapper->message_size > FAITH_MLS_COMMAND_WRAPPER_MESSAGE_MAX_SIZE)
    return FAITH_ERR_INVALID;

  const faith_body_size_t size =
      FAITH_CONVERSATION_ID_SIZE + wrapper->message_size;

  if (cap < size)
    return FAITH_ERR_OVERFLOW;

  memcpy(out, wrapper->conversation_id.bytes, FAITH_CONVERSATION_ID_SIZE);
  memcpy(out + FAITH_CONVERSATION_ID_SIZE, wrapper->message,
         wrapper->message_size);
  *out_size = size;

  return FAITH_OK;
}

faith_status_code_t
faith_mls_command_wrapper_decode(const uint8_t *data, faith_body_size_t size,
                                 faith_mls_command_wrapper_t *out) {
  if (!data || !out || size <= FAITH_CONVERSATION_ID_SIZE ||
      size > FAITH_COMMAND_PAYLOAD_SIZE_MAX)
    return FAITH_ERR_INVALID;

  memcpy(out->conversation_id.bytes, data, FAITH_CONVERSATION_ID_SIZE);
  out->message = data + FAITH_CONVERSATION_ID_SIZE;
  out->message_size = size - FAITH_CONVERSATION_ID_SIZE;

  return FAITH_OK;
}

faith_status_code_t
faith_mls_keypackage_encode(uint8_t *out, size_t cap, size_t *out_size,
                            const faith_mls_keypackage_t *kp) {
  if (!out_size)
    return FAITH_ERR_INVALID;

  *out_size = 0;

  if (!out || !kp || kp->not_before >= kp->not_after)
    return FAITH_ERR_INVALID;

  if (cap < FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE)
    return FAITH_ERR_OVERFLOW;

  size_t offset = 0;
  const uint8_t vector32 = 32;
  const uint8_t signature_size[] = {0x40, 0x40};
  const uint8_t capabilities_and_source[] = {2, 0, 1, 2, 0, 1,
                                             0, 0, 2, 0, 1, 1};
  const uint8_t empty = 0;

  FAITH_ENCODE_U16_BE_RETURN(out, cap, offset, FAITH_MLS_VERSION);
  FAITH_ENCODE_U16_BE_RETURN(out, cap, offset, 5);
  FAITH_ENCODE_U16_BE_RETURN(out, cap, offset, FAITH_MLS_VERSION);
  FAITH_ENCODE_U16_BE_RETURN(out, cap, offset, FAITH_MLS_CIPHER_SUITE);
  FAITH_APPEND_RETURN(out, cap, offset, &vector32, 1);
  FAITH_APPEND_RETURN(out, cap, offset, kp->init_key, 32);
  FAITH_APPEND_RETURN(out, cap, offset, &vector32, 1);
  FAITH_APPEND_RETURN(out, cap, offset, kp->encryption_key, 32);
  FAITH_APPEND_RETURN(out, cap, offset, &vector32, 1);
  FAITH_APPEND_RETURN(out, cap, offset, kp->signature_key, 32);
  FAITH_ENCODE_U16_BE_RETURN(out, cap, offset, 1);
  FAITH_APPEND_RETURN(out, cap, offset, &vector32, 1);
  FAITH_APPEND_RETURN(out, cap, offset, kp->auth_id.bytes, FAITH_AUTH_ID_SIZE);
  FAITH_APPEND_RETURN(out, cap, offset, kp->device_id.bytes,
                      FAITH_DEVICE_ID_SIZE);
  FAITH_APPEND_RETURN(out, cap, offset, capabilities_and_source,
                      sizeof(capabilities_and_source));
  FAITH_ENCODE_U64_BE_RETURN(out, cap, offset, kp->not_before);
  FAITH_ENCODE_U64_BE_RETURN(out, cap, offset, kp->not_after);
  FAITH_APPEND_RETURN(out, cap, offset, &empty, 1);
  FAITH_APPEND_RETURN(out, cap, offset, signature_size, sizeof(signature_size));
  FAITH_APPEND_RETURN(out, cap, offset, kp->leaf_signature, 64);
  FAITH_APPEND_RETURN(out, cap, offset, &empty, 1);
  FAITH_APPEND_RETURN(out, cap, offset, signature_size, sizeof(signature_size));
  FAITH_APPEND_RETURN(out, cap, offset, kp->signature, 64);
  *out_size = offset;

  return FAITH_OK;
}

faith_status_code_t faith_mls_keypackage_decode(const uint8_t *data,
                                                size_t size,
                                                faith_mls_keypackage_t *out) {
  if (!data || !out)
    return FAITH_ERR_INVALID;

  if (size != FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE)
    return FAITH_ERR_BAD_ENVELOPE;

  faith_mls_keypackage_t kp = {0};
  memcpy(kp.init_key, data + 9, 32);
  memcpy(kp.encryption_key, data + 42, 32);
  memcpy(kp.signature_key, data + 75, 32);
  memcpy(kp.auth_id.bytes, data + 110, FAITH_AUTH_ID_SIZE);
  memcpy(kp.device_id.bytes, data + 126, FAITH_DEVICE_ID_SIZE);
  kp.not_before = faith_read_u64_be(data + 154);
  kp.not_after = faith_read_u64_be(data + 162);
  memcpy(kp.leaf_signature, data + 173, 64);
  memcpy(kp.signature, data + 240, 64);

  uint8_t canonical[FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE];
  size_t canonical_size = 0;

  if (faith_mls_keypackage_encode(canonical, sizeof(canonical), &canonical_size,
                                  &kp) != FAITH_OK ||
      memcmp(canonical, data, size))
    return FAITH_ERR_BAD_ENVELOPE;

  *out = kp;

  return FAITH_OK;
}

faith_status_code_t
faith_mls_keypackage_sign_content(const faith_mls_keypackage_t *kp, bool leaf,
                                  uint8_t *out, size_t cap, size_t *out_size) {
  if (!out_size)
    return FAITH_ERR_INVALID;

  *out_size = 0;

  if (!out || !kp)
    return FAITH_ERR_INVALID;

  uint8_t envelope[FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE];
  size_t envelope_size = 0;
  _FH_CHECK_RETURN(faith_mls_keypackage_encode(envelope, sizeof(envelope),
                                               &envelope_size, kp));

  const char *label = leaf ? "MLS 1.0 LeafNodeTBS" : "MLS 1.0 KeyPackageTBS";
  const size_t label_size = strlen(label);
  const size_t content_size = leaf ? 130 : 234;
  size_t offset = 0;
  uint8_t length = (uint8_t)label_size;
  const uint8_t content_length[] = {0x40 | (uint8_t)(content_size >> 8),
                                    (uint8_t)content_size};

  FAITH_APPEND_RETURN(out, cap, offset, &length, 1);
  FAITH_APPEND_RETURN(out, cap, offset, label, label_size);
  FAITH_APPEND_RETURN(out, cap, offset, content_length, sizeof(content_length));
  FAITH_APPEND_RETURN(out, cap, offset, envelope + (leaf ? 41 : 4),
                      content_size);
  *out_size = offset;

  return FAITH_OK;
}

faith_status_code_t faith_mls_keypackage_verify(
    const uint8_t *data, size_t size, const faith_auth_id_t *expected_auth,
    const faith_device_id_t *expected_device, uint64_t now) {
  if (!expected_auth || !expected_device)
    return FAITH_ERR_INVALID;

  faith_mls_keypackage_t kp;
  faith_status_code_t rc = faith_mls_keypackage_decode(data, size, &kp);

  if (rc != FAITH_OK)
    return rc;

  if (memcmp(kp.auth_id.bytes, expected_auth->bytes, FAITH_AUTH_ID_SIZE) ||
      memcmp(kp.device_id.bytes, expected_device->bytes, FAITH_DEVICE_ID_SIZE))
    return FAITH_ERR_UNAUTHORIZED;

  if (now < kp.not_before || now > kp.not_after)
    return FAITH_ERR_EXPIRED;

  if (!CRYPTO_memcmp(kp.init_key, kp.encryption_key, FAITH_MLS_KEY_SIZE))
    return FAITH_ERR_INVALID;

  uint8_t content[FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE];
  size_t content_size = 0;

  for (size_t i = 0; i < 2; i++) {
    rc = faith_mls_keypackage_sign_content(&kp, i == 0, content,
                                           sizeof(content), &content_size);

    if (rc != FAITH_OK)
      return rc;

    rc = faith_verify_signature_raw_pubkey(
        kp.signature_key, content, content_size,
        i == 0 ? kp.leaf_signature : kp.signature,
        FAITH_ED25519_SIGNATURE_SIZE);

    if (rc != FAITH_OK)
      return FAITH_ERR_UNAUTHORIZED;
  }

  return _check_hpke_keys(&kp);
}

faith_status_code_t
faith_mls_keypackage_reference(const uint8_t *data, size_t size,
                               uint8_t out[FAITH_MLS_KEYPACKAGE_REF_SIZE]) {
  if (!out)
    return FAITH_ERR_INVALID;

  faith_mls_keypackage_t kp;
  _FH_CHECK_RETURN(faith_mls_keypackage_decode(data, size, &kp));

  const char label[] = "MLS 1.0 KeyPackage Reference";
  uint8_t buffer[FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE + sizeof(label)];
  uint8_t *input = buffer;
  const size_t kp_size = FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE - 4;
  size_t offset = 0;
  uint8_t length = sizeof(label) - 1;
  uint8_t kp_length[] = {0x40 | (uint8_t)(kp_size >> 8), (uint8_t)kp_size};
  FAITH_APPEND_RETURN(input, sizeof(buffer), offset, &length, 1);
  FAITH_APPEND_RETURN(input, sizeof(buffer), offset, label, sizeof(label) - 1);
  FAITH_APPEND_RETURN(input, sizeof(buffer), offset, kp_length,
                      sizeof(kp_length));
  FAITH_APPEND_RETURN(input, sizeof(buffer), offset, data + 4, kp_size);
  unsigned int digest_size = 0;

  if (EVP_Digest(input, offset, out, &digest_size, EVP_sha256(), NULL) != 1 ||
      digest_size != FAITH_MLS_KEYPACKAGE_REF_SIZE)
    return FAITH_ERR_SSL;

  return FAITH_OK;
}
