#include "mls_internal.h"
#include <faith-client/mls.h>
#include <openssl/crypto.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static EVP_PKEY *_generate_key(int type);
static int       _public_key(EVP_PKEY *key, uint8_t out[FAITH_MLS_KEY_SIZE]);
static faith_status_code_t
_sign_keypackage(EVP_PKEY *key, faith_mls_keypackage_t *package, bool leaf);

static EVP_PKEY *_generate_key(int type) {
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(type, NULL);
  EVP_PKEY     *key = NULL;

  if (!ctx || EVP_PKEY_keygen_init(ctx) != 1 ||
      EVP_PKEY_keygen(ctx, &key) != 1) {
    EVP_PKEY_free(key);
    key = NULL;
  }

  EVP_PKEY_CTX_free(ctx);

  return key;
}

static int _public_key(EVP_PKEY *key, uint8_t out[FAITH_MLS_KEY_SIZE]) {
  size_t size = FAITH_MLS_KEY_SIZE;

  return EVP_PKEY_get_raw_public_key(key, out, &size) == 1 &&
         size == FAITH_MLS_KEY_SIZE;
}

static faith_status_code_t
_sign_keypackage(EVP_PKEY *key, faith_mls_keypackage_t *package, bool leaf) {
  uint8_t content[FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE];
  size_t  content_size = 0;
  _FH_CHECK_RETURN(faith_mls_keypackage_sign_content(
      package, leaf, content, sizeof(content), &content_size));

  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  size_t      signature_size = FAITH_ED25519_SIGNATURE_SIZE;
  int         ok =
      ctx && EVP_DigestSignInit(ctx, NULL, NULL, NULL, key) == 1 &&
      EVP_DigestSign(ctx, leaf ? package->leaf_signature : package->signature,
                     &signature_size, content, content_size) == 1 &&
      signature_size == FAITH_ED25519_SIGNATURE_SIZE;
  EVP_MD_CTX_free(ctx);

  return ok ? FAITH_OK : FAITH_ERR_SSL;
}

faith_status_code_t faith_mls_credential_identity(faith_client_t *client,
                                                  uint8_t        *out,
                                                  size_t          out_size) {
  if (!client || !out || out_size != FAITH_MLS_CREDENTIAL_IDENTITY_SIZE)
    return FAITH_ERR_INVALID;

  faith_auth_id_t   auth_id;
  faith_device_id_t device_id;
  _FH_CHECK_RETURN(faith_client_identity(client, &auth_id, &device_id));

  memcpy(out, auth_id.bytes, sizeof(auth_id.bytes));
  memcpy(out + sizeof(auth_id.bytes), device_id.bytes, sizeof(device_id.bytes));

  return FAITH_OK;
}

void _faith_mls_keypackages_destroy(faith_mls_pending_keypackage_t *packages) {
  while (packages) {
    faith_mls_pending_keypackage_t *next = packages->next;
    EVP_PKEY_free(packages->signing_key);
    EVP_PKEY_free(packages->init_key);
    EVP_PKEY_free(packages->leaf_key);
    OPENSSL_cleanse(packages, sizeof(*packages));
    free(packages);
    packages = next;
  }
}

faith_status_code_t
faith_mls_keypackage_create(faith_client_t *client, uint64_t not_before,
                            uint64_t not_after,
                            uint8_t  out_ref[FAITH_MLS_KEYPACKAGE_REF_SIZE]) {
  time_t current_time = time(NULL);

  if (current_time < 0)
    return FAITH_ERR_IO;

  uint64_t now = (uint64_t)current_time;

  if (!client || !out_ref || not_before >= not_after)
    return FAITH_ERR_INVALID;

  if (now < not_before || now > not_after)
    return FAITH_ERR_EXPIRED;

  faith_mls_pending_keypackage_t *pending = calloc(1, sizeof(*pending));

  if (!pending)
    return FAITH_ERR_NOMEM;

  faith_status_code_t    rc = FAITH_ERR_SSL;
  faith_mls_keypackage_t package = {0};
  package.not_before = not_before;
  package.not_after = not_after;
  pending->signing_key = _generate_key(EVP_PKEY_ED25519);
  pending->init_key = _generate_key(EVP_PKEY_X25519);
  pending->leaf_key = _generate_key(EVP_PKEY_X25519);

  if (!pending->signing_key || !pending->init_key || !pending->leaf_key ||
      !_public_key(pending->signing_key, package.signature_key) ||
      !_public_key(pending->init_key, package.init_key) ||
      !_public_key(pending->leaf_key, package.encryption_key))
    goto cleanup;

  rc = faith_client_identity(client, &package.auth_id, &package.device_id);

  if (rc != FAITH_OK)
    goto cleanup;

  rc = _sign_keypackage(pending->signing_key, &package, true);

  if (rc != FAITH_OK)
    goto cleanup;

  rc = _sign_keypackage(pending->signing_key, &package, false);

  if (rc != FAITH_OK)
    goto cleanup;

  size_t size = 0;
  rc = faith_mls_keypackage_encode(pending->envelope, sizeof(pending->envelope),
                                   &size, &package);

  if (rc != FAITH_OK)
    goto cleanup;

  rc = faith_mls_keypackage_reference(pending->envelope, size, pending->ref);

  if (rc != FAITH_OK)
    goto cleanup;

  uint8_t ref[FAITH_MLS_KEYPACKAGE_REF_SIZE];
  memcpy(ref, pending->ref, sizeof(ref));
  rc = _faith_client_mls_keypackage_add(client, pending);

  if (rc != FAITH_OK)
    goto cleanup;

  memcpy(out_ref, ref, sizeof(ref));

  return FAITH_OK;

cleanup:
  _faith_mls_keypackages_destroy(pending);

  return rc;
}

faith_status_code_t
faith_mls_keypackage_export(faith_client_t *client,
                            const uint8_t   ref[FAITH_MLS_KEYPACKAGE_REF_SIZE],
                            uint8_t *out, size_t cap, size_t *out_size) {
  return _faith_client_mls_keypackage_export(client, ref, out, cap, out_size);
}

faith_status_code_t
faith_mls_keypackage_discard(faith_client_t *client,
                             const uint8_t ref[FAITH_MLS_KEYPACKAGE_REF_SIZE]) {
  return _faith_client_mls_keypackage_discard(client, ref);
}

faith_status_code_t
faith_mls_keypackage_submit(faith_client_t *client,
                            const uint8_t ref[FAITH_MLS_KEYPACKAGE_REF_SIZE]) {
  uint8_t envelope[FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE];
  size_t  size = 0;
  _FH_CHECK_RETURN(faith_mls_keypackage_export(client, ref, envelope,
                                               sizeof(envelope), &size));

  faith_auth_id_t   auth_id;
  faith_device_id_t device_id;
  _FH_CHECK_RETURN(faith_client_identity(client, &auth_id, &device_id));
  time_t now = time(NULL);

  if (now < 0)
    return FAITH_ERR_IO;

  _FH_CHECK_RETURN(faith_mls_keypackage_verify(envelope, size, &auth_id,
                                               &device_id, (uint64_t)now));

  return _faith_client_send_command(client, envelope, size,
                                    FAITH_COMMAND_MLS_KEYPACKAGE);
}

faith_status_code_t faith_mls_keypackage_offer(
    faith_client_t *client, const faith_conversation_id_t *conversation,
    const uint8_t ref[FAITH_MLS_KEYPACKAGE_REF_SIZE]) {
  if (!conversation)
    return FAITH_ERR_INVALID;

  uint8_t envelope[FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE];
  size_t size = 0;
  _FH_CHECK_RETURN(faith_mls_keypackage_export(client, ref, envelope,
                                               sizeof(envelope), &size));
  faith_mls_message_wrapper_t wrapper = {
      .conversation_id = *conversation, .message = envelope, .message_size = size};

  return faith_mls_send(client, FAITH_COMMAND_MLS_KEYPACKAGE, &wrapper);
}

faith_status_code_t faith_mls_send(
    faith_client_t *client, faith_command_type_t type,
    const faith_mls_message_wrapper_t *wrapper) {
  if (!client || !wrapper)
    return FAITH_ERR_INVALID;

  if (type == FAITH_COMMAND_MLS_KEYPACKAGE) {
    if (wrapper->message_size != FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE)
      return FAITH_ERR_INVALID;

  } else {
    faith_mls_delivery_t delivery;
    _FH_CHECK_RETURN(faith_mls_delivery_decode(wrapper, type, &delivery));
  }

  uint8_t payload[FAITH_COMMAND_PAYLOAD_SIZE_MAX];
  faith_body_size_t size;
  _FH_CHECK_RETURN(faith_mls_message_wrapper_encode(payload, sizeof(payload), &size,
                                                   wrapper));

  return _faith_client_send_command(client, payload, size, type);
}
