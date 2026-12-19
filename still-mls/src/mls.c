#include "mls_internal.h"
#include <still-client/mls.h>
#include <openssl/crypto.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static EVP_PKEY *_mls_generate_key(int type);
static int  _mls_public_key(EVP_PKEY *key, uint8_t out[STILL_MLS_KEY_SIZE]);
static bool _mls_private_key(EVP_PKEY *key, uint8_t out[STILL_MLS_KEY_SIZE]);
static still_status_code_t
_mls_sign_keypackage(EVP_PKEY *key, still_mls_keypackage_t *package, bool leaf);

static EVP_PKEY *_mls_generate_key(int type) {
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

static int _mls_public_key(EVP_PKEY *key, uint8_t out[STILL_MLS_KEY_SIZE]) {
  size_t size = STILL_MLS_KEY_SIZE;

  return EVP_PKEY_get_raw_public_key(key, out, &size) == 1 &&
         size == STILL_MLS_KEY_SIZE;
}

static bool _mls_private_key(EVP_PKEY *key, uint8_t out[STILL_MLS_KEY_SIZE]) {
  size_t size = STILL_MLS_KEY_SIZE;

  return EVP_PKEY_get_raw_private_key(key, out, &size) == 1 &&
         size == STILL_MLS_KEY_SIZE;
}

static still_status_code_t _mls_sign_keypackage(EVP_PKEY               *key,
                                                still_mls_keypackage_t *package,
                                                bool                    leaf) {
  uint8_t content[STILL_MLS_KEYPACKAGE_ENVELOPE_SIZE];
  size_t  content_size = 0;
  _ST_CHECK_RETURN(still_mls_keypackage_sign_content(
      package, leaf, content, sizeof(content), &content_size));

  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  size_t      signature_size = STILL_ED25519_SIGNATURE_SIZE;
  int         ok =
      ctx && EVP_DigestSignInit(ctx, NULL, NULL, NULL, key) == 1 &&
      EVP_DigestSign(ctx, leaf ? package->leaf_signature : package->signature,
                     &signature_size, content, content_size) == 1 &&
      signature_size == STILL_ED25519_SIGNATURE_SIZE;
  EVP_MD_CTX_free(ctx);

  return ok ? STILL_OK : STILL_ERR_SSL;
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t still_mls_credential_identity(still_client_t *client,
                                                  uint8_t        *out,
                                                  size_t          out_size) {
  if (!client || !out || out_size != STILL_MLS_CREDENTIAL_IDENTITY_SIZE)
    return STILL_ERR_INVALID;

  still_auth_id_t   auth_id;
  still_device_id_t device_id;
  _ST_CHECK_RETURN(still_client_identity(client, &auth_id, &device_id));

  memcpy(out, auth_id.bytes, sizeof(auth_id.bytes));
  memcpy(out + sizeof(auth_id.bytes), device_id.bytes, sizeof(device_id.bytes));

  return STILL_OK;
}

void still_mls_keypackages_destroy(still_mls_pending_keypackage_t *packages) {
  while (packages) {
    still_mls_pending_keypackage_t *next = packages->next;
    OPENSSL_cleanse(packages, sizeof(*packages));
    free(packages);
    packages = next;
  }
}

still_status_code_t still_mls_join_key_generate(const still_auth_id_t   *auth,
                                                const still_device_id_t *device,
                                                uint64_t not_before,
                                                uint64_t not_after,
                                                still_mls_join_key_t *out) {
  if (!auth || !device || !out || not_before >= not_after)
    return STILL_ERR_INVALID;

  EVP_PKEY              *signing = _mls_generate_key(EVP_PKEY_ED25519);
  EVP_PKEY              *init = _mls_generate_key(EVP_PKEY_X25519);
  EVP_PKEY              *leaf = _mls_generate_key(EVP_PKEY_X25519);
  still_mls_join_key_t   generated;
  still_mls_keypackage_t package = {.not_before = not_before,
                                    .not_after = not_after,
                                    .auth_id = *auth,
                                    .device_id = *device};
  still_status_code_t    _st_result = STILL_OK;
  if (!signing || !init || !leaf ||
      !_mls_public_key(signing, package.signature_key) ||
      !_mls_public_key(init, package.init_key) ||
      !_mls_public_key(leaf, package.encryption_key) ||
      !_mls_private_key(signing, generated.signing) ||
      !_mls_private_key(init, generated.init) ||
      !_mls_private_key(leaf, generated.leaf))
    _ST_RETURN_DEFER(STILL_ERR_SSL);

  _ST_CHECK_DEFER(_mls_sign_keypackage(signing, &package, true));
  _ST_CHECK_DEFER(_mls_sign_keypackage(signing, &package, false));
  size_t size = 0;
  _ST_CHECK_DEFER(still_mls_keypackage_encode(
      generated.package, sizeof(generated.package), &size, &package));
  *out = generated;

defer:
  EVP_PKEY_free(leaf);
  EVP_PKEY_free(init);
  EVP_PKEY_free(signing);
  OPENSSL_cleanse(&generated, sizeof(generated));

  return _st_result;
}

still_status_code_t
still_mls_keypackage_create(still_client_t *client, uint64_t not_before,
                            uint64_t not_after,
                            uint8_t  out_ref[STILL_MLS_KEYPACKAGE_REF_SIZE]) {
  time_t current_time = time(NULL);

  if (current_time < 0)
    return STILL_ERR_IO;

  uint64_t now = (uint64_t)current_time;
  if (!client || !out_ref || not_before >= not_after)
    return STILL_ERR_INVALID;

  if (now < not_before || now > not_after)
    return STILL_ERR_EXPIRED;

  still_auth_id_t   auth;
  still_device_id_t device;
  _ST_CHECK_RETURN(still_client_identity(client, &auth, &device));

  still_mls_pending_keypackage_t *pending = calloc(1, sizeof(*pending));
  if (!pending)
    return STILL_ERR_NOMEM;

  still_status_code_t _st_result = STILL_OK;
  _ST_CHECK_DEFER(still_mls_join_key_generate(&auth, &device, not_before,
                                              not_after, &pending->join));
  uint8_t reference[STILL_MLS_KEYPACKAGE_REF_SIZE];
  _ST_CHECK_DEFER(still_mls_keypackage_reference(
      pending->join.package, sizeof(pending->join.package), reference));
  memcpy(pending->ref, reference, sizeof(reference));
  _ST_CHECK_DEFER(_still_client_mls_keypackage_add(client, pending));
  memcpy(out_ref, reference, sizeof(reference));

  return STILL_OK;

defer:
  still_mls_keypackages_destroy(pending);

  return _st_result;
}

still_status_code_t
still_mls_keypackage_export(still_client_t *client,
                            const uint8_t   ref[STILL_MLS_KEYPACKAGE_REF_SIZE],
                            uint8_t *out, size_t cap, size_t *out_size) {
  return _still_client_mls_keypackage_export(client, ref, out, cap, out_size);
}

still_status_code_t
still_mls_keypackage_discard(still_client_t *client,
                             const uint8_t ref[STILL_MLS_KEYPACKAGE_REF_SIZE]) {
  return _still_client_mls_keypackage_discard(client, ref);
}

still_status_code_t
still_mls_keypackage_submit(still_client_t *client,
                            const uint8_t ref[STILL_MLS_KEYPACKAGE_REF_SIZE]) {
  uint8_t envelope[STILL_MLS_KEYPACKAGE_ENVELOPE_SIZE];
  size_t  size = 0;
  _ST_CHECK_RETURN(still_mls_keypackage_export(client, ref, envelope,
                                               sizeof(envelope), &size));

  still_auth_id_t   auth_id;
  still_device_id_t device_id;
  _ST_CHECK_RETURN(still_client_identity(client, &auth_id, &device_id));
  time_t now = time(NULL);

  if (now < 0)
    return STILL_ERR_IO;

  _ST_CHECK_RETURN(still_mls_keypackage_verify(envelope, size, &auth_id,
                                               &device_id, (uint64_t)now));

  return _still_client_send_command(client, envelope, size,
                                    STILL_COMMAND_MLS_KEYPACKAGE);
}

still_status_code_t
still_mls_keypackage_offer(still_client_t                *client,
                           const still_conversation_id_t *conversation,
                           const uint8_t ref[STILL_MLS_KEYPACKAGE_REF_SIZE]) {
  if (!conversation)
    return STILL_ERR_INVALID;

  uint8_t envelope[STILL_MLS_KEYPACKAGE_ENVELOPE_SIZE];
  size_t  size = 0;
  _ST_CHECK_RETURN(still_mls_keypackage_export(client, ref, envelope,
                                               sizeof(envelope), &size));
  still_mls_message_wrapper_t wrapper = {.conversation_id = *conversation,
                                         .message = envelope,
                                         .message_size = size};

  return still_mls_send(client, STILL_COMMAND_MLS_KEYPACKAGE, &wrapper);
}

still_status_code_t
still_mls_offer_invite_keypackage(still_client_t                *client,
                                  const still_conversation_id_t *conversation) {
  time_t now = time(NULL);

  if (now < 0)
    return STILL_ERR_IO;

  uint64_t start = (uint64_t)now;
  uint64_t expiry = start + 7 * 24 * 60 * 60;
  uint8_t  reference[STILL_MLS_KEYPACKAGE_REF_SIZE];
  _ST_CHECK_RETURN(still_mls_keypackage_create(
      client, start >= 60 ? start - 60 : 0, expiry, reference));

  still_status_code_t rc =
      still_mls_keypackage_offer(client, conversation, reference);

  if (rc != STILL_OK)
    still_mls_keypackage_discard(client, reference);

  return rc;
}

still_status_code_t still_mls_send(still_client_t                    *client,
                                   still_command_type_t               type,
                                   const still_mls_message_wrapper_t *wrapper) {
  if (!client || !wrapper)
    return STILL_ERR_INVALID;

  if (type == STILL_COMMAND_MLS_KEYPACKAGE) {
    still_mls_keypackage_t package;
    _ST_CHECK_RETURN(still_mls_keypackage_decode(
        wrapper->message, wrapper->message_size, &package));
  } else {
    still_mls_delivery_t delivery;
    _ST_CHECK_RETURN(still_mls_delivery_decode(wrapper, type, &delivery));
  }

  uint8_t           payload[STILL_COMMAND_PAYLOAD_SIZE_MAX];
  still_body_size_t size;
  _ST_CHECK_RETURN(still_mls_message_wrapper_encode(payload, sizeof(payload),
                                                    &size, wrapper));

  return _still_client_send_command(client, payload, size, type);
}
