#include "mls_internal.h"
#include <faith-client/mls.h>
#include <openssl/crypto.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static EVP_PKEY *_mls_generate_key(int type);
static int  _mls_public_key(EVP_PKEY *key, uint8_t out[FAITH_MLS_KEY_SIZE]);
static bool _mls_private_key(EVP_PKEY *key, uint8_t out[FAITH_MLS_KEY_SIZE]);
static faith_status_code_t
_mls_sign_keypackage(EVP_PKEY *key, faith_mls_keypackage_t *package, bool leaf);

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

static int _mls_public_key(EVP_PKEY *key, uint8_t out[FAITH_MLS_KEY_SIZE]) {
  size_t size = FAITH_MLS_KEY_SIZE;

  return EVP_PKEY_get_raw_public_key(key, out, &size) == 1 &&
         size == FAITH_MLS_KEY_SIZE;
}

static bool _mls_private_key(EVP_PKEY *key, uint8_t out[FAITH_MLS_KEY_SIZE]) {
  size_t size = FAITH_MLS_KEY_SIZE;

  return EVP_PKEY_get_raw_private_key(key, out, &size) == 1 &&
         size == FAITH_MLS_KEY_SIZE;
}

static faith_status_code_t _mls_sign_keypackage(EVP_PKEY               *key,
                                                faith_mls_keypackage_t *package,
                                                bool                    leaf) {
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

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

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
    OPENSSL_cleanse(packages, sizeof(*packages));
    free(packages);
    packages = next;
  }
}

faith_status_code_t faith_mls_join_key_generate(const faith_auth_id_t   *auth,
                                                const faith_device_id_t *device,
                                                uint64_t not_before,
                                                uint64_t not_after,
                                                faith_mls_join_key_t *out) {
  if (!auth || !device || !out || not_before >= not_after)
    return FAITH_ERR_INVALID;

  EVP_PKEY              *signing = _mls_generate_key(EVP_PKEY_ED25519);
  EVP_PKEY              *init = _mls_generate_key(EVP_PKEY_X25519);
  EVP_PKEY              *leaf = _mls_generate_key(EVP_PKEY_X25519);
  faith_mls_join_key_t   generated;
  faith_mls_keypackage_t package = {.not_before = not_before,
                                    .not_after = not_after,
                                    .auth_id = *auth,
                                    .device_id = *device};
  faith_status_code_t    _fh_result = FAITH_OK;
  if (!signing || !init || !leaf ||
      !_mls_public_key(signing, package.signature_key) ||
      !_mls_public_key(init, package.init_key) ||
      !_mls_public_key(leaf, package.encryption_key) ||
      !_mls_private_key(signing, generated.signing) ||
      !_mls_private_key(init, generated.init) ||
      !_mls_private_key(leaf, generated.leaf))
    _FH_RETURN_DEFER(FAITH_ERR_SSL);

  _FH_CHECK_DEFER(_mls_sign_keypackage(signing, &package, true));
  _FH_CHECK_DEFER(_mls_sign_keypackage(signing, &package, false));
  size_t size = 0;
  _FH_CHECK_DEFER(faith_mls_keypackage_encode(
      generated.package, sizeof(generated.package), &size, &package));
  *out = generated;

defer:
  EVP_PKEY_free(leaf);
  EVP_PKEY_free(init);
  EVP_PKEY_free(signing);
  OPENSSL_cleanse(&generated, sizeof(generated));

  return _fh_result;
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

  faith_auth_id_t   auth;
  faith_device_id_t device;
  _FH_CHECK_RETURN(faith_client_identity(client, &auth, &device));

  faith_mls_pending_keypackage_t *pending = calloc(1, sizeof(*pending));
  if (!pending)
    return FAITH_ERR_NOMEM;

  faith_status_code_t _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(faith_mls_join_key_generate(&auth, &device, not_before,
                                              not_after, &pending->join));
  uint8_t reference[FAITH_MLS_KEYPACKAGE_REF_SIZE];
  _FH_CHECK_DEFER(faith_mls_keypackage_reference(
      pending->join.package, sizeof(pending->join.package), reference));
  memcpy(pending->ref, reference, sizeof(reference));
  _FH_CHECK_DEFER(_faith_client_mls_keypackage_add(client, pending));
  memcpy(out_ref, reference, sizeof(reference));

  return FAITH_OK;

defer:
  _faith_mls_keypackages_destroy(pending);

  return _fh_result;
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

faith_status_code_t
faith_mls_keypackage_offer(faith_client_t                *client,
                           const faith_conversation_id_t *conversation,
                           const uint8_t ref[FAITH_MLS_KEYPACKAGE_REF_SIZE]) {
  if (!conversation)
    return FAITH_ERR_INVALID;

  uint8_t envelope[FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE];
  size_t  size = 0;
  _FH_CHECK_RETURN(faith_mls_keypackage_export(client, ref, envelope,
                                               sizeof(envelope), &size));
  faith_mls_message_wrapper_t wrapper = {.conversation_id = *conversation,
                                         .message = envelope,
                                         .message_size = size};

  return faith_mls_send(client, FAITH_COMMAND_MLS_KEYPACKAGE, &wrapper);
}

faith_status_code_t _faith_mls_offer_invite_keypackage(
    faith_client_t *client, const faith_conversation_id_t *conversation) {
  time_t now = time(NULL);

  if (now < 0)
    return FAITH_ERR_IO;

  uint64_t start = (uint64_t)now;
  uint64_t expiry = start + 7 * 24 * 60 * 60;
  uint8_t  reference[FAITH_MLS_KEYPACKAGE_REF_SIZE];
  _FH_CHECK_RETURN(faith_mls_keypackage_create(
      client, start >= 60 ? start - 60 : 0, expiry, reference));

  faith_status_code_t rc =
      faith_mls_keypackage_offer(client, conversation, reference);

  if (rc != FAITH_OK)
    faith_mls_keypackage_discard(client, reference);

  return rc;
}

faith_status_code_t faith_mls_send(faith_client_t                    *client,
                                   faith_command_type_t               type,
                                   const faith_mls_message_wrapper_t *wrapper) {
  if (!client || !wrapper)
    return FAITH_ERR_INVALID;

  if (type == FAITH_COMMAND_MLS_KEYPACKAGE) {
    faith_mls_keypackage_t package;
    _FH_CHECK_RETURN(faith_mls_keypackage_decode(wrapper->message,
                                                 wrapper->message_size,
                                                 &package));
  } else {
    faith_mls_delivery_t delivery;
    _FH_CHECK_RETURN(faith_mls_delivery_decode(wrapper, type, &delivery));
  }

  uint8_t           payload[FAITH_COMMAND_PAYLOAD_SIZE_MAX];
  faith_body_size_t size;
  _FH_CHECK_RETURN(faith_mls_message_wrapper_encode(payload, sizeof(payload),
                                                    &size, wrapper));

  return _faith_client_send_command(client, payload, size, type);
}
