#pragma once

#include <faith-client/mls.h>
#include <faith-proto/codec/commands.h>
#include <openssl/evp.h>

typedef struct faith_mls_pending_keypackage {
  EVP_PKEY *signing_key;
  EVP_PKEY *init_key;
  EVP_PKEY *leaf_key;
  uint8_t   ref[FAITH_MLS_KEYPACKAGE_REF_SIZE];
  uint8_t   envelope[FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE];
  struct faith_mls_pending_keypackage *next;
} faith_mls_pending_keypackage_t;

faith_status_code_t
     _faith_client_mls_keypackage_add(faith_client_t                 *client,
                                      faith_mls_pending_keypackage_t *package);
void _faith_mls_keypackages_destroy(faith_mls_pending_keypackage_t *packages);

faith_status_code_t _faith_client_mls_keypackage_export(
    faith_client_t *client, const uint8_t ref[FAITH_MLS_KEYPACKAGE_REF_SIZE],
    uint8_t *out, size_t cap, size_t *out_size);
faith_status_code_t _faith_client_mls_keypackage_discard(
    faith_client_t *client, const uint8_t ref[FAITH_MLS_KEYPACKAGE_REF_SIZE]);
faith_status_code_t _faith_client_send_command(faith_client_t *client,
                                               uint8_t *data, size_t size,
                                               faith_command_type_t type);
