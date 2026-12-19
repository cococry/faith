#pragma once

#include "mls_group.h"
#include <still-client/mls.h>
#include <still-proto/codec/commands.h>
#include <openssl/evp.h>

typedef struct still_mls_pending_keypackage {
  still_mls_join_key_t                 join;
  uint8_t                              ref[STILL_MLS_KEYPACKAGE_REF_SIZE];
  struct still_mls_pending_keypackage *next;
} still_mls_pending_keypackage_t;

still_status_code_t
_still_client_mls_keypackage_add(still_client_t                 *client,
                                 still_mls_pending_keypackage_t *package);

void still_mls_keypackages_destroy(still_mls_pending_keypackage_t *packages);

still_status_code_t
still_mls_offer_invite_keypackage(still_client_t                *client,
                                  const still_conversation_id_t *conversation);

still_status_code_t _still_client_mls_keypackage_export(
    still_client_t *client, const uint8_t ref[STILL_MLS_KEYPACKAGE_REF_SIZE],
    uint8_t *out, size_t cap, size_t *out_size);

still_status_code_t _still_client_mls_keypackage_discard(
    still_client_t *client, const uint8_t ref[STILL_MLS_KEYPACKAGE_REF_SIZE]);

still_status_code_t _still_client_send_command(still_client_t *client,
                                               uint8_t *data, size_t size,
                                               still_command_type_t type);

still_status_code_t _still_client_deliver_group_immediate(
    still_client_t *client, const still_group_packet_t *packet,
    const still_auth_id_t *targets, size_t target_count);

still_status_code_t
_still_client_send_mls_chat(still_client_t                    *client,
                            const still_mls_message_wrapper_t *wrapper);

still_status_code_t _still_client_publish_mls_application(
    still_client_t *client, const still_conversation_id_t *conversation,
    uint64_t sequence, uint32_t type, const uint8_t *data, size_t size);
