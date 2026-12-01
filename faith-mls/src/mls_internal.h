#pragma once

#include "mls_group.h"
#include <faith-client/mls.h>
#include <faith-proto/codec/commands.h>
#include <openssl/evp.h>

typedef struct faith_mls_pending_keypackage {
  faith_mls_join_key_t                 join;
  uint8_t                              ref[FAITH_MLS_KEYPACKAGE_REF_SIZE];
  struct faith_mls_pending_keypackage *next;
} faith_mls_pending_keypackage_t;

faith_status_code_t
_faith_client_mls_keypackage_add(faith_client_t                 *client,
                                 faith_mls_pending_keypackage_t *package);

void _faith_mls_keypackages_destroy(faith_mls_pending_keypackage_t *packages);

faith_status_code_t
_faith_mls_offer_invite_keypackage(faith_client_t                *client,
                                   const faith_conversation_id_t *conversation);

faith_status_code_t _faith_client_mls_keypackage_export(
    faith_client_t *client, const uint8_t ref[FAITH_MLS_KEYPACKAGE_REF_SIZE],
    uint8_t *out, size_t cap, size_t *out_size);

faith_status_code_t _faith_client_mls_keypackage_discard(
    faith_client_t *client, const uint8_t ref[FAITH_MLS_KEYPACKAGE_REF_SIZE]);

faith_status_code_t _faith_client_send_command(faith_client_t *client,
                                               uint8_t *data, size_t size,
                                               faith_command_type_t type);

faith_status_code_t _faith_client_deliver_group_immediate(
    faith_client_t *client, const faith_group_packet_t *packet,
    const faith_auth_id_t *targets, size_t target_count);

faith_status_code_t
_faith_client_send_mls_chat(faith_client_t                    *client,
                            const faith_mls_message_wrapper_t *wrapper);

faith_status_code_t _faith_client_publish_mls_application(
    faith_client_t *client, const faith_conversation_id_t *conversation,
    uint64_t sequence, uint32_t type, const uint8_t *data, size_t size);
