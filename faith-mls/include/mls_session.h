#pragma once

#include "mls_group.h"
#include <faith-client/client.h>
#include <faith-proto/codec/events.h>

typedef struct faith_mls_sessions faith_mls_sessions_t;

faith_status_code_t faith_mls_sessions_create(faith_mls_sessions_t **out);

void faith_mls_sessions_destroy(faith_mls_sessions_t *sessions);

faith_status_code_t faith_mls_sessions_storage(
    faith_mls_sessions_t *sessions, const char *path,
    const uint8_t identity_private[FAITH_ED25519_PRIVATE_KEY_SIZE]);

faith_status_code_t faith_mls_sessions_reconnect(faith_mls_sessions_t *sessions,
                                                 faith_client_t       *client);

faith_status_code_t
faith_mls_sessions_keypackage_add(faith_mls_sessions_t       *sessions,
                                  const faith_mls_join_key_t *key);

faith_status_code_t faith_mls_sessions_keypackage_get(
    faith_mls_sessions_t *sessions,
    const uint8_t         ref[FAITH_MLS_KEYPACKAGE_REF_SIZE],
    faith_mls_join_key_t *out);

faith_status_code_t faith_mls_sessions_keypackage_discard(
    faith_mls_sessions_t *sessions,
    const uint8_t         ref[FAITH_MLS_KEYPACKAGE_REF_SIZE]);

faith_status_code_t faith_mls_sessions_enable(
    faith_mls_sessions_t *sessions, const faith_conversation_id_t *conversation,
    const faith_auth_id_t *inviter, bool disclose_username);

bool faith_mls_sessions_enabled(faith_mls_sessions_t          *sessions,
                                const faith_conversation_id_t *conversation);

faith_status_code_t
faith_mls_sessions_set_username(faith_mls_sessions_t *sessions,
                                const char           *username);

faith_status_code_t faith_mls_sessions_epoch_ready(
    faith_mls_sessions_t *sessions, faith_client_t *client,
    const faith_conversation_id_t *conversation, uint64_t epoch, bool *ready);

faith_status_code_t faith_mls_sessions_application_event(
    faith_mls_sessions_t *sessions, faith_client_t *client, uint64_t sequence,
    const faith_mls_message_wrapper_t *wrapper, bool *handled);

faith_status_code_t faith_mls_sessions_deliver(
    faith_mls_sessions_t *sessions, faith_client_t *client,
    const faith_group_packet_t *packet, const faith_auth_id_t *targets,
    size_t count, bool *handled);

faith_status_code_t faith_mls_sessions_group_event(
    faith_mls_sessions_t *sessions, faith_client_t *client,
    const faith_group_packet_t *packet, bool enabled);

faith_status_code_t faith_mls_sessions_message_event(
    faith_mls_sessions_t *sessions, faith_client_t *client,
    faith_event_codec_type_t type, const faith_mls_message_wrapper_t *wrapper);

faith_status_code_t faith_mls_sessions_group_update(
    faith_mls_sessions_t *sessions, faith_client_t *client,
    const faith_group_packet_t *packet, const faith_auth_id_t *targets,
    size_t target_count, bool *handled);
