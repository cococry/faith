#pragma once

#include "mls_group.h"
#include <still-client/client.h>
#include <still-proto/codec/events.h>

typedef struct still_mls_sessions still_mls_sessions_t;

still_status_code_t still_mls_sessions_create(still_mls_sessions_t **out);

void still_mls_sessions_destroy(still_mls_sessions_t *sessions);

still_status_code_t still_mls_sessions_storage(
    still_mls_sessions_t *sessions, const char *path,
    const uint8_t identity_private[STILL_ED25519_PRIVATE_KEY_SIZE]);

still_status_code_t still_mls_sessions_reconnect(still_mls_sessions_t *sessions,
                                                 still_client_t       *client);

still_status_code_t
still_mls_sessions_keypackage_add(still_mls_sessions_t       *sessions,
                                  const still_mls_join_key_t *key);

still_status_code_t still_mls_sessions_keypackage_get(
    still_mls_sessions_t *sessions,
    const uint8_t         ref[STILL_MLS_KEYPACKAGE_REF_SIZE],
    still_mls_join_key_t *out);

still_status_code_t still_mls_sessions_keypackage_discard(
    still_mls_sessions_t *sessions,
    const uint8_t         ref[STILL_MLS_KEYPACKAGE_REF_SIZE]);

still_status_code_t still_mls_sessions_enable(
    still_mls_sessions_t *sessions, const still_conversation_id_t *conversation,
    const still_auth_id_t *inviter, bool disclose_username);

bool still_mls_sessions_enabled(still_mls_sessions_t          *sessions,
                                const still_conversation_id_t *conversation);

still_status_code_t
still_mls_sessions_set_username(still_mls_sessions_t *sessions,
                                const char           *username);

still_status_code_t still_mls_sessions_epoch_ready(
    still_mls_sessions_t *sessions, still_client_t *client,
    const still_conversation_id_t *conversation, uint64_t epoch, bool *ready);

still_status_code_t still_mls_sessions_application_event(
    still_mls_sessions_t *sessions, still_client_t *client, uint64_t sequence,
    const still_mls_message_wrapper_t *wrapper, bool *handled);

still_status_code_t still_mls_sessions_deliver(
    still_mls_sessions_t *sessions, still_client_t *client,
    const still_group_packet_t *packet, const still_auth_id_t *targets,
    size_t count, bool *handled);

still_status_code_t still_mls_sessions_group_event(
    still_mls_sessions_t *sessions, still_client_t *client,
    const still_group_packet_t *packet, bool enabled);

still_status_code_t still_mls_sessions_message_event(
    still_mls_sessions_t *sessions, still_client_t *client,
    still_event_codec_type_t type, const still_mls_message_wrapper_t *wrapper);

still_status_code_t still_mls_sessions_group_update(
    still_mls_sessions_t *sessions, still_client_t *client,
    const still_group_packet_t *packet, const still_auth_id_t *targets,
    size_t target_count, bool *handled);
