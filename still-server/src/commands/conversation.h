#pragma once

#include <still-proto/codec/commands.h>
#include <still-proto/core/core.h>

#include "../server/server.h"

still_status_code_t
conv_handle_conversation_request(server_state_t *s, client_conn_t *cl,
                                 const still_envl_cts_command_t *cmd);

still_status_code_t
conv_handle_conversation_response(server_state_t *s, client_conn_t *cl,
                                  const still_envl_cts_command_t *cmd);

still_status_code_t conv_claim(still_db_t   *db,
                               const uint8_t id[STILL_CONVERSATION_ID_SIZE],
                               const still_auth_id_t *owner, const bool *force,
                               bool disclose, const still_device_id_t *creator);

still_status_code_t
conv_handle_group_delivery(server_state_t *s, client_conn_t *cl,
                           const still_envl_cts_command_t *cmd);
