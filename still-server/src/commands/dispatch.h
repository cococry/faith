#pragma once

#include <still-proto/core/core.h>

#include <still-proto/codec/commands.h>
#include <still-proto/codec/envelopes.h>

#include "../server/server.h"

still_status_code_t command_dispatch(server_state_t *s, client_conn_t *cl,
                                     const still_envelope_t *envl);

still_status_code_t command_handle_mls(server_state_t *s, client_conn_t *cl,
                                       const still_envl_cts_command_t *cmd);

still_status_code_t command_queue_result(server_state_t *s, client_conn_t *cl,
                                         const still_command_id_t  *cmd_id,
                                         still_command_type_t       type,
                                         still_command_result_err_t err,
                                         still_command_result_t     result);
