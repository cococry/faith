#include "dispatch.h"

#include <still-proto/codec/auth.h>
#include <still-proto/codec/codec.h>
#include <still-proto/codec/mls.h>
#include <still-proto/core/core.h>
#include <time.h>

#include "../server/client_io.h"

#include "conversation.h"

#define _MODULE_NAME "commands/dispatch"

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t command_queue_result(server_state_t *s, client_conn_t *cl,
                                         const still_command_id_t  *cmd_id,
                                         still_command_type_t       type,
                                         still_command_result_err_t err,
                                         still_command_result_t     result) {
  if (!s || !cl || !cmd_id)
    return STILL_ERR_INVALID;

  still_envl_stc_command_result_t res = {0};
  res.cmd_id = *cmd_id;
  res.type = type;
  res.err = err;
  res.result = result;

  uint8_t           body[STILL_ENVL_STC_COMMAND_RESULT_BODY_SIZE] = {0};
  still_body_size_t body_size = 0;
  _ST_CHECK_RETURN(
      still_encode_command_result_body(body, &body_size, sizeof(body), &res));

  still_envelope_t envl = {0};
  envl.body = body;
  envl.body_size = body_size;
  envl.type = STILL_ENVELOPE_COMMAND_RESULT;
  envl.recipient_id = cl->ident.auth_id;

  _ST_CHECK_RETURN(server_queue_envelope_or_mark_dead(s, cl, &envl));

  return STILL_OK;
}

still_status_code_t command_dispatch(server_state_t *s, client_conn_t *cl,
                                     const still_envelope_t *envl) {
  if (!s || !cl || cl->closing || !envl || cl->state != CLIENT_OPEN)
    return STILL_ERR_INVALID;

  if (envl->type != STILL_ENVELOPE_COMMAND)
    return STILL_ERR_INVALID;

  still_command_result_err_t err = STILL_COMMAND_ERR_NONE;
  still_command_result_t     result = STILL_COMMAND_RESULT_NONE;
  still_envl_cts_command_t   cmd = {0};

  if (!cl->authorized) {
    return STILL_ERR_UNAUTHORIZED;
  }

  if (!still_client_id_equal(cl->ident.auth_id, envl->sender_id)) {
    return STILL_ERR_NOT_EQUAL;
  }

  _ST_CHECK_RETURN(
      still_decode_command_body(envl->body, envl->body_size, &cmd));

  client_device_session_data_t *sess = NULL;
  still_status_code_t           lookup = sess_registry_get_session(
      &s->rt, &cl->ident.auth_id, &cl->ident.device_id, &sess);

  if (lookup != STILL_OK || !sess) {
    free(cmd.payload);

    return STILL_ERR_UNAUTHORIZED;
  }

  for (size_t i = 0; i < sess->recent_command_count; i++) {
    if (memcmp(sess->recent_command_ids[i], cmd.cmd_id.bytes, 16) == 0) {
      free(cmd.payload);

      return command_queue_result(s, cl, &cmd.cmd_id, cmd.type,
                                  STILL_COMMAND_ERR_BAD_COMMAND,
                                  STILL_COMMAND_RESULT_REJECTED);
    }
  }

  uint64_t now = still_now_ms();

  if (now - sess->command_window_ms >= 60000) {
    sess->command_window_ms = now;
    sess->command_count = 0;
  }

  if (now - s->command_window_ms >= 60000) {
    s->command_window_ms = now;
    s->command_count = 0;
  }

  if (sess->command_count >= 60 || s->command_count >= 6000) {
    free(cmd.payload);

    return command_queue_result(s, cl, &cmd.cmd_id, cmd.type,
                                STILL_COMMAND_ERR_TIMED_OUT,
                                STILL_COMMAND_RESULT_REJECTED);
  }

  memcpy(sess->recent_command_ids[sess->recent_command_next], cmd.cmd_id.bytes,
         16);
  sess->recent_command_next = (sess->recent_command_next + 1) % 64;

  if (sess->recent_command_count < 64)
    sess->recent_command_count++;

  sess->command_count++;
  s->command_count++;

  const uint8_t          keypackage_header[] = {0, STILL_MLS_VERSION, 0, 5};
  still_mls_keypackage_t standalone;
  if (cmd.type == STILL_COMMAND_MLS_KEYPACKAGE &&
      (cmd.payload_size == STILL_MLS_KEYPACKAGE_ENVELOPE_SIZE ||
       (cmd.payload_size > STILL_MLS_KEYPACKAGE_ENVELOPE_SIZE &&
        !memcmp(cmd.payload, keypackage_header, sizeof(keypackage_header)) &&
        still_mls_keypackage_decode(cmd.payload, cmd.payload_size,
                                    &standalone) == STILL_OK))) {
    time_t              package_now = time(NULL);
    still_status_code_t rc =
        package_now < 0 ? STILL_ERR_SSL
                        : still_mls_keypackage_verify(
                              cmd.payload, cmd.payload_size, &cl->ident.auth_id,
                              &cl->ident.device_id, (uint64_t)package_now);
    free(cmd.payload);

    return command_queue_result(
        s, cl, &cmd.cmd_id, cmd.type,
        rc == STILL_OK                 ? STILL_COMMAND_ERR_NONE
        : rc == STILL_ERR_UNAUTHORIZED ? STILL_COMMAND_ERR_UNAUTHORIZED
        : rc == STILL_ERR_SSL          ? STILL_COMMAND_ERR_INTERNAL_ERROR
                                       : STILL_COMMAND_ERR_BAD_COMMAND,
        rc == STILL_OK ? STILL_COMMAND_RESULT_ACCEPTED
                       : STILL_COMMAND_RESULT_REJECTED);
  }

  switch (cmd.type) {
  case STILL_COMMAND_MLS_KEYPACKAGE:
  case STILL_COMMAND_MLS_PROPOSAL:
  case STILL_COMMAND_MLS_COMMIT:
  case STILL_COMMAND_MLS_WELCOME:
  case STILL_COMMAND_MLS_APPLICATION:
  case STILL_COMMAND_MLS_GROUP_INFO: {
    still_status_code_t rc = command_handle_mls(s, cl, &cmd);
    free(cmd.payload);

    if (rc == STILL_OK)
      return rc;

    return command_queue_result(
        s, cl, &cmd.cmd_id, cmd.type,
        rc == STILL_ERR_UNAUTHORIZED ? STILL_COMMAND_ERR_UNAUTHORIZED
        : rc == STILL_ERR_INVALID || rc == STILL_ERR_BAD_ENVELOPE ||
                rc == STILL_ERR_BAD_FRAME || rc == STILL_ERR_EXPIRED
            ? STILL_COMMAND_ERR_BAD_COMMAND
            : STILL_COMMAND_ERR_INTERNAL_ERROR,
        STILL_COMMAND_RESULT_REJECTED);
  }

  case STILL_COMMAND_CONVERSATION_REQUEST:
  case STILL_COMMAND_CONVERSATION_RESPONSE:
  case STILL_COMMAND_GROUP_DELIVER: {
    still_status_code_t rc;

    if (cmd.type == STILL_COMMAND_CONVERSATION_REQUEST)
      rc = conv_handle_conversation_request(s, cl, &cmd);
    else if (cmd.type == STILL_COMMAND_CONVERSATION_RESPONSE)
      rc = conv_handle_conversation_response(s, cl, &cmd);
    else
      rc = conv_handle_group_delivery(s, cl, &cmd);

    if (rc == STILL_ERR_INVALID || rc == STILL_ERR_UNAUTHORIZED ||
        rc == STILL_ERR_NOT_EQUAL)
      rc = command_queue_result(s, cl, &cmd.cmd_id, cmd.type,
                                rc == STILL_ERR_INVALID
                                    ? STILL_COMMAND_ERR_BAD_COMMAND
                                    : STILL_COMMAND_ERR_UNAUTHORIZED,
                                STILL_COMMAND_RESULT_REJECTED);
    free(cmd.payload);

    return rc;
  }

  default:
    nob_log(ERROR, "[%s: client=%" PRIu64 " fd=%i] Server got invalid COMMAND.",
            _MODULE_NAME, cl->conn.id, cl->conn.fd);

    err = STILL_COMMAND_ERR_BAD_COMMAND;
    result = STILL_COMMAND_RESULT_REJECTED;
  }

  if (result == STILL_COMMAND_RESULT_NONE) {
    err = STILL_COMMAND_ERR_BAD_COMMAND;
    result = STILL_COMMAND_RESULT_REJECTED;
  }

  still_status_code_t rc =
      command_queue_result(s, cl, &cmd.cmd_id, cmd.type, err, result);
  free(cmd.payload);

  return rc;
}
