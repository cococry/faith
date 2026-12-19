#include "dispatch.h"
#include <still-proto/core/core.h>

#include "client_io.h"
#include "server.h"

#include "../auth/device_link.h"
#include "../auth/handshake.h"

#include "../delivery/events.h"
#include "../delivery/routing.h"

#include "../commands/dispatch.h"

#define _MODULE_NAME "server/dispatch"

static still_status_code_t
_dispatch_server_handle_envelope(server_state_t *s, client_conn_t *cl,
                                 still_frame_t *frame);

static still_status_code_t _dispatch_server_handle_ping(server_state_t *s,
                                                        client_conn_t  *cl,
                                                        still_frame_t  *frame);

static still_status_code_t
_dispatch_server_handle_envelope(server_state_t *s, client_conn_t *cl,
                                 still_frame_t *frame) {
  if (!s || !frame || !cl)
    return STILL_ERR_INVALID;

  still_envelope_t envl = {0};

  still_status_code_t _st_result = STILL_OK;

  _ST_CHECK_DEFER(
      still_decode_envelope(frame->payload, frame->payload_size, &envl));

  nob_log(INFO,
          "[%s: client=%" PRIu64
          " fd=%i] Server is handling envelope: type=%s body_size=%u",
          _MODULE_NAME, cl->conn.id, cl->conn.fd,
          still_envelope_name(envl.type), envl.body_size);

  switch (envl.type) {
  case STILL_ENVELOPE_HELLO:
    _ST_CHECK_DEFER(auth_handle_hello(s, cl, &envl));
    break;

  case STILL_ENVELOPE_CHALLENGE_RESPONSE:
    _ST_CHECK_DEFER(auth_handle_challenge_response(s, cl, &envl));
    break;

  case STILL_ENVELOPE_DEVICE_AUTH_APPROVE:
  case STILL_ENVELOPE_DEVICE_AUTH_DENY:
    _ST_CHECK_DEFER(device_link_handle_device_response(s, cl, &envl));
    break;

  case STILL_ENVELOPE_COMMAND:
    _ST_CHECK_DEFER(command_dispatch(s, cl, &envl));
    break;

  case STILL_ENVELOPE_EVENT_ACK:
    _ST_CHECK_DEFER(delivery_handle_event_acked(s, cl, &envl));
    break;

  default:
    _ST_RETURN_DEFER(STILL_ERR_BAD_ENVELOPE);
  }

  nob_log(INFO,
          "[%s: client=%" PRIu64
          " fd=%i] Server successfully handled envelope: type=%s body_size=%u",
          _MODULE_NAME, cl->conn.id, cl->conn.fd,
          still_envelope_name(envl.type), envl.body_size);

defer:
  if (envl.body != NULL)
    free(envl.body);

  return _st_result;
}

static still_status_code_t _dispatch_server_handle_ping(server_state_t *s,
                                                        client_conn_t  *cl,
                                                        still_frame_t  *frame) {
  if (!s || !cl || cl->closing || !frame)
    return STILL_ERR_INVALID;

  still_msg_ping_t ping = {0};

  /* 1. decode PING */
  _ST_CHECK_RETURN(
      still_decode_ping(frame->payload, frame->payload_size, &ping));

  nob_log(INFO,
          "[%s: client=%" PRIu64 " fd=%i] server got PING: nonce=%" PRIu64
          ", client_sent_at_ms=%lu",
          _MODULE_NAME, cl->conn.id, cl->conn.fd, ping.nonce,
          ping.client_sent_at_ms);

  /* 2. Send PONG over wire protocol */
  uint64_t server_sent_at_ms = still_now_ms();

  still_body_size_t payload_size = 0;
  uint8_t           payload[STILL_MSG_PONG_PAYLOAD_SIZE] = {0};

  still_msg_pong_t pong = {.server_sent_at_ms = server_sent_at_ms,
                           .nonce = ping.nonce};

  _ST_CHECK_RETURN(
      still_encode_pong(payload, &payload_size, sizeof(payload), &pong));

  still_frame_t pong_frame = {0};
  pong_frame.msg_type = STILL_MSG_PONG;
  pong_frame.proto_ver = STILL_PROTO_VERSION;
  pong_frame.payload = payload;
  pong_frame.payload_size = payload_size;

  _ST_CHECK_RETURN(server_queue_frame(s, cl, &pong_frame));

  nob_log(
      INFO,
      "[%s: client=%" PRIu64
      " fd=%i] Server sent PONG to client. nonce=%lu, server_sent_at_ms=%lu",
      _MODULE_NAME, cl->conn.id, cl->conn.fd, ping.nonce, server_sent_at_ms);

  return STILL_OK;
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t server_dispatch_frame(server_state_t *s, client_conn_t *cl,
                                          still_frame_t *frame) {
  if (!s || !cl || !frame)
    return STILL_ERR_INVALID;

  nob_log(INFO,
          "[%s: client=%" PRIu64
          " fd=%i] Server got frame: msg_type=%s payload_size=%u",
          _MODULE_NAME, cl->conn.id, cl->conn.fd,
          still_frame_msg_name(frame->msg_type), frame->payload_size);

  switch (frame->msg_type) {
  case STILL_MSG_PING:
    _ST_CHECK_RETURN(_dispatch_server_handle_ping(s, cl, frame));
    break;

  case STILL_MSG_ENVL:
    _ST_CHECK_RETURN(_dispatch_server_handle_envelope(s, cl, frame));
    break;

  default:
    return STILL_ERR_BAD_FRAME;
  }

  return STILL_OK;
}
