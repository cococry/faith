#include "client_io.h"
#include "client_lifecycle.h"
#include <openssl/ssl.h>

#include "../logging/logging.h"
#include "../transport/frame.h"

#include <still-proto/codec/envelopes.h>

#include "../delivery/events.h"
#include "dispatch.h"

#define _MODULE_NAME "server/client_io"

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t server_queue_frame(server_state_t *s, client_conn_t *cl,
                                       const still_frame_t *frame) {
  if (!cl || cl->closing || !s || !frame ||
      (!frame->payload && frame->payload_size != 0))
    return STILL_ERR_INVALID;

  const size_t wire_size = STILL_FRAME_HEADER_SIZE + frame->payload_size;
  uint8_t     *wire_data = malloc(wire_size);

  if (!wire_data) {
    return STILL_ERR_NOMEM;
  }

  still_status_code_t _st_result = STILL_OK;

  size_t wire_size_returned = 0;
  // Allocates memory on pointer passed to <out_data>, which is <wire_data> here
  _ST_CHECK_DEFER(
      still_encode_frame(wire_data, &wire_size_returned, wire_size, frame));

  if (wire_size_returned != wire_size) {
    _ST_RETURN_DEFER(STILL_ERR_BAD_FRAME);
  }

  _ST_CHECK_DEFER(
      conn_queue_enqueue_bytes(&cl->conn.out, wire_data, wire_size));

  free(wire_data);

  if (!(cl->reactor_source.interests & REACTOR_WRITABLE)) {
    _ST_CHECK(reactor_modify_interests(&s->reactor, &cl->reactor_source,
                                       cl->reactor_source.interests |
                                           REACTOR_WRITABLE));

    if (_st_rc != STILL_OK) {
      server_client_queue_disconnect(
          s, cl, STILL_DISCONNECT_INTERNAL_ERROR,
          STILL_CLIENT_RECONNECT_ALLOWED, 0, 0,
          "Failed to enable REACTOR_WRITABLE for the client.");

      return _st_rc;
    }
  }

  nob_log(INFO, "[%s: client=%" PRIu64 " fd=%d] queued frame: %s (%zu bytes)",
          _MODULE_NAME, cl->conn.id, cl->conn.fd,
          still_frame_msg_name(frame->msg_type), wire_size);

  return STILL_OK;

defer:
  free(wire_data);

  return _st_result;
}

still_status_code_t server_queue_envelope(server_state_t *s, client_conn_t *cl,
                                          const still_envelope_t *envl) {
  if (!s || !cl || cl->closing || !envl)
    return STILL_ERR_INVALID;

  size_t   cap = STILL_ENVL_HEADER_SIZE + envl->body_size;
  uint8_t *payload = malloc(cap);

  if (!payload)
    return STILL_ERR_NOMEM;

  size_t payload_size = 0;

  still_status_code_t _st_result = STILL_OK;
  _ST_CHECK_DEFER(still_encode_envelope(payload, &payload_size, cap, envl));

  still_frame_t frame = {0};
  frame.msg_type = STILL_MSG_ENVL;
  frame.proto_ver = STILL_PROTO_VERSION;
  frame.payload = payload;
  frame.payload_size = payload_size;

  _ST_CHECK_DEFER(server_queue_frame(s, cl, &frame));

  nob_log(INFO,
          "[%s: client=%" PRIu64
          " fd=%i] Server enqueued envelope: type=%s body_size=%u",
          _MODULE_NAME, cl->conn.id, cl->conn.fd,
          still_envelope_name(envl->type), envl->body_size);

defer:
  free(payload);

  return _st_result;
}

still_status_code_t
server_queue_envelope_or_mark_dead(server_state_t *s, client_conn_t *cl,
                                   const still_envelope_t *envl) {
  _ST_CHECK(server_queue_envelope(s, cl, envl));

  if (_st_rc == STILL_OK)
    return STILL_OK;

  nob_log(ERROR, "[%s: client=%" PRIu64 " fd=%d] Failed to queue %s: %s",
          _MODULE_NAME, cl->conn.id, cl->conn.fd,
          still_envelope_name(envl->type), still_status_code_name(_st_rc));

  cl->closing = true;

  return _st_rc;
}

still_status_code_t server_flush_client_output(server_state_t       *s,
                                               struct client_conn_t *cl) {
  if (!cl || !s)
    return STILL_ERR_INVALID;

  transport_result_t res = 0;
  _ST_CHECK_RETURN(conn_flush_output(&cl->conn, &res));

  reactor_events_t desired_interests;

  switch (res) {
  case TRANSPORT_RES_WANT_READ:
    desired_interests = REACTOR_READABLE;
    break;

  case TRANSPORT_RES_WANT_WRITE:
    desired_interests = REACTOR_READABLE | REACTOR_WRITABLE;
    break;

  case TRANSPORT_RES_COMPLETE:
    desired_interests = REACTOR_READABLE;
    break;

  case TRANSPORT_RES_CLOSED:
    nob_log(ERROR, "Cannot flush client output, got TRANSPORT_RES_CLOSED; "
                   "Client connection is already closed.");

    return STILL_ERR_CLOSED;

  case TRANSPORT_RES_ERROR:
    return STILL_ERR_IO;

  default:
    nob_log(ERROR, "Got invalid transport result from conn_flush_output (%u).",
            (uint32_t)res);

    return STILL_ERR_INVALID;
  }

  if (res == TRANSPORT_RES_COMPLETE && cl->state == CLIENT_OPEN &&
      !cl->closing && !cl->close_after_flush) {
    _ST_CHECK_RETURN(delivery_queue_pending_events(s, cl));

    if (cl->conn.out.size > cl->conn.out.off)
      desired_interests |= REACTOR_WRITABLE;
  }

  if (desired_interests == cl->reactor_source.interests)
    return STILL_OK;

  _ST_CHECK_RETURN(reactor_modify_interests(&s->reactor, &cl->reactor_source,
                                            desired_interests));

  return STILL_OK;
}

still_status_code_t server_drive_tls_handshake(server_state_t *s,
                                               client_conn_t  *cl) {
  if (!s || !cl || cl->closing)
    return STILL_ERR_INVALID;

  int err = tls_accept(&cl->conn.tls);

  if (err == INT_MAX) {
    return STILL_ERR_INVALID;
  }

  reactor_events_t desired_interests;

  switch (err) {
  case SSL_ERROR_NONE:
    server_set_client_state(s, cl, CLIENT_WAIT_FOR_HELLO);
    desired_interests = REACTOR_READABLE;
    break;

  case SSL_ERROR_WANT_READ:
    desired_interests = REACTOR_READABLE;
    break;

  case SSL_ERROR_WANT_WRITE:
    desired_interests = REACTOR_WRITABLE;
    break;

  default:
    nob_log(ERROR, "TLS handshake failed: ssl_error=%d", err);
    ERR_print_errors_fp(stderr);

    return STILL_ERR_IO;
  }

  if (desired_interests == cl->reactor_source.interests)
    return STILL_OK;

  _ST_CHECK_RETURN(reactor_modify_interests(&s->reactor, &cl->reactor_source,
                                            desired_interests));

  return STILL_OK;
}

still_status_code_t server_drive_client_read(server_state_t *s,
                                             client_conn_t  *cl) {
  if (!s || !cl || cl->closing)
    return -1;

  still_frame_t frame;

  transport_result_t res = frame_try_full_read(&cl->conn, &frame);

  switch (res) {
  case TRANSPORT_RES_COMPLETE: {

    _ST_CHECK(server_dispatch_frame(s, cl, &frame));
    still_free_frame(&frame);

    if (_st_rc != STILL_OK) {
      server_client_queue_disconnect(
          s, cl, STILL_DISCONNECT_BAD_PROTOCOL, STILL_CLIENT_RECONNECT_ALLOWED,
          0, 0, "Server failed to properly handle client frame.");

      return -1;
    }

    if (cl->closing)
      return -1;

    if (g_verbose_logging) {
      nob_log(INFO,
              "[%s: client=%" PRIu64 " fd=%i] Success handling client frame.",
              _MODULE_NAME, cl->conn.id, cl->conn.fd);
    }

    reactor_events_t desired_interests =
        cl->reactor_source.interests | REACTOR_READABLE;

    if (cl->conn.out.buf && cl->conn.out.off < cl->conn.out.size) {
      desired_interests |= REACTOR_WRITABLE;
    }

    if (reactor_modify_interests(&s->reactor, &cl->reactor_source,
                                 desired_interests) != STILL_OK) {
      goto fail_ev_mask;
    }

    return 0;
  }

  case TRANSPORT_RES_WANT_READ: {
    reactor_events_t desired_interests =
        cl->reactor_source.interests | REACTOR_READABLE;

    if (cl->conn.out.buf && cl->conn.out.off < cl->conn.out.size) {
      desired_interests |= REACTOR_WRITABLE;
    }

    if (reactor_modify_interests(&s->reactor, &cl->reactor_source,
                                 desired_interests) != STILL_OK) {
      goto fail_ev_mask;
    }

    return 0;
  }

  case TRANSPORT_RES_CLOSED:
    server_client_queue_disconnect(
        s, cl, STILL_DISCONNECT_TEMPORARY_FAILURE,
        STILL_CLIENT_RECONNECT_ALLOWED, 0, 0,
        "Connection closed while reading incomplete frame.");

    return -1;

  default:
    nob_log(ERROR,
            "[%s: client=%" PRIu64 " fd=%i] Failed to read client frame.",
            _MODULE_NAME, cl->conn.id, cl->conn.fd);

    server_client_queue_disconnect(s, cl, STILL_DISCONNECT_BAD_PROTOCOL,
                                   STILL_CLIENT_RECONNECT_ALLOWED, 0, 0,
                                   "Server failed to read client frame.");

    return -1;
  }

fail_ev_mask:
  nob_log(ERROR,
          "[%s: client=%" PRIu64 " fd=%d] reactor_modify_interests failed: %s",
          _MODULE_NAME, cl->conn.id, cl->conn.fd, strerror(errno));

  server_client_queue_disconnect(s, cl, STILL_DISCONNECT_INTERNAL_ERROR,
                                 STILL_CLIENT_RECONNECT_ALLOWED, 0, 0,
                                 "Failed to modify client event mask.");

  return -1;
}
