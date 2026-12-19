#include "device_link.h"
#include "../server/client_io.h"
#include "../server/client_lifecycle.h"
#include <third_party/stb_ds.h>

#include <still-proto/codec/auth.h>
#include <still-proto/codec/signatures.h>

#include "../delivery/routing.h"

#define NOB_IMPLEMENTATION
#include <third_party/nob.h>

#include "../logging/logging.h"
#include "handshake.h"

#define _MODULE_NAME "auth/device_link"

static still_status_code_t
_device_link_send_device_auth_response_failed(server_state_t *s,
                                              client_conn_t  *cl);

static still_status_code_t
_device_link_send_device_auth_response_failed(server_state_t *s,
                                              client_conn_t  *cl) {
  if (!s || !cl || cl->closing)
    return STILL_ERR_INVALID;

  still_envelope_t failed_envl = {
      .type = STILL_ENVELOPE_DEVICE_AUTH_RESPONSE_FAILED,
      .recipient_id = cl->ident.auth_id,
      .body = NULL,
      .body_size = 0,
  };

  _ST_CHECK(server_queue_envelope_or_mark_dead(s, cl, &failed_envl));

  return _st_rc;
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t
device_link_handle_device_response(server_state_t *s, client_conn_t *cl,
                                   const still_envelope_t *response_envl) {
  if (!s || !cl || cl->closing || !response_envl)
    return STILL_ERR_INVALID;

  if (cl->state != CLIENT_OPEN)
    return STILL_ERR_BAD_ENVELOPE;

  still_status_code_t _st_result = STILL_OK;
  int                 blame_responder = 0;

  still_envl_stc_device_link_req_t *req = cl->pending_device_link_req;
  struct client_conn_t             *req_cl = cl->pending_device_link_conn;

  if (!req || !req_cl) {
    nob_log(ERROR,
            "[%s: client=%" PRIu64 " fd=%i] Server got %s but there is no "
            "device link request pending. Rejecting envelope.",
            _MODULE_NAME, cl->conn.id, cl->conn.fd,
            still_envelope_name(response_envl->type));

    return STILL_ERR_INVALID;
  }

  if (response_envl->type != STILL_ENVELOPE_DEVICE_AUTH_APPROVE &&
      response_envl->type != STILL_ENVELOPE_DEVICE_AUTH_DENY) {
    nob_log(ERROR,
            "[%s: client=%" PRIu64 " fd=%i] Invalid envelope type. Expected "
            "STILL_ENVELOPE_DEVICE_AUTH_APPROVE or "
            "STILL_ENVELOPE_DEVICE_AUTH_DENY, got %s",
            _MODULE_NAME, cl->conn.id, cl->conn.fd,
            still_envelope_name(response_envl->type));

    return STILL_ERR_INVALID;
  }

  if (!response_envl->body ||
      response_envl->body_size !=
          STILL_ENVL_CTS_DEVICE_LINK_RESPONSE_BODY_SIZE) {
    nob_log(ERROR,
            "[%s: client=%" PRIu64
            " fd=%i] Server got invalid %s envelope contents.",
            _MODULE_NAME, cl->conn.id, cl->conn.fd,
            still_envelope_name(response_envl->type));

    _ST_CHECK_RETURN(_device_link_send_device_auth_response_failed(s, cl));

    return STILL_ERR_INVALID;
  }

  if (!cl->authorized) {
    char auth_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];
    char device_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];
    _ST_CHECK_RETURN(still_id128_to_hex(cl->ident.auth_id.bytes, auth_id_hex));
    _ST_CHECK_RETURN(
        still_id128_to_hex(cl->ident.device_id.bytes, device_id_hex));

    nob_log(ERROR,
            "[%s: client=%" PRIu64 " fd=%i] Server got unauthorized %s"
            "from client. Client (auth_id=%s, device_id=%s) is not authorized.",
            _MODULE_NAME, cl->conn.id, cl->conn.fd,
            still_envelope_name(response_envl->type), auth_id_hex,
            device_id_hex);

    /* Return UNAUTHORIZED without rejecting/closing the client connection that
     * requested the device link. We are protecting the pending client
     * connection here. */
    return STILL_ERR_UNAUTHORIZED;
  }

  if (!req_cl || req_cl->closing) {
    char req_auth_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];
    char req_device_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];
    _ST_CHECK_RETURN(still_id128_to_hex(req->auth_id.bytes, req_auth_id_hex));
    _ST_CHECK_RETURN(
        still_id128_to_hex(req->device_id_new.bytes, req_device_id_hex));

    nob_log(INFO,
            "[%s: client=%" PRIu64 " fd=%i] Client that requested"
            "their device (device_id=%s) to be linked to auth_id=%s has "
            "already been closed.",
            _MODULE_NAME, cl->conn.id, cl->conn.fd, req_auth_id_hex,
            req_device_id_hex);

    _ST_CHECK_RETURN(_device_link_send_device_auth_response_failed(s, cl));

    return STILL_OK;
  }

  still_envl_cts_device_link_response_t response = {0};
  _ST_CHECK_RETURN(still_decode_device_link_response_body(
      response_envl->body, response_envl->body_size, &response));

  if (!still_device_id_equal(response.device_id_new, req->device_id_new)) {
    nob_log(
        ERROR,
        "[%s: client=%" PRIu64 " fd=%i] Server got %s but the sent"
        "device_id does not match the device_id that requested the approval.",
        _MODULE_NAME, cl->conn.id, cl->conn.fd,
        still_envelope_name(response_envl->type));

    _ST_CHECK_RETURN(_device_link_send_device_auth_response_failed(s, cl));

    /* Return INVALID without rejecting/closing the client connection that
     * requested the device link. */
    return STILL_ERR_INVALID;
  }

  if (still_now_ms() > cl->pending_device_link_req->expires_at_ms) {
    nob_log(ERROR,
            "[%s: client=%" PRIu64 " fd=%i] Server got %s but the "
            "link request has already expired.",
            _MODULE_NAME, cl->conn.id, cl->conn.fd,
            still_envelope_name(response_envl->type));

    /* Reject the requesting client conection if the request has expired but
     * keep the responding one open. */
    _ST_RETURN_DEFER(STILL_ERR_EXPIRED);
  }

  /* Construct message buffer for signature generation
   *    Message Buffer {
   *      auth_id,
   *      device_id_new,
   *      public_key_new_device,
   *      code,
   *      expires_at_ms,
   *      device_id_approving (device ID of the responding device)
   *    } */

  still_signature_device_link_response_t sign_msg = {0};
  sign_msg.auth_id = req->auth_id;
  sign_msg.device_id_new = req->device_id_new;

  memcpy(sign_msg.public_key_new_device, req->public_key_new_device,
         STILL_ED25519_PUBLIC_KEY_SIZE);

  memcpy(sign_msg.code, req->code, sizeof(req->code));

  sign_msg.expires_at_ms = req->expires_at_ms;
  sign_msg.device_id_responding = cl->ident.device_id;

  sign_msg.type = response_envl->type == STILL_ENVELOPE_DEVICE_AUTH_APPROVE
                      ? STILL_DEVICE_LINK_APPROVE
                      : STILL_DEVICE_LINK_DENY;

  size_t  msg_size = 0;
  uint8_t msg_buf[STILL_SIGNATURE_DEVICE_LINK_RESPONSE_SIZE];
  {
    blame_responder = 1;
    _ST_CHECK(still_gen_sign_buf_device_link_response(
        msg_buf, &msg_size, sizeof(msg_buf), &sign_msg));

    if (_st_rc != STILL_OK) {
      nob_log(ERROR,
              "Failed to generate %s signing "
              "message buffer.",
              still_envelope_name(response_envl->type));

      blame_responder = 1;
      _ST_RETURN_DEFER(_st_rc);
    }
  }

  client_device_session_data_t *sess = NULL;
  {
    _ST_CHECK(sess_registry_get_session(&s->rt, &cl->ident.auth_id,
                                        &cl->ident.device_id, &sess));
    /* We specifically need routing_get_session() to return STILL_OK. This is
     * returned only if <cl->ident.auth_id> is a registered client_route_user_t
     * and <cl->ident.device_id> is a registered client_route_device_t of that
     * user.
     * */
    if (_st_rc != STILL_OK) {
      _st_result = _st_rc;
      /* Reject the requesting client conection if the authorized connection
       * does not actually have an authorized session. */

      blame_responder = 1;
      _ST_RETURN_DEFER(STILL_ERR_UNAUTHORIZED);
    }
  }

  /* This means cl->ident.auth_id is registered but cl->ident.device_id is not,
   * effectively telling us that the client connection is not yet authorized.
   * Because we checked cl->authorized above, this should never happen with
   * correct behaviour.*/
  if (!sess) {
    nob_log(ERROR,
            "[%s: client=%" PRIu64
            " fd=%i] Server got %s but client connection that "
            "sent the envelope does not have registered session data. "
            "However, the client connection IS authorized, so there is "
            "probably a deeper issue.",
            _MODULE_NAME, cl->conn.id, cl->conn.fd,
            still_envelope_name(response_envl->type));

    _ST_CHECK_RETURN(_device_link_send_device_auth_response_failed(s, cl));

    return STILL_ERR_INVALID;
  }

  /* Verify the signature */
  still_status_code_t verification_rc = STILL_ERR_UNAUTHORIZED;
  {
    _ST_CHECK(still_verify_signature_raw_pubkey(
        sess->ident.public_key, msg_buf, sizeof(msg_buf),
        response.signature_response, sizeof(response.signature_response)));

    verification_rc = _st_rc;
  }

  int authorized = verification_rc == STILL_OK;

  if (!authorized) {
    _ST_RETURN_DEFER(verification_rc == STILL_ERR_NOT_EQUAL
                         ? STILL_ERR_UNAUTHORIZED
                         : verification_rc);
  }

  /* ======================================== */
  /* Client proved their legitimacy to us. */
  /* ======================================== */

  still_status_code_t rc = STILL_OK;

  switch (response_envl->type) {
  case STILL_ENVELOPE_DEVICE_AUTH_DENY: {
    _ST_CHECK(server_client_queue_disconnect(
        s, req_cl, STILL_DISCONNECT_DEVICE_REJECTED,
        STILL_CLIENT_RECONNECT_FORBIDDEN, 0, 0,
        "The device has been rejected by the account owner."));

    if (_st_rc != STILL_OK)
      rc = _st_rc;

    break;
  }

  case STILL_ENVELOPE_DEVICE_AUTH_APPROVE: {
    db_identity_job_t job = {
        .client_id = req_cl->conn.id,
        .auth_id = req->auth_id,
        .device.device_id = req->device_id_new,
        .link = true,
        .approver_id = cl->ident.device_id,
    };
    memcpy(job.username, req_cl->temp_handshake_params.username,
           sizeof(job.username));
    memcpy(job.device.public_key, req->public_key_new_device,
           STILL_ED25519_PUBLIC_KEY_SIZE);

    memcpy(job.approver_key, sess->ident.public_key,
           STILL_ED25519_PUBLIC_KEY_SIZE);

    _ST_CHECK_DEFER(auth_identity_submit(s, &job));
    server_set_client_state(s, req_cl, CLIENT_WAIT_FOR_IDENTITY);
  }

  break;

  default:
    return STILL_ERR_UNREACHABLE;
  }

  still_envelope_t ack_envl = {0};
  ack_envl.type = STILL_ENVELOPE_DEVICE_AUTH_RESPONSE_ACK;
  _ST_CHECK_RETURN(
      delivery_route_envelope_to_auth_id(s, cl, &cl->ident.auth_id, &ack_envl));

  still_status_code_t device_loop_rc = STILL_OK;
  _ST_FOR_EACH_AUTH_DEVICE_CONNECTION(
      s, &cl->ident.auth_id, recipient, device_loop_rc, {
        if (recipient->pending_device_link_conn == req_cl)
          device_link_remove_request(recipient);
      });

  return device_loop_rc == STILL_OK ? rc : device_loop_rc;

defer: {
  /* Copies for logging */
  still_auth_id_t   client_id = req->auth_id;
  still_device_id_t device_id_new = req->device_id_new;

  /* Remove the pending device link request from <cl>,
   * the requested client */
  device_link_remove_request(cl);

  /* Close the connection that requested the device link: <req_cl> */
  char buf[STILL_MAX_CLIENT_DISCONNECT_MSG];
  snprintf(buf, sizeof(buf),
           "Client failed device-link authorization. (Error: %s)",
           still_status_code_name(_st_result));

  /* Don't propagate status code */
  _ST_CHECK_SCOPED(server_client_queue_disconnect(
      s, req_cl, STILL_DISCONNECT_AUTH_FAILED, STILL_CLIENT_RECONNECT_FORBIDDEN,
      0, 0, buf));

  char auth_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];
  char device_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];
  _ST_CHECK_RETURN(still_id128_to_hex(client_id.bytes, auth_id_hex));
  _ST_CHECK_RETURN(still_id128_to_hex(device_id_new.bytes, device_id_hex));

  nob_log(ERROR,
          "[%s: client=%" PRIu64 " fd=%i] Client connection"
          "(auth_id=%s, device_id=%s) failed authorization for device link "
          "request; Error %s. Device with device_id=%s will not be linked to "
          "auth_id=%s. "
          "Closing connection. ",
          _MODULE_NAME, req_cl->conn.id, req_cl->conn.fd, auth_id_hex,
          device_id_hex, still_status_code_name(_st_result), device_id_hex,
          auth_id_hex);

  /* Don't propagate status code */
  {
    _ST_CHECK(_device_link_send_device_auth_response_failed(s, cl));
  }

  return blame_responder ? _st_result : STILL_OK;
}
}

still_status_code_t
device_link_new_device(server_state_t *s, client_conn_t *cl,
                       const client_auth_handshake_params_t *params) {
  if (!s || !cl || cl->closing || !params)
    return STILL_ERR_INVALID;

  if (cl->state != CLIENT_WAIT_FOR_CHALLENGE_RESPONSE)
    return STILL_ERR_BAD_ENVELOPE;

  if (g_verbose_logging) {
    char cl_auth_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];
    char new_device_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];
    _ST_CHECK_RETURN(
        still_id128_to_hex(params->sender_auth_id.bytes, cl_auth_id_hex));

    _ST_CHECK_RETURN(
        still_id128_to_hex(params->device_id.bytes, new_device_id_hex));

    nob_log(
        INFO,
        "[%s: client=%" PRIu64
        " fd=%i] Handling newly joined device (device_id=%s) for auth_id=%s.",
        _MODULE_NAME, cl->conn.id, cl->conn.fd, new_device_id_hex,
        cl_auth_id_hex);
  }

  if (!sess_registry_auth_id_registered(&s->rt, &params->sender_auth_id)) {
    server_client_queue_disconnect(
        s, cl, STILL_DISCONNECT_INTERNAL_ERROR,
        STILL_CLIENT_RECONNECT_FORBIDDEN, 0, 0,
        "The specified auth ID is in an invalid internal "
        "state.");

    return STILL_ERR_NOT_FOUND;
  }

  /* Send device authorization request to every already registered device
   for that auth ID */
  still_status_code_t device_loop_rc = STILL_OK;
  _ST_FOR_EACH_AUTH_DEVICE_CONNECTION(
      s, &params->sender_auth_id, authorized_cl, device_loop_rc, {
        still_envl_stc_device_link_req_t *req = NULL;
        _ST_CHECK(device_link_queue_request(
            s, authorized_cl, cl, &params->sender_auth_id, params->public_key,
            &params->device_id, &req));

        if (_st_rc != STILL_OK || !req) {
          char sender_auth_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];
          _ST_CHECK_RETURN(still_id128_to_hex(params->sender_auth_id.bytes,
                                              sender_auth_id_hex));

          char device_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];
          _ST_CHECK_RETURN(
              still_id128_to_hex(params->device_id.bytes, device_id_hex));

          nob_log(ERROR,
                  "Failed to send device link request to authorized "
                  "device session with device_id: %s (auth_id: %s)",
                  device_id_hex, sender_auth_id_hex);

          return _st_rc;
        }

        /* Set pending device link request of receiving client connection. We
         * also store the client connection that sent the device link request.
         */
        authorized_cl->pending_device_link_req = req;
        authorized_cl->pending_device_link_conn = cl;
      });

  /* Send DEVICE_AUTH_PENDING to the connection that requested the
   * new device */
  _ST_CHECK_RETURN(auth_queue_auth_pending(s, cl));

  cl->pending_auth_id = params->sender_auth_id;
  server_set_client_state(s, cl, CLIENT_WAIT_FOR_DEVICE_LINK_RESPONSE);

  return STILL_OK;
}

still_status_code_t
device_link_queue_request_cancellation(server_state_t *s,
                                       client_conn_t  *requesting_cl) {
  if (!s || !requesting_cl)
    return STILL_ERR_INVALID;

  if (requesting_cl->state != CLIENT_WAIT_FOR_DEVICE_LINK_RESPONSE)
    return STILL_OK;

  client_auth_handshake_params_t *params =
      &requesting_cl->temp_handshake_params;

  still_status_code_t device_loop_rc = STILL_OK;
  _ST_FOR_EACH_AUTH_DEVICE_CONNECTION(
      s, &params->sender_auth_id, authorized_cl, device_loop_rc, {
        if (authorized_cl->pending_device_link_conn != requesting_cl)
          continue;

        /* Send DEVICE_LINK_CANCELLED to the authorized device */
        still_envelope_t envl = {0};
        envl.type = STILL_ENVELOPE_DEVICE_LINK_CANCELLED;
        envl.recipient_id = authorized_cl->ident.auth_id;
        _ST_CHECK(server_queue_envelope_or_mark_dead(s, authorized_cl, &envl));

        if (_st_rc != STILL_OK && device_loop_rc == STILL_OK)
          device_loop_rc = _st_rc;

        /* Remove the pending device link request from the client
         * connection */
        device_link_remove_request(authorized_cl);
      });

  return device_loop_rc;
}

still_status_code_t device_link_queue_request(
    server_state_t *s, client_conn_t *recipient_cl, client_conn_t *request_cl,
    const still_auth_id_t *auth_id,
    const uint8_t          public_key_new_device[STILL_ED25519_PUBLIC_KEY_SIZE],
    const still_device_id_t           *new_device_id,
    still_envl_stc_device_link_req_t **o_req) {
  if (!s || !auth_id || !public_key_new_device || !new_device_id ||
      !recipient_cl) {
    return STILL_ERR_INVALID;
  }

  if (recipient_cl->state != CLIENT_OPEN)
    return STILL_ERR_BAD_ENVELOPE;

  if (request_cl->closing || recipient_cl->closing)
    return STILL_ERR_INVALID;

  if (!recipient_cl->authorized) {
    char auth_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];
    char device_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];
    _ST_CHECK_RETURN(
        still_id128_to_hex(recipient_cl->ident.auth_id.bytes, auth_id_hex));

    _ST_CHECK_RETURN(
        still_id128_to_hex(recipient_cl->ident.device_id.bytes, device_id_hex));

    nob_log(ERROR,
            "Not sending device link request to "
            "device with device_id: %s (auth_id: %s). Client connection is "
            "not authorized.",
            device_id_hex, auth_id_hex);

    return STILL_ERR_UNAUTHORIZED;
  }

  if (recipient_cl->pending_device_link_req != NULL) {
    char auth_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];
    char device_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];
    _ST_CHECK_RETURN(
        still_id128_to_hex(recipient_cl->ident.auth_id.bytes, auth_id_hex));

    _ST_CHECK_RETURN(
        still_id128_to_hex(recipient_cl->ident.device_id.bytes, device_id_hex));

    nob_log(ERROR,
            "Not sending device link request to "
            "device with device_id: %s (auth_id: %s). Another device link "
            "request is already pending.",
            device_id_hex, auth_id_hex);

    server_client_queue_disconnect(
        s, request_cl, STILL_DISCONNECT_DEVICE_REJECTED,
        STILL_CLIENT_RECONNECT_FORBIDDEN, 0, 0,
        "Another device-link request is already pending on this account.");

    return STILL_OK;
  }

  /* Allocate device link request */
  still_envl_stc_device_link_req_t *req = calloc(1, sizeof(*req));

  if (!req)
    return STILL_ERR_NOMEM;

  req->device_id_new = *new_device_id;

  memcpy(req->public_key_new_device, public_key_new_device,
         STILL_ED25519_PUBLIC_KEY_SIZE);

  req->auth_id = *auth_id;

  _ST_CHECK_RETURN(still_random_bytes(req->code, sizeof(req->code)));

  req->expires_at_ms =
      still_now_ms() + STILL_DEVICE_LINK_REQ_EXPIRATION_TIME_MS;

  /* Serialize device link reqest */

  uint8_t           body[STILL_ENVL_STC_DEVICE_LINK_REQ_BODY_SIZE] = {0};
  still_body_size_t body_size = 0;
  _ST_CHECK_RETURN(
      still_encode_device_link_req_body(body, &body_size, sizeof(body), req));

  still_envelope_t device_link_req_envl = {0};
  device_link_req_envl.body = body;
  device_link_req_envl.body_size = body_size;
  device_link_req_envl.recipient_id = *auth_id;
  device_link_req_envl.type = STILL_ENVELOPE_DEVICE_LINK_REQUEST;

  _ST_CHECK_RETURN(server_queue_envelope_or_mark_dead(s, recipient_cl,
                                                      &device_link_req_envl));

  *o_req = req;

  return STILL_OK;
}

void device_link_remove_request(struct client_conn_t *cl) {

  if (!cl || !cl->pending_device_link_req)
    return;

  free(cl->pending_device_link_req);
  cl->pending_device_link_req = NULL;
  cl->pending_device_link_conn = NULL;
}
