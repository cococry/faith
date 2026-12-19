#include "routing.h"
#include "../server/client_io.h"

#include <third_party/stb_ds.h>

#define _MODULE_NAME "delivery/routing"

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t
delivery_route_envelope_to_auth_id(server_state_t *s, client_conn_t *cl_sender,
                                   const still_auth_id_t  *recipient_auth_id,
                                   const still_envelope_t *envl) {
  if (!s || !cl_sender || cl_sender->closing || !recipient_auth_id || !envl)
    return STILL_ERR_INVALID;

  if (cl_sender->state != CLIENT_OPEN)
    return STILL_ERR_BAD_ENVELOPE;

  if (!cl_sender->authorized)
    return STILL_ERR_UNAUTHORIZED;

  if (envl->body_size > 0 && !envl->body)
    return STILL_ERR_INVALID;

  client_session_user_t *recipient_user = NULL;
  _ST_CHECK_RETURN(sess_registry_get_user_from_auth_id(
      &s->rt, recipient_auth_id, &recipient_user));

  if (!recipient_user) {

    char recipient_auth_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];

    _ST_CHECK_RETURN(
        still_id128_to_hex(recipient_auth_id->bytes, recipient_auth_id_hex));

    nob_log(INFO,
            "[%s: client=%" PRIu64 " fd=%i] Envelope %s: Recipient "
            "(auth_id: %s) is offline; Not routing envelope.",
            _MODULE_NAME, cl_sender->conn.id, cl_sender->conn.fd,
            still_envelope_name(envl->type), recipient_auth_id_hex);

    return STILL_OK;
  }

  char recipient_auth_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];

  _ST_CHECK_RETURN(
      still_id128_to_hex(recipient_auth_id->bytes, recipient_auth_id_hex));

  still_status_code_t device_loop_rc = STILL_OK;
  _ST_FOR_EACH_AUTH_DEVICE_CONNECTION(
      s, recipient_auth_id, recipient_cl, device_loop_rc, {
        still_envelope_t routing_envl = *envl;
        routing_envl.sender_id = cl_sender->ident.auth_id;
        routing_envl.recipient_id = *recipient_auth_id;
        _ST_CHECK(
            server_queue_envelope_or_mark_dead(s, recipient_cl, &routing_envl));

        char recipient_device_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];
        _ST_CHECK_RETURN(still_id128_to_hex(recipient_cl->ident.device_id.bytes,
                                            recipient_device_id_hex));

        if (_st_rc != STILL_OK) {
          nob_log(ERROR,
                  "[%s: client=%" PRIu64
                  " fd=%i] Envelope %s: Failed to route envelope to "
                  "recipient device (auth_id: %s, device_id: %s).",
                  _MODULE_NAME, cl_sender->conn.id, cl_sender->conn.fd,
                  still_envelope_name(envl->type), recipient_auth_id_hex,
                  recipient_device_id_hex);

          continue;
        }

        nob_log(INFO,
                "[%s: client=%" PRIu64
                " fd=%i] Envelope %s: Routed envelope to recipient "
                "device (auth_id: %s, device_id: %s).",
                _MODULE_NAME, cl_sender->conn.id, cl_sender->conn.fd,
                still_envelope_name(envl->type), recipient_auth_id_hex,
                recipient_device_id_hex);
      });

  return STILL_OK;
}

still_status_code_t
delivery_route_application_msg_envelope(server_state_t *s, client_conn_t *cl,
                                        still_envelope_t *envl) {
  if (!s || !cl || !envl)
    return STILL_ERR_INVALID;

  if (envl->type != STILL_ENVELOPE_MSG_SEND)
    return STILL_ERR_INVALID;

  /* MSG_SEND specifically requires a nonempty body. */
  if (envl->body_size == 0 || !envl->body)
    return STILL_ERR_INVALID;

  _ST_CHECK_RETURN(
      delivery_route_envelope_to_auth_id(s, cl, &envl->recipient_id, envl));

  return STILL_OK;
}
