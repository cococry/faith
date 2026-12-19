#include "handshake.h"

#include "../server/client_io.h"
#include "../server/client_lifecycle.h"
#include "device_link.h"
#include <still-proto/codec/auth.h>
#include <still-proto/codec/codec.h>
#include <still-proto/codec/signatures.h>

#include "../delivery/events.h"

#define _MODULE_NAME "auth/handshake"

static still_status_code_t _handshake_identity_run(still_db_t *db, void *data);
static void                _handshake_identity_complete(void *owner, void *data,
                                                        still_status_code_t status);

static still_status_code_t _handshake_identity_run(still_db_t *db, void *data) {
  return db_identity_resolve(db, data);
}

static void _handshake_identity_complete(void *owner, void *data,
                                         still_status_code_t status) {
  server_state_t    *s = owner;
  db_identity_job_t *job = data;
  job->status = status;
  client_conn_t *cl = s->clients;

  while (cl && cl->conn.id != job->client_id)
    cl = cl->next;

  if (!cl || cl->closing || cl->close_after_flush ||
      cl->state != CLIENT_WAIT_FOR_IDENTITY)
    return;

  still_status_code_t rc = job->status;

  if (rc == STILL_ERR_NOT_FOUND && !job->link) {
    server_set_client_state(s, cl, CLIENT_WAIT_FOR_CHALLENGE_RESPONSE);
    rc = device_link_new_device(s, cl, &cl->temp_handshake_params);
  } else if (rc == STILL_OK) {
    client_device_session_data_t *sess = NULL;
    sess_registry_get_session(&s->rt, &job->auth_id, &job->device.device_id,
                              &sess);

    if (sess)
      sess->verified_at_ms = still_now_ms();

    rc = auth_authorize_client(s, cl, &job->auth_id, &job->device.device_id,
                               job->device.public_key, sess == NULL);
  }

  if (rc != STILL_OK) {
    server_client_queue_disconnect(s, cl, STILL_DISCONNECT_AUTH_FAILED,
                                   STILL_CLIENT_RECONNECT_FORBIDDEN, 0, 0,
                                   rc == STILL_ERR_ALREADY_EXISTS
                                       ? "Username already taken."
                                       : "Identity verification failed.");
  }
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t auth_handle_hello(server_state_t *s, client_conn_t *cl,
                                      const still_envelope_t *hello_envl) {
  // HELLO {
  //   header: {
  //     sender_id: auth_id
  //   }
  //   body: {
  //     device_id,
  //     public_key,
  //     client_nonce
  //   }
  // }
  //
  if (!s || !cl || cl->closing || !hello_envl)
    return STILL_ERR_INVALID;

  if (hello_envl->type != STILL_ENVELOPE_HELLO)
    return STILL_ERR_INVALID;

  if (cl->state != CLIENT_WAIT_FOR_HELLO) {
    nob_log(ERROR,
            "[%s: client=%" PRIu64
            " fd=%i] Server got invalid HELLO from client.",
            _MODULE_NAME, cl->conn.id, cl->conn.fd);

    return STILL_ERR_BAD_ENVELOPE;
  }

  still_envl_cts_hello_t hello = {0};
  _ST_CHECK_RETURN(
      still_decode_hello_body(hello_envl->body, hello_envl->body_size, &hello));

  uint64_t server_nonce;
  _ST_CHECK_RETURN(
      still_random_bytes((uint8_t *)&server_nonce, sizeof(server_nonce)));

  /* Construct temporary handshake parameters for identity evaluation. */
  client_auth_handshake_params_t *params = &cl->temp_handshake_params;

  params->sender_auth_id = hello_envl->sender_id;
  params->device_id = hello.device_id;

  memcpy(params->public_key, hello.public_key, sizeof(params->public_key));

  params->server_nonce = server_nonce;
  params->nonce = hello.client_nonce;
  memcpy(params->username, hello.username, sizeof(params->username));

  /* Send CHALLENGE envelope. */

  still_envl_stc_hello_challenge_t challenge = {
      .server_nonce = server_nonce,
  };

  uint8_t body[STILL_ENVL_STC_HELLO_CHALLENGE_BODY_SIZE];

  still_body_size_t body_size = 0;

  _ST_CHECK_RETURN(still_encode_hello_challenge_body(body, &body_size,
                                                     sizeof(body), &challenge));

  still_envelope_t challenge_envl = {
      .type = STILL_ENVELOPE_CHALLENGE,
      .recipient_id = hello_envl->sender_id,
      .body = body,
      .body_size = body_size,
  };

  _ST_CHECK_RETURN(server_queue_envelope_or_mark_dead(s, cl, &challenge_envl));

  server_set_client_state(s, cl, CLIENT_WAIT_FOR_CHALLENGE_RESPONSE);

  return STILL_OK;
}

still_status_code_t auth_handle_challenge_response(
    server_state_t *s, client_conn_t *cl,
    const still_envelope_t *challenge_response_envl) {
  if (!s || !cl || cl->closing || !challenge_response_envl)
    return STILL_ERR_INVALID;

  if (challenge_response_envl->type != STILL_ENVELOPE_CHALLENGE_RESPONSE) {
    nob_log(ERROR,
            "[%s: client=%" PRIu64 " fd=%i] Invalid envelope type. Expected "
            "STILL_ENVELOPE_CHALLENGE_RESPONSE, got %s",
            _MODULE_NAME, cl->conn.id, cl->conn.fd,
            still_envelope_name(challenge_response_envl->type));

    return STILL_ERR_INVALID;
  }

  if (cl->state != CLIENT_WAIT_FOR_CHALLENGE_RESPONSE) {
    nob_log(ERROR,
            "[%s: client=%" PRIu64
            " fd=%i] Server got invalid CHALLENGE_RESPONSE from client.",
            _MODULE_NAME, cl->conn.id, cl->conn.fd);

    return STILL_ERR_BAD_ENVELOPE;
  }

  client_auth_handshake_params_t *params = &cl->temp_handshake_params;

  if (!still_client_id_equal(challenge_response_envl->sender_id,
                             params->sender_auth_id)) {
    nob_log(ERROR,
            "[%s: client=%" PRIu64
            " fd=%i] Server got CHALLENGE_RESPONSE from invalid client.",
            _MODULE_NAME, cl->conn.id, cl->conn.fd);

    return STILL_ERR_INVALID;
  }

  if (!challenge_response_envl->body ||
      challenge_response_envl->body_size != STILL_ED25519_SIGNATURE_SIZE) {
    nob_log(ERROR,
            "[%s: client=%" PRIu64
            " fd=%i] Server got invalid CHALLENGE_RESPONSE envelope contents.",
            _MODULE_NAME, cl->conn.id, cl->conn.fd);

    return STILL_ERR_INVALID;
  }

  uint8_t                      *verification_public_key = params->public_key;
  client_device_session_data_t *sess = NULL;
  still_status_code_t           sess_rc = sess_registry_get_session(
      &s->rt, &params->sender_auth_id, &params->device_id, &sess);

  if (sess_rc != STILL_OK && sess_rc != STILL_ERR_NOT_FOUND)
    return sess_rc;

  if (sess) {
    if (memcmp(params->public_key, sess->ident.public_key,
               STILL_ED25519_PUBLIC_KEY_SIZE) != 0)
      return STILL_ERR_UNAUTHORIZED;

    verification_public_key = sess->ident.public_key;
  }

  uint8_t client_signature[STILL_ED25519_SIGNATURE_SIZE] = {0};
  memcpy(client_signature, challenge_response_envl->body,
         sizeof(client_signature));

  /* Construct message buffer for signature generation
   *    Message Buffer {
   *      sender_auth_id,
   *      verification_public_key,
   *      client_nonce,
   *      server_nonce,
   *      device_id
   *    } */

  still_signature_hello_handshake_t sign_msg = {0};

  sign_msg.auth_id = params->sender_auth_id;
  sign_msg.device_id = params->device_id;

  memcpy(sign_msg.public_key, verification_public_key,
         STILL_ED25519_PUBLIC_KEY_SIZE);

  sign_msg.client_nonce = params->nonce;
  sign_msg.server_nonce = params->server_nonce;
  memcpy(sign_msg.username, params->username, sizeof(sign_msg.username));

  size_t  msg_size = 0;
  uint8_t msg_buf[STILL_SIGNATURE_HELLO_HANDSHAKE_SIZE_MAX];
  {
    _ST_CHECK(still_gen_sign_buf_hello_handshake(msg_buf, &msg_size,
                                                 sizeof(msg_buf), &sign_msg));

    if (_st_rc != STILL_OK) {
      nob_log(ERROR,
              "[%s: client=%" PRIu64
              " fd=%i] Failed to generate signing message buffer",
              _MODULE_NAME, cl->conn.id, cl->conn.fd);

      return _st_rc;
    }
  }

  /* Verify the signature */
  still_status_code_t verification_rc = STILL_ERR_UNAUTHORIZED;
  {
    _ST_CHECK(still_verify_signature_raw_pubkey(
        verification_public_key, msg_buf, msg_size, client_signature,
        sizeof(client_signature)));

    verification_rc = _st_rc;
  }

  bool authorized = verification_rc == STILL_OK;

  if (!authorized) {
    goto reject;
  }

  /* =============================== */
  /* Client passed authorization */
  /* =============================== */

  if (params->username[0] || !sess ||
      still_now_ms() - sess->verified_at_ms >= 30000) {
    db_identity_job_t job = {
        .client_id = cl->conn.id,
        .auth_id = params->sender_auth_id,
        .device.device_id = params->device_id,
    };
    memcpy(job.username, params->username, sizeof(job.username));
    memcpy(job.device.public_key, params->public_key,
           STILL_ED25519_PUBLIC_KEY_SIZE);

    /* Submit the database job to resolve the client's identity (creating it if
     * the auth-id is not already a persistent identity in the DB, resolving the
     * already present entry if it exists, or failing if additional checks
     * failed) */
    _ST_CHECK_RETURN(auth_identity_submit(s, &job));

    server_set_client_state(s, cl, CLIENT_WAIT_FOR_IDENTITY);

    return STILL_OK;
  }

  _ST_CHECK_RETURN(auth_authorize_client(s, cl, &params->sender_auth_id,
                                         &params->device_id,
                                         verification_public_key, false));

  return STILL_OK;

reject: {

  /* =============================== */
  /* Client failed authorization */
  /* =============================== */

  char sender_auth_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];
  char device_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];
  _ST_CHECK_RETURN(
      still_id128_to_hex(params->sender_auth_id.bytes, sender_auth_id_hex));

  _ST_CHECK_RETURN(still_id128_to_hex(params->device_id.bytes, device_id_hex));
  nob_log(ERROR,
          "[%s: client=%" PRIu64
          " fd=%i] Client failed authorization for requested routing session "
          "(auth_id=%s, device_id=%s). ",
          _MODULE_NAME, cl->conn.id, cl->conn.fd, sender_auth_id_hex,
          device_id_hex);

  return STILL_ERR_UNAUTHORIZED;
}
}

still_status_code_t auth_authorize_client(
    server_state_t *s, client_conn_t *cl, const still_auth_id_t *auth_id,
    const still_device_id_t *device_id,
    uint8_t public_key[STILL_ED25519_PUBLIC_KEY_SIZE], bool register_session) {
  if (!s || !cl || cl->closing || !auth_id || !device_id || !public_key)
    return STILL_ERR_INVALID;

  cl->ident.auth_id = *auth_id;
  cl->ident.device_id = *device_id;

  if (register_session) {
    _ST_CHECK_RETURN(sess_registry_register_session(&s->rt, auth_id, device_id,
                                                    cl, public_key));
  } else {
    client_device_session_data_t *sess = NULL;
    _ST_CHECK_RETURN(
        sess_registry_get_session(&s->rt, auth_id, device_id, &sess));

    if (!sess)
      return STILL_ERR_UNAUTHORIZED;

    if (sess->conn && sess->conn != cl)
      return STILL_ERR_UNAUTHORIZED;

    sess->conn = cl;
  }

  cl->authorized = 1;
  _ST_CHECK_RETURN(auth_handshake_complete(s, cl, auth_id, device_id));

  char cl_auth_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];
  char cl_device_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];
  _ST_CHECK_RETURN(still_id128_to_hex(cl->ident.auth_id.bytes, cl_auth_id_hex));
  _ST_CHECK_RETURN(
      still_id128_to_hex(cl->ident.device_id.bytes, cl_device_id_hex));

  nob_log(INFO,
          "[%s: client=%" PRIu64 " fd=%i] Client passed authorization for "
          "requested routing session. (auth_id=%s, device_id=%s)",
          _MODULE_NAME, cl->conn.id, cl->conn.fd, cl_auth_id_hex,
          cl_device_id_hex);

  return STILL_OK;
}

still_status_code_t auth_handshake_ready(server_state_t *s, client_conn_t *cl,
                                         const still_auth_id_t   *sender_id,
                                         const still_device_id_t *device_id) {
  if (!s || !cl || cl->closing || !device_id)
    return STILL_ERR_INVALID;

  if (!cl->authorized)
    return STILL_ERR_UNAUTHORIZED;

  /* Send HELLO_OK evelope back to client */
  still_envelope_t hello_ok_envl = {0};
  hello_ok_envl.type = STILL_ENVELOPE_HELLO_OK;
  hello_ok_envl.recipient_id = *sender_id;

  _ST_CHECK_RETURN(server_queue_envelope_or_mark_dead(s, cl, &hello_ok_envl));

  cl->ident.auth_id = *sender_id;
  cl->ident.device_id = *device_id;

  server_set_client_state(s, cl, CLIENT_OPEN);

  char auth_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];
  char device_id_hex[STILL_AUTH_ID_SIZE * 2 + 1];

  still_status_code_t _st_result = STILL_OK;

  _ST_CHECK_RETURN(still_id128_to_hex(cl->ident.auth_id.bytes, auth_id_hex));
  _ST_CHECK_RETURN(
      still_id128_to_hex(cl->ident.device_id.bytes, device_id_hex));

  nob_log(INFO,
          "[%s: client=%" PRIu64
          " fd=%i] Server accepted HELLO (auth id: %s, device id: %s)",
          _MODULE_NAME, cl->conn.id, cl->conn.fd, auth_id_hex, device_id_hex);

  return _st_result;
}

still_status_code_t auth_queue_auth_pending(server_state_t *s,
                                            client_conn_t  *recipient_cl) {
  if (!s || !recipient_cl || recipient_cl->closing)
    return STILL_ERR_INVALID;

  still_envelope_t device_auth_pending_envl = {0};
  device_auth_pending_envl.type = STILL_ENVELOPE_DEVICE_AUTH_PENDING;
  _ST_CHECK_RETURN(server_queue_envelope_or_mark_dead(
      s, recipient_cl, &device_auth_pending_envl));

  return STILL_OK;
}

still_status_code_t auth_identity_submit(server_state_t          *s,
                                         const db_identity_job_t *request) {
  db_identity_job_t *job = malloc(sizeof(*job));

  if (!job)
    return STILL_ERR_NOMEM;

  *job = *request;
  db_async_job_t task = {.run = _handshake_identity_run,
                         .complete = _handshake_identity_complete,
                         .destroy = free,
                         .data = job};

  still_status_code_t rc = db_async_submit(&s->db_pool, &task);

  if (rc != STILL_OK)
    free(job);

  return rc;
}

still_status_code_t
auth_handshake_complete(server_state_t *s, client_conn_t *cl,
                        const still_auth_id_t   *auth_id,
                        const still_device_id_t *device_id) {
  (void)auth_id;
  (void)device_id;

  return delivery_load_events(s, cl);
}
