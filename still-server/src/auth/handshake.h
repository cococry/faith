#pragma once

#include <still-proto/codec/envelopes.h>
#include <still-proto/core/core.h>

#include "../server/server.h"

still_status_code_t auth_handle_hello(server_state_t *s, client_conn_t *cl,
                                      const still_envelope_t *hello_envl);

still_status_code_t
auth_handle_challenge_response(server_state_t *s, client_conn_t *cl,
                               const still_envelope_t *challenge_response_envl);

still_status_code_t auth_authorize_client(
    server_state_t *s, client_conn_t *cl, const still_auth_id_t *auth_id,
    const still_device_id_t *device_id,
    uint8_t public_key[STILL_ED25519_PUBLIC_KEY_SIZE], bool register_session);

still_status_code_t auth_handshake_complete(server_state_t          *s,
                                            client_conn_t           *cl,
                                            const still_auth_id_t   *sender_id,
                                            const still_device_id_t *device_id);

still_status_code_t auth_queue_auth_pending(server_state_t *s,
                                            client_conn_t  *recipient_cl);

still_status_code_t auth_identity_submit(server_state_t          *s,
                                         const db_identity_job_t *request);

still_status_code_t auth_handshake_ready(server_state_t *s, client_conn_t *cl,
                                         const still_auth_id_t   *auth_id,
                                         const still_device_id_t *device_id);
