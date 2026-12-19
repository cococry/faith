#pragma once

#include <still-proto/codec/codec.h>
#include <still-proto/codec/msg.h>
#include <still-proto/core/core.h>

#include "server.h"

still_status_code_t server_queue_frame(server_state_t *s, client_conn_t *cl,
                                       const still_frame_t *frame);

still_status_code_t server_queue_envelope(server_state_t *s, client_conn_t *cl,
                                          const still_envelope_t *envl);

still_status_code_t
server_queue_envelope_or_mark_dead(server_state_t *s, client_conn_t *cl,
                                   const still_envelope_t *envl);

still_status_code_t server_flush_client_output(server_state_t       *s,
                                               struct client_conn_t *cl);

still_status_code_t server_drive_tls_handshake(server_state_t *s,
                                               client_conn_t  *cl);

still_status_code_t server_drive_client_read(server_state_t *s,
                                             client_conn_t  *cl);
