#pragma once

#include <still-proto/codec/envelopes.h>
#include <still-proto/core/core.h>

#include "../server/server.h"

still_status_code_t
delivery_route_envelope_to_auth_id(server_state_t *s, client_conn_t *cl_sender,
                                   const still_auth_id_t  *recipient_auth_id,
                                   const still_envelope_t *envl);

still_status_code_t
delivery_route_application_msg_envelope(server_state_t *s, client_conn_t *cl,
                                        still_envelope_t *envl);
