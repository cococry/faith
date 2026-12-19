#pragma once

#include "server.h"
#include <still-proto/codec/codec.h>

still_status_code_t server_dispatch_frame(server_state_t *s, client_conn_t *cl,
                                          still_frame_t *frame);
