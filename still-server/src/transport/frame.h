#pragma once

#include "conn.h"
#include <still-proto/codec/codec.h>

transport_result_t frame_try_full_read(transport_conn_t *conn,
                                       still_frame_t    *frame);

still_status_code_t frame_try_parse_from_buffer(const uint8_t *payload,
                                                size_t         payload_size,
                                                still_frame_t *out,
                                                size_t        *consumed_out);
