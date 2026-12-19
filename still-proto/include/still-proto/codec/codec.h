#pragma once

#include "../core/core.h"
#include "envelopes.h"
#include "mls.h"
#include "msg.h"

#include "auth.h"
#include "server.h"

#include "commands.h"
#include "core_types.h"
#include "events.h"

#include "helpers.h"

#include <stdint.h>
#include <stdlib.h>

#define STILL_MAX_CTS_PAYLOAD_SIZE                                             \
  (STILL_ENVL_HEADER_SIZE + STILL_ENVL_CTS_COMMAND_BODY_SIZE_MAX)
#define STILL_MAX_CTS_FRAME_SIZE                                               \
  (STILL_FRAME_METADATA_SIZE + STILL_MAX_CTS_PAYLOAD_SIZE)

#define STILL_FRAME_LENGTH_SIZE sizeof(uint32_t)

#define STILL_FRAME_METADATA_SIZE                                              \
  (_STILL_BODY_SIZE(sizeof(uint16_t) /* protocol version */ +                  \
                    sizeof(uint16_t) /* message type */))

#define STILL_MAX_STC_PAYLOAD_SIZE (1024 * 1024 * 4)
#define STILL_MAX_STC_FRAME_SIZE                                               \
  (STILL_FRAME_HEADER_SIZE + STILL_MAX_STC_PAYLOAD_SIZE)

#define STILL_FRAME_HEADER_SIZE                                                \
  (_STILL_BODY_SIZE(STILL_FRAME_LENGTH_SIZE + STILL_FRAME_METADATA_SIZE))

#define STILL_ENVL_HEADER_SIZE                                                 \
  (sizeof(uint32_t) /* envelope type */ + STILL_AUTH_ID_SIZE /* sender id */ + \
   STILL_AUTH_ID_SIZE /* recipient id  */ +                                    \
   sizeof(still_body_size_t) /* body size */)

typedef struct {
  uint32_t frame_size;
  uint16_t proto_ver;
  uint16_t msg_type;

  uint8_t          *payload;
  still_body_size_t payload_size;
} still_frame_t;

still_status_code_t still_encode_frame(uint8_t *out_buf, size_t *out_size,
                                       size_t               buf_cap_in_bytes,
                                       const still_frame_t *in);

still_status_code_t still_decode_frame(const uint8_t *payload,
                                       size_t payload_size, still_frame_t *out);

void still_free_frame(still_frame_t *frame);

still_status_code_t still_encode_ping(uint8_t                *out_buf,
                                      still_body_size_t      *out_size,
                                      size_t                  buf_cap_in_bytes,
                                      const still_msg_ping_t *in);

still_status_code_t still_decode_ping(const uint8_t    *payload,
                                      size_t            payload_size,
                                      still_msg_ping_t *out);

still_status_code_t still_encode_pong(uint8_t                *out_buf,
                                      still_body_size_t      *out_size,
                                      size_t                  buf_cap_in_bytes,
                                      const still_msg_pong_t *in);

still_status_code_t still_decode_pong(const uint8_t    *payload,
                                      size_t            payload_size,
                                      still_msg_pong_t *out);

still_status_code_t still_encode_envelope(uint8_t *out_buf, size_t *out_size,
                                          size_t buf_cap_in_bytes,
                                          const still_envelope_t *in);

still_status_code_t still_decode_envelope(const uint8_t    *payload,
                                          size_t            payload_size,
                                          still_envelope_t *out);

still_status_code_t
still_encode_device_link_req_body(uint8_t *out_buf, still_body_size_t *out_size,
                                  size_t buf_cap_in_bytes,
                                  const still_envl_stc_device_link_req_t *in);

still_status_code_t
still_decode_device_link_req_body(const uint8_t    *payload,
                                  still_body_size_t payload_size,
                                  still_envl_stc_device_link_req_t *out);

still_status_code_t still_encode_device_link_response_body(
    uint8_t *out_buf, still_body_size_t *out_size, size_t buf_cap_in_bytes,
    const still_envl_cts_device_link_response_t *in);

still_status_code_t still_decode_device_link_response_body(
    const uint8_t *payload, still_body_size_t payload_size,
    still_envl_cts_device_link_response_t *out);

still_status_code_t still_encode_client_disconnect_body(
    uint8_t *out_buf, still_body_size_t *out_size, size_t buf_cap_in_bytes,
    const still_envl_stc_client_disconnect_t *in);

still_status_code_t
still_decode_client_disconnect_body(const uint8_t    *payload,
                                    still_body_size_t payload_size,
                                    still_envl_stc_client_disconnect_t *out);

still_status_code_t still_encode_hello_body(uint8_t           *out_buf,
                                            still_body_size_t *out_size,
                                            size_t             buf_cap_in_bytes,
                                            const still_envl_cts_hello_t *in);

still_status_code_t still_decode_hello_body(const uint8_t    *payload,
                                            still_body_size_t payload_size,
                                            still_envl_cts_hello_t *out);

still_status_code_t
still_encode_hello_challenge_body(uint8_t *out_buf, still_body_size_t *out_size,
                                  size_t buf_cap_in_bytes,
                                  const still_envl_stc_hello_challenge_t *in);

still_status_code_t
still_decode_hello_challenge_body(const uint8_t    *payload,
                                  still_body_size_t payload_size,
                                  still_envl_stc_hello_challenge_t *out);

still_status_code_t
still_encode_command_body(uint8_t *out_buf, still_body_size_t *out_size,
                          size_t                          buf_cap_in_bytes,
                          const still_envl_cts_command_t *in);

still_status_code_t still_decode_command_body(const uint8_t    *payload,
                                              still_body_size_t payload_size,
                                              still_envl_cts_command_t *out);

still_status_code_t
still_encode_command_result_body(uint8_t *out_buf, still_body_size_t *out_size,
                                 size_t buf_cap_in_bytes,
                                 const still_envl_stc_command_result_t *in);

still_status_code_t
still_decode_command_result_body(const uint8_t                   *payload,
                                 still_body_size_t                payload_size,
                                 still_envl_stc_command_result_t *out);

still_status_code_t still_encode_event_body(uint8_t           *out_buf,
                                            still_body_size_t *out_size,
                                            size_t             buf_cap_in_bytes,
                                            const still_envl_stc_event_t *in);

still_status_code_t still_decode_event_body(const uint8_t    *payload,
                                            still_body_size_t payload_size,
                                            still_envl_stc_event_t *out);

still_status_code_t still_codec_event_batch_data_size_fit(
    still_envl_stc_event_t *events, uint16_t n_events,
    still_body_size_t *o_events_data_size, size_t *o_n_fitting, size_t cap);

still_status_code_t
still_encode_event_batch_body(uint8_t *out_buf, still_body_size_t *out_size,
                              size_t buf_cap_in_bytes,
                              const still_envl_stc_event_batch_t *in);

still_status_code_t
still_decode_event_batch_body(const uint8_t                *payload,
                              still_body_size_t             payload_size,
                              still_envl_stc_event_batch_t *out);

still_status_code_t
still_encode_event_ack_body(uint8_t *out_buf, still_body_size_t *out_size,
                            size_t                            buf_cap_in_bytes,
                            const still_envl_cts_event_ack_t *in);

still_status_code_t
still_decode_event_ack_body(const uint8_t              *payload,
                            still_body_size_t           payload_size,
                            still_envl_cts_event_ack_t *out);
