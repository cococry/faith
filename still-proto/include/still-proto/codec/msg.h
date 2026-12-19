#pragma once

#include <stdint.h>

#include "helpers.h"

#define STILL_MSG_PONG_PAYLOAD_SIZE                                            \
  _STILL_BODY_SIZE(sizeof(uint64_t) /* client-server nonce */ +                \
                   sizeof(uint64_t)) /* server sent at ms */

#define STILL_MSG_PING_PAYLOAD_SIZE                                            \
  _STILL_BODY_SIZE(sizeof(uint64_t) /* client-server nonce */ +                \
                   sizeof(uint64_t)) /* server sent at ms */

#define STILL_MSG_TYPES(X)                                                     \
  X(STILL_MSG_PING, 0)                                                         \
  X(STILL_MSG_PONG, 1)                                                         \
  X(STILL_MSG_ENVL, 2)

typedef enum {
#define X(name, value) name = value,
  STILL_MSG_TYPES(X)
#undef X
} still_frame_msg_type_t;

typedef struct {
  uint64_t nonce;
  uint64_t client_sent_at_ms;
} still_msg_ping_t;

typedef struct {
  uint64_t nonce;
  uint64_t server_sent_at_ms;
} still_msg_pong_t;

const char *still_frame_msg_name(still_frame_msg_type_t msg);
