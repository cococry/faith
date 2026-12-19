#pragma once

#include "auth.h"
#include "core_types.h"

#include <stdint.h>

#define STILL_ENVELOPE_TYPES(X)                                                \
  X(STILL_ENVELOPE_HELLO, 0)                                                   \
  X(STILL_ENVELOPE_HELLO_OK, 1)                                                \
  X(STILL_ENVELOPE_MSG_SEND, 2)                                                \
  X(STILL_ENVELOPE_CHALLENGE, 6)                                               \
  X(STILL_ENVELOPE_CHALLENGE_RESPONSE, 7)                                      \
  X(STILL_ENVELOPE_DEVICE_LINK_REQUEST, 8)                                     \
  X(STILL_ENVELOPE_DEVICE_AUTH_PENDING, 9)                                     \
  X(STILL_ENVELOPE_DEVICE_AUTH_APPROVE, 10)                                    \
  X(STILL_ENVELOPE_DEVICE_AUTH_DENY, 11)                                       \
  X(STILL_ENVELOPE_DEVICE_AUTH_RESPONSE_ACK, 12)                               \
  X(STILL_ENVELOPE_DEVICE_AUTH_RESPONSE_FAILED, 13)                            \
  X(STILL_ENVELOPE_DEVICE_LINK_CANCELLED, 14)                                  \
  X(STILL_ENVELOPE_CLIENT_DISCONNECT, 15)                                      \
  X(STILL_ENVELOPE_COMMAND, 16)                                                \
  X(STILL_ENVELOPE_COMMAND_RESULT, 17)                                         \
  X(STILL_ENVELOPE_EVENT, 18)                                                  \
  X(STILL_ENVELOPE_EVENT_BATCH, 19)                                            \
  X(STILL_ENVELOPE_EVENT_ACK, 20)                                              \
  X(STILL_ENVELOPE_EVENT_RESUME, 21)

typedef enum {
#define X(name, value) name = value,
  STILL_ENVELOPE_TYPES(X)
#undef X
} still_envelope_type_t;

typedef struct {
  still_envelope_type_t type;

  still_auth_id_t sender_id;
  still_auth_id_t recipient_id;

  still_body_size_t body_size;
  uint8_t          *body;
} still_envelope_t;

const char *still_envelope_name(still_envelope_type_t env);
