#pragma once

#include <stdint.h>

#define STILL_MAX_CLIENT_DISCONNECT_MSG 128

#define STILL_ENVL_STC_CLIENT_DISCONNECT_BODY_SIZE_FIXED                       \
  _STILL_BODY_SIZE(sizeof(uint32_t) /* reason */ +                             \
                   sizeof(uint32_t) /* reconnect policy */ +                   \
                   sizeof(uint64_t) /* retry after milliseconds */ +           \
                   sizeof(uint64_t) /* ban expiration timestamp */ +           \
                   sizeof(uint16_t) /* message length */)

#define STILL_ENVL_STC_CLIENT_DISCONNECT_BODY_SIZE_MAX                         \
  _STILL_BODY_SIZE(STILL_ENVL_STC_CLIENT_DISCONNECT_BODY_SIZE_FIXED +          \
                   STILL_MAX_CLIENT_DISCONNECT_MSG)

#define STILL_CLIENT_DISCONNECT_REASONS(X)                                     \
  X(STILL_DISCONNECT_REASON_NONE, 0)                                           \
  X(STILL_DISCONNECT_SERVER_SHUTDOWN, 1)                                       \
  X(STILL_DISCONNECT_SERVER_BUSY, 2)                                           \
  X(STILL_DISCONNECT_RATE_LIMITED, 3)                                          \
  X(STILL_DISCONNECT_TEMPORARY_FAILURE, 4)                                     \
  X(STILL_DISCONNECT_BAD_PROTOCOL, 5)                                          \
  X(STILL_DISCONNECT_UNSUPPORTED_VERSION, 6)                                   \
  X(STILL_DISCONNECT_AUTH_FAILED, 7)                                           \
  X(STILL_DISCONNECT_DEVICE_REJECTED, 8)                                       \
  X(STILL_DISCONNECT_DUPLICATE_SESSION, 9)                                     \
  X(STILL_DISCONNECT_IDENTITY_BANNED, 10)                                      \
  X(STILL_DISCONNECT_DEVICE_BANNED, 11)                                        \
  X(STILL_DISCONNECT_IP_BANNED, 12)                                            \
  X(STILL_DISCONNECT_ABUSE, 13)                                                \
  X(STILL_DISCONNECT_MEMORY_LIMIT, 14)                                         \
  X(STILL_DISCONNECT_INTERNAL_ERROR, 15)

typedef enum {
#define X(name, value) name = value,
  STILL_CLIENT_DISCONNECT_REASONS(X)
#undef X
} still_client_disconnect_reason_t;

#define STILL_CLIENT_DISCONNECT_POLICIES(X)                                    \
  X(STILL_CLIENT_RECONNECT_ALLOWED, 0)                                         \
  X(STILL_CLIENT_RECONNECT_FORBIDDEN, 1)

typedef enum {
#define X(name, value) name = value,
  STILL_CLIENT_DISCONNECT_POLICIES(X)
#undef X
} still_client_reconnect_policy_t;

typedef struct {
  still_client_reconnect_policy_t  reconnect_policy;
  still_client_disconnect_reason_t reason;

  uint64_t retry_after_ms;
  uint64_t banned_until_ms;

  uint16_t msg_size;
  char     msg[STILL_MAX_CLIENT_DISCONNECT_MSG + 1];
} still_envl_stc_client_disconnect_t;
