#pragma once

#include <stdint.h>

#define NOB_STRIP_PREFIX
#include <third_party/nob.h>

#define _ST_CHECK_GOTO(expr, result, label)                                    \
  do {                                                                         \
    still_status_code_t _st_rc = (expr);                                       \
    result = _st_rc;                                                           \
    if (_st_rc != STILL_OK) {                                                  \
      nob_log(NOB_ERROR,                                                       \
              "_ST_CHECK_GOTO failed:\n"                                       \
              "  expression : %s\n"                                            \
              "  status     : %s (%d)\n"                                       \
              "  function   : %s\n"                                            \
              "  location   : %s:%d",                                          \
              #expr, still_status_code_name(_st_rc), (int)_st_rc, __func__,    \
              __FILE__, __LINE__);                                             \
      goto label;                                                              \
    }                                                                          \
  } while (0)

#define _ST_CHECK_RETURN(expr)                                                 \
  do {                                                                         \
    still_status_code_t _st_rc = (expr);                                       \
    if (_st_rc != STILL_OK) {                                                  \
      nob_log(ERROR,                                                           \
              "_ST_CHECK_RETURN failed:\n"                                     \
              "  expression : %s\n"                                            \
              "  status     : %s (%d)\n"                                       \
              "  function   : %s\n"                                            \
              "  location   : %s:%d",                                          \
              #expr, still_status_code_name(_st_rc), (int)_st_rc, __func__,    \
              __FILE__, __LINE__);                                             \
      return _st_rc;                                                           \
    }                                                                          \
  } while (0)

#define _ST_CHECK_DEFER(expr) _ST_CHECK_GOTO((expr), _st_result, defer)

#define _ST_RETURN_DEFER(rc)                                                   \
  do {                                                                         \
    _st_result = (rc);                                                         \
    goto defer;                                                                \
  } while (0)

#define _ST_CHECK(expr)                                                        \
  still_status_code_t _st_rc = (expr);                                         \
  do {                                                                         \
    if (_st_rc != STILL_OK) {                                                  \
      nob_log(ERROR,                                                           \
              "_ST_CHECK failed:\n"                                            \
              "  expression : %s\n"                                            \
              "  status     : %s (%d)\n"                                       \
              "  function   : %s\n"                                            \
              "  location   : %s:%d",                                          \
              #expr, still_status_code_name(_st_rc), (int)_st_rc, __func__,    \
              __FILE__, __LINE__);                                             \
    }                                                                          \
  } while (0)

#define _ST_CHECK_SCOPED(expr)                                                 \
  do {                                                                         \
    _ST_CHECK(expr);                                                           \
  } while (0)

#define STILL_STATUS_CODES(X)                                                  \
  X(STILL_OK, 0)                                                               \
  X(STILL_ERR_INVALID, 1)                                                      \
  X(STILL_ERR_ALREADY_STARTED, 2)                                              \
  X(STILL_ERR_THREAD, 3)                                                       \
  X(STILL_ERR_OVERFLOW, 4)                                                     \
  X(STILL_ERR_UNDERFLOW, 5)                                                    \
  X(STILL_ERR_IO, 6)                                                           \
  X(STILL_ERR_TOO_LARGE, 7)                                                    \
  X(STILL_ERR_BAD_FRAME, 8)                                                    \
  X(STILL_ERR_CLOSED, 9)                                                       \
  X(STILL_ERR_UNSUPPORTED_VER, 10)                                             \
  X(STILL_ERR_NOMEM, 11)                                                       \
  X(STILL_ERR_INCOMPLETE, 12)                                                  \
  X(STILL_ERR_UNAUTHORIZED, 13)                                                \
  X(STILL_ERR_NOT_FOUND, 14)                                                   \
  X(STILL_ERR_SSL, 15)                                                         \
  X(STILL_ERR_CRYPTO, 16)                                                      \
  X(STILL_ERR_NOT_EQUAL, 17)                                                   \
  X(STILL_ERR_NOT_CONNECTED, 18)                                               \
  X(STILL_ERR_EXPIRED, 19)                                                     \
  X(STILL_ERR_UNREACHABLE, 20)                                                 \
  X(STILL_ERR_BAD_ENVELOPE, 21)                                                \
  X(STILL_ERR_NOT_STARTED, 22)                                                 \
  X(STILL_ERR_ALREADY_CONNECTED, 23)                                           \
  X(STILL_ERR_ALREADY_EXISTS, 24)                                              \
  X(STILL_ERR_ALREADY_REMOVED, 25)                                             \
  X(STILL_ERR_EPOLL, 26)                                                       \
  X(STILL_ERR_RESYNC_REQUIRED, 27)

typedef enum {
#define X(name, value) name = value,
  STILL_STATUS_CODES(X)
#undef X
} still_status_code_t;

#define STILL_PROTO_VERSION still_version_pack(0, 0, 2)

uint16_t still_version_pack(uint8_t major, uint8_t minor, uint8_t patch);

uint8_t still_version_major(uint16_t v);

uint8_t still_version_minor(uint16_t v);

uint8_t still_version_patch(uint16_t v);

const char *still_status_code_name(still_status_code_t code);

uint64_t still_now_ms(void);

still_status_code_t still_id128_to_hex(const uint8_t bytes[16], char out[33]);

void still_log_handler(Nob_Log_Level level, const char *fmt, va_list args);
