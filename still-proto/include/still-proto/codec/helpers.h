#pragma once

#include "../core/core.h"
#include "core_types.h"
#include <stdint.h>

#define _STILL_BODY_SIZE(X) ((still_body_size_t)((X)))

#define _ST_LOG_CODEC_FAILURE(operation, reason, details_fmt, ...)             \
  nob_log(ERROR,                                                               \
          "%s failed:\n"                                                       \
          "  reason   : %s\n"                                                  \
          "  function : %s\n"                                                  \
          "  location : %s:%d\n" details_fmt,                                  \
          (operation), (reason), __func__, __FILE__, __LINE__, __VA_ARGS__)

#define STILL_APPEND_RETURN(buf, cap, off, ptr, len)                           \
  do {                                                                         \
    const size_t _st_cap = (size_t)(cap);                                      \
    const size_t _st_off = (size_t)(off);                                      \
    const void  *_st_ptr = (ptr);                                              \
    const size_t _st_len = (size_t)(len);                                      \
                                                                               \
    if (!(buf)) {                                                              \
      _ST_LOG_CODEC_FAILURE("Buffer append", "destination buffer is NULL",     \
                            "  buffer   : %s\n"                                \
                            "  source   : %s\n"                                \
                            "  offset   : %zu\n"                               \
                            "  length   : %zu\n"                               \
                            "  capacity : %zu",                                \
                            #buf, #ptr, _st_off, _st_len, _st_cap);            \
      return STILL_ERR_INVALID;                                                \
    }                                                                          \
                                                                               \
    if (_st_len > 0 && !_st_ptr) {                                             \
      _ST_LOG_CODEC_FAILURE("Buffer append",                                   \
                            "source is NULL for a non-empty copy",             \
                            "  buffer   : %s\n"                                \
                            "  source   : %s\n"                                \
                            "  offset   : %zu\n"                               \
                            "  length   : %zu\n"                               \
                            "  capacity : %zu",                                \
                            #buf, #ptr, _st_off, _st_len, _st_cap);            \
      return STILL_ERR_INVALID;                                                \
    }                                                                          \
                                                                               \
    if (_st_off > _st_cap) {                                                   \
      _ST_LOG_CODEC_FAILURE("Buffer append",                                   \
                            "offset exceeds destination capacity",             \
                            "  buffer   : %s\n"                                \
                            "  source   : %s\n"                                \
                            "  offset   : %zu\n"                               \
                            "  length   : %zu\n"                               \
                            "  capacity : %zu",                                \
                            #buf, #ptr, _st_off, _st_len, _st_cap);            \
      return STILL_ERR_OVERFLOW;                                               \
    }                                                                          \
                                                                               \
    if (_st_len > _st_cap - _st_off) {                                         \
      _ST_LOG_CODEC_FAILURE(                                                   \
          "Buffer append", "insufficient destination capacity",                \
          "  buffer    : %s\n"                                                 \
          "  source    : %s\n"                                                 \
          "  offset    : %zu\n"                                                \
          "  length    : %zu\n"                                                \
          "  remaining : %zu\n"                                                \
          "  capacity  : %zu",                                                 \
          #buf, #ptr, _st_off, _st_len, _st_cap - _st_off, _st_cap);           \
      return STILL_ERR_OVERFLOW;                                               \
    }                                                                          \
                                                                               \
    if (_st_len > 0)                                                           \
      memcpy((buf) + _st_off, _st_ptr, _st_len);                               \
                                                                               \
    (off) += _st_len;                                                          \
  } while (0)

#define _STILL_DECODE_IMPL(payload, payload_size, offset, dst, size,           \
                           invalid_failure, bad_frame_failure)                 \
  do {                                                                         \
    const size_t _st_payload_size = (size_t)(payload_size);                    \
    const size_t _st_offset = (size_t)(offset);                                \
    void        *_st_dst = (dst);                                              \
    const size_t _st_size = (size_t)(size);                                    \
                                                                               \
    if (!(payload)) {                                                          \
      _ST_LOG_CODEC_FAILURE("Buffer decode", "payload is NULL",                \
                            "  payload      : %s\n"                            \
                            "  destination  : %s\n"                            \
                            "  offset       : %zu\n"                           \
                            "  length       : %zu\n"                           \
                            "  payload size : %zu",                            \
                            #payload, #dst, _st_offset, _st_size,              \
                            _st_payload_size);                                 \
      invalid_failure;                                                         \
    }                                                                          \
                                                                               \
    if (_st_size > 0 && !_st_dst) {                                            \
      _ST_LOG_CODEC_FAILURE(                                                   \
          "Buffer decode", "destination is NULL for a non-empty copy",         \
          "  payload      : %s\n"                                              \
          "  destination  : %s\n"                                              \
          "  offset       : %zu\n"                                             \
          "  length       : %zu\n"                                             \
          "  payload size : %zu",                                              \
          #payload, #dst, _st_offset, _st_size, _st_payload_size);             \
      invalid_failure;                                                         \
    }                                                                          \
                                                                               \
    if (_st_offset > _st_payload_size) {                                       \
      _ST_LOG_CODEC_FAILURE("Buffer decode", "offset exceeds payload size",    \
                            "  payload      : %s\n"                            \
                            "  destination  : %s\n"                            \
                            "  offset       : %zu\n"                           \
                            "  length       : %zu\n"                           \
                            "  payload size : %zu",                            \
                            #payload, #dst, _st_offset, _st_size,              \
                            _st_payload_size);                                 \
      bad_frame_failure;                                                       \
    }                                                                          \
                                                                               \
    if (_st_size > _st_payload_size - _st_offset) {                            \
      _ST_LOG_CODEC_FAILURE("Buffer decode", "payload is truncated",           \
                            "  payload      : %s\n"                            \
                            "  destination  : %s\n"                            \
                            "  offset       : %zu\n"                           \
                            "  length       : %zu\n"                           \
                            "  remaining    : %zu\n"                           \
                            "  payload size : %zu",                            \
                            #payload, #dst, _st_offset, _st_size,              \
                            _st_payload_size - _st_offset, _st_payload_size);  \
      bad_frame_failure;                                                       \
    }                                                                          \
                                                                               \
    if (_st_size > 0)                                                          \
      memcpy(_st_dst, (payload) + _st_offset, _st_size);                       \
                                                                               \
    (offset) += _st_size;                                                      \
  } while (0)

#define STILL_DECODE_RETURN(payload, payload_size, offset, dst, size)          \
  _STILL_DECODE_IMPL(payload, payload_size, offset, dst, size,                 \
                     return STILL_ERR_INVALID, return STILL_ERR_BAD_FRAME)

#define STILL_DECODE_DEFER(payload, payload_size, offset, dst, size)           \
  _STILL_DECODE_IMPL(payload, payload_size, offset, dst, size,                 \
                     _ST_RETURN_DEFER(STILL_ERR_INVALID),                      \
                     _ST_RETURN_DEFER(STILL_ERR_BAD_FRAME))

#define STILL_DECODE_VIEW_RETURN(payload, capacity, offset, length, view)      \
  do {                                                                         \
    const size_t _st_view_capacity = (capacity);                               \
    const size_t _st_view_offset = (offset);                                   \
    const size_t _st_view_length = (length);                                   \
                                                                               \
    if (!(payload))                                                            \
      return STILL_ERR_INVALID;                                                \
                                                                               \
    if (_st_view_offset > _st_view_capacity ||                                 \
        _st_view_length > _st_view_capacity - _st_view_offset)                 \
      return STILL_ERR_BAD_FRAME;                                              \
                                                                               \
    (view) = (payload) + _st_view_offset;                                      \
    (offset) += _st_view_length;                                               \
  } while (0)

#define STILL_DECODE_MLS_VECTOR_RETURN(payload, capacity, offset, view,        \
                                       length)                                 \
  do {                                                                         \
    uint8_t _st_vector_first;                                                  \
    STILL_DECODE_RETURN(payload, capacity, offset, &_st_vector_first, 1);      \
    size_t _st_vector_length = _st_vector_first;                               \
                                                                               \
    switch (_st_vector_first >> 6) {                                           \
    case 0:                                                                    \
      break;                                                                   \
                                                                               \
    case 1:                                                                    \
      (offset)--;                                                              \
      STILL_DECODE_U16_BE_RETURN(payload, capacity, offset,                    \
                                 _st_vector_length);                           \
      _st_vector_length &= 0x3fff;                                             \
                                                                               \
      if (_st_vector_length < 64)                                              \
        return STILL_ERR_INVALID;                                              \
                                                                               \
      break;                                                                   \
                                                                               \
    case 2:                                                                    \
      (offset)--;                                                              \
      STILL_DECODE_U32_BE_RETURN(payload, capacity, offset,                    \
                                 _st_vector_length);                           \
      _st_vector_length &= 0x3fffffff;                                         \
                                                                               \
      if (_st_vector_length < 16384)                                           \
        return STILL_ERR_INVALID;                                              \
                                                                               \
      break;                                                                   \
                                                                               \
    default:                                                                   \
      return STILL_ERR_INVALID;                                                \
    }                                                                          \
                                                                               \
    STILL_DECODE_VIEW_RETURN(payload, capacity, offset, _st_vector_length,     \
                             view);                                            \
    (length) = _st_vector_length;                                              \
  } while (0)

#define _STILL_DECODE_INT_BE_IMPL(payload, payload_size, offset, out, type,    \
                                  read_fn, invalid_failure, bad_frame_failure) \
  do {                                                                         \
    const size_t _st_payload_size = (size_t)(payload_size);                    \
    const size_t _st_offset = (size_t)(offset);                                \
    const size_t _st_int_size = sizeof(type);                                  \
                                                                               \
    if (!(payload)) {                                                          \
      _ST_LOG_CODEC_FAILURE("Integer decode", "payload is NULL",               \
                            "  reader       : %s\n"                            \
                            "  output       : %s\n"                            \
                            "  integer size : %zu\n"                           \
                            "  offset       : %zu\n"                           \
                            "  payload size : %zu",                            \
                            #read_fn, #out, _st_int_size, _st_offset,          \
                            _st_payload_size);                                 \
      invalid_failure;                                                         \
    }                                                                          \
                                                                               \
    if (_st_offset > _st_payload_size) {                                       \
      _ST_LOG_CODEC_FAILURE("Integer decode", "offset exceeds payload size",   \
                            "  reader       : %s\n"                            \
                            "  output       : %s\n"                            \
                            "  integer size : %zu\n"                           \
                            "  offset       : %zu\n"                           \
                            "  payload size : %zu",                            \
                            #read_fn, #out, _st_int_size, _st_offset,          \
                            _st_payload_size);                                 \
      bad_frame_failure;                                                       \
    }                                                                          \
                                                                               \
    if (_st_int_size > _st_payload_size - _st_offset) {                        \
      _ST_LOG_CODEC_FAILURE("Integer decode", "payload is truncated",          \
                            "  reader       : %s\n"                            \
                            "  output       : %s\n"                            \
                            "  integer size : %zu\n"                           \
                            "  offset       : %zu\n"                           \
                            "  remaining    : %zu\n"                           \
                            "  payload size : %zu",                            \
                            #read_fn, #out, _st_int_size, _st_offset,          \
                            _st_payload_size - _st_offset, _st_payload_size);  \
      bad_frame_failure;                                                       \
    }                                                                          \
                                                                               \
    (out) = read_fn((payload) + _st_offset);                                   \
    (offset) += _st_int_size;                                                  \
  } while (0)

#define _STILL_DECODE_INT_BE_RETURN(payload, payload_size, offset, out, type,  \
                                    read_fn)                                   \
  _STILL_DECODE_INT_BE_IMPL(payload, payload_size, offset, out, type, read_fn, \
                            return STILL_ERR_INVALID,                          \
                            return STILL_ERR_BAD_FRAME)

#define _STILL_DECODE_INT_BE_DEFER(payload, payload_size, offset, out, type,   \
                                   read_fn)                                    \
  _STILL_DECODE_INT_BE_IMPL(payload, payload_size, offset, out, type, read_fn, \
                            _ST_RETURN_DEFER(STILL_ERR_INVALID),               \
                            _ST_RETURN_DEFER(STILL_ERR_BAD_FRAME))

#define STILL_DECODE_U16_BE_RETURN(payload, payload_size, offset, out)         \
  _STILL_DECODE_INT_BE_RETURN(payload, payload_size, offset, out, uint16_t,    \
                              still_read_u16_be)

#define STILL_DECODE_U32_BE_RETURN(payload, payload_size, offset, out)         \
  _STILL_DECODE_INT_BE_RETURN(payload, payload_size, offset, out, uint32_t,    \
                              still_read_u32_be)

#define STILL_DECODE_U64_BE_RETURN(payload, payload_size, offset, out)         \
  _STILL_DECODE_INT_BE_RETURN(payload, payload_size, offset, out, uint64_t,    \
                              still_read_u64_be)

#define STILL_DECODE_U16_BE_DEFER(payload, payload_size, offset, out)          \
  _STILL_DECODE_INT_BE_DEFER(payload, payload_size, offset, out, uint16_t,     \
                             still_read_u16_be)

#define STILL_DECODE_U32_BE_DEFER(payload, payload_size, offset, out)          \
  _STILL_DECODE_INT_BE_DEFER(payload, payload_size, offset, out, uint32_t,     \
                             still_read_u32_be)

#define STILL_DECODE_U64_BE_DEFER(payload, payload_size, offset, out)          \
  _STILL_DECODE_INT_BE_DEFER(payload, payload_size, offset, out, uint64_t,     \
                             still_read_u64_be)

#define _STILL_ENCODE_INT_BE_RETURN(buf, buf_cap, offset, value, type,         \
                                    write_fn)                                  \
  do {                                                                         \
    const size_t _st_cap = (size_t)(buf_cap);                                  \
    const size_t _st_offset = (size_t)(offset);                                \
    const size_t _st_int_size = sizeof(type);                                  \
                                                                               \
    if (!(buf)) {                                                              \
      _ST_LOG_CODEC_FAILURE("Integer encode", "destination buffer is NULL",    \
                            "  writer       : %s\n"                            \
                            "  value        : %s\n"                            \
                            "  integer size : %zu\n"                           \
                            "  offset       : %zu\n"                           \
                            "  capacity     : %zu",                            \
                            #write_fn, #value, _st_int_size, _st_offset,       \
                            _st_cap);                                          \
      return STILL_ERR_INVALID;                                                \
    }                                                                          \
                                                                               \
    if (_st_offset > _st_cap) {                                                \
      _ST_LOG_CODEC_FAILURE(                                                   \
          "Integer encode", "offset exceeds destination capacity",             \
          "  writer       : %s\n"                                              \
          "  value        : %s\n"                                              \
          "  integer size : %zu\n"                                             \
          "  offset       : %zu\n"                                             \
          "  capacity     : %zu",                                              \
          #write_fn, #value, _st_int_size, _st_offset, _st_cap);               \
      return STILL_ERR_OVERFLOW;                                               \
    }                                                                          \
                                                                               \
    if (_st_int_size > _st_cap - _st_offset) {                                 \
      _ST_LOG_CODEC_FAILURE("Integer encode",                                  \
                            "insufficient destination capacity",               \
                            "  writer       : %s\n"                            \
                            "  value        : %s\n"                            \
                            "  integer size : %zu\n"                           \
                            "  offset       : %zu\n"                           \
                            "  remaining    : %zu\n"                           \
                            "  capacity     : %zu",                            \
                            #write_fn, #value, _st_int_size, _st_offset,       \
                            _st_cap - _st_offset, _st_cap);                    \
      return STILL_ERR_OVERFLOW;                                               \
    }                                                                          \
                                                                               \
    _ST_CHECK_RETURN(write_fn((buf) + _st_offset, (type)(value)));             \
    (offset) += _st_int_size;                                                  \
  } while (0)

#define STILL_ENCODE_U16_BE_RETURN(buf, buf_cap, offset, value)                \
  _STILL_ENCODE_INT_BE_RETURN(buf, buf_cap, offset, value, uint16_t,           \
                              still_write_u16_be)

#define STILL_ENCODE_U32_BE_RETURN(buf, buf_cap, offset, value)                \
  _STILL_ENCODE_INT_BE_RETURN(buf, buf_cap, offset, value, uint32_t,           \
                              still_write_u32_be)

#define STILL_ENCODE_U64_BE_RETURN(buf, buf_cap, offset, value)                \
  _STILL_ENCODE_INT_BE_RETURN(buf, buf_cap, offset, value, uint64_t,           \
                              still_write_u64_be)

#define STILL_DECODE_PROLOGUE(envl_size, sign)                                 \
  do {                                                                         \
    const size_t _st_expected_size = (size_t)(envl_size);                      \
                                                                               \
    if (!out) {                                                                \
      _ST_LOG_CODEC_FAILURE("Envelope decode", "output pointer is NULL",       \
                            "  expected size : %zu", _st_expected_size);       \
      return STILL_ERR_INVALID;                                                \
    }                                                                          \
                                                                               \
    memset(out, 0, sizeof(*out));                                              \
                                                                               \
    if (!payload) {                                                            \
      const still_status_code_t _st_rc =                                       \
          payload_size == 0 ? STILL_ERR_BAD_FRAME : STILL_ERR_INVALID;         \
                                                                               \
      _ST_LOG_CODEC_FAILURE("Envelope decode", "payload pointer is NULL",      \
                            "  payload       : payload\n"                      \
                            "  payload size  : %zu\n"                          \
                            "  expected size : %zu\n"                          \
                            "  status        : %s (%d)",                       \
                            (size_t)payload_size, _st_expected_size,           \
                            still_status_code_name(_st_rc), (int)_st_rc);      \
      return _st_rc;                                                           \
    }                                                                          \
                                                                               \
    if ((size_t)payload_size sign _st_expected_size) {                         \
      _ST_LOG_CODEC_FAILURE("Envelope decode",                                 \
                            "payload size does not match wire size",           \
                            "  payload size  : %zu\n"                          \
                            "  expected size : %zu",                           \
                            (size_t)payload_size, _st_expected_size);          \
      return STILL_ERR_BAD_FRAME;                                              \
    }                                                                          \
  } while (0)

#define _STILL_DECODE_EPILOGUE_IMPL(envl_size, condition, on_failure)          \
  do {                                                                         \
    const size_t _st_expected_size = (size_t)(envl_size);                      \
    const size_t _st_offset = (size_t)offset;                                  \
    const size_t _st_payload_size = (size_t)payload_size;                      \
                                                                               \
    if (condition) {                                                           \
      _ST_LOG_CODEC_FAILURE("Envelope decode",                                 \
                            "final decode offset is inconsistent",             \
                            "  offset        : %zu\n"                          \
                            "  payload size  : %zu\n"                          \
                            "  expected size : %zu",                           \
                            _st_offset, _st_payload_size, _st_expected_size);  \
      on_failure;                                                              \
    }                                                                          \
  } while (0)

#define STILL_DECODE_EPILOGUE(envl_size, sign)                                 \
  _STILL_DECODE_EPILOGUE_IMPL(                                                 \
      envl_size,                                                               \
      (_st_offset sign _st_expected_size || _st_offset sign _st_payload_size), \
      return STILL_ERR_BAD_FRAME)

#define STILL_DECODE_EPILOGUE_DEFER(envl_size, sign)                           \
  _STILL_DECODE_EPILOGUE_IMPL(                                                 \
      envl_size,                                                               \
      (_st_offset sign _st_expected_size || _st_offset sign _st_payload_size), \
      _ST_RETURN_DEFER(STILL_ERR_BAD_FRAME))

#define STILL_ENCODE_PROLOGUE(envl_size)                                       \
  do {                                                                         \
    const size_t _st_expected_size = (size_t)(envl_size);                      \
                                                                               \
    if (!out_buf || !out_size || !in) {                                        \
      _ST_LOG_CODEC_FAILURE("Envelope encode", "required argument is NULL",    \
                            "  out_buf       : %p\n"                           \
                            "  out_size      : %p\n"                           \
                            "  input         : %p\n"                           \
                            "  expected size : %zu",                           \
                            (void *)out_buf, (void *)out_size,                 \
                            (const void *)in, _st_expected_size);              \
      return STILL_ERR_INVALID;                                                \
    }                                                                          \
                                                                               \
    *out_size = 0;                                                             \
                                                                               \
    if ((size_t)buf_cap_in_bytes < _st_expected_size) {                        \
      _ST_LOG_CODEC_FAILURE("Envelope encode",                                 \
                            "insufficient destination capacity",               \
                            "  capacity      : %zu\n"                          \
                            "  required size : %zu",                           \
                            (size_t)buf_cap_in_bytes, _st_expected_size);      \
      return STILL_ERR_OVERFLOW;                                               \
    }                                                                          \
  } while (0)

#define STILL_ENCODE_EPILOGUE(envl_size, sign)                                 \
  do {                                                                         \
    const size_t _st_expected_size = (size_t)(envl_size);                      \
    const size_t _st_offset = (size_t)offset;                                  \
                                                                               \
    if (_st_offset sign _st_expected_size) {                                   \
      _ST_LOG_CODEC_FAILURE("Envelope encode",                                 \
                            "final encoded size is inconsistent",              \
                            "  encoded size  : %zu\n"                          \
                            "  expected size : %zu",                           \
                            _st_offset, _st_expected_size);                    \
      return STILL_ERR_INVALID;                                                \
    }                                                                          \
                                                                               \
    *out_size = (still_body_size_t)_st_offset;                                 \
  } while (0)

still_status_code_t still_write_u16_be(uint8_t *out_buf, uint16_t val);

still_status_code_t still_write_u32_be(uint8_t *out_buf, uint32_t val);

still_status_code_t still_write_u64_be(uint8_t *out_buf, uint64_t val);

uint16_t still_read_u16_be(const uint8_t *p);

uint32_t still_read_u32_be(const uint8_t *p);

uint64_t still_read_u64_be(const uint8_t *p);
