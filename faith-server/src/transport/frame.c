#include "frame.h"
#include "conn.h"

#include "../logging/logging.h"

#define _MODULE_NAME "transport/frame"

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

transport_result_t frame_try_full_read(transport_conn_t *conn,
                                       faith_frame_t    *frame) {
  while (1) {
    size_t consumed = 0;

    if (g_verbose_logging) {
      nob_log(INFO,
              "[%s: client=%" PRIu64 " fd=%i] Trying to parse frame buffer...",
              _MODULE_NAME, conn->id, conn->fd);
    }

    faith_status_code_t rc = frame_try_parse_from_buffer(
        conn->in.buf, conn->in.size, frame, &consumed);

    if (rc == FAITH_OK) {

      if (g_verbose_logging) {
        nob_log(
            INFO,
            "[%s: client=%" PRIu64
            " fd=%i] Successfully parsed full frame from buffer (%li bytes)",
            _MODULE_NAME, conn->id, conn->fd, consumed);
      }

      size_t remaining = conn->in.size - consumed;

      if (remaining > 0) {
        memmove(conn->in.buf, conn->in.buf + consumed, remaining);
      }

      conn->in.size -= consumed;

      return TRANSPORT_RES_COMPLETE;
    }

    if (rc == FAITH_ERR_INCOMPLETE) {
      /* Not enough bytes yet, so read more decrypted TLS data. */
      if (g_verbose_logging) {
        nob_log(INFO,
                "[%s: client=%" PRIu64
                " fd=%i] Frame incomplete, reading more bytes...",
                _MODULE_NAME, conn->id, conn->fd);
      }

      transport_result_t res = conn_read_more_ssl_bytes(conn);

      if (res == TRANSPORT_RES_GOT_BYTES) {
        if (g_verbose_logging) {
          nob_log(INFO,
                  "[%s: client=%" PRIu64
                  " fd=%i] Got new bytes, parsing frame again...",
                  _MODULE_NAME, conn->id, conn->fd);
        }

        continue;
      }

      if (res == TRANSPORT_RES_WANT_READ) {
        if (g_verbose_logging) {
          nob_log(INFO,
                  "[%s: client=%" PRIu64
                  " fd=%i] SSL_read needs to wait for socket to be readable",
                  _MODULE_NAME, conn->id, conn->fd);
        }

        return res;
      }

      if (res == TRANSPORT_RES_WANT_WRITE) {
        if (g_verbose_logging) {
          nob_log(INFO,
                  "[%s: client=%" PRIu64
                  " fd=%i] SSL_read needs to wait for socket to be writable",
                  _MODULE_NAME, conn->id, conn->fd);
        }

        return res;
      }

      if (res == TRANSPORT_RES_CLOSED) {
        nob_log(INFO,
                "[%s: client=%" PRIu64
                " fd=%i] Connection closed while reading incomplete frame.",
                _MODULE_NAME, conn->id, conn->fd);

        return res;
      }

      nob_log(ERROR,
              "[%s: client=%" PRIu64
              " fd=%i] Error while reading incomplete frame. Error=%i",
              _MODULE_NAME, conn->id, conn->fd, res);

      return res;
    }

    nob_log(ERROR, "[%s: client=%" PRIu64 " fd=%i] Failed to read frame",
            _MODULE_NAME, conn->id, conn->fd);

    return TRANSPORT_RES_ERROR;
  }
}

faith_status_code_t frame_try_parse_from_buffer(const uint8_t *payload,
                                                size_t         payload_size,
                                                faith_frame_t *out,
                                                size_t        *consumed_out) {
  if (!consumed_out || !out)
    return FAITH_ERR_INVALID;

  *consumed_out = 0;

  /* accepts and handles NULL <payload> and invalid/incomplete payload_size
   * writes <out> if successfully decoded a full frame */
  faith_status_code_t rc = faith_decode_frame(payload, payload_size, out);

  if (rc != FAITH_OK) {
    return rc;
  }

  *consumed_out = out->frame_size + FAITH_FRAME_LENGTH_SIZE;

  return FAITH_OK;
}
