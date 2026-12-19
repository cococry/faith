#include "codec/events.h"

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t still_encode_event_conversation_created(
    uint8_t *out_buf, still_body_size_t *out_size, size_t buf_cap_in_bytes,
    const still_event_conversation_created_t *in) {
  STILL_ENCODE_PROLOGUE(STILL_EVENT_CONVERSATION_CREATED_DATA_SIZE);

  size_t offset = 0;

  STILL_APPEND_RETURN(out_buf, buf_cap_in_bytes, offset,
                      in->conversation_id.bytes,
                      sizeof(in->conversation_id.bytes));

  STILL_ENCODE_EPILOGUE(STILL_EVENT_CONVERSATION_CREATED_DATA_SIZE, !=);

  return STILL_OK;
}

still_status_code_t still_decode_event_conversation_created(
    const uint8_t *payload, still_body_size_t payload_size,
    still_event_conversation_created_t *out) {
  STILL_DECODE_PROLOGUE(STILL_EVENT_CONVERSATION_CREATED_DATA_SIZE, !=);

  size_t offset = 0;

  STILL_DECODE_RETURN(payload, payload_size, offset, out->conversation_id.bytes,
                      sizeof(out->conversation_id));

  STILL_DECODE_EPILOGUE(STILL_EVENT_CONVERSATION_CREATED_DATA_SIZE, !=);

  return STILL_OK;
}

const char *still_event_codec_type_name(still_event_codec_type_t type) {
  switch (type) {
#define X(name, value)                                                         \
  case name:                                                                   \
    return #name;

    STILL_EVENTS_CODEC(X)
#undef X
  default:
    return "STILL_EVENT_UNKNOWN";
  }
}
