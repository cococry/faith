#include "codec/commands.h"

#include "codec/helpers.h"

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t still_encode_cmd_create_conversation(
    uint8_t *out_buf, still_body_size_t *out_size, size_t buf_cap_in_bytes,
    const still_cmd_create_converstation_t *in) {
  STILL_ENCODE_PROLOGUE(STILL_CMD_CREATE_CONVERSATION_BODY_SIZE);

  size_t offset = 0;

  STILL_APPEND_RETURN(out_buf, buf_cap_in_bytes, offset,
                      in->conversant_id.bytes, sizeof(in->conversant_id.bytes));

  STILL_ENCODE_EPILOGUE(STILL_CMD_CREATE_CONVERSATION_BODY_SIZE, !=);

  return STILL_OK;
}

still_status_code_t
still_decode_cmd_create_conversation(const uint8_t    *payload,
                                     still_body_size_t payload_size,
                                     still_cmd_create_converstation_t *out) {
  STILL_DECODE_PROLOGUE(STILL_CMD_CREATE_CONVERSATION_BODY_SIZE, !=);

  size_t offset = 0;

  STILL_DECODE_RETURN(payload, payload_size, offset, out->conversant_id.bytes,
                      sizeof(out->conversant_id));

  STILL_DECODE_EPILOGUE(STILL_CMD_CREATE_CONVERSATION_BODY_SIZE, !=);

  return STILL_OK;
}

const char *still_command_type_name(still_command_type_t type) {
  switch (type) {
#define X(name, value)                                                         \
  case name:                                                                   \
    return #name;

    STILL_COMMAND_TYPES(X)
#undef X
  default:
    return "STILL_COMMAND_TYPE_UNKNOWN";
  }
}

const char *still_command_result_name(still_command_result_t res) {

  switch (res) {
#define X(name, value)                                                         \
  case name:                                                                   \
    return #name;

    STILL_COMMAND_RESULTS(X)
#undef X
  default:
    return "STILL_COMMAND_RESULT_UNKNOWN";
  }
}

const char *still_command_result_err_name(still_command_result_err_t err) {

  switch (err) {
#define X(name, value)                                                         \
  case name:                                                                   \
    return #name;

    STILL_COMMAND_RESULT_ERRS(X)
#undef X
  default:
    return "STILL_COMMAND_ERR_UNKNOWN";
  }
}
