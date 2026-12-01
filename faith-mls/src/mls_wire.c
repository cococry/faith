#include <faith-client/mls.h>
#include <faith-proto/codec/helpers.h>
#include <string.h>

static bool _mls_wire_text_valid(const faith_mls_application_t *application);

static bool _mls_wire_text_valid(const faith_mls_application_t *application) {
  const uint8_t *text = application->text;
  const size_t   size = application->text_size;

  if (!text || !size)
    return false;

  if (application->kind == FAITH_MLS_APPLICATION_USERNAME)
    return faith_username_valid((const char *)text, size);

  if (application->kind != FAITH_MLS_APPLICATION_CHAT ||
      size > FAITH_GROUP_MAX_TEXT)
    return false;

  for (size_t pos = 0; pos < size;) {
    const uint8_t lead = text[pos++];

    if (lead < 0x80)
      continue;

    if (lead < 0xc2 || lead > 0xf4 || pos == size)
      return false;

    const uint8_t second = text[pos];
    if ((lead == 0xe0 && second < 0xa0) || (lead == 0xed && second > 0x9f) ||
        (lead == 0xf0 && second < 0x90) || (lead == 0xf4 && second > 0x8f))
      return false;

    const size_t count = lead < 0xe0 ? 1 : lead < 0xf0 ? 2 : 3;
    if (count > size - pos)
      return false;

    for (size_t i = 0; i < count; i++)
      if ((text[pos++] & 0xc0) != 0x80)
        return false;
  }

  return true;
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

faith_status_code_t
faith_mls_application_encode(uint8_t *out, size_t cap, size_t *out_size,
                             const faith_mls_application_t *application) {
  if (!out_size)
    return FAITH_ERR_INVALID;

  *out_size = 0;
  if (!out || !application || !_mls_wire_text_valid(application))
    return FAITH_ERR_INVALID;

  size_t        offset = 0;
  const uint8_t header[] = {1, application->kind};
  FAITH_APPEND_RETURN(out, cap, offset, header, sizeof(header));

  if (application->kind == FAITH_MLS_APPLICATION_CHAT) {
    FAITH_APPEND_RETURN(out, cap, offset, application->message_id,
                        sizeof(application->message_id));
    FAITH_ENCODE_U64_BE_RETURN(out, cap, offset, application->sent_at_ms);
  }

  FAITH_APPEND_RETURN(out, cap, offset, application->text,
                      application->text_size);
  *out_size = offset;

  return FAITH_OK;
}

faith_status_code_t
faith_mls_application_decode(const uint8_t *data, size_t size,
                             faith_mls_application_t *application) {
  if (!data || size < 2 || data[0] != 1 || !application)
    return FAITH_ERR_INVALID;

  size_t                  offset = 2;
  faith_mls_application_t decoded = {.kind = data[1]};

  if (decoded.kind == FAITH_MLS_APPLICATION_CHAT) {
    FAITH_DECODE_RETURN(data, size, offset, decoded.message_id,
                        sizeof(decoded.message_id));
    FAITH_DECODE_U64_BE_RETURN(data, size, offset, decoded.sent_at_ms);
  }

  decoded.text = data + offset;
  decoded.text_size = size - offset;

  if (!_mls_wire_text_valid(&decoded))
    return FAITH_ERR_INVALID;

  *application = decoded;
  return FAITH_OK;
}
