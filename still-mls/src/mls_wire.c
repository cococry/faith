#include <still-client/mls.h>
#include <still-proto/codec/helpers.h>
#include <string.h>

static bool _mls_wire_text_valid(const still_mls_application_t *application);

static bool _mls_wire_text_valid(const still_mls_application_t *application) {
  const uint8_t *text = application->text;
  const size_t   size = application->text_size;

  if (!text || !size)
    return false;

  if (application->kind == STILL_MLS_APPLICATION_USERNAME)
    return still_username_valid((const char *)text, size);

  if (application->kind != STILL_MLS_APPLICATION_CHAT ||
      size > STILL_GROUP_MAX_TEXT)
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

still_status_code_t
still_mls_application_encode(uint8_t *out, size_t cap, size_t *out_size,
                             const still_mls_application_t *application) {
  if (!out_size)
    return STILL_ERR_INVALID;

  *out_size = 0;
  if (!out || !application || !_mls_wire_text_valid(application))
    return STILL_ERR_INVALID;

  size_t        offset = 0;
  const uint8_t header[] = {1, application->kind};
  STILL_APPEND_RETURN(out, cap, offset, header, sizeof(header));

  if (application->kind == STILL_MLS_APPLICATION_CHAT) {
    STILL_APPEND_RETURN(out, cap, offset, application->message_id,
                        sizeof(application->message_id));
    STILL_ENCODE_U64_BE_RETURN(out, cap, offset, application->sent_at_ms);
  }

  STILL_APPEND_RETURN(out, cap, offset, application->text,
                      application->text_size);
  *out_size = offset;

  return STILL_OK;
}

still_status_code_t
still_mls_application_decode(const uint8_t *data, size_t size,
                             still_mls_application_t *application) {
  if (!data || size < 2 || data[0] != 1 || !application)
    return STILL_ERR_INVALID;

  size_t                  offset = 2;
  still_mls_application_t decoded = {.kind = data[1]};

  if (decoded.kind == STILL_MLS_APPLICATION_CHAT) {
    STILL_DECODE_RETURN(data, size, offset, decoded.message_id,
                        sizeof(decoded.message_id));
    STILL_DECODE_U64_BE_RETURN(data, size, offset, decoded.sent_at_ms);
  }

  decoded.text = data + offset;
  decoded.text_size = size - offset;

  if (!_mls_wire_text_valid(&decoded))
    return STILL_ERR_INVALID;

  *application = decoded;
  return STILL_OK;
}
