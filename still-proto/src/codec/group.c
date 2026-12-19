#include "codec/group.h"
#include "codec/helpers.h"

#include <string.h>

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t still_group_encode(uint8_t *out, size_t cap, size_t *size,
                                       const still_group_packet_t *p) {
  if (!out || !size || !p || p->format != STILL_GROUP_PLAINTEXT_V1 ||
      p->kind < STILL_GROUP_CREATE || p->kind > STILL_GROUP_MESSAGE ||
      p->n_members == 0 || p->n_members > STILL_GROUP_MAX_MEMBERS ||
      p->text_size > STILL_GROUP_MAX_TEXT || (p->text_size && !p->text))
    return STILL_ERR_INVALID;

  size_t n = STILL_GROUP_HEADER_SIZE + 16 * p->n_members + p->text_size;

  if (cap < n)
    return STILL_ERR_OVERFLOW;

  size_t  offset = 0;
  uint8_t kind = p->kind;

  STILL_APPEND_RETURN(out, cap, offset, &p->format, sizeof(p->format));
  STILL_APPEND_RETURN(out, cap, offset, &kind, sizeof(kind));
  STILL_ENCODE_U16_BE_RETURN(out, cap, offset, p->n_members);
  STILL_ENCODE_U64_BE_RETURN(out, cap, offset, p->revision);
  STILL_APPEND_RETURN(out, cap, offset, p->conversation_id,
                      sizeof(p->conversation_id));
  STILL_APPEND_RETURN(out, cap, offset, p->message_id, sizeof(p->message_id));
  STILL_ENCODE_U32_BE_RETURN(out, cap, offset, p->text_size);
  STILL_APPEND_RETURN(out, cap, offset, p->members,
                      sizeof(p->members[0]) * p->n_members);
  STILL_APPEND_RETURN(out, cap, offset, p->text, p->text_size);

  *size = offset;
  still_group_packet_t checked;

  return still_group_decode(out, n, &checked);
}

still_status_code_t still_group_decode(const uint8_t *data, size_t size,
                                       still_group_packet_t *p) {
  if (!data || !p || size < STILL_GROUP_HEADER_SIZE)
    return STILL_ERR_INVALID;

  memset(p, 0, sizeof(*p));
  size_t  offset = 0;
  uint8_t kind;

  STILL_DECODE_RETURN(data, size, offset, &p->format, sizeof(p->format));
  STILL_DECODE_RETURN(data, size, offset, &kind, sizeof(kind));
  STILL_DECODE_U16_BE_RETURN(data, size, offset, p->n_members);
  STILL_DECODE_U64_BE_RETURN(data, size, offset, p->revision);
  STILL_DECODE_RETURN(data, size, offset, p->conversation_id,
                      sizeof(p->conversation_id));
  STILL_DECODE_RETURN(data, size, offset, p->message_id, sizeof(p->message_id));
  STILL_DECODE_U32_BE_RETURN(data, size, offset, p->text_size);

  p->kind = kind;

  if (p->format != STILL_GROUP_PLAINTEXT_V1 || p->kind < STILL_GROUP_CREATE ||
      p->kind > STILL_GROUP_MESSAGE || !p->n_members ||
      p->n_members > STILL_GROUP_MAX_MEMBERS ||
      p->text_size > STILL_GROUP_MAX_TEXT ||
      size != STILL_GROUP_HEADER_SIZE + 16u * p->n_members + p->text_size ||
      p->revision > INT64_MAX ||
      (p->kind != STILL_GROUP_MESSAGE && p->text_size) ||
      (p->kind == STILL_GROUP_CREATE && p->revision != 0))
    return STILL_ERR_BAD_ENVELOPE;

  STILL_DECODE_RETURN(data, size, offset, p->members,
                      sizeof(p->members[0]) * p->n_members);

  p->text = data + offset;

  /* reject duplicate members */
  for (size_t i = 0; i < p->n_members; i++)
    for (size_t j = 0; j < i; j++)
      if (!memcmp(&p->members[i], &p->members[j], 16))
        return STILL_ERR_INVALID;

  return STILL_OK;
}

still_status_code_t still_group_event_decode(const uint8_t *data, size_t size,
                                             still_group_packet_t *packet,
                                             uint64_t             *sent_at_ms) {
  if (!data || !packet || !sent_at_ms || size < STILL_GROUP_EVENT_SENDER_SIZE)
    return STILL_ERR_INVALID;

  size_t offset = STILL_GROUP_EVENT_SENDER_SIZE;
  *sent_at_ms = 0;
  still_status_code_t rc =
      still_group_decode(data + offset, size - offset, packet);

  if (rc == STILL_OK || size < offset + STILL_GROUP_EVENT_TIMESTAMP_SIZE)
    return rc;

  size_t packet_end = size - STILL_GROUP_EVENT_TIMESTAMP_SIZE;
  _ST_CHECK_RETURN(
      still_group_decode(data + offset, packet_end - offset, packet));

  if (packet->kind != STILL_GROUP_MESSAGE)
    return STILL_ERR_BAD_ENVELOPE;

  STILL_DECODE_U64_BE_RETURN(data, size, packet_end, *sent_at_ms);

  return *sent_at_ms && *sent_at_ms <= INT64_MAX ? STILL_OK
                                                 : STILL_ERR_BAD_ENVELOPE;
}
