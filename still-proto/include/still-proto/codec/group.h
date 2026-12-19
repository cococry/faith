#pragma once
#include "../core/core.h"
#include "auth.h"
#include "core_types.h"

#define STILL_GROUP_MAX_MEMBERS 32u
#define STILL_GROUP_MAX_TARGETS 64u
#define STILL_GROUP_MAX_TEXT    4096u
#define STILL_GROUP_HEADER_SIZE 48u
#define STILL_GROUP_MAX_PACKET                                                 \
  (STILL_GROUP_HEADER_SIZE + 16u * STILL_GROUP_MAX_MEMBERS +                   \
   STILL_GROUP_MAX_TEXT)
#define STILL_GROUP_DELIVERY_MLS         0x8000u
#define STILL_GROUP_PLAINTEXT_V1         1u
#define STILL_GROUP_EVENT_SENDER_SIZE    16u
#define STILL_GROUP_EVENT_TIMESTAMP_SIZE 8u

typedef enum {
  STILL_GROUP_CREATE = 1,
  STILL_GROUP_UPDATE = 2,
  STILL_GROUP_MESSAGE = 3
} still_group_kind_t;

typedef struct {
  uint8_t            format;
  still_group_kind_t kind;
  uint64_t           revision;
  uint8_t            conversation_id[16];
  uint8_t            message_id[16];
  uint16_t           n_members;
  still_auth_id_t    members[STILL_GROUP_MAX_MEMBERS];
  const uint8_t     *text;
  uint32_t           text_size;
} still_group_packet_t;

still_status_code_t still_group_encode(uint8_t *out, size_t cap, size_t *size,
                                       const still_group_packet_t *packet);

still_status_code_t still_group_decode(const uint8_t *data, size_t size,
                                       still_group_packet_t *packet);

/* group events carry the sender, packet, and an optional unix millisecond
 * timestamp */
still_status_code_t still_group_event_decode(const uint8_t *data, size_t size,
                                             still_group_packet_t *packet,
                                             uint64_t             *sent_at_ms);
