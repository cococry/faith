#pragma once

#include "application.h"
#include "auth.h"
#include "core_types.h"
#include "helpers.h"

#define STILL_ENVL_STC_EVENT_BODY_SIZE_FIXED                                   \
  _STILL_BODY_SIZE(sizeof(uint64_t) /* sequence number */ +                    \
                   sizeof(uint32_t) /* type */ +                               \
                   sizeof(still_body_size_t) /* data size */                   \
  )

#define STILL_ENVL_STC_EVENT_BATCH_BODY_SIZE_FIXED                             \
  _STILL_BODY_SIZE(sizeof(uint16_t) /* number of events*/ +                    \
                   sizeof(uint32_t) /* events data size */)

#define STILL_ENVL_CTS_EVENT_ACK_BODY_SIZE                                     \
  _STILL_BODY_SIZE(sizeof(uint64_t) /* sequence number */)

#define STILL_EVENTS_CODEC(X)                                                  \
  X(STILL_EVENT_CONVERSATION_CREATED, 0)                                       \
  X(STILL_EVENT_GROUP_PACKET, 1)                                               \
  X(STILL_EVENT_CONVERSATION_REQUEST, 2)                                       \
  X(STILL_EVENT_CONVERSATION_RESPONSE, 3)                                      \
  X(STILL_EVENT_CONVERSATION_USERNAMES, 4)                                     \
  X(STILL_EVENT_MLS_PROPOSAL, 5)                                               \
  X(STILL_EVENT_MLS_COMMIT, 6)                                                 \
  X(STILL_EVENT_MLS_WELCOME, 7)                                                \
  X(STILL_EVENT_MLS_KEYPACKAGE, 8)                                             \
  X(STILL_EVENT_MLS_APPLICATION, 9)                                            \
  X(STILL_EVENT_MLS_GROUP_INFO, 10)                                            \
  X(STILL_EVENT_MLS_EPOCH_READY, 11)

#define STILL_MLS_EPOCH_READY_SIZE (STILL_CONVERSATION_ID_SIZE + 8)

/* A forced invitation appends the force flag (1) and the requesting owner's
 * username to the legacy request event. The username has no terminator. */
#define STILL_CONVERSATION_REQUEST_EVENT_MAX                                   \
  (STILL_CONVERSATION_ID_SIZE + STILL_AUTH_ID_SIZE + 1 + STILL_USERNAME_MAX)

/* Conversation ID followed by one or more (auth ID, size, username) entries.
 * Each username is 1 to STILL_USERNAME_MAX bytes with no terminator. */
#define STILL_CONVERSATION_USERNAME_ENTRY_FIXED (STILL_AUTH_ID_SIZE + 1)

#define STILL_EVENT_BATCH_MAX_EVENTS 256u
#define STILL_EVENT_DATA_MAX_SIZE    (UINT16_MAX - 16u)

typedef enum {
#define X(name, value) name = value,
  STILL_EVENTS_CODEC(X)
#undef X
} still_event_codec_type_t;

typedef struct {
  /* The server-generated sequence number
   * of this event */
  uint64_t seq_num;

  still_event_codec_type_t type;

  still_body_size_t data_size;
  uint8_t          *data;
} still_envl_stc_event_t;

typedef struct {
  uint16_t n_events;

  still_body_size_t       events_data_size;
  still_envl_stc_event_t *events;
} still_envl_stc_event_batch_t;

typedef struct {
  /* The server-generated sequence number
   * of the event that was acknowledged */
  uint64_t seq_num;
} still_envl_cts_event_ack_t;

typedef struct {
  still_conversation_id_t conversation_id;
} still_event_conversation_created_t;

#define STILL_EVENT_CONVERSATION_CREATED_DATA_SIZE                             \
  _STILL_BODY_SIZE(STILL_CONVERSATION_ID_SIZE)

still_status_code_t still_encode_event_conversation_created(
    uint8_t *out_buf, still_body_size_t *out_size, size_t buf_cap_in_bytes,
    const still_event_conversation_created_t *in);

still_status_code_t still_decode_event_conversation_created(
    const uint8_t *payload, still_body_size_t payload_size,
    still_event_conversation_created_t *out);

const char *still_event_codec_type_name(still_event_codec_type_t type);
