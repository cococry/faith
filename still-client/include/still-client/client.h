#pragma once

#include <stdint.h>

#include <still-proto/codec/application.h>
#include <still-proto/codec/auth.h>
#include <still-proto/codec/group.h>
#include <still-proto/core/core.h>

#define STILL_CLIENT_COMMAND_TIMEOUT 10000 // 10 seconds

typedef enum {
  STILL_EVENT_NONE = 0,
  STILL_EVENT_CONNECTING = 1,
  STILL_EVENT_CONNECTED = 2,
  STILL_EVENT_DISCONNECTED = 3,
  STILL_EVENT_PONG = 4,
  STILL_EVENT_ERROR = 5,
  STILL_EVENT_MESSAGE_RECEIVED = 6,
  STILL_EVENT_DEVICE_AUTH_PENDING = 7,
  STILL_EVENT_DEVICE_LINK_REQUEST = 8,
  STILL_EVENT_DEVICE_AUTH_RESPONSE_ACK = 9,
  STILL_EVENT_DEVICE_AUTH_RESPONSE_FAILED = 10,
  STILL_EVENT_DEVICE_LINK_CANCELLED = 11,
  STILL_EVENT_AUTHORIZED = 12,
  STILL_EVENT_SERVER_DISCONNECT = 13,
  STILL_EVENT_COMMAND_RESULT = 14,
  STILL_EVENT_COMMAND_FAILED = 15,
  STILL_EVENT_CONVERSATION_READY = 16,
  STILL_EVENT_GROUP_RECEIVED = 17,
  STILL_EVENT_CONVERSATION_REQUEST_RECEIVED = 18,
  STILL_EVENT_CONVERSATION_RESPONSE_RECEIVED = 19,
  STILL_EVENT_CONVERSATION_USERNAMES_RECEIVED = 20,
  STILL_EVENT_MLS_RECEIVED = 21,
  STILL_EVENT_CONVERSATION_WRITABLE = 22,
} still_event_type_t;

typedef struct still_client still_client_t;

#define STILL_CLIENT_AUTHENTICATED_CHAT_EVENT 256u
#define STILL_CLIENT_SKIPPED_EVENT            257u

/* Return STILL_OK only after an idempotent durable commit. The callback runs
 * on the reader thread. Key stored events by (auth_id, device_id, sequence).
 * A repeated sequence must not repeat application side effects.
 * GROUP_PACKET data is a group event as decoded by still_group_event_decode.
 * Validate the sender/membership against local conversation state before
 * applying it. A safely rejected packet may be recorded as handled to unblock
 * the queue. GROUP_RECEIVED notifications carry the same body in chat_message;
 * value0 is the delivery sequence, value1 the kind, and value0_128 the
 * conversation ID. Notification memory belongs to still_client_free_event(). */
typedef still_status_code_t (*still_client_store_event_fn)(
    void *context, const still_auth_id_t *auth_id,
    const still_device_id_t *device_id, uint64_t sequence, uint32_t type,
    const uint8_t *data, size_t size);

typedef void (*still_client_mls_ciphertext_fn)(
    void *context, bool outbound, const still_conversation_id_t *conversation,
    const uint8_t *data, size_t size);

typedef struct {

  const char *host;
  const char *identity_path;
  uint16_t    port;

  const char *server_name;
  const char *ca_file;
  int         insecure_skip_verify;

  still_client_store_event_fn store_event;
  void                       *store_event_context;

  /* Optional account username to claim during authentication. */
  const char *username;

  /* Set the MLS delivery flag on new conversation requests. */
  bool                           enable_mls;
  still_client_mls_ciphertext_fn mls_ciphertext;
  void                          *mls_ciphertext_context;
} still_client_config_t;

typedef struct {
  uint32_t type;
  uint64_t value0;
  uint64_t value1;

  uint8_t value0_128[16];
  uint8_t value1_128[16];

  char message[256];

  char  *chat_message;
  size_t chat_message_size;
} still_event_t;

still_status_code_t still_client_init_global(int log_enable_tracing);

still_client_t *still_client_create(const still_client_config_t *cfg);

void still_client_destroy(still_client_t *client);

still_status_code_t still_client_start(still_client_t *client);

still_status_code_t still_client_stop(still_client_t *client);

int still_client_event_fd(still_client_t *client);

still_status_code_t still_client_next_event(still_client_t *client,
                                            still_event_t  *out);

still_status_code_t still_client_free_event(still_event_t *ev);

/* Without store_event, events are delivered to the application without ACK.
 * Call this only after durably applying every event through sequence. For
 * CONVERSATION_READY, value0 is sequence and value0_128 is conversation ID. */
still_status_code_t still_client_ack_events(still_client_t *client,
                                            uint64_t        sequence);

/* retrieve new client identity. populates auth_id and device_id */
still_status_code_t still_client_identity(still_client_t    *client,
                                          still_auth_id_t   *auth,
                                          still_device_id_t *device);

still_status_code_t still_client_set_disclosure_username(still_client_t *client,
                                                         const char *username);

/* Request each peer's approval before delivering packets for this conversation.
 * Request and response events carry the sequence in value0, conversation ID
 * in value0_128, and peer auth ID in value1_128. For responses, value1 is 1
 * on acceptance and 0 on denial. For requests, value1 contains the request
 * flags. When usernames are required, message contains the inviter's name.
 * Username notifications carry the conversation ID in value0_128 and the
 * username event body in chat_message. The store callback receives these events
 * before acknowledgment, using the payload format in codec/commands.h. */
still_status_code_t still_client_request_conversation_with_disclosure(
    still_client_t *client, const still_conversation_id_t *conversation,
    const still_auth_id_t *recipient, bool force_username_disclosure,
    bool disclose_username);

still_status_code_t still_client_request_conversation_with_options(
    still_client_t *client, const still_conversation_id_t *conversation,
    const still_auth_id_t *recipient, bool force_username_disclosure,
    bool disclose_username, bool mls);

/* Pass the flags from the received request (value1) or its stored event.
 * If the request uses MLS, C offers a KeyPackage after acceptance succeeds.
 * A local offer failure is reported as STILL_EVENT_COMMAND_FAILED with
 * value0 = STILL_COMMAND_MLS_KEYPACKAGE and value1 = the status code. */
still_status_code_t still_client_respond_conversation_with_request_flags(
    still_client_t *client, const still_conversation_id_t *conversation,
    const still_auth_id_t *requester, bool accepted, uint8_t request_flags,
    bool disclose_username);

/* Deliver a group packet after peers accept the conversation request. */
still_status_code_t
still_client_deliver_group(still_client_t             *client,
                           const still_group_packet_t *packet,
                           const still_auth_id_t *targets, size_t n_targets);
