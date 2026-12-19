#include "mls_session.h"

#include "mls_internal.h"
#include <errno.h>
#include <still-proto/codec/events.h>
#include <still-proto/codec/helpers.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define STILL_MLS_SESSIONS_MAX  512
#define STILL_MLS_JOIN_KEYS_MAX 64
#define STILL_MLS_STORE_MAX     (64u * 1024u * 1024u)

#define STILL_MLS_PENDING_ECHOES_MAX 64u

typedef struct {
  still_conversation_id_t id;
  uint64_t                epoch;
  uint8_t                 digest[STILL_MLS_KEY_SIZE];
  size_t                  size;
  uint8_t                 data[];
} still_mls_echo_t;

typedef struct {
  uint8_t              ref[STILL_MLS_KEYPACKAGE_REF_SIZE];
  still_mls_join_key_t key;
} still_mls_join_entry_t;

typedef struct {
  uint16_t type;
  uint32_t sender;
  uint8_t  reference[STILL_MLS_KEYPACKAGE_REF_SIZE];
  union {
    uint8_t          package[STILL_MLS_KEYPACKAGE_ENVELOPE_SIZE];
    still_mls_leaf_t update;
    uint32_t         remove;
  } body;
} still_mls_legacy_proposal_t;

typedef struct {
  still_conversation_id_t  id;
  still_auth_id_t          inviter;
  bool                     has_inviter;
  bool                     enabled;
  bool                     active;
  bool                     pending_commit;
  size_t                   staged_proposal_count;
  still_mls_group_t        group;
  still_mls_commit_t       staged;
  still_mls_proposal_t     proposals[STILL_MLS_PROPOSALS_MAX];
  size_t                   proposal_count;
  still_mls_local_update_t update;
  bool                     has_update;
  still_mls_buffer_t       update_message;
  uint8_t              last_commit[STILL_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX];
  size_t               last_commit_size;
  still_mls_buffer_t   last_welcome;
  still_group_packet_t deferred_group;
  still_auth_id_t      deferred_targets[STILL_GROUP_MAX_TARGETS];
  size_t               deferred_target_count;
  uint8_t              deferred_text[STILL_GROUP_MAX_TEXT];
  bool                 has_deferred_group;
  uint64_t             ready_epoch;
  uint64_t             announced_epoch;
  uint64_t             announcing_epoch;
  bool                 disclose_username;
} still_mls_session_t;

#define ST_MLS_LEGACY_GROUP_SIZE offsetof(still_mls_group_t, application)
#define ST_MLS_GROUP_GROWTH                                                    \
  (sizeof(still_mls_group_t) - ST_MLS_LEGACY_GROUP_SIZE)
#define ST_MLS_PROPOSAL_GROWTH                                                 \
  ((sizeof(still_mls_proposal_t) - sizeof(still_mls_legacy_proposal_t)) *      \
   STILL_MLS_PROPOSALS_MAX)
#define ST_MLS_LEGACY_SESSION_SIZE                                             \
  (offsetof(still_mls_session_t, ready_epoch) - 2 * ST_MLS_GROUP_GROWTH -      \
   ST_MLS_PROPOSAL_GROWTH)
#define ST_MLS_V2_SESSION_SIZE                                                 \
  (sizeof(still_mls_session_t) - ST_MLS_PROPOSAL_GROWTH)

_Static_assert(offsetof(still_mls_legacy_proposal_t, body) ==
                   offsetof(still_mls_proposal_t, body),
               "the proposal payload stays at the same offset");
_Static_assert(ST_MLS_PROPOSAL_GROWTH % _Alignof(still_mls_session_t) == 0,
               "the old proposal array must have the same tail alignment");

struct still_mls_sessions {
  pthread_mutex_t         lock;
  still_mls_session_t    *items;
  size_t                  count;
  still_mls_join_entry_t *join_keys;
  size_t                  join_key_count;
  char                    store_path[PATH_MAX];
  uint8_t                 store_key[32];
  bool                    store_enabled;
  char                    username[STILL_USERNAME_MAX + 1];
  still_mls_echo_t       *echoes[STILL_MLS_PENDING_ECHOES_MAX];
  size_t                  next_echo;
};

static still_mls_session_t *_mls_session_find(still_mls_sessions_t *sessions,
                                              const still_conversation_id_t *id,
                                              bool create);
static still_status_code_t  _mls_session_send(still_client_t      *client,
                                              still_command_type_t type,
                                              const still_conversation_id_t *id,
                                              const uint8_t *data, size_t size);
static still_status_code_t
_mls_session_stage(still_mls_sessions_t *sessions, still_mls_session_t *session,
                   still_client_t             *client,
                   const still_mls_proposal_t *proposals, size_t count,
                   uint32_t references, size_t cached_count);
static still_status_code_t
_mls_session_keypackage(still_mls_sessions_t *sessions,
                        still_mls_session_t *session, still_client_t *client,
                        still_mls_span_t message);
static still_status_code_t _mls_session_proposal(still_mls_sessions_t *sessions,
                                                 still_mls_session_t  *session,
                                                 still_client_t       *client,
                                                 still_mls_span_t      message);
static still_status_code_t
_mls_session_commit(still_mls_sessions_t *sessions,
                    still_mls_session_t *session, still_client_t *client,
                    const still_mls_message_wrapper_t *wrapper);
static still_status_code_t
_mls_session_welcome(still_mls_sessions_t              *sessions,
                     still_mls_session_t               *session,
                     const still_mls_message_wrapper_t *wrapper,
                     uint8_t consumed_ref[STILL_MLS_KEYPACKAGE_REF_SIZE]);
static still_status_code_t
_mls_session_process_queued(still_mls_sessions_t *sessions,
                            still_mls_session_t  *session,
                            still_client_t       *client);
static still_status_code_t
_mls_session_finish_pending_group(still_mls_sessions_t *sessions,
                                  still_mls_session_t  *session,
                                  still_client_t       *client);
static still_status_code_t
_mls_session_defer_group(still_mls_session_t        *session,
                         const still_group_packet_t *packet,
                         const still_auth_id_t *targets, size_t target_count);
static still_mls_echo_t             **
_mls_session_find_echo(still_mls_sessions_t          *sessions,
                                   const still_conversation_id_t *id, uint64_t epoch,
                                   const uint8_t digest[STILL_MLS_KEY_SIZE]);
static void _mls_session_free_echo(still_mls_echo_t *echo);
static still_status_code_t _mls_session_application_send(
    still_mls_sessions_t *sessions, still_mls_session_t *session,
    still_client_t *client, const still_mls_application_t *application);
static still_status_code_t _mls_session_announce(still_mls_sessions_t *sessions,
                                                 still_mls_session_t  *session,
                                                 still_client_t       *client);
static still_status_code_t
_mls_session_application_data(const still_mls_session_t         *session,
                              const still_mls_private_content_t *content,
                              const still_mls_application_t     *application,
                              uint8_t *out, size_t cap, size_t *size);
static still_status_code_t _mls_session_now(uint64_t *out);
static bool _mls_session_roster_has(const still_group_packet_t *packet,
                                    const still_auth_id_t      *auth);
static still_status_code_t _mls_session_leaf_auth(const still_mls_leaf_t *leaf,
                                                  still_auth_id_t        *out);
static still_status_code_t _mls_session_write_all(int fd, const uint8_t *data,
                                                  size_t size);
static still_status_code_t _mls_session_read_all(int fd, uint8_t *data,
                                                 size_t size);
static still_status_code_t _mls_session_store_key(
    const uint8_t identity_private[STILL_ED25519_PRIVATE_KEY_SIZE],
    uint8_t       out[32]);
static still_status_code_t _mls_session_seal(const uint8_t  key[32],
                                             const uint8_t  header[28],
                                             const uint8_t *plain,
                                             size_t plain_size, uint8_t *cipher,
                                             uint8_t tag[16]);
static still_status_code_t
_mls_session_open(const uint8_t key[32], const uint8_t header[28],
                  const uint8_t *cipher, size_t cipher_size,
                  const uint8_t tag[16], uint8_t *plain);
static still_status_code_t
_mls_session_validate_state(const still_mls_session_t *items, size_t count,
                            const still_mls_join_entry_t *keys,
                            size_t                        key_count);
static still_status_code_t
_mls_session_save_locked(still_mls_sessions_t *sessions);
static still_status_code_t _mls_session_upgrade_group(still_mls_group_t *group);
static still_status_code_t _mls_session_upgrade(still_mls_session_t *session,
                                                const uint8_t       *legacy,
                                                uint8_t              version);
static still_status_code_t
_mls_session_load_locked(still_mls_sessions_t *sessions);

static still_mls_session_t *_mls_session_find(still_mls_sessions_t *sessions,
                                              const still_conversation_id_t *id,
                                              bool create) {
  for (size_t i = 0; i < sessions->count; i++)
    if (!memcmp(sessions->items[i].id.bytes, id->bytes, sizeof(id->bytes)))
      return &sessions->items[i];

  if (!create || sessions->count >= STILL_MLS_SESSIONS_MAX)
    return NULL;

  still_mls_session_t *items = realloc(
      sessions->items, (sessions->count + 1) * sizeof(*sessions->items));
  if (!items)
    return NULL;

  sessions->items = items;
  still_mls_session_t *session = &items[sessions->count++];
  memset(session, 0, sizeof(*session));
  session->id = *id;

  return session;
}

static still_status_code_t _mls_session_send(still_client_t      *client,
                                             still_command_type_t type,
                                             const still_conversation_id_t *id,
                                             const uint8_t *data, size_t size) {
  if (!data || !size || size > STILL_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX)
    return STILL_ERR_INVALID;

  still_mls_message_wrapper_t wrapper = {
      .conversation_id = *id,
      .message = data,
      .message_size = (still_body_size_t)size,
  };

  return still_mls_send(client, type, &wrapper);
}

static still_status_code_t
_mls_session_stage(still_mls_sessions_t *sessions, still_mls_session_t *session,
                   still_client_t             *client,
                   const still_mls_proposal_t *proposals, size_t count,
                   uint32_t references, size_t cached_count) {
  if (!session->active || session->pending_commit || !count)
    return STILL_ERR_INVALID;
  if (cached_count > session->proposal_count)
    return STILL_ERR_INVALID;

  uint64_t now;
  _ST_CHECK_RETURN(_mls_session_now(&now));
  _ST_CHECK_RETURN(still_mls_group_commit(&session->group, proposals, count,
                                          references, now, &session->staged));
  session->pending_commit = true;
  session->staged_proposal_count = cached_count;
  still_status_code_t rc = _mls_session_save_locked(sessions);
  if (rc != STILL_OK) {
    session->pending_commit = false;
    session->staged_proposal_count = 0;
    OPENSSL_cleanse(&session->staged, sizeof(session->staged));
    return rc;
  }
  rc = _mls_session_send(client, STILL_COMMAND_MLS_COMMIT, &session->id,
                         session->staged.commit.data,
                         session->staged.commit.size);
  if (rc != STILL_OK)
    return rc;

  return STILL_OK;
}

static still_status_code_t
_mls_session_keypackage(still_mls_sessions_t *sessions,
                        still_mls_session_t *session, still_client_t *client,
                        still_mls_span_t message) {
  still_mls_proposal_t proposal = {
      .type = ST_MLS_PROPOSAL_ADD,
      .sender = session->active ? session->group.local.leaf : 0};
  if (message.size > sizeof(proposal.body.package))
    return STILL_ERR_INVALID;

  _ST_CHECK_RETURN(still_mls_keypackage_reference(message.data, message.size,
                                                  proposal.reference));
  proposal.package_size = message.size;
  memcpy(proposal.body.package, message.data, message.size);
  for (size_t i = 0; i < session->proposal_count; i++)
    if (!memcmp(session->proposals[i].reference, proposal.reference,
                sizeof(proposal.reference)))
      return STILL_OK;

  if (session->proposal_count == STILL_MLS_PROPOSALS_MAX)
    return STILL_ERR_TOO_LARGE;

  session->proposals[session->proposal_count++] = proposal;
  if (!session->active)
    return STILL_OK;

  return _mls_session_process_queued(sessions, session, client);
}

static still_status_code_t _mls_session_proposal(still_mls_sessions_t *sessions,
                                                 still_mls_session_t  *session,
                                                 still_client_t       *client,
                                                 still_mls_span_t message) {
  if (!session->active || session->proposal_count == STILL_MLS_PROPOSALS_MAX)
    return STILL_ERR_INVALID;

  uint64_t now;
  _ST_CHECK_RETURN(_mls_session_now(&now));
  still_mls_proposal_t proposal;
  _ST_CHECK_RETURN(
      still_mls_group_read_proposal(&session->group, message, now, &proposal));
  for (size_t i = 0; i < session->proposal_count; i++)
    if (!memcmp(session->proposals[i].reference, proposal.reference,
                sizeof(proposal.reference)))
      return STILL_OK;

  session->proposals[session->proposal_count++] = proposal;

  if (proposal.type == ST_MLS_PROPOSAL_UPDATE &&
      session->group.local.leaf == 0 &&
      proposal.sender != session->group.local.leaf)
    return _mls_session_process_queued(sessions, session, client);

  return STILL_OK;
}

static still_status_code_t
_mls_session_commit(still_mls_sessions_t *sessions,
                    still_mls_session_t *session, still_client_t *client,
                    const still_mls_message_wrapper_t *wrapper) {
  if (!session->active)
    return STILL_ERR_NOT_FOUND;

  still_mls_delivery_t delivery = {0};
  _ST_CHECK_RETURN(
      still_mls_delivery_decode(wrapper, STILL_COMMAND_MLS_COMMIT, &delivery));

  if (session->pending_commit &&
      delivery.epoch + 1 == session->staged.next.epoch &&
      session->staged.commit.size == wrapper->message_size &&
      !memcmp(session->staged.commit.data, wrapper->message,
              wrapper->message_size)) {
    if (session->staged_proposal_count > session->proposal_count)
      return STILL_ERR_INVALID;

    session->group = session->staged.next;
    memcpy(session->last_commit, wrapper->message, wrapper->message_size);
    session->last_commit_size = wrapper->message_size;
    session->last_welcome = session->staged.welcome;
    session->pending_commit = false;
    OPENSSL_cleanse(&session->staged, sizeof(session->staged));
    session->proposal_count -= session->staged_proposal_count;
    memmove(session->proposals,
            session->proposals + session->staged_proposal_count,
            session->proposal_count * sizeof(*session->proposals));
    memset(session->proposals + session->proposal_count, 0,
           session->staged_proposal_count * sizeof(*session->proposals));
    session->staged_proposal_count = 0;
    session->has_update = false;
    OPENSSL_cleanse(&session->update, sizeof(session->update));
    OPENSSL_cleanse(&session->update_message, sizeof(session->update_message));

    if (session->last_welcome.size) {
      still_status_code_t rc = _mls_session_send(
          client, STILL_COMMAND_MLS_WELCOME, &session->id,
          session->last_welcome.data, session->last_welcome.size);
      if (rc != STILL_OK)
        return rc;
    }

    _ST_CHECK_RETURN(_mls_session_process_queued(sessions, session, client));
    return _mls_session_finish_pending_group(sessions, session, client);
  }

  if (session->last_commit_size == wrapper->message_size &&
      !memcmp(session->last_commit, wrapper->message, wrapper->message_size)) {
    if (session->last_welcome.size) {
      still_status_code_t rc = _mls_session_send(
          client, STILL_COMMAND_MLS_WELCOME, &session->id,
          session->last_welcome.data, session->last_welcome.size);
      if (rc != STILL_OK)
        return rc;
    }

    return _mls_session_finish_pending_group(sessions, session, client);
  }

  if (delivery.epoch != session->group.epoch ||
      delivery.sender_leaf == session->group.local.leaf)
    return STILL_ERR_UNAUTHORIZED;

  uint64_t now;
  _ST_CHECK_RETURN(_mls_session_now(&now));
  still_mls_group_t   next;
  still_status_code_t rc = still_mls_group_apply_commit(
      &session->group,
      (still_mls_span_t){wrapper->message, wrapper->message_size},
      session->proposals, session->proposal_count,
      session->has_update ? &session->update : NULL, now, &next);
  if (rc != STILL_OK)
    return rc;

  if (session->pending_commit) {
    session->pending_commit = false;
    session->staged_proposal_count = 0;
    OPENSSL_cleanse(&session->staged, sizeof(session->staged));
  }

  session->group = next;
  OPENSSL_cleanse(&next, sizeof(next));
  memcpy(session->last_commit, wrapper->message, wrapper->message_size);
  session->last_commit_size = wrapper->message_size;
  OPENSSL_cleanse(&session->last_welcome, sizeof(session->last_welcome));
  session->has_update = false;
  OPENSSL_cleanse(&session->update, sizeof(session->update));
  OPENSSL_cleanse(&session->update_message, sizeof(session->update_message));
  memset(session->proposals, 0, sizeof(session->proposals));
  session->proposal_count = 0;

  _ST_CHECK_RETURN(_mls_session_process_queued(sessions, session, client));
  return _mls_session_finish_pending_group(sessions, session, client);
}

static still_status_code_t
_mls_session_welcome(still_mls_sessions_t              *sessions,
                     still_mls_session_t               *session,
                     const still_mls_message_wrapper_t *wrapper,
                     uint8_t consumed_ref[STILL_MLS_KEYPACKAGE_REF_SIZE]) {
  still_mls_delivery_t delivery = {0};
  _ST_CHECK_RETURN(
      still_mls_delivery_decode(wrapper, STILL_COMMAND_MLS_WELCOME, &delivery));
  still_status_code_t rc = STILL_ERR_NOT_FOUND;

  for (size_t i = 0; i < delivery.count; i++) {
    still_mls_join_key_t    key;
    still_mls_join_entry_t *entry = NULL;
    for (size_t j = 0; j < sessions->join_key_count; j++)
      if (!CRYPTO_memcmp(sessions->join_keys[j].ref, delivery.changes[i].ref,
                         STILL_MLS_KEYPACKAGE_REF_SIZE)) {
        entry = &sessions->join_keys[j];
        break;
      }

    if (!entry)
      continue;
    key = entry->key;

    if (!session->has_inviter) {
      OPENSSL_cleanse(&key, sizeof(key));
      return STILL_ERR_UNAUTHORIZED;
    }

    still_mls_group_t joined;
    rc = still_mls_group_join(
        &session->id, &session->inviter, &key,
        (still_mls_span_t){wrapper->message, wrapper->message_size}, &joined);
    OPENSSL_cleanse(&key, sizeof(key));
    _ST_CHECK_RETURN(rc);
    session->group = joined;
    OPENSSL_cleanse(&joined, sizeof(joined));
    session->active = true;
    memcpy(consumed_ref, delivery.changes[i].ref,
           STILL_MLS_KEYPACKAGE_REF_SIZE);
    return STILL_OK;
  }

  return STILL_ERR_NOT_FOUND;
}

static still_status_code_t
_mls_session_process_queued(still_mls_sessions_t *sessions,
                            still_mls_session_t  *session,
                            still_client_t       *client) {
  if (!still_mls_group_active(&session->group) ||
      session->group.local.leaf != 0 || session->pending_commit ||
      !session->proposal_count ||
      session->ready_epoch != session->group.epoch + 1)
    return STILL_OK;

  uint32_t references = 0;
  for (size_t i = 0; i < session->proposal_count; i++)
    if (session->proposals[i].type != ST_MLS_PROPOSAL_ADD)
      references |= UINT32_C(1) << i;

  return _mls_session_stage(sessions, session, client, session->proposals,
                            session->proposal_count, references,
                            session->proposal_count);
}

static still_status_code_t
_mls_session_finish_pending_group(still_mls_sessions_t *sessions,
                                  still_mls_session_t  *session,
                                  still_client_t       *client) {
  if (!session->has_deferred_group || session->pending_commit ||
      session->ready_epoch != session->group.epoch + 1)
    return STILL_OK;

  if (!session->active || session->group.local.leaf != 0)
    return STILL_ERR_UNAUTHORIZED;

  still_mls_proposal_t removals[STILL_MLS_PROPOSALS_MAX];
  size_t               count = 0;
  bool                 found[STILL_GROUP_MAX_MEMBERS] = {0};
  still_status_code_t  rc = STILL_OK;
  for (uint32_t leaf = 0; leaf < session->group.tree.leaf_count; leaf++) {
    if (!session->group.tree.leaves[leaf].size)
      continue;

    still_auth_id_t auth;
    rc = _mls_session_leaf_auth(&session->group.tree.leaves[leaf], &auth);
    if (rc != STILL_OK)
      break;

    for (size_t member = 0; member < session->deferred_group.n_members;
         member++)
      if (!memcmp(auth.bytes, session->deferred_group.members[member].bytes,
                  sizeof(auth.bytes)))
        found[member] = true;

    if (_mls_session_roster_has(&session->deferred_group, &auth))
      continue;

    if (!leaf || count == STILL_MLS_PROPOSALS_MAX) {
      rc = STILL_ERR_UNAUTHORIZED;
      break;
    }

    removals[count++] = (still_mls_proposal_t){
        .type = ST_MLS_PROPOSAL_REMOVE,
        .sender = session->group.local.leaf,
        .body.remove = leaf,
    };
  }

  for (size_t member = 0;
       member < session->deferred_group.n_members && rc == STILL_OK; member++)
    if (!found[member])
      rc = STILL_ERR_NOT_FOUND;

  if (rc == STILL_ERR_NOT_FOUND) {
    OPENSSL_cleanse(removals, sizeof(removals));
    return STILL_OK;
  }

  if (rc == STILL_OK && count) {
    rc = _mls_session_stage(sessions, session, client, removals, count, 0, 0);
    OPENSSL_cleanse(removals, sizeof(removals));
    return rc;
  }

  OPENSSL_cleanse(removals, sizeof(removals));
  if (rc != STILL_OK)
    return rc;

  still_group_packet_t packet = session->deferred_group;
  packet.text = packet.text_size ? session->deferred_text : NULL;
  rc = _still_client_deliver_group_immediate(client, &packet,
                                             session->deferred_targets,
                                             session->deferred_target_count);
  if (rc != STILL_OK)
    return rc;

  OPENSSL_cleanse(&session->deferred_group, sizeof(session->deferred_group));
  OPENSSL_cleanse(session->deferred_targets, sizeof(session->deferred_targets));
  OPENSSL_cleanse(session->deferred_text, sizeof(session->deferred_text));
  session->deferred_target_count = 0;
  session->has_deferred_group = false;
  return STILL_OK;
}

static still_status_code_t
_mls_session_defer_group(still_mls_session_t        *session,
                         const still_group_packet_t *packet,
                         const still_auth_id_t *targets, size_t target_count) {
  if (session->has_deferred_group)
    return STILL_ERR_ALREADY_EXISTS;

  session->deferred_group = *packet;
  session->deferred_group.text = NULL;
  if (packet->text_size) {
    memcpy(session->deferred_text, packet->text, packet->text_size);
  }
  memcpy(session->deferred_targets, targets, target_count * sizeof(*targets));
  session->deferred_target_count = target_count;
  session->has_deferred_group = true;
  return STILL_OK;
}

static still_mls_echo_t **
_mls_session_find_echo(still_mls_sessions_t          *sessions,
                       const still_conversation_id_t *id, uint64_t epoch,
                       const uint8_t digest[STILL_MLS_KEY_SIZE]) {
  for (size_t i = 0; i < STILL_MLS_PENDING_ECHOES_MAX; i++) {
    still_mls_echo_t *echo = sessions->echoes[i];
    if (echo && echo->epoch == epoch &&
        !memcmp(echo->id.bytes, id->bytes, sizeof(id->bytes)) &&
        !memcmp(echo->digest, digest, sizeof(echo->digest)))
      return &sessions->echoes[i];
  }

  return NULL;
}

static void _mls_session_free_echo(still_mls_echo_t *echo) {
  if (echo)
    OPENSSL_clear_free(echo, sizeof(*echo) + echo->size);
}

static still_status_code_t _mls_session_application_send(
    still_mls_sessions_t *sessions, still_mls_session_t *session,
    still_client_t *client, const still_mls_application_t *application) {
  still_mls_echo_t             *echo = NULL;
  uint8_t                       encoded[ST_MLS_APPLICATION_MAX];
  size_t                        size = 0;
  still_mls_buffer_t            wire;
  still_mls_application_state_t state = session->group.application;
  still_status_code_t           _st_result = STILL_OK;
  _ST_CHECK_DEFER(still_mls_application_encode(encoded, sizeof(encoded), &size,
                                               application));
  _ST_CHECK_DEFER(still_mls_private_seal(
      &session->group, &state, ((still_mls_span_t){encoded, size}), &wire));

  /* match our exact ciphertext on delivery without keeping its message key */
  echo = OPENSSL_malloc(sizeof(*echo) + size);
  if (!echo)
    _ST_RETURN_DEFER(STILL_ERR_NOMEM);

  echo->size = size;
  echo->id = session->id;
  echo->epoch = session->group.epoch;
  memcpy(echo->data, encoded, size);
  _ST_CHECK_DEFER(still_mls_digest(wire.data, wire.size, echo->digest));

  /* save the new generation before a ciphertext can leave this device */
  session->group.application = state;
  _ST_CHECK_DEFER(_mls_session_save_locked(sessions));

  const still_mls_message_wrapper_t wrapper = {.conversation_id = session->id,
                                               .message = wire.data,
                                               .message_size = wire.size};
  if (application->kind == STILL_MLS_APPLICATION_CHAT)
    _ST_CHECK_DEFER(_still_client_send_mls_chat(client, &wrapper));
  else
    _ST_CHECK_DEFER(
        still_mls_send(client, STILL_COMMAND_MLS_APPLICATION, &wrapper));

  _mls_session_free_echo(sessions->echoes[sessions->next_echo]);
  sessions->echoes[sessions->next_echo] = echo;
  sessions->next_echo =
      (sessions->next_echo + 1) % STILL_MLS_PENDING_ECHOES_MAX;
  echo = NULL;

defer:
  _mls_session_free_echo(echo);
  OPENSSL_cleanse(encoded, size);
  OPENSSL_cleanse(&state, sizeof(state));

  return _st_result;
}

static still_status_code_t _mls_session_announce(still_mls_sessions_t *sessions,
                                                 still_mls_session_t  *session,
                                                 still_client_t       *client) {
  const uint64_t epoch = session->group.epoch + 1;
  if (!session->disclose_username || !sessions->username[0] || epoch <= 1 ||
      session->group.tree.leaf_count == 1 ||
      !still_mls_group_active(&session->group) ||
      session->ready_epoch != epoch || session->announced_epoch == epoch ||
      session->announcing_epoch == epoch)
    return STILL_OK;

  still_mls_application_t application = {
      .kind = STILL_MLS_APPLICATION_USERNAME,
      .text = (const uint8_t *)sessions->username,
      .text_size = strlen(sessions->username)};
  _ST_CHECK_RETURN(
      _mls_session_application_send(sessions, session, client, &application));
  session->announcing_epoch = epoch;

  return STILL_OK;
}

static still_status_code_t
_mls_session_application_data(const still_mls_session_t         *session,
                              const still_mls_private_content_t *content,
                              const still_mls_application_t     *application,
                              uint8_t *out, size_t cap, size_t *size) {
  still_auth_id_t sender;
  _ST_CHECK_RETURN(_mls_session_leaf_auth(
      &session->group.tree.leaves[content->sender], &sender));
  size_t pos = 0;
  if (application->kind == STILL_MLS_APPLICATION_USERNAME) {
    const uint8_t name_size = application->text_size;
    STILL_APPEND_RETURN(out, cap, pos, session->id.bytes,
                        sizeof(session->id.bytes));
    STILL_APPEND_RETURN(out, cap, pos, sender.bytes, sizeof(sender.bytes));
    STILL_APPEND_RETURN(out, cap, pos, &name_size, 1);
    STILL_APPEND_RETURN(out, cap, pos, application->text, name_size);
    *size = pos;

    return STILL_OK;
  }

  if (!application->sent_at_ms || application->sent_at_ms > INT64_MAX)
    return STILL_ERR_INVALID;

  still_group_packet_t packet = {.format = STILL_GROUP_PLAINTEXT_V1,
                                 .kind = STILL_GROUP_MESSAGE,
                                 .revision = session->group.epoch,
                                 .text = application->text,
                                 .text_size = application->text_size};
  memcpy(packet.conversation_id, session->id.bytes,
         sizeof(packet.conversation_id));
  memcpy(packet.message_id, application->message_id, sizeof(packet.message_id));
  for (size_t i = 0; i < session->group.tree.leaf_count; i++) {
    const still_mls_leaf_t *leaf = &session->group.tree.leaves[i];
    if (leaf->size) {
      _ST_CHECK_RETURN(
          _mls_session_leaf_auth(leaf, &packet.members[packet.n_members]));
      packet.n_members++;
    }
  }

  STILL_APPEND_RETURN(out, cap, pos, sender.bytes, sizeof(sender.bytes));
  size_t packet_size;
  _ST_CHECK_RETURN(
      still_group_encode(out + pos, cap - pos, &packet_size, &packet));
  pos += packet_size;
  STILL_ENCODE_U64_BE_RETURN(out, cap, pos, application->sent_at_ms);
  *size = pos;

  return STILL_OK;
}

static still_status_code_t _mls_session_now(uint64_t *out) {
  time_t now = time(NULL);
  if (!out || now < 0)
    return STILL_ERR_IO;

  *out = (uint64_t)now;
  return STILL_OK;
}

static bool _mls_session_roster_has(const still_group_packet_t *packet,
                                    const still_auth_id_t      *auth) {
  for (size_t i = 0; i < packet->n_members; i++)
    if (!memcmp(packet->members[i].bytes, auth->bytes, sizeof(auth->bytes)))
      return true;

  return false;
}

static still_status_code_t _mls_session_leaf_auth(const still_mls_leaf_t *leaf,
                                                  still_auth_id_t        *out) {
  if (!leaf || !out || leaf->size > sizeof(leaf->wire) ||
      leaf->credential_size != STILL_MLS_CREDENTIAL_IDENTITY_SIZE ||
      leaf->credential_offset > leaf->size ||
      leaf->credential_size > leaf->size - leaf->credential_offset)
    return STILL_ERR_INVALID;

  memcpy(out->bytes, leaf->wire + leaf->credential_offset, sizeof(out->bytes));

  return STILL_OK;
}

static still_status_code_t _mls_session_write_all(int fd, const uint8_t *data,
                                                  size_t size) {
  size_t offset = 0;
  while (offset < size) {
    ssize_t written = write(fd, data + offset, size - offset);
    if (written < 0 && errno == EINTR)
      continue;
    if (written <= 0)
      return STILL_ERR_IO;
    offset += (size_t)written;
  }

  return STILL_OK;
}

static still_status_code_t _mls_session_read_all(int fd, uint8_t *data,
                                                 size_t size) {
  size_t offset = 0;
  while (offset < size) {
    ssize_t received = read(fd, data + offset, size - offset);
    if (received < 0 && errno == EINTR)
      continue;
    if (received <= 0)
      return STILL_ERR_IO;
    offset += (size_t)received;
  }

  return STILL_OK;
}

static still_status_code_t _mls_session_store_key(
    const uint8_t identity_private[STILL_ED25519_PRIVATE_KEY_SIZE],
    uint8_t       out[32]) {
  static const uint8_t label[] = "Still MLS local state v1";
  uint8_t      input[STILL_ED25519_PRIVATE_KEY_SIZE + sizeof(label) - 1];
  unsigned int size = 0;
  memcpy(input, identity_private, STILL_ED25519_PRIVATE_KEY_SIZE);
  memcpy(input + STILL_ED25519_PRIVATE_KEY_SIZE, label, sizeof(label) - 1);

  int ok =
      EVP_Digest(input, sizeof(input), out, &size, EVP_sha256(), NULL) == 1 &&
      size == 32;
  OPENSSL_cleanse(input, sizeof(input));
  return ok ? STILL_OK : STILL_ERR_SSL;
}

static still_status_code_t _mls_session_seal(const uint8_t  key[32],
                                             const uint8_t  header[28],
                                             const uint8_t *plain,
                                             size_t plain_size, uint8_t *cipher,
                                             uint8_t tag[16]) {
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx)
    return STILL_ERR_NOMEM;

  int n = 0, total = 0;
  int ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
           EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
           EVP_EncryptInit_ex(ctx, NULL, NULL, key, header + 16) == 1 &&
           EVP_EncryptUpdate(ctx, NULL, &n, header, 28) == 1 &&
           EVP_EncryptUpdate(ctx, cipher, &n, plain, (int)plain_size) == 1;
  total = n;
  ok = ok && EVP_EncryptFinal_ex(ctx, cipher + total, &n) == 1;
  total += n;
  ok = ok && (size_t)total == plain_size &&
       EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
  EVP_CIPHER_CTX_free(ctx);

  return ok ? STILL_OK : STILL_ERR_SSL;
}

static still_status_code_t
_mls_session_open(const uint8_t key[32], const uint8_t header[28],
                  const uint8_t *cipher, size_t cipher_size,
                  const uint8_t tag[16], uint8_t *plain) {
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx)
    return STILL_ERR_NOMEM;

  int n = 0, total = 0;
  int ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
           EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
           EVP_DecryptInit_ex(ctx, NULL, NULL, key, header + 16) == 1 &&
           EVP_DecryptUpdate(ctx, NULL, &n, header, 28) == 1 &&
           EVP_DecryptUpdate(ctx, plain, &n, cipher, (int)cipher_size) == 1;
  total = n;
  ok = ok &&
       EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)tag) == 1 &&
       EVP_DecryptFinal_ex(ctx, plain + total, &n) == 1;
  total += n;
  ok = ok && (size_t)total == cipher_size;
  EVP_CIPHER_CTX_free(ctx);

  return ok ? STILL_OK : STILL_ERR_UNAUTHORIZED;
}

static still_status_code_t
_mls_session_validate_state(const still_mls_session_t *items, size_t count,
                            const still_mls_join_entry_t *keys,
                            size_t                        key_count) {
  if (count > STILL_MLS_SESSIONS_MAX || key_count > STILL_MLS_JOIN_KEYS_MAX)
    return STILL_ERR_INVALID;

  for (size_t i = 0; i < count; i++) {
    const still_mls_session_t *session = &items[i];
    if (session->proposal_count > STILL_MLS_PROPOSALS_MAX ||
        session->staged_proposal_count > STILL_MLS_PROPOSALS_MAX ||
        session->last_commit_size > sizeof(session->last_commit) ||
        session->deferred_target_count > STILL_GROUP_MAX_TARGETS ||
        session->deferred_group.n_members > STILL_GROUP_MAX_MEMBERS ||
        session->deferred_group.text_size > STILL_GROUP_MAX_TEXT ||
        session->deferred_group.text != NULL)
      return STILL_ERR_INVALID;

    for (size_t j = 0; j < session->proposal_count; j++) {
      const still_mls_proposal_t *proposal = &session->proposals[j];
      if (proposal->type == ST_MLS_PROPOSAL_ADD) {
        still_mls_keypackage_t package;
        _ST_CHECK_RETURN(still_mls_keypackage_decode(
            proposal->body.package, proposal->package_size, &package));
      }
    }

    if (session->pending_commit &&
        (!session->staged.commit.size ||
         session->staged.commit.size > sizeof(session->staged.commit.data) ||
         session->staged.next.epoch != session->group.epoch + 1 ||
         !session->staged.next.tree.leaf_count ||
         still_mls_tree_validate(&session->staged.next.tree) != STILL_OK))
      return STILL_ERR_INVALID;

    if (session->has_update &&
        (!session->update_message.size ||
         session->update_message.size > sizeof(session->update_message.data)))
      return STILL_ERR_INVALID;

    if (session->group.tree.leaf_count &&
        still_mls_tree_validate(&session->group.tree) != STILL_OK)
      return STILL_ERR_INVALID;

    if (session->active && (!session->group.tree.leaf_count ||
                            memcmp(session->id.bytes, session->group.id.bytes,
                                   sizeof(session->id.bytes))))
      return STILL_ERR_INVALID;

    for (size_t j = i + 1; j < count; j++)
      if (!memcmp(session->id.bytes, items[j].id.bytes,
                  sizeof(session->id.bytes)))
        return STILL_ERR_INVALID;
  }

  for (size_t i = 0; i < key_count; i++) {
    uint8_t ref[STILL_MLS_KEYPACKAGE_REF_SIZE];
    if (still_mls_keypackage_reference(keys[i].key.package,
                                       sizeof(keys[i].key.package),
                                       ref) != STILL_OK ||
        CRYPTO_memcmp(ref, keys[i].ref, sizeof(ref)))
      return STILL_ERR_INVALID;
  }

  return STILL_OK;
}

static still_status_code_t
_mls_session_save_locked(still_mls_sessions_t *sessions) {
  if (!sessions->store_enabled)
    return STILL_OK;

  size_t plain_size = 5 * sizeof(uint32_t);
  if (sessions->count > (SIZE_MAX - plain_size) / sizeof(*sessions->items))
    return STILL_ERR_OVERFLOW;
  plain_size += sessions->count * sizeof(*sessions->items);
  if (sessions->join_key_count >
      (SIZE_MAX - plain_size) / sizeof(*sessions->join_keys))
    return STILL_ERR_OVERFLOW;
  plain_size += sessions->join_key_count * sizeof(*sessions->join_keys);
  if (plain_size > STILL_MLS_STORE_MAX || plain_size > UINT32_MAX)
    return STILL_ERR_TOO_LARGE;

  uint8_t *plain = malloc(plain_size);
  uint8_t *file = malloc(28 + plain_size + 16);
  if (!plain || !file) {
    free(plain);
    free(file);
    return STILL_ERR_NOMEM;
  }

  uint32_t metadata[5] = {
      3, sizeof(still_mls_session_t), sizeof(still_mls_join_entry_t),
      (uint32_t)sessions->count, (uint32_t)sessions->join_key_count};
  memcpy(plain, metadata, sizeof(metadata));
  size_t offset = sizeof(metadata);
  if (sessions->count)
    memcpy(plain + offset, sessions->items,
           sessions->count * sizeof(*sessions->items));
  offset += sessions->count * sizeof(*sessions->items);
  if (sessions->join_key_count)
    memcpy(plain + offset, sessions->join_keys,
           sessions->join_key_count * sizeof(*sessions->join_keys));

  uint8_t *header = file;
  memcpy(header, "FMLSST01", 8);
  header[8] = 0;
  header[9] = 0;
  header[10] = 0;
  header[11] = 3;
  header[12] = (uint8_t)(plain_size >> 24);
  header[13] = (uint8_t)(plain_size >> 16);
  header[14] = (uint8_t)(plain_size >> 8);
  header[15] = (uint8_t)plain_size;
  still_status_code_t rc =
      RAND_bytes(header + 16, 12) == 1
          ? _mls_session_seal(sessions->store_key, header, plain, plain_size,
                              file + 28, file + 28 + plain_size)
          : STILL_ERR_SSL;
  OPENSSL_cleanse(plain, plain_size);
  free(plain);
  if (rc != STILL_OK) {
    OPENSSL_cleanse(file, 28 + plain_size + 16);
    free(file);
    return rc;
  }

  uint8_t suffix[4];
  char    temporary[PATH_MAX];
  if (RAND_bytes(suffix, sizeof(suffix)) != 1) {
    OPENSSL_cleanse(file, 28 + plain_size + 16);
    free(file);
    return STILL_ERR_SSL;
  }
  int name_size =
      snprintf(temporary, sizeof(temporary), "%s.tmp.%ld.%02x%02x%02x%02x",
               sessions->store_path, (long)getpid(), suffix[0], suffix[1],
               suffix[2], suffix[3]);
  if (name_size < 0 || (size_t)name_size >= sizeof(temporary)) {
    OPENSSL_cleanse(file, 28 + plain_size + 16);
    free(file);
    return STILL_ERR_TOO_LARGE;
  }

  int fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                0600);
  if (fd < 0)
    rc = STILL_ERR_IO;
  else {
    rc = _mls_session_write_all(fd, file, 28 + plain_size + 16);
    if (rc == STILL_OK && fsync(fd) != 0)
      rc = STILL_ERR_IO;
    if (close(fd) != 0 && rc == STILL_OK)
      rc = STILL_ERR_IO;
    if (rc == STILL_OK && rename(temporary, sessions->store_path) != 0)
      rc = STILL_ERR_IO;
    if (rc != STILL_OK)
      unlink(temporary);
  }

  if (rc == STILL_OK) {
    char directory[PATH_MAX];
    snprintf(directory, sizeof(directory), "%s", sessions->store_path);
    char *slash = strrchr(directory, '/');
    if (!slash)
      snprintf(directory, sizeof(directory), ".");
    else if (slash == directory)
      slash[1] = 0;
    else
      *slash = 0;
    int dirfd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0 || fsync(dirfd) != 0)
      rc = STILL_ERR_IO;
    if (dirfd >= 0)
      close(dirfd);
  }

  OPENSSL_cleanse(file, 28 + plain_size + 16);
  free(file);
  return rc;
}

static still_status_code_t
_mls_session_upgrade_group(still_mls_group_t *group) {
  if (!still_mls_group_active(group))
    return STILL_OK;

  uint8_t epoch[STILL_MLS_KEY_SIZE];
  memcpy(epoch, group->init_secret, sizeof(epoch));
  still_status_code_t rc = still_mls_group_set_epoch_keys(group, epoch);
  OPENSSL_cleanse(epoch, sizeof(epoch));

  return rc;
}

static still_status_code_t _mls_session_upgrade(still_mls_session_t *session,
                                                const uint8_t       *legacy,
                                                uint8_t              version) {
  const size_t proposals = offsetof(still_mls_session_t, proposals);
  const size_t tail = proposals + sizeof(session->proposals);
  uint8_t     *out = (uint8_t *)session;
  size_t       legacy_proposals = proposals;
  size_t       end = sizeof(*session);
  if (version == 1) {
    /* the v1 file did not have the groups' application state or ready epochs */
    const size_t first =
        offsetof(still_mls_session_t, group) + ST_MLS_LEGACY_GROUP_SIZE;
    const size_t second = offsetof(still_mls_session_t, staged) +
                          offsetof(still_mls_commit_t, next) +
                          ST_MLS_LEGACY_GROUP_SIZE;
    memcpy(out, legacy, first);
    memcpy(out + first + ST_MLS_GROUP_GROWTH, legacy + first,
           second - first - ST_MLS_GROUP_GROWTH);
    memcpy(out + second + ST_MLS_GROUP_GROWTH,
           legacy + second - ST_MLS_GROUP_GROWTH,
           proposals - second - ST_MLS_GROUP_GROWTH);
    legacy_proposals -= 2 * ST_MLS_GROUP_GROWTH;
    end = offsetof(still_mls_session_t, ready_epoch);
  } else {
    memcpy(out, legacy, proposals);
  }

  const size_t legacy_tail =
      legacy_proposals +
      STILL_MLS_PROPOSALS_MAX * sizeof(still_mls_legacy_proposal_t);
  memcpy(out + tail, legacy + legacy_tail, end - tail);
  if (session->proposal_count > STILL_MLS_PROPOSALS_MAX)
    return STILL_ERR_INVALID;

  for (size_t i = 0; i < session->proposal_count; i++) {
    still_mls_proposal_t *proposal = &session->proposals[i];
    const size_t          size = sizeof(still_mls_legacy_proposal_t);
    memcpy(proposal, legacy + legacy_proposals + i * size, size);
    proposal->package_size = proposal->type == ST_MLS_PROPOSAL_ADD
                                 ? STILL_MLS_KEYPACKAGE_ENVELOPE_SIZE
                                 : 0;
  }

  if (version == 2)
    return STILL_OK;

  if (session->active) {
    _ST_CHECK_RETURN(_mls_session_upgrade_group(&session->group));
    session->ready_epoch = session->group.epoch + 1;
  }

  return session->pending_commit
             ? _mls_session_upgrade_group(&session->staged.next)
             : STILL_OK;
}

static still_status_code_t
_mls_session_load_locked(still_mls_sessions_t *sessions) {
  if (!sessions->store_enabled)
    return STILL_OK;

  int fd = open(sessions->store_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return errno == ENOENT ? STILL_OK : STILL_ERR_IO;

  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
      (st.st_mode & 077) || st.st_size < 44 ||
      (uint64_t)st.st_size > STILL_MLS_STORE_MAX + 44) {
    close(fd);
    return STILL_ERR_UNAUTHORIZED;
  }

  size_t   file_size = (size_t)st.st_size;
  uint8_t *file = malloc(file_size);
  if (!file) {
    close(fd);
    return STILL_ERR_NOMEM;
  }

  still_status_code_t rc = _mls_session_read_all(fd, file, file_size);
  close(fd);
  if (rc != STILL_OK)
    goto cleanup;

  uint32_t plain_size = ((uint32_t)file[12] << 24) |
                        ((uint32_t)file[13] << 16) | ((uint32_t)file[14] << 8) |
                        file[15];
  if (memcmp(file, "FMLSST01", 8) || file[8] || file[9] || file[10] ||
      file[11] < 1 || file[11] > 3 || plain_size != file_size - 44 ||
      plain_size < 5 * sizeof(uint32_t)) {
    rc = STILL_ERR_INVALID;
    goto cleanup;
  }

  uint8_t *plain = malloc(plain_size);
  if (!plain) {
    rc = STILL_ERR_NOMEM;
    goto cleanup;
  }
  rc = _mls_session_open(sessions->store_key, file, file + 28, plain_size,
                         file + 28 + plain_size, plain);
  if (rc != STILL_OK) {
    OPENSSL_cleanse(plain, plain_size);
    free(plain);
    goto cleanup;
  }

  uint32_t metadata[5];
  memcpy(metadata, plain, sizeof(metadata));
  size_t       expected = sizeof(metadata);
  const size_t record_size = file[11] == 1   ? ST_MLS_LEGACY_SESSION_SIZE
                             : file[11] == 2 ? ST_MLS_V2_SESSION_SIZE
                                             : sizeof(still_mls_session_t);
  if (metadata[0] != file[11] || metadata[1] != record_size ||
      metadata[2] != sizeof(still_mls_join_entry_t) ||
      metadata[3] > STILL_MLS_SESSIONS_MAX ||
      metadata[4] > STILL_MLS_JOIN_KEYS_MAX ||
      metadata[3] > (SIZE_MAX - expected) / record_size) {
    rc = STILL_ERR_INVALID;
  } else {
    expected += metadata[3] * record_size;
    if (metadata[4] > (SIZE_MAX - expected) / sizeof(still_mls_join_entry_t))
      rc = STILL_ERR_INVALID;
    else
      expected += metadata[4] * sizeof(still_mls_join_entry_t);
  }

  still_mls_session_t    *items = NULL;
  still_mls_join_entry_t *keys = NULL;
  if (rc == STILL_OK && expected != plain_size)
    rc = STILL_ERR_INVALID;
  if (rc == STILL_OK && metadata[3]) {
    items = calloc(metadata[3], sizeof(*items));
    if (!items)
      rc = STILL_ERR_NOMEM;
  }
  if (rc == STILL_OK && metadata[4]) {
    keys = malloc(metadata[4] * sizeof(*keys));
    if (!keys)
      rc = STILL_ERR_NOMEM;
  }
  if (rc == STILL_OK) {
    size_t offset = sizeof(metadata);
    if (file[11] < 3) {
      for (size_t i = 0; i < metadata[3] && rc == STILL_OK; i++)
        rc = _mls_session_upgrade(&items[i], plain + offset + i * record_size,
                                  file[11]);
    } else if (metadata[3]) {
      memcpy(items, plain + offset, metadata[3] * record_size);
    }

    offset += metadata[3] * record_size;
    if (metadata[4])
      memcpy(keys, plain + offset, metadata[4] * sizeof(*keys));
    if (rc == STILL_OK)
      rc = _mls_session_validate_state(items, metadata[3], keys, metadata[4]);
  }

  if (rc == STILL_OK) {
    for (size_t i = 0; i < metadata[3]; i++) {
      items[i].deferred_group.text = NULL;
      items[i].announcing_epoch = 0;
    }

    if (sessions->items) {
      OPENSSL_cleanse(sessions->items,
                      sessions->count * sizeof(*sessions->items));
      free(sessions->items);
    }
    if (sessions->join_keys) {
      OPENSSL_cleanse(sessions->join_keys,
                      sessions->join_key_count * sizeof(*sessions->join_keys));
      free(sessions->join_keys);
    }
    sessions->items = items;
    sessions->count = metadata[3];
    sessions->join_keys = keys;
    sessions->join_key_count = metadata[4];
    items = NULL;
    keys = NULL;
  }

  if (items) {
    OPENSSL_cleanse(items, metadata[3] * sizeof(*items));
    free(items);
  }
  if (keys) {
    OPENSSL_cleanse(keys, metadata[4] * sizeof(*keys));
    free(keys);
  }
  OPENSSL_cleanse(plain, plain_size);
  free(plain);

cleanup:
  OPENSSL_cleanse(file, file_size);
  free(file);
  return rc;
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t still_mls_sessions_create(still_mls_sessions_t **out) {
  if (!out)
    return STILL_ERR_INVALID;

  *out = calloc(1, sizeof(**out));
  if (!*out)
    return STILL_ERR_NOMEM;

  if (pthread_mutex_init(&(*out)->lock, NULL) != 0) {
    free(*out);
    *out = NULL;
    return STILL_ERR_THREAD;
  }

  return STILL_OK;
}

still_status_code_t still_mls_sessions_storage(
    still_mls_sessions_t *sessions, const char *path,
    const uint8_t identity_private[STILL_ED25519_PRIVATE_KEY_SIZE]) {
  if (!sessions || !identity_private)
    return STILL_ERR_INVALID;
  if (!path)
    return STILL_OK;

  size_t path_size = strnlen(path, sizeof(sessions->store_path));
  if (!path_size || path_size == sizeof(sessions->store_path))
    return STILL_ERR_TOO_LARGE;

  pthread_mutex_lock(&sessions->lock);
  memcpy(sessions->store_path, path, path_size + 1);
  still_status_code_t rc =
      _mls_session_store_key(identity_private, sessions->store_key);
  if (rc == STILL_OK) {
    sessions->store_enabled = true;
    rc = _mls_session_load_locked(sessions);
  }
  pthread_mutex_unlock(&sessions->lock);

  return rc;
}

still_status_code_t still_mls_sessions_reconnect(still_mls_sessions_t *sessions,
                                                 still_client_t       *client) {
  if (!sessions || !client)
    return STILL_ERR_INVALID;

  still_status_code_t rc = STILL_OK;
  pthread_mutex_lock(&sessions->lock);
  for (size_t i = 0; i < sessions->count && rc == STILL_OK; i++) {
    still_mls_session_t *session = &sessions->items[i];
    session->announcing_epoch = 0;
    if (session->pending_commit) {
      rc = _mls_session_send(client, STILL_COMMAND_MLS_COMMIT, &session->id,
                             session->staged.commit.data,
                             session->staged.commit.size);
    } else if (session->last_welcome.size &&
               session->ready_epoch != session->group.epoch + 1) {
      rc = _mls_session_send(client, STILL_COMMAND_MLS_WELCOME, &session->id,
                             session->last_welcome.data,
                             session->last_welcome.size);
    } else if (session->has_update) {
      rc = _mls_session_send(client, STILL_COMMAND_MLS_PROPOSAL, &session->id,
                             session->update_message.data,
                             session->update_message.size);
    } else {
      rc = _mls_session_announce(sessions, session, client);
    }
  }

  pthread_mutex_unlock(&sessions->lock);
  return rc;
}

still_status_code_t
still_mls_sessions_keypackage_add(still_mls_sessions_t       *sessions,
                                  const still_mls_join_key_t *key) {
  if (!sessions || !key)
    return STILL_ERR_INVALID;

  still_mls_join_entry_t entry = {0};
  entry.key = *key;
  _ST_CHECK_RETURN(still_mls_keypackage_reference(
      key->package, sizeof(key->package), entry.ref));

  pthread_mutex_lock(&sessions->lock);
  for (size_t i = 0; i < sessions->join_key_count; i++)
    if (!CRYPTO_memcmp(sessions->join_keys[i].ref, entry.ref,
                       sizeof(entry.ref))) {
      pthread_mutex_unlock(&sessions->lock);
      OPENSSL_cleanse(&entry, sizeof(entry));
      return STILL_OK;
    }

  if (sessions->join_key_count == STILL_MLS_JOIN_KEYS_MAX) {
    pthread_mutex_unlock(&sessions->lock);
    OPENSSL_cleanse(&entry, sizeof(entry));
    return STILL_ERR_TOO_LARGE;
  }

  still_mls_join_entry_t *keys =
      realloc(sessions->join_keys,
              (sessions->join_key_count + 1) * sizeof(*sessions->join_keys));
  if (!keys) {
    pthread_mutex_unlock(&sessions->lock);
    OPENSSL_cleanse(&entry, sizeof(entry));
    return STILL_ERR_NOMEM;
  }

  sessions->join_keys = keys;
  keys[sessions->join_key_count++] = entry;
  still_status_code_t rc = _mls_session_save_locked(sessions);
  if (rc != STILL_OK) {
    sessions->join_key_count--;
    OPENSSL_cleanse(&keys[sessions->join_key_count], sizeof(*keys));
  }
  pthread_mutex_unlock(&sessions->lock);
  OPENSSL_cleanse(&entry, sizeof(entry));
  return rc;
}

still_status_code_t still_mls_sessions_keypackage_get(
    still_mls_sessions_t *sessions,
    const uint8_t         ref[STILL_MLS_KEYPACKAGE_REF_SIZE],
    still_mls_join_key_t *out) {
  if (!sessions || !ref || !out)
    return STILL_ERR_INVALID;

  still_status_code_t rc = STILL_ERR_NOT_FOUND;
  pthread_mutex_lock(&sessions->lock);
  for (size_t i = 0; i < sessions->join_key_count; i++)
    if (!CRYPTO_memcmp(sessions->join_keys[i].ref, ref,
                       STILL_MLS_KEYPACKAGE_REF_SIZE)) {
      *out = sessions->join_keys[i].key;
      rc = STILL_OK;
      break;
    }
  pthread_mutex_unlock(&sessions->lock);
  return rc;
}

still_status_code_t still_mls_sessions_keypackage_discard(
    still_mls_sessions_t *sessions,
    const uint8_t         ref[STILL_MLS_KEYPACKAGE_REF_SIZE]) {
  if (!sessions || !ref)
    return STILL_ERR_INVALID;

  pthread_mutex_lock(&sessions->lock);
  size_t index = sessions->join_key_count;
  for (size_t i = 0; i < sessions->join_key_count; i++)
    if (!CRYPTO_memcmp(sessions->join_keys[i].ref, ref,
                       STILL_MLS_KEYPACKAGE_REF_SIZE)) {
      index = i;
      break;
    }

  if (index == sessions->join_key_count) {
    pthread_mutex_unlock(&sessions->lock);
    return STILL_ERR_NOT_FOUND;
  }

  still_mls_join_entry_t removed = sessions->join_keys[index];
  memmove(sessions->join_keys + index, sessions->join_keys + index + 1,
          (sessions->join_key_count - index - 1) *
              sizeof(*sessions->join_keys));
  sessions->join_key_count--;
  OPENSSL_cleanse(&sessions->join_keys[sessions->join_key_count],
                  sizeof(*sessions->join_keys));
  still_status_code_t rc = _mls_session_save_locked(sessions);
  if (rc != STILL_OK) {
    memmove(sessions->join_keys + index + 1, sessions->join_keys + index,
            (sessions->join_key_count - index) * sizeof(*sessions->join_keys));
    sessions->join_keys[index] = removed;
    sessions->join_key_count++;
  }
  OPENSSL_cleanse(&removed, sizeof(removed));
  pthread_mutex_unlock(&sessions->lock);
  return rc;
}

still_status_code_t still_mls_sessions_enable(
    still_mls_sessions_t *sessions, const still_conversation_id_t *conversation,
    const still_auth_id_t *inviter, bool disclose_username) {
  if (!sessions || !conversation)
    return STILL_ERR_INVALID;

  pthread_mutex_lock(&sessions->lock);
  still_mls_session_t *session =
      _mls_session_find(sessions, conversation, true);
  if (!session) {
    pthread_mutex_unlock(&sessions->lock);
    return STILL_ERR_NOMEM;
  }

  if (inviter) {
    if (session->has_inviter &&
        !still_client_id_equal(session->inviter, *inviter)) {
      pthread_mutex_unlock(&sessions->lock);
      return STILL_ERR_UNAUTHORIZED;
    }

    session->inviter = *inviter;
    session->has_inviter = true;
  }

  session->enabled = true;
  session->disclose_username |= disclose_username;
  still_status_code_t rc = _mls_session_save_locked(sessions);
  pthread_mutex_unlock(&sessions->lock);

  return rc;
}

bool still_mls_sessions_enabled(still_mls_sessions_t          *sessions,
                                const still_conversation_id_t *conversation) {
  pthread_mutex_lock(&sessions->lock);
  const still_mls_session_t *session =
      _mls_session_find(sessions, conversation, false);
  const bool enabled = session && session->enabled;
  pthread_mutex_unlock(&sessions->lock);

  return enabled;
}

still_status_code_t
still_mls_sessions_set_username(still_mls_sessions_t *sessions,
                                const char           *username) {
  size_t size = username ? strnlen(username, STILL_USERNAME_MAX + 1) : 0;
  if (!sessions || !still_username_valid(username, size))
    return STILL_ERR_INVALID;

  pthread_mutex_lock(&sessions->lock);
  if (size)
    memcpy(sessions->username, username, size);

  sessions->username[size] = 0;
  pthread_mutex_unlock(&sessions->lock);

  return STILL_OK;
}

still_status_code_t still_mls_sessions_epoch_ready(
    still_mls_sessions_t *sessions, still_client_t *client,
    const still_conversation_id_t *conversation, uint64_t epoch, bool *ready) {
  *ready = false;
  pthread_mutex_lock(&sessions->lock);
  still_mls_session_t *session =
      _mls_session_find(sessions, conversation, false);
  still_status_code_t rc = STILL_OK;
  if (session && session->enabled && still_mls_group_active(&session->group) &&
      session->group.epoch == epoch) {
    session->ready_epoch = epoch + 1;
    rc = _mls_session_save_locked(sessions);
    if (rc == STILL_OK)
      rc = _mls_session_announce(sessions, session, client);

    if (rc == STILL_OK)
      rc = _mls_session_process_queued(sessions, session, client);

    if (rc == STILL_OK)
      rc = _mls_session_finish_pending_group(sessions, session, client);

    *ready = rc == STILL_OK && !session->pending_commit;
  }

  pthread_mutex_unlock(&sessions->lock);

  return rc;
}

still_status_code_t still_mls_sessions_deliver(
    still_mls_sessions_t *sessions, still_client_t *client,
    const still_group_packet_t *packet, const still_auth_id_t *targets,
    size_t count, bool *handled) {
  still_conversation_id_t conversation;
  memcpy(conversation.bytes, packet->conversation_id,
         sizeof(conversation.bytes));

  pthread_mutex_lock(&sessions->lock);
  still_mls_session_t *session =
      _mls_session_find(sessions, &conversation, false);
  *handled = session && session->enabled;
  still_status_code_t rc = STILL_OK;
  if (!*handled)
    goto done;

  if (packet->format != STILL_GROUP_PLAINTEXT_V1 || !packet->n_members ||
      count != packet->n_members || count > STILL_GROUP_MAX_MEMBERS) {
    rc = STILL_ERR_INVALID;
    goto done;
  }

  if (session->active && !still_mls_group_active(&session->group)) {
    rc = STILL_ERR_UNAUTHORIZED;
    goto done;
  }

  if (!session->active || session->pending_commit ||
      session->ready_epoch != session->group.epoch + 1) {
    rc = STILL_ERR_INCOMPLETE;
    goto done;
  }

  size_t members = 0;
  for (size_t i = 0; i < session->group.tree.leaf_count; i++) {
    const still_mls_leaf_t *leaf = &session->group.tree.leaves[i];
    if (!leaf->size)
      continue;

    still_auth_id_t auth;
    rc = _mls_session_leaf_auth(leaf, &auth);
    if (rc != STILL_OK)
      goto done;

    bool target = false;
    for (size_t j = 0; j < count; j++)
      if (still_client_id_equal(auth, targets[j]))
        target = true;

    if (!target || !_mls_session_roster_has(packet, &auth)) {
      rc = STILL_ERR_INCOMPLETE;
      goto done;
    }

    members++;
  }

  if (members != count) {
    rc = STILL_ERR_INCOMPLETE;
    goto done;
  }

  struct timespec now;
  if (clock_gettime(CLOCK_REALTIME, &now) != 0 || now.tv_sec <= 0) {
    rc = STILL_ERR_IO;
    goto done;
  }

  still_mls_application_t application = {
      .kind = STILL_MLS_APPLICATION_CHAT,
      .sent_at_ms = (uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000,
      .text = packet->text,
      .text_size = packet->text_size};
  memcpy(application.message_id, packet->message_id,
         sizeof(application.message_id));
  rc = _mls_session_application_send(sessions, session, client, &application);

done:
  pthread_mutex_unlock(&sessions->lock);

  return rc;
}

still_status_code_t still_mls_sessions_application_event(
    still_mls_sessions_t *sessions, still_client_t *client, uint64_t sequence,
    const still_mls_message_wrapper_t *wrapper, bool *handled) {
  *handled = false;
  pthread_mutex_lock(&sessions->lock);
  still_mls_session_t *session =
      _mls_session_find(sessions, &wrapper->conversation_id, false);
  still_status_code_t rc = STILL_OK;
  if (session && session->enabled && still_mls_group_active(&session->group)) {
    still_mls_private_content_t   content;
    still_mls_application_state_t state;
    still_mls_span_t        wire = {wrapper->message, wrapper->message_size};
    still_mls_application_t application;
    uint8_t        data[STILL_GROUP_EVENT_SENDER_SIZE + STILL_GROUP_MAX_PACKET +
                 STILL_GROUP_EVENT_TIMESTAMP_SIZE];
    size_t         size = 0;
    uint8_t        digest[STILL_MLS_KEY_SIZE];
    const uint64_t epoch = session->group.epoch;
    still_mls_echo_t **slot = NULL;
    rc = still_mls_digest(wire.data, wire.size, digest);
    if (rc == STILL_OK)
      slot = _mls_session_find_echo(sessions, &wrapper->conversation_id, epoch,
                                    digest);

    const bool own_echo = slot != NULL;
    if (own_echo) {
      content.sender = session->group.local.leaf;
      content.size = (*slot)->size;
      memcpy(content.data, (*slot)->data, content.size);
    } else {
      state = session->group.application;
      rc = still_mls_private_open(&session->group, &state, wire, &content);
    }

    if (rc == STILL_OK)
      rc = still_mls_application_decode(content.data, content.size,
                                        &application);

    if (rc == STILL_OK)
      rc = _mls_session_application_data(session, &content, &application, data,
                                         sizeof(data), &size);

    if (rc == STILL_OK) {
      *handled = true;
      const uint32_t type = application.kind == STILL_MLS_APPLICATION_CHAT
                                ? STILL_CLIENT_AUTHENTICATED_CHAT_EVENT
                                : STILL_EVENT_CONVERSATION_USERNAMES;
      const uint32_t local_leaf = session->group.local.leaf;
      const uint64_t saved_generation =
          session->group.application.ratchets[local_leaf].generation;
      const bool announced =
          own_echo && type == STILL_EVENT_CONVERSATION_USERNAMES;

      /* the app can send from its store callback, so let it run unlocked */
      pthread_mutex_unlock(&sessions->lock);
      rc = _still_client_publish_mls_application(
          client, &wrapper->conversation_id, sequence, type, data, size);
      pthread_mutex_lock(&sessions->lock);

      if (rc == STILL_OK) {
        session = _mls_session_find(sessions, &wrapper->conversation_id, false);
        if (own_echo) {
          slot = _mls_session_find_echo(sessions, &wrapper->conversation_id,
                                        epoch, digest);
          if (slot) {
            _mls_session_free_echo(*slot);
            *slot = NULL;
          }
        } else {
          if (saved_generation !=
              session->group.application.ratchets[local_leaf].generation) {
            state = session->group.application;
            rc =
                still_mls_private_open(&session->group, &state, wire, &content);
          }

          if (rc == STILL_OK)
            session->group.application = state;
        }

        if (announced)
          session->announced_epoch = epoch + 1;

        rc = !own_echo || announced ? _mls_session_save_locked(sessions)
                                    : STILL_OK;
      }
    } else {
      /* a bad application frame should not stop the rest of the event stream */
      rc = STILL_OK;
    }

    OPENSSL_cleanse(data, size);
    OPENSSL_cleanse(&content, sizeof(content));
    OPENSSL_cleanse(&state, sizeof(state));
  }

  pthread_mutex_unlock(&sessions->lock);

  return rc;
}

void still_mls_sessions_destroy(still_mls_sessions_t *sessions) {
  if (!sessions)
    return;

  if (sessions->items)
    OPENSSL_cleanse(sessions->items,
                    sessions->count * sizeof(*sessions->items));
  free(sessions->items);
  if (sessions->join_keys) {
    OPENSSL_cleanse(sessions->join_keys,
                    sessions->join_key_count * sizeof(*sessions->join_keys));
    free(sessions->join_keys);
  }
  for (size_t i = 0; i < STILL_MLS_PENDING_ECHOES_MAX; i++)
    _mls_session_free_echo(sessions->echoes[i]);

  pthread_mutex_destroy(&sessions->lock);
  OPENSSL_cleanse(sessions, sizeof(*sessions));
  free(sessions);
}

still_status_code_t still_mls_sessions_group_event(
    still_mls_sessions_t *sessions, still_client_t *client,
    const still_group_packet_t *packet, bool enabled) {
  if (!sessions || !client || !packet)
    return STILL_ERR_INVALID;

  pthread_mutex_lock(&sessions->lock);
  still_conversation_id_t id;
  memcpy(id.bytes, packet->conversation_id, sizeof(id.bytes));
  still_mls_session_t *session = _mls_session_find(sessions, &id, false);
  if (!session) {
    pthread_mutex_unlock(&sessions->lock);
    return STILL_OK;
  }

  if (packet->kind == STILL_GROUP_CREATE && !session->active) {
    if (session->has_inviter &&
        !still_client_id_equal(session->inviter, packet->members[0])) {
      pthread_mutex_unlock(&sessions->lock);
      return STILL_ERR_UNAUTHORIZED;
    }

    session->enabled |= enabled;
    session->inviter = packet->members[0];
    session->has_inviter = true;
    still_auth_id_t     own;
    still_device_id_t   device;
    still_status_code_t rc = still_client_identity(client, &own, &device);
    if (rc != STILL_OK) {
      pthread_mutex_unlock(&sessions->lock);
      return rc;
    }

    if (session->enabled &&
        !memcmp(own.bytes, session->inviter.bytes, sizeof(own.bytes))) {
      uint64_t now;
      rc = _mls_session_now(&now);
      still_mls_join_key_t key = {0};
      still_mls_group_t    group;
      if (rc == STILL_OK)
        rc = still_mls_join_key_generate(&own, &device, now - 60,
                                         now + 7 * 24 * 60 * 60, &key);
      if (rc == STILL_OK)
        rc = still_mls_group_create(&id, &key, &group);
      OPENSSL_cleanse(&key, sizeof(key));
      if (rc != STILL_OK) {
        pthread_mutex_unlock(&sessions->lock);
        return rc;
      }

      session->group = group;
      OPENSSL_cleanse(&group, sizeof(group));
      session->active = true;
      session->ready_epoch = 1;
      rc = _mls_session_process_queued(sessions, session, client);
      if (rc == STILL_OK)
        rc = _mls_session_save_locked(sessions);
      pthread_mutex_unlock(&sessions->lock);
      return rc;
    }
  }

  still_status_code_t rc = _mls_session_save_locked(sessions);
  pthread_mutex_unlock(&sessions->lock);
  return rc;
}

still_status_code_t still_mls_sessions_message_event(
    still_mls_sessions_t *sessions, still_client_t *client,
    still_event_codec_type_t type, const still_mls_message_wrapper_t *wrapper) {
  if (!sessions || !client || !wrapper)
    return STILL_ERR_INVALID;

  pthread_mutex_lock(&sessions->lock);
  still_mls_session_t *session = _mls_session_find(
      sessions, &wrapper->conversation_id,
      type == STILL_EVENT_MLS_KEYPACKAGE || type == STILL_EVENT_MLS_WELCOME);
  if (!session) {
    pthread_mutex_unlock(&sessions->lock);
    return type == STILL_EVENT_MLS_APPLICATION ||
                   type == STILL_EVENT_MLS_GROUP_INFO
               ? STILL_OK
               : STILL_ERR_NOT_FOUND;
  }

  still_status_code_t rc;
  uint8_t             consumed_ref[STILL_MLS_KEYPACKAGE_REF_SIZE] = {0};
  bool                consumed_keypackage = false;
  if (type == STILL_EVENT_MLS_KEYPACKAGE) {
    rc = _mls_session_keypackage(
        sessions, session, client,
        (still_mls_span_t){wrapper->message, wrapper->message_size});
  } else if (type == STILL_EVENT_MLS_PROPOSAL) {
    rc = _mls_session_proposal(
        sessions, session, client,
        (still_mls_span_t){wrapper->message, wrapper->message_size});
  } else if (type == STILL_EVENT_MLS_COMMIT) {
    rc = _mls_session_commit(sessions, session, client, wrapper);
  } else if (type == STILL_EVENT_MLS_WELCOME) {
    rc = _mls_session_welcome(sessions, session, wrapper, consumed_ref);
    consumed_keypackage = rc == STILL_OK;
  } else {
    rc = STILL_OK;
  }

  if (rc == STILL_OK && type != STILL_EVENT_MLS_APPLICATION &&
      type != STILL_EVENT_MLS_GROUP_INFO)
    rc = _mls_session_save_locked(sessions);

  still_mls_join_entry_t consumed = {0};
  size_t                 consumed_index = sessions->join_key_count;
  bool                   found_consumed = false;
  if (rc == STILL_OK && consumed_keypackage) {
    for (size_t i = 0; i < sessions->join_key_count; i++)
      if (!CRYPTO_memcmp(sessions->join_keys[i].ref, consumed_ref,
                         sizeof(consumed_ref))) {
        consumed_index = i;
        consumed = sessions->join_keys[i];
        OPENSSL_cleanse(&sessions->join_keys[i], sizeof(*sessions->join_keys));
        memmove(sessions->join_keys + i, sessions->join_keys + i + 1,
                (sessions->join_key_count - i - 1) *
                    sizeof(*sessions->join_keys));
        sessions->join_key_count--;
        found_consumed = true;
        break;
      }
    if (!found_consumed) {
      rc = STILL_ERR_INVALID;
    } else {
      rc = _mls_session_save_locked(sessions);
      if (rc != STILL_OK) {
        memmove(sessions->join_keys + consumed_index + 1,
                sessions->join_keys + consumed_index,
                (sessions->join_key_count - consumed_index) *
                    sizeof(*sessions->join_keys));
        sessions->join_keys[consumed_index] = consumed;
        sessions->join_key_count++;
      }
    }
  }

  if (rc == STILL_OK && consumed_keypackage)
    OPENSSL_cleanse(&consumed, sizeof(consumed));

  pthread_mutex_unlock(&sessions->lock);
  if (rc == STILL_OK && consumed_keypackage)
    (void)_still_client_mls_keypackage_discard(client, consumed_ref);
  OPENSSL_cleanse(&consumed, sizeof(consumed));
  return rc;
}

still_status_code_t still_mls_sessions_group_update(
    still_mls_sessions_t *sessions, still_client_t *client,
    const still_group_packet_t *packet, const still_auth_id_t *targets,
    size_t target_count, bool *handled) {
  if (!sessions || !client || !packet || !targets || !target_count ||
      target_count > STILL_GROUP_MAX_TARGETS ||
      packet->n_members > STILL_GROUP_MAX_MEMBERS ||
      packet->text_size > STILL_GROUP_MAX_TEXT ||
      (packet->text_size && !packet->text) || !handled)
    return STILL_ERR_INVALID;

  *handled = false;
  still_conversation_id_t conversation;
  memcpy(conversation.bytes, packet->conversation_id,
         sizeof(conversation.bytes));

  pthread_mutex_lock(&sessions->lock);
  still_mls_session_t *session =
      _mls_session_find(sessions, &conversation, false);
  if (!session || !session->enabled) {
    pthread_mutex_unlock(&sessions->lock);
    return STILL_OK;
  }

  if (!session->active || session->group.local.leaf != 0) {
    pthread_mutex_unlock(&sessions->lock);
    return STILL_ERR_UNAUTHORIZED;
  }

  still_status_code_t rc =
      _mls_session_defer_group(session, packet, targets, target_count);
  if (rc == STILL_OK)
    rc = _mls_session_finish_pending_group(sessions, session, client);
  if (rc == STILL_OK)
    rc = _mls_session_save_locked(sessions);
  if (rc == STILL_OK)
    *handled = true;

  pthread_mutex_unlock(&sessions->lock);
  return rc;
}
