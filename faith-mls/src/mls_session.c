#include "mls_session.h"

#include "mls_internal.h"
#include <errno.h>
#include <faith-proto/codec/events.h>
#include <faith-proto/codec/helpers.h>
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

#define FAITH_MLS_SESSIONS_MAX  512
#define FAITH_MLS_JOIN_KEYS_MAX 64
#define FAITH_MLS_STORE_MAX     (64u * 1024u * 1024u)

#define FAITH_MLS_PENDING_ECHOES_MAX 64u

typedef struct {
  faith_conversation_id_t id;
  uint64_t                epoch;
  uint8_t                 digest[FAITH_MLS_KEY_SIZE];
  size_t                  size;
  uint8_t                 data[];
} faith_mls_echo_t;

typedef struct {
  uint8_t              ref[FAITH_MLS_KEYPACKAGE_REF_SIZE];
  faith_mls_join_key_t key;
} faith_mls_join_entry_t;

typedef struct {
  uint16_t type;
  uint32_t sender;
  uint8_t  reference[FAITH_MLS_KEYPACKAGE_REF_SIZE];
  union {
    uint8_t          package[FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE];
    faith_mls_leaf_t update;
    uint32_t         remove;
  } body;
} faith_mls_legacy_proposal_t;

typedef struct {
  faith_conversation_id_t  id;
  faith_auth_id_t          inviter;
  bool                     has_inviter;
  bool                     enabled;
  bool                     active;
  bool                     pending_commit;
  size_t                   staged_proposal_count;
  faith_mls_group_t        group;
  faith_mls_commit_t       staged;
  faith_mls_proposal_t     proposals[FAITH_MLS_PROPOSALS_MAX];
  size_t                   proposal_count;
  faith_mls_local_update_t update;
  bool                     has_update;
  faith_mls_buffer_t       update_message;
  uint8_t              last_commit[FAITH_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX];
  size_t               last_commit_size;
  faith_mls_buffer_t   last_welcome;
  faith_group_packet_t deferred_group;
  faith_auth_id_t      deferred_targets[FAITH_GROUP_MAX_TARGETS];
  size_t               deferred_target_count;
  uint8_t              deferred_text[FAITH_GROUP_MAX_TEXT];
  bool                 has_deferred_group;
  uint64_t             ready_epoch;
  uint64_t             announced_epoch;
  uint64_t             announcing_epoch;
  bool                 disclose_username;
} faith_mls_session_t;

#define FH_MLS_LEGACY_GROUP_SIZE offsetof(faith_mls_group_t, application)
#define FH_MLS_GROUP_GROWTH                                                    \
  (sizeof(faith_mls_group_t) - FH_MLS_LEGACY_GROUP_SIZE)
#define FH_MLS_PROPOSAL_GROWTH                                                 \
  ((sizeof(faith_mls_proposal_t) - sizeof(faith_mls_legacy_proposal_t)) *      \
   FAITH_MLS_PROPOSALS_MAX)
#define FH_MLS_LEGACY_SESSION_SIZE                                             \
  (offsetof(faith_mls_session_t, ready_epoch) - 2 * FH_MLS_GROUP_GROWTH -      \
   FH_MLS_PROPOSAL_GROWTH)
#define FH_MLS_V2_SESSION_SIZE                                                 \
  (sizeof(faith_mls_session_t) - FH_MLS_PROPOSAL_GROWTH)

_Static_assert(offsetof(faith_mls_legacy_proposal_t, body) ==
                   offsetof(faith_mls_proposal_t, body),
               "the proposal payload stays at the same offset");
_Static_assert(FH_MLS_PROPOSAL_GROWTH % _Alignof(faith_mls_session_t) == 0,
               "the old proposal array must have the same tail alignment");

struct faith_mls_sessions {
  pthread_mutex_t         lock;
  faith_mls_session_t    *items;
  size_t                  count;
  faith_mls_join_entry_t *join_keys;
  size_t                  join_key_count;
  char                    store_path[PATH_MAX];
  uint8_t                 store_key[32];
  bool                    store_enabled;
  char                    username[FAITH_USERNAME_MAX + 1];
  faith_mls_echo_t       *echoes[FAITH_MLS_PENDING_ECHOES_MAX];
  size_t                  next_echo;
};

static faith_mls_session_t *_mls_session_find(faith_mls_sessions_t *sessions,
                                              const faith_conversation_id_t *id,
                                              bool create);
static faith_status_code_t  _mls_session_send(faith_client_t      *client,
                                              faith_command_type_t type,
                                              const faith_conversation_id_t *id,
                                              const uint8_t *data, size_t size);
static faith_status_code_t
_mls_session_stage(faith_mls_sessions_t *sessions, faith_mls_session_t *session,
                   faith_client_t             *client,
                   const faith_mls_proposal_t *proposals, size_t count,
                   uint32_t references, size_t cached_count);
static faith_status_code_t
_mls_session_keypackage(faith_mls_sessions_t *sessions,
                        faith_mls_session_t *session, faith_client_t *client,
                        faith_mls_span_t message);
static faith_status_code_t _mls_session_proposal(faith_mls_sessions_t *sessions,
                                                 faith_mls_session_t  *session,
                                                 faith_client_t       *client,
                                                 faith_mls_span_t      message);
static faith_status_code_t
_mls_session_commit(faith_mls_sessions_t *sessions,
                    faith_mls_session_t *session, faith_client_t *client,
                    const faith_mls_message_wrapper_t *wrapper);
static faith_status_code_t
_mls_session_welcome(faith_mls_sessions_t              *sessions,
                     faith_mls_session_t               *session,
                     const faith_mls_message_wrapper_t *wrapper,
                     uint8_t consumed_ref[FAITH_MLS_KEYPACKAGE_REF_SIZE]);
static faith_status_code_t
_mls_session_process_queued(faith_mls_sessions_t *sessions,
                            faith_mls_session_t  *session,
                            faith_client_t       *client);
static faith_status_code_t
_mls_session_finish_pending_group(faith_mls_sessions_t *sessions,
                                  faith_mls_session_t  *session,
                                  faith_client_t       *client);
static faith_status_code_t
_mls_session_defer_group(faith_mls_session_t        *session,
                         const faith_group_packet_t *packet,
                         const faith_auth_id_t *targets, size_t target_count);
static faith_mls_echo_t             **
_mls_session_find_echo(faith_mls_sessions_t          *sessions,
                                   const faith_conversation_id_t *id, uint64_t epoch,
                                   const uint8_t digest[FAITH_MLS_KEY_SIZE]);
static void _mls_session_free_echo(faith_mls_echo_t *echo);
static faith_status_code_t _mls_session_application_send(
    faith_mls_sessions_t *sessions, faith_mls_session_t *session,
    faith_client_t *client, const faith_mls_application_t *application);
static faith_status_code_t _mls_session_announce(faith_mls_sessions_t *sessions,
                                                 faith_mls_session_t  *session,
                                                 faith_client_t       *client);
static faith_status_code_t
_mls_session_application_data(const faith_mls_session_t         *session,
                              const faith_mls_private_content_t *content,
                              const faith_mls_application_t     *application,
                              uint8_t *out, size_t cap, size_t *size);
static faith_status_code_t _mls_session_now(uint64_t *out);
static bool _mls_session_roster_has(const faith_group_packet_t *packet,
                                    const faith_auth_id_t      *auth);
static faith_status_code_t _mls_session_leaf_auth(const faith_mls_leaf_t *leaf,
                                                  faith_auth_id_t        *out);
static faith_status_code_t _mls_session_write_all(int fd, const uint8_t *data,
                                                  size_t size);
static faith_status_code_t _mls_session_read_all(int fd, uint8_t *data,
                                                 size_t size);
static faith_status_code_t _mls_session_store_key(
    const uint8_t identity_private[FAITH_ED25519_PRIVATE_KEY_SIZE],
    uint8_t       out[32]);
static faith_status_code_t _mls_session_seal(const uint8_t  key[32],
                                             const uint8_t  header[28],
                                             const uint8_t *plain,
                                             size_t plain_size, uint8_t *cipher,
                                             uint8_t tag[16]);
static faith_status_code_t
_mls_session_open(const uint8_t key[32], const uint8_t header[28],
                  const uint8_t *cipher, size_t cipher_size,
                  const uint8_t tag[16], uint8_t *plain);
static faith_status_code_t
_mls_session_validate_state(const faith_mls_session_t *items, size_t count,
                            const faith_mls_join_entry_t *keys,
                            size_t                        key_count);
static faith_status_code_t
_mls_session_save_locked(faith_mls_sessions_t *sessions);
static faith_status_code_t _mls_session_upgrade_group(faith_mls_group_t *group);
static faith_status_code_t _mls_session_upgrade(faith_mls_session_t *session,
                                                const uint8_t       *legacy,
                                                uint8_t              version);
static faith_status_code_t
_mls_session_load_locked(faith_mls_sessions_t *sessions);

static faith_mls_session_t *_mls_session_find(faith_mls_sessions_t *sessions,
                                              const faith_conversation_id_t *id,
                                              bool create) {
  for (size_t i = 0; i < sessions->count; i++)
    if (!memcmp(sessions->items[i].id.bytes, id->bytes, sizeof(id->bytes)))
      return &sessions->items[i];

  if (!create || sessions->count >= FAITH_MLS_SESSIONS_MAX)
    return NULL;

  faith_mls_session_t *items = realloc(
      sessions->items, (sessions->count + 1) * sizeof(*sessions->items));
  if (!items)
    return NULL;

  sessions->items = items;
  faith_mls_session_t *session = &items[sessions->count++];
  memset(session, 0, sizeof(*session));
  session->id = *id;

  return session;
}

static faith_status_code_t _mls_session_send(faith_client_t      *client,
                                             faith_command_type_t type,
                                             const faith_conversation_id_t *id,
                                             const uint8_t *data, size_t size) {
  if (!data || !size || size > FAITH_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX)
    return FAITH_ERR_INVALID;

  faith_mls_message_wrapper_t wrapper = {
      .conversation_id = *id,
      .message = data,
      .message_size = (faith_body_size_t)size,
  };

  return faith_mls_send(client, type, &wrapper);
}

static faith_status_code_t
_mls_session_stage(faith_mls_sessions_t *sessions, faith_mls_session_t *session,
                   faith_client_t             *client,
                   const faith_mls_proposal_t *proposals, size_t count,
                   uint32_t references, size_t cached_count) {
  if (!session->active || session->pending_commit || !count)
    return FAITH_ERR_INVALID;
  if (cached_count > session->proposal_count)
    return FAITH_ERR_INVALID;

  uint64_t now;
  _FH_CHECK_RETURN(_mls_session_now(&now));
  _FH_CHECK_RETURN(faith_mls_group_commit(&session->group, proposals, count,
                                          references, now, &session->staged));
  session->pending_commit = true;
  session->staged_proposal_count = cached_count;
  faith_status_code_t rc = _mls_session_save_locked(sessions);
  if (rc != FAITH_OK) {
    session->pending_commit = false;
    session->staged_proposal_count = 0;
    OPENSSL_cleanse(&session->staged, sizeof(session->staged));
    return rc;
  }
  rc = _mls_session_send(client, FAITH_COMMAND_MLS_COMMIT, &session->id,
                         session->staged.commit.data,
                         session->staged.commit.size);
  if (rc != FAITH_OK)
    return rc;

  return FAITH_OK;
}

static faith_status_code_t
_mls_session_keypackage(faith_mls_sessions_t *sessions,
                        faith_mls_session_t *session, faith_client_t *client,
                        faith_mls_span_t message) {
  faith_mls_proposal_t proposal = {
      .type = FH_MLS_PROPOSAL_ADD,
      .sender = session->active ? session->group.local.leaf : 0};
  if (message.size > sizeof(proposal.body.package))
    return FAITH_ERR_INVALID;

  _FH_CHECK_RETURN(faith_mls_keypackage_reference(message.data, message.size,
                                                  proposal.reference));
  proposal.package_size = message.size;
  memcpy(proposal.body.package, message.data, message.size);
  for (size_t i = 0; i < session->proposal_count; i++)
    if (!memcmp(session->proposals[i].reference, proposal.reference,
                sizeof(proposal.reference)))
      return FAITH_OK;

  if (session->proposal_count == FAITH_MLS_PROPOSALS_MAX)
    return FAITH_ERR_TOO_LARGE;

  session->proposals[session->proposal_count++] = proposal;
  if (!session->active)
    return FAITH_OK;

  return _mls_session_process_queued(sessions, session, client);
}

static faith_status_code_t _mls_session_proposal(faith_mls_sessions_t *sessions,
                                                 faith_mls_session_t  *session,
                                                 faith_client_t       *client,
                                                 faith_mls_span_t message) {
  if (!session->active || session->proposal_count == FAITH_MLS_PROPOSALS_MAX)
    return FAITH_ERR_INVALID;

  uint64_t now;
  _FH_CHECK_RETURN(_mls_session_now(&now));
  faith_mls_proposal_t proposal;
  _FH_CHECK_RETURN(
      faith_mls_group_read_proposal(&session->group, message, now, &proposal));
  for (size_t i = 0; i < session->proposal_count; i++)
    if (!memcmp(session->proposals[i].reference, proposal.reference,
                sizeof(proposal.reference)))
      return FAITH_OK;

  session->proposals[session->proposal_count++] = proposal;

  if (proposal.type == FH_MLS_PROPOSAL_UPDATE &&
      session->group.local.leaf == 0 &&
      proposal.sender != session->group.local.leaf)
    return _mls_session_process_queued(sessions, session, client);

  return FAITH_OK;
}

static faith_status_code_t
_mls_session_commit(faith_mls_sessions_t *sessions,
                    faith_mls_session_t *session, faith_client_t *client,
                    const faith_mls_message_wrapper_t *wrapper) {
  if (!session->active)
    return FAITH_ERR_NOT_FOUND;

  faith_mls_delivery_t delivery = {0};
  _FH_CHECK_RETURN(
      faith_mls_delivery_decode(wrapper, FAITH_COMMAND_MLS_COMMIT, &delivery));

  if (session->pending_commit &&
      delivery.epoch + 1 == session->staged.next.epoch &&
      session->staged.commit.size == wrapper->message_size &&
      !memcmp(session->staged.commit.data, wrapper->message,
              wrapper->message_size)) {
    if (session->staged_proposal_count > session->proposal_count)
      return FAITH_ERR_INVALID;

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
      faith_status_code_t rc = _mls_session_send(
          client, FAITH_COMMAND_MLS_WELCOME, &session->id,
          session->last_welcome.data, session->last_welcome.size);
      if (rc != FAITH_OK)
        return rc;
    }

    _FH_CHECK_RETURN(_mls_session_process_queued(sessions, session, client));
    return _mls_session_finish_pending_group(sessions, session, client);
  }

  if (session->last_commit_size == wrapper->message_size &&
      !memcmp(session->last_commit, wrapper->message, wrapper->message_size)) {
    if (session->last_welcome.size) {
      faith_status_code_t rc = _mls_session_send(
          client, FAITH_COMMAND_MLS_WELCOME, &session->id,
          session->last_welcome.data, session->last_welcome.size);
      if (rc != FAITH_OK)
        return rc;
    }

    return _mls_session_finish_pending_group(sessions, session, client);
  }

  if (delivery.epoch != session->group.epoch ||
      delivery.sender_leaf == session->group.local.leaf)
    return FAITH_ERR_UNAUTHORIZED;

  uint64_t now;
  _FH_CHECK_RETURN(_mls_session_now(&now));
  faith_mls_group_t   next;
  faith_status_code_t rc = faith_mls_group_apply_commit(
      &session->group,
      (faith_mls_span_t){wrapper->message, wrapper->message_size},
      session->proposals, session->proposal_count,
      session->has_update ? &session->update : NULL, now, &next);
  if (rc != FAITH_OK)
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

  _FH_CHECK_RETURN(_mls_session_process_queued(sessions, session, client));
  return _mls_session_finish_pending_group(sessions, session, client);
}

static faith_status_code_t
_mls_session_welcome(faith_mls_sessions_t              *sessions,
                     faith_mls_session_t               *session,
                     const faith_mls_message_wrapper_t *wrapper,
                     uint8_t consumed_ref[FAITH_MLS_KEYPACKAGE_REF_SIZE]) {
  faith_mls_delivery_t delivery = {0};
  _FH_CHECK_RETURN(
      faith_mls_delivery_decode(wrapper, FAITH_COMMAND_MLS_WELCOME, &delivery));
  faith_status_code_t rc = FAITH_ERR_NOT_FOUND;

  for (size_t i = 0; i < delivery.count; i++) {
    faith_mls_join_key_t    key;
    faith_mls_join_entry_t *entry = NULL;
    for (size_t j = 0; j < sessions->join_key_count; j++)
      if (!CRYPTO_memcmp(sessions->join_keys[j].ref, delivery.changes[i].ref,
                         FAITH_MLS_KEYPACKAGE_REF_SIZE)) {
        entry = &sessions->join_keys[j];
        break;
      }

    if (!entry)
      continue;
    key = entry->key;

    if (!session->has_inviter) {
      OPENSSL_cleanse(&key, sizeof(key));
      return FAITH_ERR_UNAUTHORIZED;
    }

    faith_mls_group_t joined;
    rc = faith_mls_group_join(
        &session->id, &session->inviter, &key,
        (faith_mls_span_t){wrapper->message, wrapper->message_size}, &joined);
    OPENSSL_cleanse(&key, sizeof(key));
    _FH_CHECK_RETURN(rc);
    session->group = joined;
    OPENSSL_cleanse(&joined, sizeof(joined));
    session->active = true;
    memcpy(consumed_ref, delivery.changes[i].ref,
           FAITH_MLS_KEYPACKAGE_REF_SIZE);
    return FAITH_OK;
  }

  return FAITH_ERR_NOT_FOUND;
}

static faith_status_code_t
_mls_session_process_queued(faith_mls_sessions_t *sessions,
                            faith_mls_session_t  *session,
                            faith_client_t       *client) {
  if (!faith_mls_group_active(&session->group) ||
      session->group.local.leaf != 0 || session->pending_commit ||
      !session->proposal_count ||
      session->ready_epoch != session->group.epoch + 1)
    return FAITH_OK;

  uint32_t references = 0;
  for (size_t i = 0; i < session->proposal_count; i++)
    if (session->proposals[i].type != FH_MLS_PROPOSAL_ADD)
      references |= UINT32_C(1) << i;

  return _mls_session_stage(sessions, session, client, session->proposals,
                            session->proposal_count, references,
                            session->proposal_count);
}

static faith_status_code_t
_mls_session_finish_pending_group(faith_mls_sessions_t *sessions,
                                  faith_mls_session_t  *session,
                                  faith_client_t       *client) {
  if (!session->has_deferred_group || session->pending_commit ||
      session->ready_epoch != session->group.epoch + 1)
    return FAITH_OK;

  if (!session->active || session->group.local.leaf != 0)
    return FAITH_ERR_UNAUTHORIZED;

  faith_mls_proposal_t removals[FAITH_MLS_PROPOSALS_MAX];
  size_t               count = 0;
  bool                 found[FAITH_GROUP_MAX_MEMBERS] = {0};
  faith_status_code_t  rc = FAITH_OK;
  for (uint32_t leaf = 0; leaf < session->group.tree.leaf_count; leaf++) {
    if (!session->group.tree.leaves[leaf].size)
      continue;

    faith_auth_id_t auth;
    rc = _mls_session_leaf_auth(&session->group.tree.leaves[leaf], &auth);
    if (rc != FAITH_OK)
      break;

    for (size_t member = 0; member < session->deferred_group.n_members;
         member++)
      if (!memcmp(auth.bytes, session->deferred_group.members[member].bytes,
                  sizeof(auth.bytes)))
        found[member] = true;

    if (_mls_session_roster_has(&session->deferred_group, &auth))
      continue;

    if (!leaf || count == FAITH_MLS_PROPOSALS_MAX) {
      rc = FAITH_ERR_UNAUTHORIZED;
      break;
    }

    removals[count++] = (faith_mls_proposal_t){
        .type = FH_MLS_PROPOSAL_REMOVE,
        .sender = session->group.local.leaf,
        .body.remove = leaf,
    };
  }

  for (size_t member = 0;
       member < session->deferred_group.n_members && rc == FAITH_OK; member++)
    if (!found[member])
      rc = FAITH_ERR_NOT_FOUND;

  if (rc == FAITH_ERR_NOT_FOUND) {
    OPENSSL_cleanse(removals, sizeof(removals));
    return FAITH_OK;
  }

  if (rc == FAITH_OK && count) {
    rc = _mls_session_stage(sessions, session, client, removals, count, 0, 0);
    OPENSSL_cleanse(removals, sizeof(removals));
    return rc;
  }

  OPENSSL_cleanse(removals, sizeof(removals));
  if (rc != FAITH_OK)
    return rc;

  faith_group_packet_t packet = session->deferred_group;
  packet.text = packet.text_size ? session->deferred_text : NULL;
  rc = _faith_client_deliver_group_immediate(client, &packet,
                                             session->deferred_targets,
                                             session->deferred_target_count);
  if (rc != FAITH_OK)
    return rc;

  OPENSSL_cleanse(&session->deferred_group, sizeof(session->deferred_group));
  OPENSSL_cleanse(session->deferred_targets, sizeof(session->deferred_targets));
  OPENSSL_cleanse(session->deferred_text, sizeof(session->deferred_text));
  session->deferred_target_count = 0;
  session->has_deferred_group = false;
  return FAITH_OK;
}

static faith_status_code_t
_mls_session_defer_group(faith_mls_session_t        *session,
                         const faith_group_packet_t *packet,
                         const faith_auth_id_t *targets, size_t target_count) {
  if (session->has_deferred_group)
    return FAITH_ERR_ALREADY_EXISTS;

  session->deferred_group = *packet;
  session->deferred_group.text = NULL;
  if (packet->text_size) {
    memcpy(session->deferred_text, packet->text, packet->text_size);
  }
  memcpy(session->deferred_targets, targets, target_count * sizeof(*targets));
  session->deferred_target_count = target_count;
  session->has_deferred_group = true;
  return FAITH_OK;
}

static faith_mls_echo_t **
_mls_session_find_echo(faith_mls_sessions_t          *sessions,
                       const faith_conversation_id_t *id, uint64_t epoch,
                       const uint8_t digest[FAITH_MLS_KEY_SIZE]) {
  for (size_t i = 0; i < FAITH_MLS_PENDING_ECHOES_MAX; i++) {
    faith_mls_echo_t *echo = sessions->echoes[i];
    if (echo && echo->epoch == epoch &&
        !memcmp(echo->id.bytes, id->bytes, sizeof(id->bytes)) &&
        !memcmp(echo->digest, digest, sizeof(echo->digest)))
      return &sessions->echoes[i];
  }

  return NULL;
}

static void _mls_session_free_echo(faith_mls_echo_t *echo) {
  if (echo)
    OPENSSL_clear_free(echo, sizeof(*echo) + echo->size);
}

static faith_status_code_t _mls_session_application_send(
    faith_mls_sessions_t *sessions, faith_mls_session_t *session,
    faith_client_t *client, const faith_mls_application_t *application) {
  faith_mls_echo_t             *echo = NULL;
  uint8_t                       encoded[FH_MLS_APPLICATION_MAX];
  size_t                        size = 0;
  faith_mls_buffer_t            wire;
  faith_mls_application_state_t state = session->group.application;
  faith_status_code_t           _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(faith_mls_application_encode(encoded, sizeof(encoded), &size,
                                               application));
  _FH_CHECK_DEFER(faith_mls_private_seal(
      &session->group, &state, ((faith_mls_span_t){encoded, size}), &wire));

  /* match our exact ciphertext on delivery without keeping its message key */
  echo = OPENSSL_malloc(sizeof(*echo) + size);
  if (!echo)
    _FH_RETURN_DEFER(FAITH_ERR_NOMEM);

  echo->size = size;
  echo->id = session->id;
  echo->epoch = session->group.epoch;
  memcpy(echo->data, encoded, size);
  _FH_CHECK_DEFER(faith_mls_digest(wire.data, wire.size, echo->digest));

  /* save the new generation before a ciphertext can leave this device */
  session->group.application = state;
  _FH_CHECK_DEFER(_mls_session_save_locked(sessions));

  const faith_mls_message_wrapper_t wrapper = {.conversation_id = session->id,
                                               .message = wire.data,
                                               .message_size = wire.size};
  if (application->kind == FAITH_MLS_APPLICATION_CHAT)
    _FH_CHECK_DEFER(_faith_client_send_mls_chat(client, &wrapper));
  else
    _FH_CHECK_DEFER(
        faith_mls_send(client, FAITH_COMMAND_MLS_APPLICATION, &wrapper));

  _mls_session_free_echo(sessions->echoes[sessions->next_echo]);
  sessions->echoes[sessions->next_echo] = echo;
  sessions->next_echo =
      (sessions->next_echo + 1) % FAITH_MLS_PENDING_ECHOES_MAX;
  echo = NULL;

defer:
  _mls_session_free_echo(echo);
  OPENSSL_cleanse(encoded, size);
  OPENSSL_cleanse(&state, sizeof(state));

  return _fh_result;
}

static faith_status_code_t _mls_session_announce(faith_mls_sessions_t *sessions,
                                                 faith_mls_session_t  *session,
                                                 faith_client_t       *client) {
  const uint64_t epoch = session->group.epoch + 1;
  if (!session->disclose_username || !sessions->username[0] || epoch <= 1 ||
      session->group.tree.leaf_count == 1 ||
      !faith_mls_group_active(&session->group) ||
      session->ready_epoch != epoch || session->announced_epoch == epoch ||
      session->announcing_epoch == epoch)
    return FAITH_OK;

  faith_mls_application_t application = {
      .kind = FAITH_MLS_APPLICATION_USERNAME,
      .text = (const uint8_t *)sessions->username,
      .text_size = strlen(sessions->username)};
  _FH_CHECK_RETURN(
      _mls_session_application_send(sessions, session, client, &application));
  session->announcing_epoch = epoch;

  return FAITH_OK;
}

static faith_status_code_t
_mls_session_application_data(const faith_mls_session_t         *session,
                              const faith_mls_private_content_t *content,
                              const faith_mls_application_t     *application,
                              uint8_t *out, size_t cap, size_t *size) {
  faith_auth_id_t sender;
  _FH_CHECK_RETURN(_mls_session_leaf_auth(
      &session->group.tree.leaves[content->sender], &sender));
  size_t pos = 0;
  if (application->kind == FAITH_MLS_APPLICATION_USERNAME) {
    const uint8_t name_size = application->text_size;
    FAITH_APPEND_RETURN(out, cap, pos, session->id.bytes,
                        sizeof(session->id.bytes));
    FAITH_APPEND_RETURN(out, cap, pos, sender.bytes, sizeof(sender.bytes));
    FAITH_APPEND_RETURN(out, cap, pos, &name_size, 1);
    FAITH_APPEND_RETURN(out, cap, pos, application->text, name_size);
    *size = pos;

    return FAITH_OK;
  }

  if (!application->sent_at_ms || application->sent_at_ms > INT64_MAX)
    return FAITH_ERR_INVALID;

  faith_group_packet_t packet = {.format = FAITH_GROUP_PLAINTEXT_V1,
                                 .kind = FAITH_GROUP_MESSAGE,
                                 .revision = session->group.epoch,
                                 .text = application->text,
                                 .text_size = application->text_size};
  memcpy(packet.conversation_id, session->id.bytes,
         sizeof(packet.conversation_id));
  memcpy(packet.message_id, application->message_id, sizeof(packet.message_id));
  for (size_t i = 0; i < session->group.tree.leaf_count; i++) {
    const faith_mls_leaf_t *leaf = &session->group.tree.leaves[i];
    if (leaf->size) {
      _FH_CHECK_RETURN(
          _mls_session_leaf_auth(leaf, &packet.members[packet.n_members]));
      packet.n_members++;
    }
  }

  FAITH_APPEND_RETURN(out, cap, pos, sender.bytes, sizeof(sender.bytes));
  size_t packet_size;
  _FH_CHECK_RETURN(
      faith_group_encode(out + pos, cap - pos, &packet_size, &packet));
  pos += packet_size;
  FAITH_ENCODE_U64_BE_RETURN(out, cap, pos, application->sent_at_ms);
  *size = pos;

  return FAITH_OK;
}

static faith_status_code_t _mls_session_now(uint64_t *out) {
  time_t now = time(NULL);
  if (!out || now < 0)
    return FAITH_ERR_IO;

  *out = (uint64_t)now;
  return FAITH_OK;
}

static bool _mls_session_roster_has(const faith_group_packet_t *packet,
                                    const faith_auth_id_t      *auth) {
  for (size_t i = 0; i < packet->n_members; i++)
    if (!memcmp(packet->members[i].bytes, auth->bytes, sizeof(auth->bytes)))
      return true;

  return false;
}

static faith_status_code_t _mls_session_leaf_auth(const faith_mls_leaf_t *leaf,
                                                  faith_auth_id_t        *out) {
  if (!leaf || !out || leaf->size > sizeof(leaf->wire) ||
      leaf->credential_size != FAITH_MLS_CREDENTIAL_IDENTITY_SIZE ||
      leaf->credential_offset > leaf->size ||
      leaf->credential_size > leaf->size - leaf->credential_offset)
    return FAITH_ERR_INVALID;

  memcpy(out->bytes, leaf->wire + leaf->credential_offset, sizeof(out->bytes));

  return FAITH_OK;
}

static faith_status_code_t _mls_session_write_all(int fd, const uint8_t *data,
                                                  size_t size) {
  size_t offset = 0;
  while (offset < size) {
    ssize_t written = write(fd, data + offset, size - offset);
    if (written < 0 && errno == EINTR)
      continue;
    if (written <= 0)
      return FAITH_ERR_IO;
    offset += (size_t)written;
  }

  return FAITH_OK;
}

static faith_status_code_t _mls_session_read_all(int fd, uint8_t *data,
                                                 size_t size) {
  size_t offset = 0;
  while (offset < size) {
    ssize_t received = read(fd, data + offset, size - offset);
    if (received < 0 && errno == EINTR)
      continue;
    if (received <= 0)
      return FAITH_ERR_IO;
    offset += (size_t)received;
  }

  return FAITH_OK;
}

static faith_status_code_t _mls_session_store_key(
    const uint8_t identity_private[FAITH_ED25519_PRIVATE_KEY_SIZE],
    uint8_t       out[32]) {
  static const uint8_t label[] = "Faith MLS local state v1";
  uint8_t      input[FAITH_ED25519_PRIVATE_KEY_SIZE + sizeof(label) - 1];
  unsigned int size = 0;
  memcpy(input, identity_private, FAITH_ED25519_PRIVATE_KEY_SIZE);
  memcpy(input + FAITH_ED25519_PRIVATE_KEY_SIZE, label, sizeof(label) - 1);

  int ok =
      EVP_Digest(input, sizeof(input), out, &size, EVP_sha256(), NULL) == 1 &&
      size == 32;
  OPENSSL_cleanse(input, sizeof(input));
  return ok ? FAITH_OK : FAITH_ERR_SSL;
}

static faith_status_code_t _mls_session_seal(const uint8_t  key[32],
                                             const uint8_t  header[28],
                                             const uint8_t *plain,
                                             size_t plain_size, uint8_t *cipher,
                                             uint8_t tag[16]) {
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx)
    return FAITH_ERR_NOMEM;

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

  return ok ? FAITH_OK : FAITH_ERR_SSL;
}

static faith_status_code_t
_mls_session_open(const uint8_t key[32], const uint8_t header[28],
                  const uint8_t *cipher, size_t cipher_size,
                  const uint8_t tag[16], uint8_t *plain) {
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx)
    return FAITH_ERR_NOMEM;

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

  return ok ? FAITH_OK : FAITH_ERR_UNAUTHORIZED;
}

static faith_status_code_t
_mls_session_validate_state(const faith_mls_session_t *items, size_t count,
                            const faith_mls_join_entry_t *keys,
                            size_t                        key_count) {
  if (count > FAITH_MLS_SESSIONS_MAX || key_count > FAITH_MLS_JOIN_KEYS_MAX)
    return FAITH_ERR_INVALID;

  for (size_t i = 0; i < count; i++) {
    const faith_mls_session_t *session = &items[i];
    if (session->proposal_count > FAITH_MLS_PROPOSALS_MAX ||
        session->staged_proposal_count > FAITH_MLS_PROPOSALS_MAX ||
        session->last_commit_size > sizeof(session->last_commit) ||
        session->deferred_target_count > FAITH_GROUP_MAX_TARGETS ||
        session->deferred_group.n_members > FAITH_GROUP_MAX_MEMBERS ||
        session->deferred_group.text_size > FAITH_GROUP_MAX_TEXT ||
        session->deferred_group.text != NULL)
      return FAITH_ERR_INVALID;

    for (size_t j = 0; j < session->proposal_count; j++) {
      const faith_mls_proposal_t *proposal = &session->proposals[j];
      if (proposal->type == FH_MLS_PROPOSAL_ADD) {
        faith_mls_keypackage_t package;
        _FH_CHECK_RETURN(faith_mls_keypackage_decode(
            proposal->body.package, proposal->package_size, &package));
      }
    }

    if (session->pending_commit &&
        (!session->staged.commit.size ||
         session->staged.commit.size > sizeof(session->staged.commit.data) ||
         session->staged.next.epoch != session->group.epoch + 1 ||
         !session->staged.next.tree.leaf_count ||
         faith_mls_tree_validate(&session->staged.next.tree) != FAITH_OK))
      return FAITH_ERR_INVALID;

    if (session->has_update &&
        (!session->update_message.size ||
         session->update_message.size > sizeof(session->update_message.data)))
      return FAITH_ERR_INVALID;

    if (session->group.tree.leaf_count &&
        faith_mls_tree_validate(&session->group.tree) != FAITH_OK)
      return FAITH_ERR_INVALID;

    if (session->active && (!session->group.tree.leaf_count ||
                            memcmp(session->id.bytes, session->group.id.bytes,
                                   sizeof(session->id.bytes))))
      return FAITH_ERR_INVALID;

    for (size_t j = i + 1; j < count; j++)
      if (!memcmp(session->id.bytes, items[j].id.bytes,
                  sizeof(session->id.bytes)))
        return FAITH_ERR_INVALID;
  }

  for (size_t i = 0; i < key_count; i++) {
    uint8_t ref[FAITH_MLS_KEYPACKAGE_REF_SIZE];
    if (faith_mls_keypackage_reference(keys[i].key.package,
                                       sizeof(keys[i].key.package),
                                       ref) != FAITH_OK ||
        CRYPTO_memcmp(ref, keys[i].ref, sizeof(ref)))
      return FAITH_ERR_INVALID;
  }

  return FAITH_OK;
}

static faith_status_code_t
_mls_session_save_locked(faith_mls_sessions_t *sessions) {
  if (!sessions->store_enabled)
    return FAITH_OK;

  size_t plain_size = 5 * sizeof(uint32_t);
  if (sessions->count > (SIZE_MAX - plain_size) / sizeof(*sessions->items))
    return FAITH_ERR_OVERFLOW;
  plain_size += sessions->count * sizeof(*sessions->items);
  if (sessions->join_key_count >
      (SIZE_MAX - plain_size) / sizeof(*sessions->join_keys))
    return FAITH_ERR_OVERFLOW;
  plain_size += sessions->join_key_count * sizeof(*sessions->join_keys);
  if (plain_size > FAITH_MLS_STORE_MAX || plain_size > UINT32_MAX)
    return FAITH_ERR_TOO_LARGE;

  uint8_t *plain = malloc(plain_size);
  uint8_t *file = malloc(28 + plain_size + 16);
  if (!plain || !file) {
    free(plain);
    free(file);
    return FAITH_ERR_NOMEM;
  }

  uint32_t metadata[5] = {
      3, sizeof(faith_mls_session_t), sizeof(faith_mls_join_entry_t),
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
  faith_status_code_t rc =
      RAND_bytes(header + 16, 12) == 1
          ? _mls_session_seal(sessions->store_key, header, plain, plain_size,
                              file + 28, file + 28 + plain_size)
          : FAITH_ERR_SSL;
  OPENSSL_cleanse(plain, plain_size);
  free(plain);
  if (rc != FAITH_OK) {
    OPENSSL_cleanse(file, 28 + plain_size + 16);
    free(file);
    return rc;
  }

  uint8_t suffix[4];
  char    temporary[PATH_MAX];
  if (RAND_bytes(suffix, sizeof(suffix)) != 1) {
    OPENSSL_cleanse(file, 28 + plain_size + 16);
    free(file);
    return FAITH_ERR_SSL;
  }
  int name_size =
      snprintf(temporary, sizeof(temporary), "%s.tmp.%ld.%02x%02x%02x%02x",
               sessions->store_path, (long)getpid(), suffix[0], suffix[1],
               suffix[2], suffix[3]);
  if (name_size < 0 || (size_t)name_size >= sizeof(temporary)) {
    OPENSSL_cleanse(file, 28 + plain_size + 16);
    free(file);
    return FAITH_ERR_TOO_LARGE;
  }

  int fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                0600);
  if (fd < 0)
    rc = FAITH_ERR_IO;
  else {
    rc = _mls_session_write_all(fd, file, 28 + plain_size + 16);
    if (rc == FAITH_OK && fsync(fd) != 0)
      rc = FAITH_ERR_IO;
    if (close(fd) != 0 && rc == FAITH_OK)
      rc = FAITH_ERR_IO;
    if (rc == FAITH_OK && rename(temporary, sessions->store_path) != 0)
      rc = FAITH_ERR_IO;
    if (rc != FAITH_OK)
      unlink(temporary);
  }

  if (rc == FAITH_OK) {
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
      rc = FAITH_ERR_IO;
    if (dirfd >= 0)
      close(dirfd);
  }

  OPENSSL_cleanse(file, 28 + plain_size + 16);
  free(file);
  return rc;
}

static faith_status_code_t
_mls_session_upgrade_group(faith_mls_group_t *group) {
  if (!faith_mls_group_active(group))
    return FAITH_OK;

  uint8_t epoch[FAITH_MLS_KEY_SIZE];
  memcpy(epoch, group->init_secret, sizeof(epoch));
  faith_status_code_t rc = faith_mls_group_set_epoch_keys(group, epoch);
  OPENSSL_cleanse(epoch, sizeof(epoch));

  return rc;
}

static faith_status_code_t _mls_session_upgrade(faith_mls_session_t *session,
                                                const uint8_t       *legacy,
                                                uint8_t              version) {
  const size_t proposals = offsetof(faith_mls_session_t, proposals);
  const size_t tail = proposals + sizeof(session->proposals);
  uint8_t     *out = (uint8_t *)session;
  size_t       legacy_proposals = proposals;
  size_t       end = sizeof(*session);
  if (version == 1) {
    /* the v1 file did not have the groups' application state or ready epochs */
    const size_t first =
        offsetof(faith_mls_session_t, group) + FH_MLS_LEGACY_GROUP_SIZE;
    const size_t second = offsetof(faith_mls_session_t, staged) +
                          offsetof(faith_mls_commit_t, next) +
                          FH_MLS_LEGACY_GROUP_SIZE;
    memcpy(out, legacy, first);
    memcpy(out + first + FH_MLS_GROUP_GROWTH, legacy + first,
           second - first - FH_MLS_GROUP_GROWTH);
    memcpy(out + second + FH_MLS_GROUP_GROWTH,
           legacy + second - FH_MLS_GROUP_GROWTH,
           proposals - second - FH_MLS_GROUP_GROWTH);
    legacy_proposals -= 2 * FH_MLS_GROUP_GROWTH;
    end = offsetof(faith_mls_session_t, ready_epoch);
  } else {
    memcpy(out, legacy, proposals);
  }

  const size_t legacy_tail =
      legacy_proposals +
      FAITH_MLS_PROPOSALS_MAX * sizeof(faith_mls_legacy_proposal_t);
  memcpy(out + tail, legacy + legacy_tail, end - tail);
  if (session->proposal_count > FAITH_MLS_PROPOSALS_MAX)
    return FAITH_ERR_INVALID;

  for (size_t i = 0; i < session->proposal_count; i++) {
    faith_mls_proposal_t *proposal = &session->proposals[i];
    const size_t          size = sizeof(faith_mls_legacy_proposal_t);
    memcpy(proposal, legacy + legacy_proposals + i * size, size);
    proposal->package_size = proposal->type == FH_MLS_PROPOSAL_ADD
                                 ? FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE
                                 : 0;
  }

  if (version == 2)
    return FAITH_OK;

  if (session->active) {
    _FH_CHECK_RETURN(_mls_session_upgrade_group(&session->group));
    session->ready_epoch = session->group.epoch + 1;
  }

  return session->pending_commit
             ? _mls_session_upgrade_group(&session->staged.next)
             : FAITH_OK;
}

static faith_status_code_t
_mls_session_load_locked(faith_mls_sessions_t *sessions) {
  if (!sessions->store_enabled)
    return FAITH_OK;

  int fd = open(sessions->store_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return errno == ENOENT ? FAITH_OK : FAITH_ERR_IO;

  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
      (st.st_mode & 077) || st.st_size < 44 ||
      (uint64_t)st.st_size > FAITH_MLS_STORE_MAX + 44) {
    close(fd);
    return FAITH_ERR_UNAUTHORIZED;
  }

  size_t   file_size = (size_t)st.st_size;
  uint8_t *file = malloc(file_size);
  if (!file) {
    close(fd);
    return FAITH_ERR_NOMEM;
  }

  faith_status_code_t rc = _mls_session_read_all(fd, file, file_size);
  close(fd);
  if (rc != FAITH_OK)
    goto cleanup;

  uint32_t plain_size = ((uint32_t)file[12] << 24) |
                        ((uint32_t)file[13] << 16) | ((uint32_t)file[14] << 8) |
                        file[15];
  if (memcmp(file, "FMLSST01", 8) || file[8] || file[9] || file[10] ||
      file[11] < 1 || file[11] > 3 || plain_size != file_size - 44 ||
      plain_size < 5 * sizeof(uint32_t)) {
    rc = FAITH_ERR_INVALID;
    goto cleanup;
  }

  uint8_t *plain = malloc(plain_size);
  if (!plain) {
    rc = FAITH_ERR_NOMEM;
    goto cleanup;
  }
  rc = _mls_session_open(sessions->store_key, file, file + 28, plain_size,
                         file + 28 + plain_size, plain);
  if (rc != FAITH_OK) {
    OPENSSL_cleanse(plain, plain_size);
    free(plain);
    goto cleanup;
  }

  uint32_t metadata[5];
  memcpy(metadata, plain, sizeof(metadata));
  size_t       expected = sizeof(metadata);
  const size_t record_size = file[11] == 1   ? FH_MLS_LEGACY_SESSION_SIZE
                             : file[11] == 2 ? FH_MLS_V2_SESSION_SIZE
                                             : sizeof(faith_mls_session_t);
  if (metadata[0] != file[11] || metadata[1] != record_size ||
      metadata[2] != sizeof(faith_mls_join_entry_t) ||
      metadata[3] > FAITH_MLS_SESSIONS_MAX ||
      metadata[4] > FAITH_MLS_JOIN_KEYS_MAX ||
      metadata[3] > (SIZE_MAX - expected) / record_size) {
    rc = FAITH_ERR_INVALID;
  } else {
    expected += metadata[3] * record_size;
    if (metadata[4] > (SIZE_MAX - expected) / sizeof(faith_mls_join_entry_t))
      rc = FAITH_ERR_INVALID;
    else
      expected += metadata[4] * sizeof(faith_mls_join_entry_t);
  }

  faith_mls_session_t    *items = NULL;
  faith_mls_join_entry_t *keys = NULL;
  if (rc == FAITH_OK && expected != plain_size)
    rc = FAITH_ERR_INVALID;
  if (rc == FAITH_OK && metadata[3]) {
    items = calloc(metadata[3], sizeof(*items));
    if (!items)
      rc = FAITH_ERR_NOMEM;
  }
  if (rc == FAITH_OK && metadata[4]) {
    keys = malloc(metadata[4] * sizeof(*keys));
    if (!keys)
      rc = FAITH_ERR_NOMEM;
  }
  if (rc == FAITH_OK) {
    size_t offset = sizeof(metadata);
    if (file[11] < 3) {
      for (size_t i = 0; i < metadata[3] && rc == FAITH_OK; i++)
        rc = _mls_session_upgrade(&items[i], plain + offset + i * record_size,
                                  file[11]);
    } else if (metadata[3]) {
      memcpy(items, plain + offset, metadata[3] * record_size);
    }

    offset += metadata[3] * record_size;
    if (metadata[4])
      memcpy(keys, plain + offset, metadata[4] * sizeof(*keys));
    if (rc == FAITH_OK)
      rc = _mls_session_validate_state(items, metadata[3], keys, metadata[4]);
  }

  if (rc == FAITH_OK) {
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

faith_status_code_t faith_mls_sessions_create(faith_mls_sessions_t **out) {
  if (!out)
    return FAITH_ERR_INVALID;

  *out = calloc(1, sizeof(**out));
  if (!*out)
    return FAITH_ERR_NOMEM;

  if (pthread_mutex_init(&(*out)->lock, NULL) != 0) {
    free(*out);
    *out = NULL;
    return FAITH_ERR_THREAD;
  }

  return FAITH_OK;
}

faith_status_code_t faith_mls_sessions_storage(
    faith_mls_sessions_t *sessions, const char *path,
    const uint8_t identity_private[FAITH_ED25519_PRIVATE_KEY_SIZE]) {
  if (!sessions || !identity_private)
    return FAITH_ERR_INVALID;
  if (!path)
    return FAITH_OK;

  size_t path_size = strnlen(path, sizeof(sessions->store_path));
  if (!path_size || path_size == sizeof(sessions->store_path))
    return FAITH_ERR_TOO_LARGE;

  pthread_mutex_lock(&sessions->lock);
  memcpy(sessions->store_path, path, path_size + 1);
  faith_status_code_t rc =
      _mls_session_store_key(identity_private, sessions->store_key);
  if (rc == FAITH_OK) {
    sessions->store_enabled = true;
    rc = _mls_session_load_locked(sessions);
  }
  pthread_mutex_unlock(&sessions->lock);

  return rc;
}

faith_status_code_t faith_mls_sessions_reconnect(faith_mls_sessions_t *sessions,
                                                 faith_client_t       *client) {
  if (!sessions || !client)
    return FAITH_ERR_INVALID;

  faith_status_code_t rc = FAITH_OK;
  pthread_mutex_lock(&sessions->lock);
  for (size_t i = 0; i < sessions->count && rc == FAITH_OK; i++) {
    faith_mls_session_t *session = &sessions->items[i];
    session->announcing_epoch = 0;
    if (session->pending_commit) {
      rc = _mls_session_send(client, FAITH_COMMAND_MLS_COMMIT, &session->id,
                             session->staged.commit.data,
                             session->staged.commit.size);
    } else if (session->last_welcome.size &&
               session->ready_epoch != session->group.epoch + 1) {
      rc = _mls_session_send(client, FAITH_COMMAND_MLS_WELCOME, &session->id,
                             session->last_welcome.data,
                             session->last_welcome.size);
    } else if (session->has_update) {
      rc = _mls_session_send(client, FAITH_COMMAND_MLS_PROPOSAL, &session->id,
                             session->update_message.data,
                             session->update_message.size);
    } else {
      rc = _mls_session_announce(sessions, session, client);
    }
  }

  pthread_mutex_unlock(&sessions->lock);
  return rc;
}

faith_status_code_t
faith_mls_sessions_keypackage_add(faith_mls_sessions_t       *sessions,
                                  const faith_mls_join_key_t *key) {
  if (!sessions || !key)
    return FAITH_ERR_INVALID;

  faith_mls_join_entry_t entry = {0};
  entry.key = *key;
  _FH_CHECK_RETURN(faith_mls_keypackage_reference(
      key->package, sizeof(key->package), entry.ref));

  pthread_mutex_lock(&sessions->lock);
  for (size_t i = 0; i < sessions->join_key_count; i++)
    if (!CRYPTO_memcmp(sessions->join_keys[i].ref, entry.ref,
                       sizeof(entry.ref))) {
      pthread_mutex_unlock(&sessions->lock);
      OPENSSL_cleanse(&entry, sizeof(entry));
      return FAITH_OK;
    }

  if (sessions->join_key_count == FAITH_MLS_JOIN_KEYS_MAX) {
    pthread_mutex_unlock(&sessions->lock);
    OPENSSL_cleanse(&entry, sizeof(entry));
    return FAITH_ERR_TOO_LARGE;
  }

  faith_mls_join_entry_t *keys =
      realloc(sessions->join_keys,
              (sessions->join_key_count + 1) * sizeof(*sessions->join_keys));
  if (!keys) {
    pthread_mutex_unlock(&sessions->lock);
    OPENSSL_cleanse(&entry, sizeof(entry));
    return FAITH_ERR_NOMEM;
  }

  sessions->join_keys = keys;
  keys[sessions->join_key_count++] = entry;
  faith_status_code_t rc = _mls_session_save_locked(sessions);
  if (rc != FAITH_OK) {
    sessions->join_key_count--;
    OPENSSL_cleanse(&keys[sessions->join_key_count], sizeof(*keys));
  }
  pthread_mutex_unlock(&sessions->lock);
  OPENSSL_cleanse(&entry, sizeof(entry));
  return rc;
}

faith_status_code_t faith_mls_sessions_keypackage_get(
    faith_mls_sessions_t *sessions,
    const uint8_t         ref[FAITH_MLS_KEYPACKAGE_REF_SIZE],
    faith_mls_join_key_t *out) {
  if (!sessions || !ref || !out)
    return FAITH_ERR_INVALID;

  faith_status_code_t rc = FAITH_ERR_NOT_FOUND;
  pthread_mutex_lock(&sessions->lock);
  for (size_t i = 0; i < sessions->join_key_count; i++)
    if (!CRYPTO_memcmp(sessions->join_keys[i].ref, ref,
                       FAITH_MLS_KEYPACKAGE_REF_SIZE)) {
      *out = sessions->join_keys[i].key;
      rc = FAITH_OK;
      break;
    }
  pthread_mutex_unlock(&sessions->lock);
  return rc;
}

faith_status_code_t faith_mls_sessions_keypackage_discard(
    faith_mls_sessions_t *sessions,
    const uint8_t         ref[FAITH_MLS_KEYPACKAGE_REF_SIZE]) {
  if (!sessions || !ref)
    return FAITH_ERR_INVALID;

  pthread_mutex_lock(&sessions->lock);
  size_t index = sessions->join_key_count;
  for (size_t i = 0; i < sessions->join_key_count; i++)
    if (!CRYPTO_memcmp(sessions->join_keys[i].ref, ref,
                       FAITH_MLS_KEYPACKAGE_REF_SIZE)) {
      index = i;
      break;
    }

  if (index == sessions->join_key_count) {
    pthread_mutex_unlock(&sessions->lock);
    return FAITH_ERR_NOT_FOUND;
  }

  faith_mls_join_entry_t removed = sessions->join_keys[index];
  memmove(sessions->join_keys + index, sessions->join_keys + index + 1,
          (sessions->join_key_count - index - 1) *
              sizeof(*sessions->join_keys));
  sessions->join_key_count--;
  OPENSSL_cleanse(&sessions->join_keys[sessions->join_key_count],
                  sizeof(*sessions->join_keys));
  faith_status_code_t rc = _mls_session_save_locked(sessions);
  if (rc != FAITH_OK) {
    memmove(sessions->join_keys + index + 1, sessions->join_keys + index,
            (sessions->join_key_count - index) * sizeof(*sessions->join_keys));
    sessions->join_keys[index] = removed;
    sessions->join_key_count++;
  }
  OPENSSL_cleanse(&removed, sizeof(removed));
  pthread_mutex_unlock(&sessions->lock);
  return rc;
}

faith_status_code_t faith_mls_sessions_enable(
    faith_mls_sessions_t *sessions, const faith_conversation_id_t *conversation,
    const faith_auth_id_t *inviter, bool disclose_username) {
  if (!sessions || !conversation)
    return FAITH_ERR_INVALID;

  pthread_mutex_lock(&sessions->lock);
  faith_mls_session_t *session =
      _mls_session_find(sessions, conversation, true);
  if (!session) {
    pthread_mutex_unlock(&sessions->lock);
    return FAITH_ERR_NOMEM;
  }

  if (inviter) {
    if (session->has_inviter &&
        !faith_client_id_equal(session->inviter, *inviter)) {
      pthread_mutex_unlock(&sessions->lock);
      return FAITH_ERR_UNAUTHORIZED;
    }

    session->inviter = *inviter;
    session->has_inviter = true;
  }

  session->enabled = true;
  session->disclose_username |= disclose_username;
  faith_status_code_t rc = _mls_session_save_locked(sessions);
  pthread_mutex_unlock(&sessions->lock);

  return rc;
}

bool faith_mls_sessions_enabled(faith_mls_sessions_t          *sessions,
                                const faith_conversation_id_t *conversation) {
  pthread_mutex_lock(&sessions->lock);
  const faith_mls_session_t *session =
      _mls_session_find(sessions, conversation, false);
  const bool enabled = session && session->enabled;
  pthread_mutex_unlock(&sessions->lock);

  return enabled;
}

faith_status_code_t
faith_mls_sessions_set_username(faith_mls_sessions_t *sessions,
                                const char           *username) {
  size_t size = username ? strnlen(username, FAITH_USERNAME_MAX + 1) : 0;
  if (!sessions || !faith_username_valid(username, size))
    return FAITH_ERR_INVALID;

  pthread_mutex_lock(&sessions->lock);
  if (size)
    memcpy(sessions->username, username, size);

  sessions->username[size] = 0;
  pthread_mutex_unlock(&sessions->lock);

  return FAITH_OK;
}

faith_status_code_t faith_mls_sessions_epoch_ready(
    faith_mls_sessions_t *sessions, faith_client_t *client,
    const faith_conversation_id_t *conversation, uint64_t epoch, bool *ready) {
  *ready = false;
  pthread_mutex_lock(&sessions->lock);
  faith_mls_session_t *session =
      _mls_session_find(sessions, conversation, false);
  faith_status_code_t rc = FAITH_OK;
  if (session && session->enabled && faith_mls_group_active(&session->group) &&
      session->group.epoch == epoch) {
    session->ready_epoch = epoch + 1;
    rc = _mls_session_save_locked(sessions);
    if (rc == FAITH_OK)
      rc = _mls_session_announce(sessions, session, client);

    if (rc == FAITH_OK)
      rc = _mls_session_process_queued(sessions, session, client);

    if (rc == FAITH_OK)
      rc = _mls_session_finish_pending_group(sessions, session, client);

    *ready = rc == FAITH_OK && !session->pending_commit;
  }

  pthread_mutex_unlock(&sessions->lock);

  return rc;
}

faith_status_code_t faith_mls_sessions_deliver(
    faith_mls_sessions_t *sessions, faith_client_t *client,
    const faith_group_packet_t *packet, const faith_auth_id_t *targets,
    size_t count, bool *handled) {
  faith_conversation_id_t conversation;
  memcpy(conversation.bytes, packet->conversation_id,
         sizeof(conversation.bytes));

  pthread_mutex_lock(&sessions->lock);
  faith_mls_session_t *session =
      _mls_session_find(sessions, &conversation, false);
  *handled = session && session->enabled;
  faith_status_code_t rc = FAITH_OK;
  if (!*handled)
    goto done;

  if (packet->format != FAITH_GROUP_PLAINTEXT_V1 || !packet->n_members ||
      count != packet->n_members || count > FAITH_GROUP_MAX_MEMBERS) {
    rc = FAITH_ERR_INVALID;
    goto done;
  }

  if (session->active && !faith_mls_group_active(&session->group)) {
    rc = FAITH_ERR_UNAUTHORIZED;
    goto done;
  }

  if (!session->active || session->pending_commit ||
      session->ready_epoch != session->group.epoch + 1) {
    rc = FAITH_ERR_INCOMPLETE;
    goto done;
  }

  size_t members = 0;
  for (size_t i = 0; i < session->group.tree.leaf_count; i++) {
    const faith_mls_leaf_t *leaf = &session->group.tree.leaves[i];
    if (!leaf->size)
      continue;

    faith_auth_id_t auth;
    rc = _mls_session_leaf_auth(leaf, &auth);
    if (rc != FAITH_OK)
      goto done;

    bool target = false;
    for (size_t j = 0; j < count; j++)
      if (faith_client_id_equal(auth, targets[j]))
        target = true;

    if (!target || !_mls_session_roster_has(packet, &auth)) {
      rc = FAITH_ERR_INCOMPLETE;
      goto done;
    }

    members++;
  }

  if (members != count) {
    rc = FAITH_ERR_INCOMPLETE;
    goto done;
  }

  struct timespec now;
  if (clock_gettime(CLOCK_REALTIME, &now) != 0 || now.tv_sec <= 0) {
    rc = FAITH_ERR_IO;
    goto done;
  }

  faith_mls_application_t application = {
      .kind = FAITH_MLS_APPLICATION_CHAT,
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

faith_status_code_t faith_mls_sessions_application_event(
    faith_mls_sessions_t *sessions, faith_client_t *client, uint64_t sequence,
    const faith_mls_message_wrapper_t *wrapper, bool *handled) {
  *handled = false;
  pthread_mutex_lock(&sessions->lock);
  faith_mls_session_t *session =
      _mls_session_find(sessions, &wrapper->conversation_id, false);
  faith_status_code_t rc = FAITH_OK;
  if (session && session->enabled && faith_mls_group_active(&session->group)) {
    faith_mls_private_content_t   content;
    faith_mls_application_state_t state;
    faith_mls_span_t        wire = {wrapper->message, wrapper->message_size};
    faith_mls_application_t application;
    uint8_t        data[FAITH_GROUP_EVENT_SENDER_SIZE + FAITH_GROUP_MAX_PACKET +
                 FAITH_GROUP_EVENT_TIMESTAMP_SIZE];
    size_t         size = 0;
    uint8_t        digest[FAITH_MLS_KEY_SIZE];
    const uint64_t epoch = session->group.epoch;
    faith_mls_echo_t **slot = NULL;
    rc = faith_mls_digest(wire.data, wire.size, digest);
    if (rc == FAITH_OK)
      slot = _mls_session_find_echo(sessions, &wrapper->conversation_id, epoch,
                                    digest);

    const bool own_echo = slot != NULL;
    if (own_echo) {
      content.sender = session->group.local.leaf;
      content.size = (*slot)->size;
      memcpy(content.data, (*slot)->data, content.size);
    } else {
      state = session->group.application;
      rc = faith_mls_private_open(&session->group, &state, wire, &content);
    }

    if (rc == FAITH_OK)
      rc = faith_mls_application_decode(content.data, content.size,
                                        &application);

    if (rc == FAITH_OK)
      rc = _mls_session_application_data(session, &content, &application, data,
                                         sizeof(data), &size);

    if (rc == FAITH_OK) {
      *handled = true;
      const uint32_t type = application.kind == FAITH_MLS_APPLICATION_CHAT
                                ? FAITH_CLIENT_AUTHENTICATED_CHAT_EVENT
                                : FAITH_EVENT_CONVERSATION_USERNAMES;
      const uint32_t local_leaf = session->group.local.leaf;
      const uint64_t saved_generation =
          session->group.application.ratchets[local_leaf].generation;
      const bool announced =
          own_echo && type == FAITH_EVENT_CONVERSATION_USERNAMES;

      /* the app can send from its store callback, so let it run unlocked */
      pthread_mutex_unlock(&sessions->lock);
      rc = _faith_client_publish_mls_application(
          client, &wrapper->conversation_id, sequence, type, data, size);
      pthread_mutex_lock(&sessions->lock);

      if (rc == FAITH_OK) {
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
                faith_mls_private_open(&session->group, &state, wire, &content);
          }

          if (rc == FAITH_OK)
            session->group.application = state;
        }

        if (announced)
          session->announced_epoch = epoch + 1;

        rc = !own_echo || announced ? _mls_session_save_locked(sessions)
                                    : FAITH_OK;
      }
    } else {
      /* a bad application frame should not stop the rest of the event stream */
      rc = FAITH_OK;
    }

    OPENSSL_cleanse(data, size);
    OPENSSL_cleanse(&content, sizeof(content));
    OPENSSL_cleanse(&state, sizeof(state));
  }

  pthread_mutex_unlock(&sessions->lock);

  return rc;
}

void faith_mls_sessions_destroy(faith_mls_sessions_t *sessions) {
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
  for (size_t i = 0; i < FAITH_MLS_PENDING_ECHOES_MAX; i++)
    _mls_session_free_echo(sessions->echoes[i]);

  pthread_mutex_destroy(&sessions->lock);
  OPENSSL_cleanse(sessions, sizeof(*sessions));
  free(sessions);
}

faith_status_code_t faith_mls_sessions_group_event(
    faith_mls_sessions_t *sessions, faith_client_t *client,
    const faith_group_packet_t *packet, bool enabled) {
  if (!sessions || !client || !packet)
    return FAITH_ERR_INVALID;

  pthread_mutex_lock(&sessions->lock);
  faith_conversation_id_t id;
  memcpy(id.bytes, packet->conversation_id, sizeof(id.bytes));
  faith_mls_session_t *session = _mls_session_find(sessions, &id, false);
  if (!session) {
    pthread_mutex_unlock(&sessions->lock);
    return FAITH_OK;
  }

  if (packet->kind == FAITH_GROUP_CREATE && !session->active) {
    if (session->has_inviter &&
        !faith_client_id_equal(session->inviter, packet->members[0])) {
      pthread_mutex_unlock(&sessions->lock);
      return FAITH_ERR_UNAUTHORIZED;
    }

    session->enabled |= enabled;
    session->inviter = packet->members[0];
    session->has_inviter = true;
    faith_auth_id_t     own;
    faith_device_id_t   device;
    faith_status_code_t rc = faith_client_identity(client, &own, &device);
    if (rc != FAITH_OK) {
      pthread_mutex_unlock(&sessions->lock);
      return rc;
    }

    if (session->enabled &&
        !memcmp(own.bytes, session->inviter.bytes, sizeof(own.bytes))) {
      uint64_t now;
      rc = _mls_session_now(&now);
      faith_mls_join_key_t key = {0};
      faith_mls_group_t    group;
      if (rc == FAITH_OK)
        rc = faith_mls_join_key_generate(&own, &device, now - 60,
                                         now + 7 * 24 * 60 * 60, &key);
      if (rc == FAITH_OK)
        rc = faith_mls_group_create(&id, &key, &group);
      OPENSSL_cleanse(&key, sizeof(key));
      if (rc != FAITH_OK) {
        pthread_mutex_unlock(&sessions->lock);
        return rc;
      }

      session->group = group;
      OPENSSL_cleanse(&group, sizeof(group));
      session->active = true;
      session->ready_epoch = 1;
      rc = _mls_session_process_queued(sessions, session, client);
      if (rc == FAITH_OK)
        rc = _mls_session_save_locked(sessions);
      pthread_mutex_unlock(&sessions->lock);
      return rc;
    }
  }

  faith_status_code_t rc = _mls_session_save_locked(sessions);
  pthread_mutex_unlock(&sessions->lock);
  return rc;
}

faith_status_code_t faith_mls_sessions_message_event(
    faith_mls_sessions_t *sessions, faith_client_t *client,
    faith_event_codec_type_t type, const faith_mls_message_wrapper_t *wrapper) {
  if (!sessions || !client || !wrapper)
    return FAITH_ERR_INVALID;

  pthread_mutex_lock(&sessions->lock);
  faith_mls_session_t *session = _mls_session_find(
      sessions, &wrapper->conversation_id,
      type == FAITH_EVENT_MLS_KEYPACKAGE || type == FAITH_EVENT_MLS_WELCOME);
  if (!session) {
    pthread_mutex_unlock(&sessions->lock);
    return type == FAITH_EVENT_MLS_APPLICATION ||
                   type == FAITH_EVENT_MLS_GROUP_INFO
               ? FAITH_OK
               : FAITH_ERR_NOT_FOUND;
  }

  faith_status_code_t rc;
  uint8_t             consumed_ref[FAITH_MLS_KEYPACKAGE_REF_SIZE] = {0};
  bool                consumed_keypackage = false;
  if (type == FAITH_EVENT_MLS_KEYPACKAGE) {
    rc = _mls_session_keypackage(
        sessions, session, client,
        (faith_mls_span_t){wrapper->message, wrapper->message_size});
  } else if (type == FAITH_EVENT_MLS_PROPOSAL) {
    rc = _mls_session_proposal(
        sessions, session, client,
        (faith_mls_span_t){wrapper->message, wrapper->message_size});
  } else if (type == FAITH_EVENT_MLS_COMMIT) {
    rc = _mls_session_commit(sessions, session, client, wrapper);
  } else if (type == FAITH_EVENT_MLS_WELCOME) {
    rc = _mls_session_welcome(sessions, session, wrapper, consumed_ref);
    consumed_keypackage = rc == FAITH_OK;
  } else {
    rc = FAITH_OK;
  }

  if (rc == FAITH_OK && type != FAITH_EVENT_MLS_APPLICATION &&
      type != FAITH_EVENT_MLS_GROUP_INFO)
    rc = _mls_session_save_locked(sessions);

  faith_mls_join_entry_t consumed = {0};
  size_t                 consumed_index = sessions->join_key_count;
  bool                   found_consumed = false;
  if (rc == FAITH_OK && consumed_keypackage) {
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
      rc = FAITH_ERR_INVALID;
    } else {
      rc = _mls_session_save_locked(sessions);
      if (rc != FAITH_OK) {
        memmove(sessions->join_keys + consumed_index + 1,
                sessions->join_keys + consumed_index,
                (sessions->join_key_count - consumed_index) *
                    sizeof(*sessions->join_keys));
        sessions->join_keys[consumed_index] = consumed;
        sessions->join_key_count++;
      }
    }
  }

  if (rc == FAITH_OK && consumed_keypackage)
    OPENSSL_cleanse(&consumed, sizeof(consumed));

  pthread_mutex_unlock(&sessions->lock);
  if (rc == FAITH_OK && consumed_keypackage)
    (void)_faith_client_mls_keypackage_discard(client, consumed_ref);
  OPENSSL_cleanse(&consumed, sizeof(consumed));
  return rc;
}

faith_status_code_t faith_mls_sessions_group_update(
    faith_mls_sessions_t *sessions, faith_client_t *client,
    const faith_group_packet_t *packet, const faith_auth_id_t *targets,
    size_t target_count, bool *handled) {
  if (!sessions || !client || !packet || !targets || !target_count ||
      target_count > FAITH_GROUP_MAX_TARGETS ||
      packet->n_members > FAITH_GROUP_MAX_MEMBERS ||
      packet->text_size > FAITH_GROUP_MAX_TEXT ||
      (packet->text_size && !packet->text) || !handled)
    return FAITH_ERR_INVALID;

  *handled = false;
  faith_conversation_id_t conversation;
  memcpy(conversation.bytes, packet->conversation_id,
         sizeof(conversation.bytes));

  pthread_mutex_lock(&sessions->lock);
  faith_mls_session_t *session =
      _mls_session_find(sessions, &conversation, false);
  if (!session || !session->enabled) {
    pthread_mutex_unlock(&sessions->lock);
    return FAITH_OK;
  }

  if (!session->active || session->group.local.leaf != 0) {
    pthread_mutex_unlock(&sessions->lock);
    return FAITH_ERR_UNAUTHORIZED;
  }

  faith_status_code_t rc =
      _mls_session_defer_group(session, packet, targets, target_count);
  if (rc == FAITH_OK)
    rc = _mls_session_finish_pending_group(sessions, session, client);
  if (rc == FAITH_OK)
    rc = _mls_session_save_locked(sessions);
  if (rc == FAITH_OK)
    *handled = true;

  pthread_mutex_unlock(&sessions->lock);
  return rc;
}
