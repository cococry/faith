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

typedef struct {
  uint8_t              ref[FAITH_MLS_KEYPACKAGE_REF_SIZE];
  faith_mls_join_key_t key;
} faith_mls_join_entry_t;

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
} faith_mls_session_t;

struct faith_mls_sessions {
  pthread_mutex_t         lock;
  faith_mls_session_t    *items;
  size_t                  count;
  faith_mls_join_entry_t *join_keys;
  size_t                  join_key_count;
  char                    store_path[PATH_MAX];
  uint8_t                 store_key[32];
  bool                    store_enabled;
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
  faith_mls_commit_t staged = {0};
  _FH_CHECK_RETURN(faith_mls_group_commit(&session->group, proposals, count,
                                          references, now, &staged));
  session->staged = staged;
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
  if (message.size != sizeof(proposal.body.package))
    return FAITH_ERR_INVALID;

  memcpy(proposal.body.package, message.data, message.size);
  _FH_CHECK_RETURN(faith_mls_keypackage_reference(proposal.body.package,
                                                  sizeof(proposal.body.package),
                                                  proposal.reference));
  faith_mls_leaf_t leaf;
  _FH_CHECK_RETURN(faith_mls_package_leaf(proposal.body.package, &leaf));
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
    session->active = true;
    memcpy(consumed_ref, delivery.changes[i].ref,
           FAITH_MLS_KEYPACKAGE_REF_SIZE);
    return FAITH_OK;
  }

  return FAITH_ERR_NOT_FOUND;
