#include "conversation.h"

#include <still-proto/codec/group.h>
#include <still-proto/codec/signatures.h>

#include "../db/device_repo.h"
#include "../delivery/events.h"
#include "dispatch.h"

#include <third_party/stb_ds.h>

typedef struct {
  bool                    uncertain;
  bool                    accepted;
  bool                    force;
  bool                    disclose;
  bool                    mls;
  uint64_t                client_id;
  still_auth_id_t         owner;
  still_auth_id_t         recipient;
  still_device_id_t       device;
  still_conversation_id_t conversation;
  still_command_id_t      command_id;
  still_command_type_t    type;
  uint8_t                 payload[STILL_CONVERSATION_REQUEST_EVENT_MAX];
  char                    username[STILL_USERNAME_MAX + 1];
  db_events_job_t        *events;
} conversation_job_t;

static bool _conversation_command(still_db_t *db, const char *sql);
static still_status_code_t _conversation_record_request(still_db_t         *db,
                                                        conversation_job_t *job,
                                                        bool *notify);
static still_status_code_t
_conversation_record_response(still_db_t *db, conversation_job_t *job,
                              bool *notify);
static still_status_code_t _conversation_queue_event(
    still_db_t *db, conversation_job_t *job, const still_auth_id_t *target,
    still_event_codec_type_t type, const uint8_t *payload, size_t size);
static still_status_code_t _conversation_disclose(still_db_t         *db,
                                                  conversation_job_t *job);
static still_status_code_t _conversation_run(still_db_t *db, void *data);
static void                _conversation_complete(void *owner, void *data,
                                                  still_status_code_t status);
static void                _conversation_destroy(void *data);
static still_status_code_t
_conversation_submit(server_state_t *s, client_conn_t *cl,
                     const still_envl_cts_command_t *cmd,
                     const still_auth_id_t          *peer);

static bool _conversation_command(still_db_t *db, const char *sql) {
  PGresult *res = PQexec(db->conn, sql);
  bool      ok = res && PQresultStatus(res) == PGRES_COMMAND_OK;
  PQclear(res);

  return ok;
}

static still_status_code_t _conversation_record_request(still_db_t         *db,
                                                        conversation_job_t *job,
                                                        bool *notify) {
  _ST_CHECK_RETURN(conv_claim(db, job->conversation.bytes, &job->owner,
                              &job->force, job->force || job->disclose,
                              job->mls ? &job->device : NULL));

  const char *values[] = {(const char *)job->conversation.bytes,
                          (const char *)job->recipient.bytes};
  const int   lengths[] = {STILL_CONVERSATION_ID_SIZE, STILL_AUTH_ID_SIZE};
  const int   formats[] = {1, 1};
  PGresult   *res = PQexecParams(
      db->conn,
      "INSERT INTO conversation_requests (conversation_id, recipient_id) "
        "VALUES ($1, $2) ON CONFLICT DO NOTHING RETURNING "
        "(SELECT disclosed_username FROM conversations WHERE conversation_id = "
        "$1)",
      2, NULL, values, lengths, formats, 0);
  still_status_code_t rc = STILL_ERR_IO;

  if (res && PQresultStatus(res) == PGRES_TUPLES_OK) {
    *notify = PQntuples(res) == 1;
    rc = STILL_OK;

    if (*notify && !job->mls && (job->force || job->disclose)) {
      const char *username = PQgetvalue(res, 0, 0);
      size_t      size = PQgetlength(res, 0, 0);

      if (!size || !still_username_valid(username, size))
        rc = STILL_ERR_IO;
      else
        memcpy(job->username, username, size);
    }

  } else if (res) {
    const char *state = PQresultErrorField(res, PG_DIAG_SQLSTATE);

    if (state && strcmp(state, "23503") == 0)
      rc = STILL_ERR_NOT_FOUND;
  }

  PQclear(res);

  return rc;
}

static still_status_code_t
_conversation_record_response(still_db_t *db, conversation_job_t *job,
                              bool *notify) {
  const char *force = job->force ? "true" : "false";
  const char *conversation = (const char *)job->conversation.bytes;
  const char *lock_values[] = {conversation, (const char *)job->owner.bytes,
                               force};
  const int   lock_lengths[] = {STILL_CONVERSATION_ID_SIZE, STILL_AUTH_ID_SIZE,
                                0};
  const int   lock_formats[] = {1, 1, 0};
  PGresult   *res =
      PQexecParams(db->conn,
                   "SELECT mls_creator_device IS NOT NULL FROM conversations "
                   "WHERE conversation_id = $1 AND "
                   "owner_id = $2 "
                   "AND force_username_disclosure = $3 FOR UPDATE",
                   3, NULL, lock_values, lock_lengths, lock_formats, 0);
  still_status_code_t rc = STILL_ERR_IO;

  if (res && PQresultStatus(res) == PGRES_TUPLES_OK) {
    rc = PQntuples(res) == 1 ? STILL_OK : STILL_ERR_UNAUTHORIZED;
    if (rc == STILL_OK)
      job->mls = PQgetvalue(res, 0, 0)[0] == 't';
  }

  PQclear(res);

  if (rc != STILL_OK)
    return rc;

  char limit[12];
  snprintf(limit, sizeof(limit), "%u", STILL_GROUP_MAX_MEMBERS - 1);
  const char *values[] = {conversation,
                          (const char *)job->recipient.bytes,
                          (const char *)job->device.bytes,
                          job->accepted ? "true" : "false",
                          force,
                          job->disclose ? "true" : "false",
                          limit,
                          job->mls ? "true" : "false"};
  const int   lengths[] = {STILL_CONVERSATION_ID_SIZE,
                           STILL_AUTH_ID_SIZE,
                           STILL_DEVICE_ID_SIZE,
                           0,
                           0,
                           0,
                           0,
                           0};
  const int   formats[] = {1, 1, 1, 0, 0, 0, 0, 0};
  res = PQexecParams(
      db->conn,
      "UPDATE conversation_requests r SET accepted = $4, "
      "mls_accepting_device = CASE WHEN $4 AND EXISTS (SELECT 1 FROM "
      "conversations "
      "WHERE conversation_id = $1 AND mls_creator_device IS NOT NULL) THEN $3 "
      "END, "
      "disclosed_username = CASE WHEN $4 AND ($5::boolean OR $6::boolean) "
      "AND NOT $8::boolean THEN u.username END FROM users u "
      "WHERE r.conversation_id = $1 AND r.recipient_id = $2 AND u.auth_id = $2 "
      "AND r.accepted IS NULL "
      "AND (NOT ($4 AND ($5 OR $6)) OR u.username IS NOT NULL) "
      "AND EXISTS (SELECT 1 FROM devices "
      "WHERE auth_id = $2 AND device_id = $3 AND revoke_at IS NULL) "
      "AND (NOT $4 OR (SELECT count(*) FROM conversation_requests "
      "WHERE conversation_id = $1 AND accepted IS TRUE) < $7::integer) "
      "RETURNING r.disclosed_username",
      8, NULL, values, lengths, formats, 0);
  rc = STILL_ERR_IO;

  if (res && PQresultStatus(res) == PGRES_TUPLES_OK) {
    *notify = PQntuples(res) == 1;
    rc = *notify ? STILL_OK : STILL_ERR_UNAUTHORIZED;

    if (*notify && !PQgetisnull(res, 0, 0)) {
      size_t      size = PQgetlength(res, 0, 0);
      const char *username = PQgetvalue(res, 0, 0);

      if (!size || !still_username_valid(username, size))
        rc = STILL_ERR_IO;
      else
        memcpy(job->username, username, size);
    }
  }

  PQclear(res);

  return rc;
}

static still_status_code_t _conversation_queue_event(
    still_db_t *db, conversation_job_t *job, const still_auth_id_t *target,
    still_event_codec_type_t type, const uint8_t *payload, size_t size) {
  db_user_device_list_t devices = {0};
  still_status_code_t rc = db_device_repo_get_device_list(db, target, &devices);

  for (size_t i = 0; i < devices.n_devices && rc == STILL_OK; i++) {
    uint8_t *copy = malloc(size);

    if (!copy) {
      rc = STILL_ERR_NOMEM;
      break;
    }

    memcpy(copy, payload, size);
    db_events_job_t event = {
        .operation = DB_EVENTS_INSERT,
        .in_transaction = true,
        .auth_id = *target,
        .device_id = devices.devices[i].device_id,
        .event = {.type = type, .data = copy, .data_size = size},
    };
    rc = db_events_repo_execute(db, &event);

    if (rc == STILL_OK)
      arrput(job->events, event);
    else
      free(copy);
  }

  if (!devices.n_devices && type == STILL_EVENT_CONVERSATION_REQUEST &&
      rc == STILL_OK)
    rc = STILL_ERR_NOT_FOUND;

  db_device_repo_destroy_device_list(&devices);

  return rc;
}

static still_status_code_t _conversation_disclose(still_db_t         *db,
                                                  conversation_job_t *job) {
  const char *values[] = {(const char *)job->conversation.bytes,
                          (const char *)job->recipient.bytes};
  const int   lengths[] = {STILL_CONVERSATION_ID_SIZE, STILL_AUTH_ID_SIZE};
  const int   formats[] = {1, 1};
  PGresult   *res = PQexecParams(
      db->conn,
      "SELECT owner_id, disclosed_username FROM conversations WHERE "
        "conversation_id = $1 "
        "UNION ALL SELECT recipient_id, disclosed_username FROM "
        "conversation_requests "
        "WHERE conversation_id = $1 AND accepted IS TRUE AND recipient_id <> $2",
      2, NULL, values, lengths, formats, 1);

  if (!res || PQresultStatus(res) != PGRES_TUPLES_OK ||
      PQntuples(res) >= (int)STILL_GROUP_MAX_MEMBERS) {
    PQclear(res);

    return STILL_ERR_IO;
  }

  /* the newcomer gets existing disclosures, and the other members get theirs */
  uint8_t disclosed[STILL_CONVERSATION_ID_SIZE +
                    STILL_GROUP_MAX_MEMBERS *
                        (STILL_CONVERSATION_USERNAME_ENTRY_FIXED +
                         STILL_USERNAME_MAX)];
  uint8_t newcomer[STILL_CONVERSATION_ID_SIZE +
                   STILL_CONVERSATION_USERNAME_ENTRY_FIXED +
                   STILL_USERNAME_MAX];
  size_t  used = STILL_CONVERSATION_ID_SIZE;
  size_t  username_size = strlen(job->username);
  memcpy(disclosed, job->conversation.bytes, STILL_CONVERSATION_ID_SIZE);
  memcpy(newcomer, job->conversation.bytes, STILL_CONVERSATION_ID_SIZE);
  memcpy(newcomer + STILL_CONVERSATION_ID_SIZE, job->recipient.bytes,
         STILL_AUTH_ID_SIZE);
  newcomer[STILL_CONVERSATION_ID_SIZE + STILL_AUTH_ID_SIZE] = username_size;
  memcpy(newcomer + STILL_CONVERSATION_ID_SIZE +
             STILL_CONVERSATION_USERNAME_ENTRY_FIXED,
         job->username, username_size);
  still_status_code_t rc = STILL_OK;

  for (int i = 0; i < PQntuples(res) && rc == STILL_OK; i++) {
    still_auth_id_t member;
    const char     *name = PQgetvalue(res, i, 1);
    size_t          size = PQgetlength(res, i, 1);

    if (PQgetlength(res, i, 0) != STILL_AUTH_ID_SIZE ||
        (size && !still_username_valid(name, size))) {
      rc = STILL_ERR_IO;
      break;
    }

    memcpy(member.bytes, PQgetvalue(res, i, 0), STILL_AUTH_ID_SIZE);

    if (size) {
      memcpy(disclosed + used, member.bytes, STILL_AUTH_ID_SIZE);
      disclosed[used + STILL_AUTH_ID_SIZE] = size;
      memcpy(disclosed + used + STILL_CONVERSATION_USERNAME_ENTRY_FIXED, name,
             size);
      used += STILL_CONVERSATION_USERNAME_ENTRY_FIXED + size;
    }

    if (username_size)
      rc = _conversation_queue_event(
          db, job, &member, STILL_EVENT_CONVERSATION_USERNAMES, newcomer,
          STILL_CONVERSATION_ID_SIZE + STILL_CONVERSATION_USERNAME_ENTRY_FIXED +
              username_size);
  }

  PQclear(res);

  if (rc == STILL_OK && used > STILL_CONVERSATION_ID_SIZE)
    rc = _conversation_queue_event(db, job, &job->recipient,
                                   STILL_EVENT_CONVERSATION_USERNAMES,
                                   disclosed, used);

  return rc;
}

static still_status_code_t _conversation_run(still_db_t *db, void *data) {
  conversation_job_t *job = data;

  if (!_conversation_command(db, "BEGIN"))
    return STILL_ERR_IO;

  bool                request = job->type == STILL_COMMAND_CONVERSATION_REQUEST;
  bool                notify = false;
  still_status_code_t rc =
      request ? _conversation_record_request(db, job, &notify)
              : _conversation_record_response(db, job, &notify);

  if (rc == STILL_OK && notify) {
    const still_auth_id_t *target = request ? &job->recipient : &job->owner;
    size_t                 size = request ? STILL_CONVERSATION_REQUEST_SIZE
                                          : STILL_CONVERSATION_RESPONSE_SIZE;

    if (request && job->force && !job->mls) {
      size = STILL_CONVERSATION_POLICY_REQUEST_SIZE + strlen(job->username);
      memcpy(job->payload + STILL_CONVERSATION_POLICY_REQUEST_SIZE,
             job->username, size - STILL_CONVERSATION_POLICY_REQUEST_SIZE);
    } else if (request && job->mls) {
      size = STILL_CONVERSATION_POLICY_REQUEST_SIZE;
    }

    rc = _conversation_queue_event(db, job, target,
                                   request ? STILL_EVENT_CONVERSATION_REQUEST
                                           : STILL_EVENT_CONVERSATION_RESPONSE,
                                   job->payload, size);

    if (rc == STILL_OK && request && job->disclose && !job->mls) {
      /* send the owner's name separately so optional requests keep their wire
       * format */
      size_t  name_size = strlen(job->username);
      uint8_t disclosure[STILL_CONVERSATION_ID_SIZE +
                         STILL_CONVERSATION_USERNAME_ENTRY_FIXED +
                         STILL_USERNAME_MAX];
      memcpy(disclosure, job->payload, STILL_CONVERSATION_REQUEST_SIZE);
      disclosure[STILL_CONVERSATION_REQUEST_SIZE] = name_size;
      memcpy(disclosure + STILL_CONVERSATION_REQUEST_SIZE + 1, job->username,
             name_size);
      rc = _conversation_queue_event(
          db, job, target, STILL_EVENT_CONVERSATION_USERNAMES, disclosure,
          STILL_CONVERSATION_REQUEST_SIZE + 1 + name_size);
    }

    if (rc == STILL_OK && !request && job->accepted && !job->mls)
      rc = _conversation_disclose(db, job);
  }

  if (rc == STILL_OK) {
    if (!_conversation_command(db, "COMMIT")) {
      job->uncertain = true;
      rc = STILL_ERR_IO;
    }

  } else if (!_conversation_command(db, "ROLLBACK")) {
    job->uncertain = true;
  }

  return rc;
}

static void _conversation_complete(void *owner, void *data,
                                   still_status_code_t status) {
  server_state_t     *s = owner;
  conversation_job_t *job = data;

  if (status == STILL_OK || job->uncertain) {
    for (size_t i = 0; i < arrlenu(job->events); i++)
      delivery_event_complete(s, &job->events[i], status);
  }

  client_conn_t *cl = s->clients;

  while (cl && cl->conn.id != job->client_id)
    cl = cl->next;

  if (!cl || cl->closing || cl->state != CLIENT_OPEN)
    return;

  command_queue_result(
      s, cl, &job->command_id, job->type,
      status == STILL_OK                 ? STILL_COMMAND_ERR_NONE
      : status == STILL_ERR_NOT_FOUND    ? STILL_COMMAND_ERR_USER_NOT_FOUND
      : status == STILL_ERR_UNAUTHORIZED ? STILL_COMMAND_ERR_UNAUTHORIZED
                                         : STILL_COMMAND_ERR_INTERNAL_ERROR,
      status == STILL_OK ? STILL_COMMAND_RESULT_ACCEPTED
                         : STILL_COMMAND_RESULT_REJECTED);
}

static void _conversation_destroy(void *data) {
  conversation_job_t *job = data;
  for (size_t i = 0; i < arrlenu(job->events); i++)
    free(job->events[i].event.data);

  arrfree(job->events);
  free(job);
}

static still_status_code_t
_conversation_submit(server_state_t *s, client_conn_t *cl,
                     const still_envl_cts_command_t *cmd,
                     const still_auth_id_t          *peer) {
  conversation_job_t *job = calloc(1, sizeof(*job));

  if (!job)
    return STILL_ERR_NOMEM;

  bool request = cmd->type == STILL_COMMAND_CONVERSATION_REQUEST;
  job->client_id = cl->conn.id;
  job->command_id = cmd->cmd_id;
  job->type = cmd->type;
  job->owner = request ? cl->ident.auth_id : *peer;
  job->recipient = request ? *peer : cl->ident.auth_id;
  job->device = cl->ident.device_id;
  job->accepted = !request && cmd->payload[STILL_CONVERSATION_REQUEST_SIZE];

  if (request && cmd->payload_size == STILL_CONVERSATION_POLICY_REQUEST_SIZE) {
    uint8_t flags = cmd->payload[STILL_CONVERSATION_REQUEST_SIZE];
    job->mls = (flags & STILL_CONVERSATION_REQUEST_MLS) != 0;
    flags &= ~STILL_CONVERSATION_REQUEST_MLS;
    job->force = flags == STILL_CONVERSATION_REQUEST_FORCE;
    job->disclose = flags == STILL_CONVERSATION_REQUEST_DISCLOSE;
  }

  if (!request &&
      cmd->payload_size == STILL_CONVERSATION_SIGNED_POLICY_RESPONSE_SIZE) {
    job->force = cmd->payload[STILL_CONVERSATION_RESPONSE_SIZE];
    job->disclose = cmd->payload[STILL_CONVERSATION_RESPONSE_SIZE + 1];
  }

  memcpy(job->conversation.bytes, cmd->payload, STILL_CONVERSATION_ID_SIZE);
  memcpy(job->payload, job->conversation.bytes, STILL_CONVERSATION_ID_SIZE);
  memcpy(job->payload + STILL_CONVERSATION_ID_SIZE, cl->ident.auth_id.bytes,
         STILL_AUTH_ID_SIZE);
  job->payload[STILL_CONVERSATION_REQUEST_SIZE] =
      request ? job->force | (job->mls ? STILL_CONVERSATION_REQUEST_MLS : 0)
              : job->accepted;

  db_async_job_t      task = {.run = _conversation_run,
                              .complete = _conversation_complete,
                              .destroy = _conversation_destroy,
                              .data = job};
  still_status_code_t rc = db_async_submit(&s->db_pool, &task);

  if (rc != STILL_OK)
    _conversation_destroy(job);

  return rc;
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t conv_claim(still_db_t   *db,
                               const uint8_t id[STILL_CONVERSATION_ID_SIZE],
                               const still_auth_id_t *owner, const bool *force,
                               bool                     disclose,
                               const still_device_id_t *creator) {
  const char *values[] = {(const char *)id, (const char *)owner->bytes,
                          force ? (*force ? "true" : "false") : NULL,
                          disclose ? "true" : "false",
                          creator ? (const char *)creator->bytes : NULL};
  const int   lengths[] = {STILL_CONVERSATION_ID_SIZE, STILL_AUTH_ID_SIZE, 0, 0,
                           STILL_DEVICE_ID_SIZE};
  const int   formats[] = {1, 1, 0, 0, 1};
  PGresult   *res = PQexecParams(
      db->conn,
      "INSERT INTO conversations (conversation_id, owner_id, "
        "force_username_disclosure, disclosed_username, mls_creator_device) "
        "SELECT $1, auth_id, COALESCE($3::boolean, false), CASE "
        "WHEN $4::boolean AND $5::bytea IS NULL THEN username END, $5 "
        "FROM users WHERE auth_id = $2 AND (NOT $4 OR username IS NOT NULL) "
        "ON CONFLICT DO NOTHING",
      5, NULL, values, lengths, formats, 0);
  bool ok = res && PQresultStatus(res) == PGRES_COMMAND_OK;
  PQclear(res);

  if (!ok)
    return STILL_ERR_IO;

  res = PQexecParams(
      db->conn,
      "SELECT 1 FROM conversations c JOIN users u ON u.auth_id = c.owner_id "
      "WHERE c.conversation_id = $1 AND c.owner_id = $2 "
      "AND (NOT $4 OR u.username IS NOT NULL) "
      "AND ($5::bytea IS NULL OR c.mls_creator_device = $5) "
      "AND ($3::boolean IS NULL OR (c.force_username_disclosure = $3 "
      "AND c.mls_creator_device IS NOT DISTINCT FROM $5 "
      "AND ($5 IS NOT NULL OR (c.disclosed_username IS NOT NULL) = $4))) "
      "FOR UPDATE OF c",
      5, NULL, values, lengths, formats, 0);
  still_status_code_t rc = STILL_ERR_IO;

  if (res && PQresultStatus(res) == PGRES_TUPLES_OK)
    rc = PQntuples(res) == 1 ? STILL_OK : STILL_ERR_UNAUTHORIZED;

  PQclear(res);

  return rc;
}

still_status_code_t
conv_handle_conversation_request(server_state_t *s, client_conn_t *cl,
                                 const still_envl_cts_command_t *cmd) {
  if (cmd->payload_size != STILL_CONVERSATION_REQUEST_SIZE &&
      (cmd->payload_size != STILL_CONVERSATION_POLICY_REQUEST_SIZE ||
       (cmd->payload[STILL_CONVERSATION_REQUEST_SIZE] &
        ~STILL_CONVERSATION_REQUEST_MLS) > STILL_CONVERSATION_REQUEST_DISCLOSE))
    return STILL_ERR_INVALID;

  still_auth_id_t recipient;
  memcpy(recipient.bytes, cmd->payload + STILL_CONVERSATION_ID_SIZE,
         STILL_AUTH_ID_SIZE);

  if (still_client_id_equal(recipient, cl->ident.auth_id))
    return STILL_ERR_INVALID;

  return _conversation_submit(s, cl, cmd, &recipient);
}

still_status_code_t
conv_handle_conversation_response(server_state_t *s, client_conn_t *cl,
                                  const still_envl_cts_command_t *cmd) {
  bool policy =
      cmd->payload_size == STILL_CONVERSATION_SIGNED_POLICY_RESPONSE_SIZE;

  if ((!policy &&
       cmd->payload_size != STILL_CONVERSATION_SIGNED_RESPONSE_SIZE) ||
      cmd->payload[STILL_CONVERSATION_REQUEST_SIZE] > 1 ||
      (policy && (cmd->payload[STILL_CONVERSATION_RESPONSE_SIZE] > 1 ||
                  cmd->payload[STILL_CONVERSATION_RESPONSE_SIZE + 1] > 1 ||
                  (cmd->payload[STILL_CONVERSATION_RESPONSE_SIZE + 1] &&
                   (!cmd->payload[STILL_CONVERSATION_REQUEST_SIZE] ||
                    cmd->payload[STILL_CONVERSATION_RESPONSE_SIZE])))))
    return STILL_ERR_INVALID;

  client_device_session_data_t *sess = NULL;
  _ST_CHECK_RETURN(sess_registry_get_session(&s->rt, &cl->ident.auth_id,
                                             &cl->ident.device_id, &sess));

  if (!sess || sess->conn != cl)
    return STILL_ERR_UNAUTHORIZED;

  uint8_t msg[STILL_SIGNATURE_CONVERSATION_POLICY_RESPONSE_SIZE];
  size_t  msg_size = STILL_SIGNATURE_CONVERSATION_RESPONSE_SIZE;
  size_t  signature_offset = STILL_CONVERSATION_RESPONSE_SIZE;

  if (policy) {
    still_gen_sign_buf_conversation_policy_response(
        msg, cmd->payload, &cl->ident.auth_id, &cl->ident.device_id);
    msg_size = STILL_SIGNATURE_CONVERSATION_POLICY_RESPONSE_SIZE;
    signature_offset = STILL_CONVERSATION_POLICY_RESPONSE_SIZE;
  } else {
    still_gen_sign_buf_conversation_response(
        msg, cmd->payload, &cl->ident.auth_id, &cl->ident.device_id);
  }

  if (still_verify_signature_raw_pubkey(sess->ident.public_key, msg, msg_size,
                                        cmd->payload + signature_offset,
                                        STILL_ED25519_SIGNATURE_SIZE) !=
      STILL_OK)
    return STILL_ERR_UNAUTHORIZED;

  still_auth_id_t owner;
  memcpy(owner.bytes, cmd->payload + STILL_CONVERSATION_ID_SIZE,
         STILL_AUTH_ID_SIZE);

  return _conversation_submit(s, cl, cmd, &owner);
}
