#include "dispatch.h"

#include <faith-proto/codec/mls.h>
#include <time.h>

#include "../delivery/events.h"

typedef struct {
  uint64_t                    client_id;
  faith_command_id_t          command_id;
  faith_command_type_t        type;
  faith_auth_id_t             auth;
  faith_device_id_t           device;
  faith_mls_command_wrapper_t wrapper;
  faith_mls_add_refs_t        adds;
  uint64_t                    expires_at;
  bool                        queued;
  db_events_job_t             event;
  uint8_t                     payload[];
} mls_job_t;

static bool                _command(faith_db_t *db, const char *sql);
static faith_status_code_t _row(PGresult *res);
static faith_status_code_t _offer(faith_db_t *db, mls_job_t *job);
static faith_status_code_t _route(faith_db_t *db, mls_job_t *job,
                                  const PGresult *conversation);
static faith_status_code_t _run(faith_db_t *db, void *data);
static void _complete(void *owner, void *data, faith_status_code_t status);

static bool _command(faith_db_t *db, const char *sql) {
  PGresult *res = PQexec(db->conn, sql);
  bool      ok = res && PQresultStatus(res) == PGRES_COMMAND_OK;
  PQclear(res);

  return ok;
}

static faith_status_code_t _row(PGresult *res) {
  if (!res || PQresultStatus(res) != PGRES_TUPLES_OK)
    return FAITH_ERR_IO;

  return PQntuples(res) == 1 ? FAITH_OK : FAITH_ERR_UNAUTHORIZED;
}

static faith_status_code_t _offer(faith_db_t *db, mls_job_t *job) {
  char expires[21];
  snprintf(expires, sizeof(expires), "%" PRIu64, job->expires_at);
  const char *values[] = {(const char *)job->wrapper.conversation_id.bytes,
                          (const char *)job->auth.bytes,
                          (const char *)job->device.bytes,
                          (const char *)job->adds.refs[0], expires};
  const int   lengths[] = {FAITH_CONVERSATION_ID_SIZE, FAITH_AUTH_ID_SIZE,
                           FAITH_DEVICE_ID_SIZE, FAITH_MLS_KEYPACKAGE_REF_SIZE,
                           0};
  const int   formats[] = {1, 1, 1, 1, 0};
  PGresult   *res =
      PQexecParams(db->conn,
                   "INSERT INTO mls_admissions (conversation_id, recipient_id, "
                   "device_id, package_ref, expires_at) "
                   "SELECT $1, $2, $3, $4, $5 FROM conversation_requests r "
                   "JOIN conversations c USING (conversation_id) "
                   "WHERE r.conversation_id = $1 AND r.recipient_id = $2 "
                   "AND r.accepted IS TRUE AND NOT r.removed AND "
                   "r.mls_accepting_device = $3 "
                   "AND c.mls_initial_commit IS NULL "
                   "ON CONFLICT DO NOTHING RETURNING package_ref",
                   5, NULL, values, lengths, formats, 1);
  faith_status_code_t rc = _row(res);
  PQclear(res);

  if (rc == FAITH_OK) {
    job->queued = true;

    return FAITH_OK;
  }

  if (rc != FAITH_ERR_UNAUTHORIZED)
    return rc;

  res = PQexecParams(
      db->conn,
      "SELECT 1 FROM mls_admissions m JOIN conversation_requests r USING "
      "(conversation_id, recipient_id) WHERE m.conversation_id = $1 "
      "AND m.recipient_id = $2 AND m.device_id = $3 AND m.package_ref = $4 "
      "AND r.accepted IS TRUE AND NOT r.removed AND r.mls_accepting_device = "
      "$3",
      4, NULL, values, lengths, formats, 1);
  rc = _row(res);
  PQclear(res);

  return rc;
}

static faith_status_code_t _route(faith_db_t *db, mls_job_t *job,
                                  const PGresult *conversation) {
  if (!faith_client_id_equal(job->event.auth_id, job->auth) ||
      memcmp(job->event.device_id.bytes, job->device.bytes,
             FAITH_DEVICE_ID_SIZE))
    return FAITH_ERR_UNAUTHORIZED;

  bool committed = !PQgetisnull(conversation, 0, 2);
  bool proposal = job->type == FAITH_COMMAND_MLS_PROPOSAL;
  bool welcome = job->type == FAITH_COMMAND_MLS_WELCOME;

  if (committed && !proposal && !welcome &&
      (size_t)PQgetlength(conversation, 0, 2) == job->wrapper.message_size &&
      !memcmp(PQgetvalue(conversation, 0, 2), job->wrapper.message,
              job->wrapper.message_size))
    return FAITH_OK;

  if (welcome != committed)
    return FAITH_ERR_UNAUTHORIZED;

  const char *values[] = {(const char *)job->wrapper.conversation_id.bytes,
                          NULL, (const char *)job->wrapper.message};
  const int   lengths[] = {FAITH_CONVERSATION_ID_SIZE,
                           FAITH_MLS_KEYPACKAGE_REF_SIZE,
                           (int)job->wrapper.message_size};
  const int   formats[] = {1, 1, 1};
  const char *guard =
      "SELECT m.recipient_id, m.device_id, m.proposal_ref, m.welcome, "
      "m.package_ref "
      "FROM mls_admissions m JOIN conversation_requests r USING "
      "(conversation_id, recipient_id) "
      "JOIN devices d ON d.auth_id = m.recipient_id AND d.device_id = "
      "m.device_id "
      "WHERE m.conversation_id = $1 AND "
      "(CASE WHEN $4::boolean THEN m.proposal_ref ELSE m.package_ref END) = $2 "
      "AND r.accepted IS TRUE "
      "AND NOT r.removed AND r.mls_accepting_device = m.device_id AND "
      "d.revoke_at IS NULL "
      "AND CASE WHEN $3::boolean THEN m.committed "
      "ELSE NOT m.committed AND m.expires_at > EXTRACT(EPOCH FROM now()) END";

  for (size_t i = 0; i < job->adds.count; i++) {
    values[1] = (const char *)job->adds.refs[i];
    const char *guard_values[] = {values[0], values[1],
                                  welcome ? "true" : "false",
                                  job->adds.by_reference[i] ? "true" : "false"};
    const int   guard_lengths[] = {lengths[0], lengths[1], 0, 0};
    const int   guard_formats[] = {1, 1, 0, 0};
    PGresult   *res = PQexecParams(db->conn, guard, 4, NULL, guard_values,
                                   guard_lengths, guard_formats, 1);
    faith_status_code_t rc = _row(res);

    if (rc != FAITH_OK) {
      PQclear(res);

      return rc;
    }

    if (welcome) {
      memcpy(job->event.auth_id.bytes, PQgetvalue(res, 0, 0),
             FAITH_AUTH_ID_SIZE);
      memcpy(job->event.device_id.bytes, PQgetvalue(res, 0, 1),
             FAITH_DEVICE_ID_SIZE);

      if (!PQgetisnull(res, 0, 3)) {
        bool identical =
            (size_t)PQgetlength(res, 0, 3) == job->wrapper.message_size &&
            !memcmp(PQgetvalue(res, 0, 3), job->wrapper.message,
                    job->wrapper.message_size);
        PQclear(res);

        return identical ? FAITH_OK : FAITH_ERR_UNAUTHORIZED;
      }
    } else if (proposal && !PQgetisnull(res, 0, 2)) {
      bool identical = !memcmp(PQgetvalue(res, 0, 2), job->adds.proposal_ref,
                               FAITH_MLS_KEYPACKAGE_REF_SIZE);
      PQclear(res);

      return identical ? FAITH_OK : FAITH_ERR_UNAUTHORIZED;
    }

    uint8_t package_ref[FAITH_MLS_KEYPACKAGE_REF_SIZE];
    memcpy(package_ref, PQgetvalue(res, 0, 4), sizeof(package_ref));
    PQclear(res);

    const char *update =
        welcome
            ? "UPDATE mls_admissions SET welcome = $3 WHERE conversation_id = "
              "$1 AND package_ref = $2 RETURNING package_ref"
        : proposal
            ? "UPDATE mls_admissions SET proposal_ref = $3 WHERE "
              "conversation_id = $1 AND package_ref = $2 RETURNING package_ref"
            : "UPDATE mls_admissions SET committed = true WHERE "
              "conversation_id = $1 AND package_ref = $2 RETURNING package_ref";
    const char *update_values[] = {
        values[0], (const char *)package_ref,
        proposal ? (const char *)job->adds.proposal_ref : values[2]};
    const int update_lengths[] = {lengths[0], lengths[1],
                                  proposal ? (int)FAITH_MLS_KEYPACKAGE_REF_SIZE
                                           : lengths[2]};
    res = PQexecParams(db->conn, update, welcome || proposal ? 3 : 2, NULL,
                       update_values, update_lengths, formats, 1);
    rc = _row(res);
    PQclear(res);

    if (rc != FAITH_OK)
      return rc;
  }

  if (!proposal && !welcome) {
    const char *commit_values[] = {values[0], values[2]};
    const int   commit_lengths[] = {lengths[0], lengths[2]};
    PGresult   *res =
        PQexecParams(db->conn,
                     "UPDATE conversations SET mls_initial_commit = $2 "
                     "WHERE conversation_id = $1 RETURNING conversation_id",
                     2, NULL, commit_values, commit_lengths, formats, 1);
    faith_status_code_t rc = _row(res);
    PQclear(res);

    if (rc != FAITH_OK)
      return rc;
  }

  job->queued = true;

  return FAITH_OK;
}

static faith_status_code_t _run(faith_db_t *db, void *data) {
  mls_job_t *job = data;

  if (!_command(db, "BEGIN"))
    return FAITH_ERR_IO;

  const char *values[] = {(const char *)job->wrapper.conversation_id.bytes,
                          (const char *)job->auth.bytes,
                          (const char *)job->device.bytes};
  const int   lengths[] = {FAITH_CONVERSATION_ID_SIZE, FAITH_AUTH_ID_SIZE,
                           FAITH_DEVICE_ID_SIZE};
  const int   formats[] = {1, 1, 1};
  PGresult   *res =
      PQexecParams(db->conn,
                   "SELECT owner_id, mls_creator_device, mls_initial_commit "
                   "FROM conversations c "
                   "JOIN devices d ON d.auth_id = c.owner_id AND d.device_id = "
                   "c.mls_creator_device "
                   "WHERE c.conversation_id = $1 AND d.revoke_at IS NULL "
                   "AND EXISTS (SELECT 1 FROM devices WHERE auth_id = $2 AND "
                   "device_id = $3 AND revoke_at IS NULL) "
                   "FOR UPDATE OF c",
                   3, NULL, values, lengths, formats, 1);
  faith_status_code_t rc = _row(res);

  if (rc == FAITH_OK) {
    memcpy(job->event.auth_id.bytes, PQgetvalue(res, 0, 0), FAITH_AUTH_ID_SIZE);
    memcpy(job->event.device_id.bytes, PQgetvalue(res, 0, 1),
           FAITH_DEVICE_ID_SIZE);
    rc = job->type == FAITH_COMMAND_MLS_KEYPACKAGE ? _offer(db, job)
                                                   : _route(db, job, res);
  }

  PQclear(res);

  if (rc == FAITH_OK && job->queued)
    rc = db_events_repo_execute(db, &job->event);

  if (rc == FAITH_OK && _command(db, "COMMIT"))
    return FAITH_OK;

  _command(db, "ROLLBACK");

  return rc == FAITH_OK ? FAITH_ERR_IO : rc;
}

static void _complete(void *owner, void *data, faith_status_code_t status) {
  server_state_t *s = owner;
  mls_job_t      *job = data;

  if (status == FAITH_OK && job->queued)
    delivery_event_complete(s, &job->event, status);

  client_conn_t *cl = s->clients;

  while (cl && cl->conn.id != job->client_id)
    cl = cl->next;

  if (!cl || cl->closing || cl->state != CLIENT_OPEN)
    return;

  command_queue_result(s, cl, &job->command_id, job->type,
                       status == FAITH_OK ? FAITH_COMMAND_ERR_NONE
                       : status == FAITH_ERR_UNAUTHORIZED
                           ? FAITH_COMMAND_ERR_UNAUTHORIZED
                           : FAITH_COMMAND_ERR_INTERNAL_ERROR,
                       status == FAITH_OK ? FAITH_COMMAND_RESULT_ACCEPTED
                                          : FAITH_COMMAND_RESULT_REJECTED);
}

faith_status_code_t command_handle_mls(server_state_t *s, client_conn_t *cl,
                                       const faith_envl_cts_command_t *cmd) {
  faith_mls_command_wrapper_t wrapper;
  _FH_CHECK_RETURN(faith_mls_command_wrapper_decode(
      cmd->payload, cmd->payload_size, &wrapper));

  faith_mls_add_refs_t     adds = {0};
  uint64_t                 expires = 0;
  faith_event_codec_type_t event_type;

  if (cmd->type == FAITH_COMMAND_MLS_KEYPACKAGE) {
    faith_mls_keypackage_t package;
    const time_t           now = time(NULL);

    if (now < 0)
      return FAITH_ERR_SSL;

    _FH_CHECK_RETURN(faith_mls_keypackage_verify(
        wrapper.message, wrapper.message_size, &cl->ident.auth_id,
        &cl->ident.device_id, (uint64_t)now));
    _FH_CHECK_RETURN(faith_mls_keypackage_decode(
        wrapper.message, wrapper.message_size, &package));

    if (package.not_after > INT64_MAX)
      return FAITH_ERR_INVALID;

    expires = package.not_after;
    _FH_CHECK_RETURN(faith_mls_keypackage_reference(
        wrapper.message, wrapper.message_size, adds.refs[0]));
    event_type = FAITH_EVENT_MLS_KEYPACKAGE;
  } else {
    _FH_CHECK_RETURN(faith_mls_initial_add_refs(&wrapper, cmd->type, &adds));
    event_type =
        cmd->type == FAITH_COMMAND_MLS_PROPOSAL ? FAITH_EVENT_MLS_PROPOSAL
        : cmd->type == FAITH_COMMAND_MLS_COMMIT ? FAITH_EVENT_MLS_COMMIT
                                                : FAITH_EVENT_MLS_WELCOME;
  }

  mls_job_t *job = calloc(1, sizeof(*job) + cmd->payload_size);

  if (!job)
    return FAITH_ERR_NOMEM;

  memcpy(job->payload, cmd->payload, cmd->payload_size);
  job->client_id = cl->conn.id;
  job->auth = cl->ident.auth_id;
  job->device = cl->ident.device_id;
  job->command_id = cmd->cmd_id;
  job->type = cmd->type;
  job->wrapper = wrapper;
  job->wrapper.message = job->payload + FAITH_CONVERSATION_ID_SIZE;
  job->adds = adds;
  job->expires_at = expires;
  job->event = (db_events_job_t){.operation = DB_EVENTS_INSERT,
                                 .in_transaction = true,
                                 .event = {.type = event_type,
                                           .data = job->payload,
                                           .data_size = cmd->payload_size}};
  db_async_job_t task = {
      .run = _run, .complete = _complete, .destroy = free, .data = job};
  faith_status_code_t rc = db_async_submit(&s->db_pool, &task);

  if (rc != FAITH_OK)
    free(job);

  return rc;
}
