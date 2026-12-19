#include "dispatch.h"

#include <still-proto/codec/group.h>
#include <still-proto/codec/helpers.h>
#include <still-proto/codec/mls.h>
#include <time.h>

#include "../delivery/events.h"

typedef struct {
  uint64_t                    client_id;
  still_command_id_t          command_id;
  still_command_type_t        type;
  still_auth_id_t             auth;
  still_device_id_t           device;
  still_mls_message_wrapper_t wrapper;
  still_mls_delivery_t        delivery;
  uint64_t                    expires_at;
  size_t                      event_count;
  db_events_job_t             events[2 * STILL_GROUP_MAX_MEMBERS];
  uint8_t                     ready[STILL_MLS_EPOCH_READY_SIZE];
  still_event_codec_type_t    event_type;
  still_body_size_t           payload_size;
  uint8_t                     payload[];
} mls_job_t;

static bool                _mls_command(still_db_t *db, const char *sql);
static still_status_code_t _mls_row(PGresult *res);
static still_status_code_t _mls_enqueue(still_db_t *db, mls_job_t *job,
                                        const char *auth, const char *device);
static still_status_code_t _mls_offer(still_db_t *db, mls_job_t *job,
                                      const char *owner, const char *creator);
static still_status_code_t _mls_broadcast(still_db_t *db, mls_job_t *job);
static still_status_code_t _mls_ready(still_db_t *db, mls_job_t *job,
                                      uint64_t epoch);
static still_status_code_t _mls_welcome(still_db_t *db, mls_job_t *job,
                                        uint64_t epoch);
static still_status_code_t _mls_resolve(still_db_t *db, mls_job_t *job,
                                        still_mls_change_t *change);
static still_status_code_t _mls_change(still_db_t *db, mls_job_t *job,
                                       const still_mls_change_t *change,
                                       bool                      apply);
static still_status_code_t _mls_proposal(still_db_t *db, mls_job_t *job);
static still_status_code_t _mls_commit(still_db_t *db, mls_job_t *job,
                                       bool is_creator);
static still_status_code_t _mls_restore(still_db_t *db, mls_job_t *job,
                                        const char *commit, size_t size);
static still_status_code_t _mls_route(still_db_t *db, mls_job_t *job,
                                      const PGresult *conversation);
static still_status_code_t _mls_run(still_db_t *db, void *data);
static void _mls_complete(void *owner, void *data, still_status_code_t status);

static bool _mls_command(still_db_t *db, const char *sql) {
  PGresult *res = PQexec(db->conn, sql);
  bool      ok = res && PQresultStatus(res) == PGRES_COMMAND_OK;
  PQclear(res);

  return ok;
}

static still_status_code_t _mls_row(PGresult *res) {
  if (!res || PQresultStatus(res) != PGRES_TUPLES_OK)
    return STILL_ERR_IO;

  return PQntuples(res) == 1 ? STILL_OK : STILL_ERR_UNAUTHORIZED;
}

static still_status_code_t _mls_enqueue(still_db_t *db, mls_job_t *job,
                                        const char *auth, const char *device) {
  if (job->event_count == sizeof(job->events) / sizeof(job->events[0]))
    return STILL_ERR_OVERFLOW;

  db_events_job_t *event = &job->events[job->event_count++];
  *event = (db_events_job_t){
      .operation = DB_EVENTS_INSERT,
      .in_transaction = true,
      .event = {.type = job->event_type,
                .data = job->event_type == STILL_EVENT_MLS_EPOCH_READY
                            ? job->ready
                            : job->payload,
                .data_size = job->event_type == STILL_EVENT_MLS_EPOCH_READY
                                 ? sizeof(job->ready)
                                 : job->payload_size}};
  memcpy(event->auth_id.bytes, auth, STILL_AUTH_ID_SIZE);
  memcpy(event->device_id.bytes, device, STILL_DEVICE_ID_SIZE);

  return db_events_repo_execute(db, event);
}

static still_status_code_t _mls_offer(still_db_t *db, mls_job_t *job,
                                      const char *owner, const char *creator) {
  char expires[21];
  snprintf(expires, sizeof(expires), "%" PRIu64, job->expires_at);
  const char *values[] = {(const char *)job->wrapper.conversation_id.bytes,
                          (const char *)job->auth.bytes,
                          (const char *)job->device.bytes,
                          (const char *)job->delivery.changes[0].ref, expires};
  const int   lengths[] = {STILL_CONVERSATION_ID_SIZE, STILL_AUTH_ID_SIZE,
                           STILL_DEVICE_ID_SIZE, STILL_MLS_KEYPACKAGE_REF_SIZE,
                           0};
  const int   formats[] = {1, 1, 1, 1, 0};
  PGresult   *res = PQexecParams(
      db->conn,
      "INSERT INTO mls_admissions "
        "(conversation_id, recipient_id, device_id, package_ref, expires_at) "
        "SELECT $1, $2, $3, $4, $5 FROM conversation_requests r "
        "WHERE r.conversation_id = $1 AND r.recipient_id = $2 "
        "AND r.accepted IS TRUE AND NOT r.removed AND r.mls_accepting_device = "
        "$3 "
        "ON CONFLICT DO NOTHING RETURNING package_ref",
      5, NULL, values, lengths, formats, 1);
  still_status_code_t rc = _mls_row(res);
  PQclear(res);

  if (rc == STILL_OK)
    return _mls_enqueue(db, job, owner, creator);

  if (rc != STILL_ERR_UNAUTHORIZED)
    return rc;

  res = PQexecParams(
      db->conn,
      "SELECT 1 FROM mls_admissions m JOIN conversation_requests r USING "
      "(conversation_id, recipient_id) WHERE m.conversation_id = $1 "
      "AND m.recipient_id = $2 AND m.device_id = $3 AND m.package_ref = $4 "
      "AND r.accepted IS TRUE AND NOT r.removed AND r.mls_accepting_device = "
      "$3",
      4, NULL, values, lengths, formats, 1);
  rc = _mls_row(res);
  PQclear(res);

  return rc;
}

static still_status_code_t _mls_broadcast(still_db_t *db, mls_job_t *job) {
  const char *values[] = {(const char *)job->wrapper.conversation_id.bytes};
  const int   lengths[] = {STILL_CONVERSATION_ID_SIZE};
  const int   formats[] = {1};
  PGresult   *res = PQexecParams(
      db->conn,
      "SELECT d.auth_id, d.device_id FROM devices d JOIN ("
        "SELECT owner_id AS auth_id, mls_creator_device AS device_id FROM "
        "conversations WHERE conversation_id = $1 "
        "UNION ALL SELECT recipient_id, device_id FROM mls_admissions "
        "WHERE conversation_id = $1 AND leaf_index IS NOT NULL AND welcome IS "
        "NOT NULL"
        ") m USING (auth_id, device_id) WHERE d.revoke_at IS NULL ORDER BY "
        "d.auth_id, d.device_id",
      1, NULL, values, lengths, formats, 1);
  still_status_code_t rc = STILL_ERR_IO;

  if (res && PQresultStatus(res) == PGRES_TUPLES_OK) {
    rc = STILL_OK;

    for (int i = 0; i < PQntuples(res) && rc == STILL_OK; i++)
      rc = _mls_enqueue(db, job, PQgetvalue(res, i, 0), PQgetvalue(res, i, 1));
  }

  PQclear(res);

  return rc;
}

static still_status_code_t _mls_ready(still_db_t *db, mls_job_t *job,
                                      uint64_t epoch) {
  uint8_t *data = job->ready;
  size_t   offset = 0;
  STILL_APPEND_RETURN(data, sizeof(job->ready), offset,
                      job->wrapper.conversation_id.bytes,
                      STILL_CONVERSATION_ID_SIZE);
  STILL_ENCODE_U64_BE_RETURN(data, sizeof(job->ready), offset, epoch);
  job->event_type = STILL_EVENT_MLS_EPOCH_READY;

  return _mls_broadcast(db, job);
}

static still_status_code_t _mls_welcome(still_db_t *db, mls_job_t *job,
                                        uint64_t epoch) {
  bool        added = false;
  const char *values[] = {(const char *)job->wrapper.conversation_id.bytes,
                          NULL, (const char *)job->wrapper.message};
  const int   lengths[] = {STILL_CONVERSATION_ID_SIZE,
                           STILL_MLS_KEYPACKAGE_REF_SIZE,
                           (int)job->wrapper.message_size};
  const int   formats[] = {1, 1, 1};

  for (size_t i = 0; i < job->delivery.count; i++) {
    values[1] = (const char *)job->delivery.changes[i].ref;
    PGresult *res = PQexecParams(
        db->conn,
        "UPDATE mls_admissions m SET welcome = $3 FROM conversation_requests "
        "r, devices d "
        "WHERE m.conversation_id = $1 AND m.package_ref = $2 AND m.leaf_index "
        "IS NOT NULL "
        "AND m.welcome IS NULL AND r.conversation_id = m.conversation_id "
        "AND r.recipient_id = m.recipient_id AND r.accepted IS TRUE AND NOT "
        "r.removed "
        "AND r.mls_accepting_device = m.device_id AND d.auth_id = "
        "m.recipient_id "
        "AND d.device_id = m.device_id AND d.revoke_at IS NULL RETURNING "
        "m.recipient_id, m.device_id",
        3, NULL, values, lengths, formats, 1);
    still_status_code_t rc = _mls_row(res);

    if (rc == STILL_OK) {
      added = true;
      rc = _mls_enqueue(db, job, PQgetvalue(res, 0, 0), PQgetvalue(res, 0, 1));
    } else if (rc == STILL_ERR_UNAUTHORIZED) {
      PQclear(res);
      res = PQexecParams(
          db->conn,
          "SELECT 1 FROM mls_admissions WHERE conversation_id = $1 "
          "AND package_ref = $2 AND leaf_index IS NOT NULL AND welcome = $3",
          3, NULL, values, lengths, formats, 1);
      rc = _mls_row(res);
    }

    PQclear(res);

    if (rc != STILL_OK)
      return rc;
  }

  if (!added)
    return STILL_OK;

  PGresult *res = PQexecParams(
      db->conn,
      "SELECT NOT EXISTS (SELECT 1 FROM mls_admissions a JOIN devices d "
      "ON d.auth_id = a.recipient_id AND d.device_id = a.device_id "
      "WHERE a.conversation_id = $1 AND a.leaf_index IS NOT NULL "
      "AND a.welcome IS NULL AND d.revoke_at IS NULL)",
      1, NULL, values, lengths, formats, 1);
  still_status_code_t rc = _mls_row(res);
  bool                ready = rc == STILL_OK && PQgetvalue(res, 0, 0)[0] != 0;
  PQclear(res);

  return ready ? _mls_ready(db, job, epoch) : rc;
}

static still_status_code_t _mls_resolve(still_db_t *db, mls_job_t *job,
                                        still_mls_change_t *change) {
  char epoch[21];
  snprintf(epoch, sizeof(epoch), "%" PRIu64, job->delivery.epoch);
  const char *values[] = {(const char *)job->wrapper.conversation_id.bytes,
                          (const char *)change->ref, epoch};
  const int   lengths[] = {STILL_CONVERSATION_ID_SIZE,
                           STILL_MLS_KEYPACKAGE_REF_SIZE, 0};
  const int   formats[] = {1, 1, 0};
  PGresult   *res = PQexecParams(
      db->conn,
      "SELECT package_ref, removed_leaf, updated_leaf FROM mls_proposals "
        "WHERE conversation_id = $1 AND proposal_ref = $2 AND epoch = $3 "
        "UNION SELECT package_ref, NULL, NULL FROM mls_admissions "
        "WHERE conversation_id = $1 AND proposal_ref = $2 AND $3::bigint = 0",
      3, NULL, values, lengths, formats, 1);
  still_status_code_t rc = _mls_row(res);

  if (rc == STILL_OK) {
    if (!PQgetisnull(res, 0, 0)) {
      change->kind = STILL_MLS_ADD;
      memcpy(change->ref, PQgetvalue(res, 0, 0), sizeof(change->ref));
    } else {
      const int column = PQgetisnull(res, 0, 1) ? 2 : 1;
      change->kind = column == 1 ? STILL_MLS_REMOVE : STILL_MLS_UPDATE;
      change->leaf = (uint32_t)still_read_u64_be(
          (const uint8_t *)PQgetvalue(res, 0, column));
    }
  }

  PQclear(res);

  return rc;
}

static still_status_code_t _mls_change(still_db_t *db, mls_job_t *job,
                                       const still_mls_change_t *change,
                                       bool                      apply) {
  if (change->kind == STILL_MLS_UPDATE)
    return change->leaf <= STILL_MLS_PROPOSALS_MAX ? STILL_OK
                                                   : STILL_ERR_INVALID;

  if (change->kind == STILL_MLS_REMOVE) {
    if (!change->leaf || change->leaf > STILL_MLS_PROPOSALS_MAX)
      return STILL_ERR_UNAUTHORIZED;

    char leaf[11];
    snprintf(leaf, sizeof(leaf), "%" PRIu32, change->leaf);
    const char *values[] = {(const char *)job->wrapper.conversation_id.bytes,
                            leaf};
    const int   lengths[] = {STILL_CONVERSATION_ID_SIZE, 0};
    const int   formats[] = {1, 0};
    PGresult   *res = PQexecParams(
        db->conn,
        apply ? "UPDATE mls_admissions SET leaf_index = NULL WHERE "
                  "conversation_id = $1 AND leaf_index = $2 RETURNING 1"
                : "SELECT 1 FROM mls_admissions WHERE conversation_id = $1 AND "
                  "leaf_index = $2",
        2, NULL, values, lengths, formats, 1);
    still_status_code_t rc = _mls_row(res);
    PQclear(res);

    return rc;
  }

  const char *values[] = {(const char *)job->wrapper.conversation_id.bytes,
                          (const char *)change->ref};
  const int   lengths[] = {STILL_CONVERSATION_ID_SIZE,
                           STILL_MLS_KEYPACKAGE_REF_SIZE};
  const int   formats[] = {1, 1};
  PGresult   *res = PQexecParams(
      db->conn,
      apply
            ? "WITH vacancy AS (SELECT i FROM generate_series(1,31) i WHERE NOT "
              "EXISTS "
              "(SELECT 1 FROM mls_admissions WHERE conversation_id = $1 AND "
              "leaf_index = i) ORDER BY i LIMIT 1) "
              "UPDATE mls_admissions SET committed = true, leaf_index = "
              "vacancy.i FROM vacancy "
              "WHERE conversation_id = $1 AND package_ref = $2 AND NOT committed "
              "RETURNING 1"
            : "SELECT 1 FROM mls_admissions m JOIN conversation_requests r USING "
              "(conversation_id, recipient_id) "
              "JOIN devices d ON d.auth_id = m.recipient_id AND d.device_id = "
              "m.device_id "
              "WHERE m.conversation_id = $1 AND m.package_ref = $2 AND NOT "
              "m.committed "
              "AND m.expires_at > EXTRACT(EPOCH FROM now()) AND r.accepted IS "
              "TRUE AND NOT r.removed "
              "AND r.mls_accepting_device = m.device_id AND d.revoke_at IS NULL",
      2, NULL, values, lengths, formats, 1);
  still_status_code_t rc = _mls_row(res);
  PQclear(res);

  return rc;
}

static still_status_code_t _mls_proposal(still_db_t *db, mls_job_t *job) {
  const still_mls_change_t *change = &job->delivery.changes[0];
  _ST_CHECK_RETURN(_mls_change(db, job, change, false));

  char epoch[21], leaf[11];
  snprintf(epoch, sizeof(epoch), "%" PRIu64, job->delivery.epoch);
  snprintf(leaf, sizeof(leaf), "%" PRIu32, change->leaf);
  const char *values[] = {
      (const char *)job->wrapper.conversation_id.bytes,
      epoch,
      (const char *)job->delivery.proposal_ref,
      change->kind == STILL_MLS_ADD ? (const char *)change->ref : NULL,
      change->kind == STILL_MLS_REMOVE ? leaf : NULL,
      change->kind == STILL_MLS_UPDATE ? leaf : NULL};
  const int lengths[] = {
      STILL_CONVERSATION_ID_SIZE,    0, STILL_MLS_KEYPACKAGE_REF_SIZE,
      STILL_MLS_KEYPACKAGE_REF_SIZE, 0, 0};
  const int formats[] = {1, 0, 1, 1, 0, 0};
  PGresult *res = PQexecParams(
      db->conn,
      "INSERT INTO mls_proposals (conversation_id, epoch, proposal_ref, "
      "package_ref, removed_leaf, updated_leaf) "
      "VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING RETURNING 1",
      6, NULL, values, lengths, formats, 1);
  still_status_code_t rc = _mls_row(res);
  PQclear(res);

  if (rc == STILL_ERR_UNAUTHORIZED)
    return STILL_OK;

  return rc == STILL_OK ? _mls_broadcast(db, job) : rc;
}

static still_status_code_t _mls_commit(still_db_t *db, mls_job_t *job,
                                       bool is_creator) {
  uint32_t affected = 0;

  for (size_t i = 0; i < job->delivery.count; i++) {
    still_mls_change_t *change = &job->delivery.changes[i];

    if (change->kind == STILL_MLS_PROPOSAL_REFERENCE)
      _ST_CHECK_RETURN(_mls_resolve(db, job, change));

    if (!is_creator && change->kind != STILL_MLS_UPDATE)
      return STILL_ERR_UNAUTHORIZED;

    if (change->kind == STILL_MLS_REMOVE || change->kind == STILL_MLS_UPDATE) {
      if (!job->delivery.has_path || change->leaf > STILL_MLS_PROPOSALS_MAX ||
          change->leaf == job->delivery.sender_leaf)
        return STILL_ERR_INVALID;

      uint32_t bit = UINT32_C(1) << change->leaf;
      if (affected & bit)
        return STILL_ERR_INVALID;

      affected |= bit;
    }

    _ST_CHECK_RETURN(_mls_change(db, job, change, false));
  }

  /* send the Commit to the old roster before changing the next roster */
  _ST_CHECK_RETURN(_mls_broadcast(db, job));

  for (size_t i = 0; i < job->delivery.count; i++)
    if (job->delivery.changes[i].kind == STILL_MLS_REMOVE)
      _ST_CHECK_RETURN(_mls_change(db, job, &job->delivery.changes[i], true));

  for (size_t i = 0; i < job->delivery.count; i++)
    if (job->delivery.changes[i].kind == STILL_MLS_ADD)
      _ST_CHECK_RETURN(_mls_change(db, job, &job->delivery.changes[i], true));

  const char *values[] = {(const char *)job->wrapper.conversation_id.bytes,
                          (const char *)job->wrapper.message};
  const int   lengths[] = {STILL_CONVERSATION_ID_SIZE,
                           (int)job->wrapper.message_size};
  const int   formats[] = {1, 1};
  PGresult   *res = PQexecParams(
      db->conn,
      "WITH retired AS (DELETE FROM mls_proposals WHERE conversation_id = $1) "
        "UPDATE conversations SET mls_epoch = mls_epoch + 1, mls_last_commit = "
        "$2 "
        "WHERE conversation_id = $1 RETURNING 1",
      2, NULL, values, lengths, formats, 1);
  still_status_code_t rc = _mls_row(res);
  PQclear(res);

  _ST_CHECK_RETURN(rc);
  for (size_t i = 0; i < job->delivery.count; i++)
    if (job->delivery.changes[i].kind == STILL_MLS_ADD)
      return STILL_OK;

  return _mls_ready(db, job, job->delivery.epoch + 1);
}

static still_status_code_t _mls_restore(still_db_t *db, mls_job_t *job,
                                        const char *commit, size_t size) {
  still_mls_message_wrapper_t wrapper = {.conversation_id =
                                             job->wrapper.conversation_id,
                                         .message = (const uint8_t *)commit,
                                         .message_size = size};
  still_mls_delivery_t        old = {0};
  _ST_CHECK_RETURN(
      still_mls_delivery_decode(&wrapper, STILL_COMMAND_MLS_COMMIT, &old));

  /* old rows remember the Commit, and proposal order identifies each leaf */
  for (size_t i = 0; i < old.count; i++) {
    char leaf[11];
    snprintf(leaf, sizeof(leaf), "%zu", i + 1);
    const char *values[] = {
        (const char *)wrapper.conversation_id.bytes,
        (const char *)old.changes[i].ref, leaf,
        old.changes[i].kind == STILL_MLS_PROPOSAL_REFERENCE ? "true" : "false"};
    const int           lengths[] = {STILL_CONVERSATION_ID_SIZE,
                                     STILL_MLS_KEYPACKAGE_REF_SIZE, 0, 0};
    const int           formats[] = {1, 1, 0, 0};
    PGresult           *res = PQexecParams(db->conn,
                                           "UPDATE mls_admissions SET leaf_index = $3 "
                                                     "WHERE conversation_id = $1 AND committed "
                                                     "AND (CASE WHEN $4::boolean THEN proposal_ref "
                                                     "ELSE package_ref END) = $2 RETURNING 1",
                                           4, NULL, values, lengths, formats, 1);
    still_status_code_t rc = _mls_row(res);
    PQclear(res);

    if (rc != STILL_OK)
      return rc;
  }

  const char         *values[] = {(const char *)wrapper.conversation_id.bytes};
  const int           lengths[] = {STILL_CONVERSATION_ID_SIZE};
  const int           formats[] = {1};
  PGresult           *res = PQexecParams(db->conn,
                                         "UPDATE conversations SET mls_epoch = 1, "
                                                   "mls_last_commit = mls_initial_commit "
                                                   "WHERE conversation_id = $1 RETURNING 1",
                                         1, NULL, values, lengths, formats, 1);
  still_status_code_t rc = _mls_row(res);
  PQclear(res);

  return rc;
}

static still_status_code_t _mls_route(still_db_t *db, mls_job_t *job,
                                      const PGresult *conversation) {
  const char *owner = PQgetvalue(conversation, 0, 0);
  const char *creator = PQgetvalue(conversation, 0, 1);
  bool is_creator = !memcmp(owner, job->auth.bytes, STILL_AUTH_ID_SIZE) &&
                    !memcmp(creator, job->device.bytes, STILL_DEVICE_ID_SIZE);
  uint64_t epoch =
      still_read_u64_be((const uint8_t *)PQgetvalue(conversation, 0, 2));
  int commit_column = 3;

  if (!epoch && !PQgetisnull(conversation, 0, 4)) {
    commit_column = 4;
    _ST_CHECK_RETURN(_mls_restore(db, job,
                                  PQgetvalue(conversation, 0, commit_column),
                                  PQgetlength(conversation, 0, commit_column)));
    epoch = 1;
  }

  if (job->type == STILL_COMMAND_MLS_KEYPACKAGE) {
    if (!PQgetvalue(conversation, 0, 5)[0])
      return STILL_ERR_UNAUTHORIZED;

    return _mls_offer(db, job, owner, creator);
  }

  bool handshake = job->type == STILL_COMMAND_MLS_PROPOSAL ||
                   job->type == STILL_COMMAND_MLS_COMMIT;

  if (job->type == STILL_COMMAND_MLS_WELCOME)
    return epoch && is_creator ? _mls_welcome(db, job, epoch)
                               : STILL_ERR_UNAUTHORIZED;

  const bool application = job->type == STILL_COMMAND_MLS_APPLICATION;
  const bool retry = job->type == STILL_COMMAND_MLS_COMMIT && epoch &&
                     job->delivery.epoch == epoch - 1 &&
                     (size_t)PQgetlength(conversation, 0, commit_column) ==
                         job->wrapper.message_size &&
                     !memcmp(PQgetvalue(conversation, 0, commit_column),
                             job->wrapper.message, job->wrapper.message_size);

  if (!retry &&
      (job->delivery.epoch != epoch || (!handshake && !application && !epoch)))
    return STILL_ERR_UNAUTHORIZED;

  const char *values[] = {(const char *)job->wrapper.conversation_id.bytes,
                          (const char *)job->auth.bytes,
                          (const char *)job->device.bytes};
  const int   lengths[] = {STILL_CONVERSATION_ID_SIZE, STILL_AUTH_ID_SIZE,
                           STILL_DEVICE_ID_SIZE};
  const int   formats[] = {1, 1, 1};
  PGresult   *res = PQexecParams(
      db->conn,
      "SELECT NOT EXISTS (SELECT 1 FROM mls_admissions a JOIN devices d "
        "ON d.auth_id = a.recipient_id AND d.device_id = a.device_id "
        "WHERE a.conversation_id = $1 AND a.leaf_index IS NOT NULL AND a.welcome "
        "IS NULL AND d.revoke_at IS NULL), "
        "(SELECT leaf_index FROM mls_admissions WHERE conversation_id = $1 AND "
        "recipient_id = $2 "
        "AND device_id = $3 AND welcome IS NOT NULL)",
      3, NULL, values, lengths, formats, 1);
  still_status_code_t rc = _mls_row(res);

  if (rc == STILL_OK) {
    bool     ready = PQgetvalue(res, 0, 0)[0] != 0;
    bool     member = is_creator || !PQgetisnull(res, 0, 1);
    uint64_t leaf =
        is_creator || !member
            ? 0
            : still_read_u64_be((const uint8_t *)PQgetvalue(res, 0, 1));

    if ((!ready && !retry) || !member ||
        ((handshake || job->type == STILL_COMMAND_MLS_GROUP_INFO) &&
         job->delivery.sender_leaf != leaf))
      rc = STILL_ERR_UNAUTHORIZED;
  }

  PQclear(res);
  _ST_CHECK_RETURN(rc);

  if (retry)
    return STILL_OK;

  if (job->type == STILL_COMMAND_MLS_PROPOSAL) {
    if (!is_creator && job->delivery.changes[0].kind != STILL_MLS_UPDATE)
      return STILL_ERR_UNAUTHORIZED;

    return _mls_proposal(db, job);
  }

  if (job->type == STILL_COMMAND_MLS_COMMIT)
    return epoch == INT64_MAX ? STILL_ERR_OVERFLOW
                              : _mls_commit(db, job, is_creator);

  return _mls_broadcast(db, job);
}

static still_status_code_t _mls_run(still_db_t *db, void *data) {
  mls_job_t *job = data;

  if (!_mls_command(db, "BEGIN"))
    return STILL_ERR_IO;

  const char *values[] = {(const char *)job->wrapper.conversation_id.bytes,
                          (const char *)job->auth.bytes,
                          (const char *)job->device.bytes};
  const int   lengths[] = {STILL_CONVERSATION_ID_SIZE, STILL_AUTH_ID_SIZE,
                           STILL_DEVICE_ID_SIZE};
  const int   formats[] = {1, 1, 1};
  PGresult   *res = PQexecParams(
      db->conn,
      "SELECT owner_id, mls_creator_device, mls_epoch, mls_last_commit, "
        "mls_initial_commit, "
        "EXISTS (SELECT 1 FROM devices WHERE auth_id = c.owner_id AND device_id "
        "= c.mls_creator_device AND revoke_at IS NULL) "
        "FROM conversations c WHERE c.conversation_id = $1 AND "
        "c.mls_creator_device IS NOT NULL "
        "AND EXISTS (SELECT 1 FROM devices WHERE auth_id = $2 AND device_id = $3 "
        "AND revoke_at IS NULL) FOR UPDATE",
      3, NULL, values, lengths, formats, 1);
  still_status_code_t rc = _mls_row(res);

  if (rc == STILL_OK)
    rc = _mls_route(db, job, res);

  PQclear(res);

  if (rc == STILL_OK && _mls_command(db, "COMMIT"))
    return STILL_OK;

  _mls_command(db, "ROLLBACK");

  return rc == STILL_OK ? STILL_ERR_IO : rc;
}

static void _mls_complete(void *owner, void *data, still_status_code_t status) {
  server_state_t *s = owner;
  mls_job_t      *job = data;

  if (status == STILL_OK)
    for (size_t i = 0; i < job->event_count; i++)
      delivery_event_complete(s, &job->events[i], status);

  client_conn_t *cl = s->clients;

  while (cl && cl->conn.id != job->client_id)
    cl = cl->next;

  if (!cl || cl->closing || cl->state != CLIENT_OPEN)
    return;

  command_queue_result(
      s, cl, &job->command_id, job->type,
      status == STILL_OK                 ? STILL_COMMAND_ERR_NONE
      : status == STILL_ERR_UNAUTHORIZED ? STILL_COMMAND_ERR_UNAUTHORIZED
      : status == STILL_ERR_INVALID || status == STILL_ERR_OVERFLOW
          ? STILL_COMMAND_ERR_BAD_COMMAND
          : STILL_COMMAND_ERR_INTERNAL_ERROR,
      status == STILL_OK ? STILL_COMMAND_RESULT_ACCEPTED
                         : STILL_COMMAND_RESULT_REJECTED);
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t command_handle_mls(server_state_t *s, client_conn_t *cl,
                                       const still_envl_cts_command_t *cmd) {
  still_mls_message_wrapper_t wrapper;
  _ST_CHECK_RETURN(still_mls_message_wrapper_decode(
      cmd->payload, cmd->payload_size, &wrapper));

  still_mls_delivery_t     delivery = {0};
  uint64_t                 expires = 0;
  still_event_codec_type_t event_type;

  if (cmd->type == STILL_COMMAND_MLS_KEYPACKAGE) {
    still_mls_keypackage_t package;
    const time_t           now = time(NULL);

    if (now < 0)
      return STILL_ERR_SSL;

    _ST_CHECK_RETURN(still_mls_keypackage_verify(
        wrapper.message, wrapper.message_size, &cl->ident.auth_id,
        &cl->ident.device_id, (uint64_t)now));
    _ST_CHECK_RETURN(still_mls_keypackage_decode(
        wrapper.message, wrapper.message_size, &package));

    if (package.not_after > INT64_MAX)
      return STILL_ERR_INVALID;

    expires = package.not_after;
    _ST_CHECK_RETURN(still_mls_keypackage_reference(
        wrapper.message, wrapper.message_size, delivery.changes[0].ref));
    event_type = STILL_EVENT_MLS_KEYPACKAGE;
  } else {
    _ST_CHECK_RETURN(still_mls_delivery_decode(&wrapper, cmd->type, &delivery));

    const bool update = cmd->type == STILL_COMMAND_MLS_PROPOSAL &&
                        delivery.changes[0].kind == STILL_MLS_UPDATE;
    if ((delivery.has_path || update) &&
        (memcmp(delivery.path_auth.bytes, cl->ident.auth_id.bytes,
                STILL_AUTH_ID_SIZE) ||
         memcmp(delivery.path_device.bytes, cl->ident.device_id.bytes,
                STILL_DEVICE_ID_SIZE)))
      return STILL_ERR_UNAUTHORIZED;

    switch (cmd->type) {
    case STILL_COMMAND_MLS_PROPOSAL:
      event_type = STILL_EVENT_MLS_PROPOSAL;
      break;
    case STILL_COMMAND_MLS_COMMIT:
      event_type = STILL_EVENT_MLS_COMMIT;
      break;
    case STILL_COMMAND_MLS_WELCOME:
      event_type = STILL_EVENT_MLS_WELCOME;
      break;
    case STILL_COMMAND_MLS_APPLICATION:
      event_type = STILL_EVENT_MLS_APPLICATION;
      break;
    case STILL_COMMAND_MLS_GROUP_INFO:
      event_type = STILL_EVENT_MLS_GROUP_INFO;
      break;
    default:
      return STILL_ERR_INVALID;
    }
  }

  mls_job_t *job = calloc(1, sizeof(*job) + cmd->payload_size);

  if (!job)
    return STILL_ERR_NOMEM;

  memcpy(job->payload, cmd->payload, cmd->payload_size);
  job->client_id = cl->conn.id;
  job->auth = cl->ident.auth_id;
  job->device = cl->ident.device_id;
  job->command_id = cmd->cmd_id;
  job->type = cmd->type;
  job->wrapper = wrapper;
  job->wrapper.message = job->payload + STILL_CONVERSATION_ID_SIZE;
  job->delivery = delivery;
  job->expires_at = expires;
  job->event_type = event_type;
  job->payload_size = cmd->payload_size;
  db_async_job_t task = {
      .run = _mls_run, .complete = _mls_complete, .destroy = free, .data = job};
  still_status_code_t rc = db_async_submit(&s->db_pool, &task);

  if (rc != STILL_OK)
    free(job);

  return rc;
}
