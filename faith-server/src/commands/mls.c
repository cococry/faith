#include "dispatch.h"

#include <faith-proto/codec/group.h>
#include <faith-proto/codec/helpers.h>
#include <faith-proto/codec/mls.h>
#include <time.h>

#include "../delivery/events.h"

typedef struct {
  uint64_t                    client_id;
  faith_command_id_t          command_id;
  faith_command_type_t        type;
  faith_auth_id_t             auth;
  faith_device_id_t           device;
  faith_mls_message_wrapper_t wrapper;
  faith_mls_delivery_t        delivery;
  uint64_t                    expires_at;
  size_t                      event_count;
  db_events_job_t             events[2 * FAITH_GROUP_MAX_MEMBERS];
  uint8_t                     ready[FAITH_MLS_EPOCH_READY_SIZE];
  faith_event_codec_type_t    event_type;
  faith_body_size_t           payload_size;
  uint8_t                     payload[];
} mls_job_t;

static bool                _mls_command(faith_db_t *db, const char *sql);
static faith_status_code_t _mls_row(PGresult *res);
static faith_status_code_t _mls_enqueue(faith_db_t *db, mls_job_t *job,
                                        const char *auth, const char *device);
static faith_status_code_t _mls_offer(faith_db_t *db, mls_job_t *job,
                                      const char *owner, const char *creator);
static faith_status_code_t _mls_broadcast(faith_db_t *db, mls_job_t *job);
static faith_status_code_t _mls_ready(faith_db_t *db, mls_job_t *job,
                                      uint64_t epoch);
static faith_status_code_t _mls_welcome(faith_db_t *db, mls_job_t *job,
                                        uint64_t epoch);
static faith_status_code_t _mls_resolve(faith_db_t *db, mls_job_t *job,
                                        faith_mls_change_t *change);
static faith_status_code_t _mls_change(faith_db_t *db, mls_job_t *job,
                                       const faith_mls_change_t *change,
                                       bool                      apply);
static faith_status_code_t _mls_proposal(faith_db_t *db, mls_job_t *job);
static faith_status_code_t _mls_commit(faith_db_t *db, mls_job_t *job,
                                       bool is_creator);
static faith_status_code_t _mls_restore(faith_db_t *db, mls_job_t *job,
                                        const char *commit, size_t size);
static faith_status_code_t _mls_route(faith_db_t *db, mls_job_t *job,
                                      const PGresult *conversation);
static faith_status_code_t _mls_run(faith_db_t *db, void *data);
static void _mls_complete(void *owner, void *data, faith_status_code_t status);

static bool _mls_command(faith_db_t *db, const char *sql) {
  PGresult *res = PQexec(db->conn, sql);
  bool      ok = res && PQresultStatus(res) == PGRES_COMMAND_OK;
  PQclear(res);

  return ok;
}

static faith_status_code_t _mls_row(PGresult *res) {
  if (!res || PQresultStatus(res) != PGRES_TUPLES_OK)
    return FAITH_ERR_IO;

  return PQntuples(res) == 1 ? FAITH_OK : FAITH_ERR_UNAUTHORIZED;
}

static faith_status_code_t _mls_enqueue(faith_db_t *db, mls_job_t *job,
                                        const char *auth, const char *device) {
  if (job->event_count == sizeof(job->events) / sizeof(job->events[0]))
    return FAITH_ERR_OVERFLOW;

  db_events_job_t *event = &job->events[job->event_count++];
  *event = (db_events_job_t){
      .operation = DB_EVENTS_INSERT,
      .in_transaction = true,
      .event = {.type = job->event_type,
                .data = job->event_type == FAITH_EVENT_MLS_EPOCH_READY
                            ? job->ready
                            : job->payload,
                .data_size = job->event_type == FAITH_EVENT_MLS_EPOCH_READY
                                 ? sizeof(job->ready)
                                 : job->payload_size}};
  memcpy(event->auth_id.bytes, auth, FAITH_AUTH_ID_SIZE);
  memcpy(event->device_id.bytes, device, FAITH_DEVICE_ID_SIZE);

  return db_events_repo_execute(db, event);
}

static faith_status_code_t _mls_offer(faith_db_t *db, mls_job_t *job,
                                      const char *owner, const char *creator) {
  char expires[21];
  snprintf(expires, sizeof(expires), "%" PRIu64, job->expires_at);
  const char *values[] = {(const char *)job->wrapper.conversation_id.bytes,
                          (const char *)job->auth.bytes,
                          (const char *)job->device.bytes,
                          (const char *)job->delivery.changes[0].ref, expires};
  const int   lengths[] = {FAITH_CONVERSATION_ID_SIZE, FAITH_AUTH_ID_SIZE,
                           FAITH_DEVICE_ID_SIZE, FAITH_MLS_KEYPACKAGE_REF_SIZE,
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
  faith_status_code_t rc = _mls_row(res);
  PQclear(res);

  if (rc == FAITH_OK)
    return _mls_enqueue(db, job, owner, creator);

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
  rc = _mls_row(res);
  PQclear(res);

  return rc;
}

static faith_status_code_t _mls_broadcast(faith_db_t *db, mls_job_t *job) {
  const char *values[] = {(const char *)job->wrapper.conversation_id.bytes};
  const int   lengths[] = {FAITH_CONVERSATION_ID_SIZE};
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
  faith_status_code_t rc = FAITH_ERR_IO;

  if (res && PQresultStatus(res) == PGRES_TUPLES_OK) {
    rc = FAITH_OK;

    for (int i = 0; i < PQntuples(res) && rc == FAITH_OK; i++)
      rc = _mls_enqueue(db, job, PQgetvalue(res, i, 0), PQgetvalue(res, i, 1));
  }

  PQclear(res);

  return rc;
}

static faith_status_code_t _mls_ready(faith_db_t *db, mls_job_t *job,
                                      uint64_t epoch) {
  uint8_t *data = job->ready;
  size_t   offset = 0;
  FAITH_APPEND_RETURN(data, sizeof(job->ready), offset,
                      job->wrapper.conversation_id.bytes,
                      FAITH_CONVERSATION_ID_SIZE);
  FAITH_ENCODE_U64_BE_RETURN(data, sizeof(job->ready), offset, epoch);
  job->event_type = FAITH_EVENT_MLS_EPOCH_READY;

  return _mls_broadcast(db, job);
}

static faith_status_code_t _mls_welcome(faith_db_t *db, mls_job_t *job,
                                        uint64_t epoch) {
  bool        added = false;
  const char *values[] = {(const char *)job->wrapper.conversation_id.bytes,
                          NULL, (const char *)job->wrapper.message};
  const int   lengths[] = {FAITH_CONVERSATION_ID_SIZE,
                           FAITH_MLS_KEYPACKAGE_REF_SIZE,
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
    faith_status_code_t rc = _mls_row(res);

    if (rc == FAITH_OK) {
      added = true;
      rc = _mls_enqueue(db, job, PQgetvalue(res, 0, 0), PQgetvalue(res, 0, 1));
    } else if (rc == FAITH_ERR_UNAUTHORIZED) {
      PQclear(res);
      res = PQexecParams(
          db->conn,
          "SELECT 1 FROM mls_admissions WHERE conversation_id = $1 "
          "AND package_ref = $2 AND leaf_index IS NOT NULL AND welcome = $3",
          3, NULL, values, lengths, formats, 1);
      rc = _mls_row(res);
    }

    PQclear(res);

    if (rc != FAITH_OK)
      return rc;
  }

  if (!added)
    return FAITH_OK;

  PGresult *res = PQexecParams(
      db->conn,
      "SELECT NOT EXISTS (SELECT 1 FROM mls_admissions a JOIN devices d "
      "ON d.auth_id = a.recipient_id AND d.device_id = a.device_id "
      "WHERE a.conversation_id = $1 AND a.leaf_index IS NOT NULL "
      "AND a.welcome IS NULL AND d.revoke_at IS NULL)",
      1, NULL, values, lengths, formats, 1);
  faith_status_code_t rc = _mls_row(res);
  bool                ready = rc == FAITH_OK && PQgetvalue(res, 0, 0)[0] != 0;
  PQclear(res);

  return ready ? _mls_ready(db, job, epoch) : rc;
}

static faith_status_code_t _mls_resolve(faith_db_t *db, mls_job_t *job,
                                        faith_mls_change_t *change) {
  char epoch[21];
  snprintf(epoch, sizeof(epoch), "%" PRIu64, job->delivery.epoch);
  const char *values[] = {(const char *)job->wrapper.conversation_id.bytes,
                          (const char *)change->ref, epoch};
  const int   lengths[] = {FAITH_CONVERSATION_ID_SIZE,
                           FAITH_MLS_KEYPACKAGE_REF_SIZE, 0};
  const int   formats[] = {1, 1, 0};
  PGresult   *res = PQexecParams(
      db->conn,
      "SELECT package_ref, removed_leaf, updated_leaf FROM mls_proposals "
        "WHERE conversation_id = $1 AND proposal_ref = $2 AND epoch = $3 "
        "UNION SELECT package_ref, NULL, NULL FROM mls_admissions "
        "WHERE conversation_id = $1 AND proposal_ref = $2 AND $3::bigint = 0",
      3, NULL, values, lengths, formats, 1);
  faith_status_code_t rc = _mls_row(res);

  if (rc == FAITH_OK) {
    if (!PQgetisnull(res, 0, 0)) {
      change->kind = FAITH_MLS_ADD;
      memcpy(change->ref, PQgetvalue(res, 0, 0), sizeof(change->ref));
    } else {
      const int column = PQgetisnull(res, 0, 1) ? 2 : 1;
      change->kind = column == 1 ? FAITH_MLS_REMOVE : FAITH_MLS_UPDATE;
      change->leaf = (uint32_t)faith_read_u64_be(
          (const uint8_t *)PQgetvalue(res, 0, column));
    }
  }

  PQclear(res);

  return rc;
}

static faith_status_code_t _mls_change(faith_db_t *db, mls_job_t *job,
                                       const faith_mls_change_t *change,
                                       bool                      apply) {
  if (change->kind == FAITH_MLS_UPDATE)
    return change->leaf <= FAITH_MLS_PROPOSALS_MAX ? FAITH_OK
                                                   : FAITH_ERR_INVALID;

  if (change->kind == FAITH_MLS_REMOVE) {
    if (!change->leaf || change->leaf > FAITH_MLS_PROPOSALS_MAX)
      return FAITH_ERR_UNAUTHORIZED;

    char leaf[11];
    snprintf(leaf, sizeof(leaf), "%" PRIu32, change->leaf);
    const char *values[] = {(const char *)job->wrapper.conversation_id.bytes,
                            leaf};
    const int   lengths[] = {FAITH_CONVERSATION_ID_SIZE, 0};
    const int   formats[] = {1, 0};
    PGresult   *res = PQexecParams(
        db->conn,
        apply ? "UPDATE mls_admissions SET leaf_index = NULL WHERE "
                  "conversation_id = $1 AND leaf_index = $2 RETURNING 1"
                : "SELECT 1 FROM mls_admissions WHERE conversation_id = $1 AND "
                  "leaf_index = $2",
        2, NULL, values, lengths, formats, 1);
    faith_status_code_t rc = _mls_row(res);
    PQclear(res);

    return rc;
  }

  const char *values[] = {(const char *)job->wrapper.conversation_id.bytes,
                          (const char *)change->ref};
  const int   lengths[] = {FAITH_CONVERSATION_ID_SIZE,
                           FAITH_MLS_KEYPACKAGE_REF_SIZE};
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
  faith_status_code_t rc = _mls_row(res);
  PQclear(res);

  return rc;
}

static faith_status_code_t _mls_proposal(faith_db_t *db, mls_job_t *job) {
  const faith_mls_change_t *change = &job->delivery.changes[0];
  _FH_CHECK_RETURN(_mls_change(db, job, change, false));

  char epoch[21], leaf[11];
  snprintf(epoch, sizeof(epoch), "%" PRIu64, job->delivery.epoch);
  snprintf(leaf, sizeof(leaf), "%" PRIu32, change->leaf);
  const char *values[] = {
      (const char *)job->wrapper.conversation_id.bytes,
      epoch,
      (const char *)job->delivery.proposal_ref,
      change->kind == FAITH_MLS_ADD ? (const char *)change->ref : NULL,
      change->kind == FAITH_MLS_REMOVE ? leaf : NULL,
      change->kind == FAITH_MLS_UPDATE ? leaf : NULL};
  const int lengths[] = {
      FAITH_CONVERSATION_ID_SIZE,    0, FAITH_MLS_KEYPACKAGE_REF_SIZE,
      FAITH_MLS_KEYPACKAGE_REF_SIZE, 0, 0};
  const int formats[] = {1, 0, 1, 1, 0, 0};
  PGresult *res = PQexecParams(
      db->conn,
      "INSERT INTO mls_proposals (conversation_id, epoch, proposal_ref, "
      "package_ref, removed_leaf, updated_leaf) "
      "VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING RETURNING 1",
      6, NULL, values, lengths, formats, 1);
  faith_status_code_t rc = _mls_row(res);
  PQclear(res);

  if (rc == FAITH_ERR_UNAUTHORIZED)
    return FAITH_OK;

  return rc == FAITH_OK ? _mls_broadcast(db, job) : rc;
}

static faith_status_code_t _mls_commit(faith_db_t *db, mls_job_t *job,
                                       bool is_creator) {
  uint32_t affected = 0;

  for (size_t i = 0; i < job->delivery.count; i++) {
    faith_mls_change_t *change = &job->delivery.changes[i];

    if (change->kind == FAITH_MLS_PROPOSAL_REFERENCE)
      _FH_CHECK_RETURN(_mls_resolve(db, job, change));

    if (!is_creator && change->kind != FAITH_MLS_UPDATE)
      return FAITH_ERR_UNAUTHORIZED;

    if (change->kind == FAITH_MLS_REMOVE || change->kind == FAITH_MLS_UPDATE) {
      if (!job->delivery.has_path || change->leaf > FAITH_MLS_PROPOSALS_MAX ||
          change->leaf == job->delivery.sender_leaf)
        return FAITH_ERR_INVALID;

      uint32_t bit = UINT32_C(1) << change->leaf;
      if (affected & bit)
        return FAITH_ERR_INVALID;

      affected |= bit;
    }

    _FH_CHECK_RETURN(_mls_change(db, job, change, false));
  }

  /* send the Commit to the old roster before changing the next roster */
  _FH_CHECK_RETURN(_mls_broadcast(db, job));

  for (size_t i = 0; i < job->delivery.count; i++)
    if (job->delivery.changes[i].kind == FAITH_MLS_REMOVE)
      _FH_CHECK_RETURN(_mls_change(db, job, &job->delivery.changes[i], true));

  for (size_t i = 0; i < job->delivery.count; i++)
    if (job->delivery.changes[i].kind == FAITH_MLS_ADD)
      _FH_CHECK_RETURN(_mls_change(db, job, &job->delivery.changes[i], true));

  const char *values[] = {(const char *)job->wrapper.conversation_id.bytes,
                          (const char *)job->wrapper.message};
  const int   lengths[] = {FAITH_CONVERSATION_ID_SIZE,
                           (int)job->wrapper.message_size};
  const int   formats[] = {1, 1};
  PGresult   *res = PQexecParams(
      db->conn,
      "WITH retired AS (DELETE FROM mls_proposals WHERE conversation_id = $1) "
        "UPDATE conversations SET mls_epoch = mls_epoch + 1, mls_last_commit = "
        "$2 "
        "WHERE conversation_id = $1 RETURNING 1",
      2, NULL, values, lengths, formats, 1);
  faith_status_code_t rc = _mls_row(res);
  PQclear(res);

  _FH_CHECK_RETURN(rc);
  for (size_t i = 0; i < job->delivery.count; i++)
    if (job->delivery.changes[i].kind == FAITH_MLS_ADD)
      return FAITH_OK;

  return _mls_ready(db, job, job->delivery.epoch + 1);
}

static faith_status_code_t _mls_restore(faith_db_t *db, mls_job_t *job,
                                        const char *commit, size_t size) {
  faith_mls_message_wrapper_t wrapper = {.conversation_id =
                                             job->wrapper.conversation_id,
                                         .message = (const uint8_t *)commit,
                                         .message_size = size};
  faith_mls_delivery_t        old = {0};
  _FH_CHECK_RETURN(
      faith_mls_delivery_decode(&wrapper, FAITH_COMMAND_MLS_COMMIT, &old));

  /* old rows remember the Commit, and proposal order identifies each leaf */
  for (size_t i = 0; i < old.count; i++) {
    char leaf[11];
    snprintf(leaf, sizeof(leaf), "%zu", i + 1);
    const char *values[] = {
        (const char *)wrapper.conversation_id.bytes,
        (const char *)old.changes[i].ref, leaf,
        old.changes[i].kind == FAITH_MLS_PROPOSAL_REFERENCE ? "true" : "false"};
    const int           lengths[] = {FAITH_CONVERSATION_ID_SIZE,
                                     FAITH_MLS_KEYPACKAGE_REF_SIZE, 0, 0};
    const int           formats[] = {1, 1, 0, 0};
    PGresult           *res = PQexecParams(db->conn,
                                           "UPDATE mls_admissions SET leaf_index = $3 "
                                                     "WHERE conversation_id = $1 AND committed "
                                                     "AND (CASE WHEN $4::boolean THEN proposal_ref "
                                                     "ELSE package_ref END) = $2 RETURNING 1",
                                           4, NULL, values, lengths, formats, 1);
    faith_status_code_t rc = _mls_row(res);
    PQclear(res);

    if (rc != FAITH_OK)
      return rc;
  }

  const char         *values[] = {(const char *)wrapper.conversation_id.bytes};
  const int           lengths[] = {FAITH_CONVERSATION_ID_SIZE};
  const int           formats[] = {1};
  PGresult           *res = PQexecParams(db->conn,
                                         "UPDATE conversations SET mls_epoch = 1, "
                                                   "mls_last_commit = mls_initial_commit "
                                                   "WHERE conversation_id = $1 RETURNING 1",
                                         1, NULL, values, lengths, formats, 1);
  faith_status_code_t rc = _mls_row(res);
  PQclear(res);

  return rc;
}

static faith_status_code_t _mls_route(faith_db_t *db, mls_job_t *job,
                                      const PGresult *conversation) {
  const char *owner = PQgetvalue(conversation, 0, 0);
  const char *creator = PQgetvalue(conversation, 0, 1);
  bool is_creator = !memcmp(owner, job->auth.bytes, FAITH_AUTH_ID_SIZE) &&
                    !memcmp(creator, job->device.bytes, FAITH_DEVICE_ID_SIZE);
  uint64_t epoch =
      faith_read_u64_be((const uint8_t *)PQgetvalue(conversation, 0, 2));
  int commit_column = 3;

  if (!epoch && !PQgetisnull(conversation, 0, 4)) {
    commit_column = 4;
    _FH_CHECK_RETURN(_mls_restore(db, job,
                                  PQgetvalue(conversation, 0, commit_column),
                                  PQgetlength(conversation, 0, commit_column)));
    epoch = 1;
  }

  if (job->type == FAITH_COMMAND_MLS_KEYPACKAGE) {
    if (!PQgetvalue(conversation, 0, 5)[0])
      return FAITH_ERR_UNAUTHORIZED;

    return _mls_offer(db, job, owner, creator);
  }

  bool handshake = job->type == FAITH_COMMAND_MLS_PROPOSAL ||
                   job->type == FAITH_COMMAND_MLS_COMMIT;

  if (job->type == FAITH_COMMAND_MLS_WELCOME)
    return epoch && is_creator ? _mls_welcome(db, job, epoch)
                               : FAITH_ERR_UNAUTHORIZED;

  const bool application = job->type == FAITH_COMMAND_MLS_APPLICATION;
  const bool retry = job->type == FAITH_COMMAND_MLS_COMMIT && epoch &&
                     job->delivery.epoch == epoch - 1 &&
                     (size_t)PQgetlength(conversation, 0, commit_column) ==
                         job->wrapper.message_size &&
                     !memcmp(PQgetvalue(conversation, 0, commit_column),
                             job->wrapper.message, job->wrapper.message_size);

  if (!retry &&
      (job->delivery.epoch != epoch || (!handshake && !application && !epoch)))
    return FAITH_ERR_UNAUTHORIZED;

  const char *values[] = {(const char *)job->wrapper.conversation_id.bytes,
                          (const char *)job->auth.bytes,
                          (const char *)job->device.bytes};
  const int   lengths[] = {FAITH_CONVERSATION_ID_SIZE, FAITH_AUTH_ID_SIZE,
                           FAITH_DEVICE_ID_SIZE};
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
  faith_status_code_t rc = _mls_row(res);

  if (rc == FAITH_OK) {
    bool     ready = PQgetvalue(res, 0, 0)[0] != 0;
    bool     member = is_creator || !PQgetisnull(res, 0, 1);
    uint64_t leaf =
        is_creator || !member
            ? 0
            : faith_read_u64_be((const uint8_t *)PQgetvalue(res, 0, 1));

    if ((!ready && !retry) || !member ||
        ((handshake || job->type == FAITH_COMMAND_MLS_GROUP_INFO) &&
         job->delivery.sender_leaf != leaf))
      rc = FAITH_ERR_UNAUTHORIZED;
  }

  PQclear(res);
  _FH_CHECK_RETURN(rc);

  if (retry)
    return FAITH_OK;

  if (job->type == FAITH_COMMAND_MLS_PROPOSAL) {
    if (!is_creator && job->delivery.changes[0].kind != FAITH_MLS_UPDATE)
      return FAITH_ERR_UNAUTHORIZED;

    return _mls_proposal(db, job);
  }

  if (job->type == FAITH_COMMAND_MLS_COMMIT)
    return epoch == INT64_MAX ? FAITH_ERR_OVERFLOW
                              : _mls_commit(db, job, is_creator);

  return _mls_broadcast(db, job);
}

static faith_status_code_t _mls_run(faith_db_t *db, void *data) {
  mls_job_t *job = data;

  if (!_mls_command(db, "BEGIN"))
    return FAITH_ERR_IO;

  const char *values[] = {(const char *)job->wrapper.conversation_id.bytes,
                          (const char *)job->auth.bytes,
                          (const char *)job->device.bytes};
  const int   lengths[] = {FAITH_CONVERSATION_ID_SIZE, FAITH_AUTH_ID_SIZE,
                           FAITH_DEVICE_ID_SIZE};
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
  faith_status_code_t rc = _mls_row(res);

  if (rc == FAITH_OK)
    rc = _mls_route(db, job, res);

  PQclear(res);

  if (rc == FAITH_OK && _mls_command(db, "COMMIT"))
    return FAITH_OK;

  _mls_command(db, "ROLLBACK");

  return rc == FAITH_OK ? FAITH_ERR_IO : rc;
}

static void _mls_complete(void *owner, void *data, faith_status_code_t status) {
  server_state_t *s = owner;
  mls_job_t      *job = data;

  if (status == FAITH_OK)
    for (size_t i = 0; i < job->event_count; i++)
      delivery_event_complete(s, &job->events[i], status);

  client_conn_t *cl = s->clients;

  while (cl && cl->conn.id != job->client_id)
    cl = cl->next;

  if (!cl || cl->closing || cl->state != CLIENT_OPEN)
    return;

  command_queue_result(
      s, cl, &job->command_id, job->type,
      status == FAITH_OK                 ? FAITH_COMMAND_ERR_NONE
      : status == FAITH_ERR_UNAUTHORIZED ? FAITH_COMMAND_ERR_UNAUTHORIZED
      : status == FAITH_ERR_INVALID || status == FAITH_ERR_OVERFLOW
          ? FAITH_COMMAND_ERR_BAD_COMMAND
          : FAITH_COMMAND_ERR_INTERNAL_ERROR,
      status == FAITH_OK ? FAITH_COMMAND_RESULT_ACCEPTED
                         : FAITH_COMMAND_RESULT_REJECTED);
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

faith_status_code_t command_handle_mls(server_state_t *s, client_conn_t *cl,
                                       const faith_envl_cts_command_t *cmd) {
  faith_mls_message_wrapper_t wrapper;
  _FH_CHECK_RETURN(faith_mls_message_wrapper_decode(
      cmd->payload, cmd->payload_size, &wrapper));

  faith_mls_delivery_t     delivery = {0};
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
        wrapper.message, wrapper.message_size, delivery.changes[0].ref));
    event_type = FAITH_EVENT_MLS_KEYPACKAGE;
  } else {
    _FH_CHECK_RETURN(faith_mls_delivery_decode(&wrapper, cmd->type, &delivery));

    const bool update = cmd->type == FAITH_COMMAND_MLS_PROPOSAL &&
                        delivery.changes[0].kind == FAITH_MLS_UPDATE;
    if ((delivery.has_path || update) &&
        (memcmp(delivery.path_auth.bytes, cl->ident.auth_id.bytes,
                FAITH_AUTH_ID_SIZE) ||
         memcmp(delivery.path_device.bytes, cl->ident.device_id.bytes,
                FAITH_DEVICE_ID_SIZE)))
      return FAITH_ERR_UNAUTHORIZED;

    switch (cmd->type) {
    case FAITH_COMMAND_MLS_PROPOSAL:
      event_type = FAITH_EVENT_MLS_PROPOSAL;
      break;
    case FAITH_COMMAND_MLS_COMMIT:
      event_type = FAITH_EVENT_MLS_COMMIT;
      break;
    case FAITH_COMMAND_MLS_WELCOME:
      event_type = FAITH_EVENT_MLS_WELCOME;
      break;
    case FAITH_COMMAND_MLS_APPLICATION:
      event_type = FAITH_EVENT_MLS_APPLICATION;
      break;
    case FAITH_COMMAND_MLS_GROUP_INFO:
      event_type = FAITH_EVENT_MLS_GROUP_INFO;
      break;
    default:
      return FAITH_ERR_INVALID;
    }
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
  job->delivery = delivery;
  job->expires_at = expires;
  job->event_type = event_type;
  job->payload_size = cmd->payload_size;
  db_async_job_t task = {
      .run = _mls_run, .complete = _mls_complete, .destroy = free, .data = job};
  faith_status_code_t rc = db_async_submit(&s->db_pool, &task);

  if (rc != FAITH_OK)
    free(job);

  return rc;
}
