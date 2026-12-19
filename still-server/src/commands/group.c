#include "conversation.h"
#include <still-proto/codec/group.h>
#include <still-proto/codec/helpers.h>
#include <time.h>

#include "../db/device_repo.h"
#include "../delivery/events.h"
#include "dispatch.h"

#include <third_party/stb_ds.h>

typedef struct {
  bool               uncertain;
  bool               mls;
  still_device_id_t  device;
  uint64_t           client_id;
  still_command_id_t command_id;
  still_auth_id_t    owner;
  uint8_t            conversation_id[STILL_CONVERSATION_ID_SIZE];
  still_group_kind_t kind;
  still_auth_id_t    targets[STILL_GROUP_MAX_TARGETS];
  uint16_t           n_targets;
  still_auth_id_t    members[STILL_GROUP_MAX_MEMBERS];
  uint16_t           n_members;
  still_auth_id_t    removed[STILL_GROUP_MAX_TARGETS];
  uint16_t           n_removed;
  uint64_t           revision;
  uint8_t           *payload;
  size_t             payload_size;
  db_events_job_t   *events;
} conversation_job_t;

static bool _group_command(still_db_t *db, const char *sql);
static still_status_code_t
_group_check_approvals(still_db_t *db, const conversation_job_t *job);
static still_status_code_t _group_remove_members(still_db_t               *db,
                                                 const conversation_job_t *job);
static still_status_code_t _group_stamp_message(conversation_job_t *job);
static still_status_code_t _group_create(still_db_t *db, void *data);
static void                _group_complete(void *owner, void *data,
                                           still_status_code_t status);
static void                _group_destroy(void *data);

static bool _group_command(still_db_t *db, const char *sql) {
  PGresult *res = PQexec(db->conn, sql);
  bool      ok = res && PQresultStatus(res) == PGRES_COMMAND_OK;
  PQclear(res);

  return ok;
}

static still_status_code_t
_group_check_approvals(still_db_t *db, const conversation_job_t *job) {
  if (job->kind == STILL_GROUP_CREATE)
    _ST_CHECK_RETURN(conv_claim(db, job->conversation_id, &job->owner, NULL,
                                false, job->mls ? &job->device : NULL));

  const char *values[] = {
      (const char *)job->conversation_id, (const char *)job->owner.bytes,
      (const char *)job->members, (const char *)job->removed};
  const int lengths[] = {STILL_CONVERSATION_ID_SIZE, STILL_AUTH_ID_SIZE,
                         job->n_members * STILL_AUTH_ID_SIZE,
                         job->n_removed * STILL_AUTH_ID_SIZE};
  const int formats[] = {1, 1, 1, 1};
  PGresult *res = PQexecParams(
      db->conn,
      "SELECT mls_creator_device IS NOT NULL FROM conversations c "
      "WHERE c.conversation_id = $1 "
      "AND c.owner_id = $2 AND NOT EXISTS ("
      "SELECT 1 FROM generate_series(1, octet_length($3::bytea), 16) AS t(pos) "
      "WHERE substring($3::bytea FROM t.pos FOR 16) <> c.owner_id "
      "AND NOT EXISTS (SELECT 1 FROM conversation_requests r "
      "WHERE r.conversation_id = c.conversation_id "
      "AND r.recipient_id = substring($3::bytea FROM t.pos FOR 16) "
      "AND r.accepted IS TRUE)) AND NOT EXISTS ("
      "SELECT 1 FROM generate_series(1, octet_length($4::bytea), 16) AS t(pos) "
      "WHERE NOT EXISTS (SELECT 1 FROM conversation_requests r "
      "WHERE r.conversation_id = c.conversation_id "
      "AND r.recipient_id = substring($4::bytea FROM t.pos FOR 16) "
      "AND (r.accepted IS TRUE OR r.removed))) FOR UPDATE OF c",
      4, NULL, values, lengths, formats, 0);
  still_status_code_t rc = STILL_ERR_IO;

  if (res && PQresultStatus(res) == PGRES_TUPLES_OK)
    rc = PQntuples(res) == 1 && (job->kind != STILL_GROUP_MESSAGE ||
                                 PQgetvalue(res, 0, 0)[0] == 'f')
             ? STILL_OK
             : STILL_ERR_UNAUTHORIZED;

  PQclear(res);

  return rc;
}

static still_status_code_t
_group_remove_members(still_db_t *db, const conversation_job_t *job) {
  char revision[21];
  snprintf(revision, sizeof(revision), "%" PRIu64, job->revision);
  const char *values[] = {(const char *)job->conversation_id, revision,
                          (const char *)job->removed,
                          (const char *)job->members};
  const int   lengths[] = {STILL_CONVERSATION_ID_SIZE, 0,
                           job->n_removed * STILL_AUTH_ID_SIZE,
                           job->n_members * STILL_AUTH_ID_SIZE};
  const int   formats[] = {1, 0, 1, 1};
  PGresult   *res = PQexecParams(
      db->conn,
      "WITH revision AS (UPDATE conversations "
        "SET disclosure_membership_revision = $2 WHERE conversation_id = $1 "
        "AND (disclosure_membership_revision IS NULL OR "
        "disclosure_membership_revision < $2) "
        "RETURNING conversation_id), membership AS ("
        "SELECT r.recipient_id, r.recipient_id IN ("
        "SELECT substring($4::bytea FROM t.pos FOR 16) "
        "FROM generate_series(1, octet_length($4::bytea), 16) AS t(pos)) AS "
        "stays, "
        "r.grouped OR r.recipient_id IN ("
        "SELECT substring($3::bytea FROM t.pos FOR 16) "
        "FROM generate_series(1, octet_length($3::bytea), 16) AS t(pos)) AS "
        "can_remove "
        "FROM conversation_requests r JOIN revision USING (conversation_id) "
        "WHERE r.accepted IS TRUE) "
        "UPDATE conversation_requests r SET grouped = m.stays, "
        "removed = NOT m.stays, accepted = m.stays, "
        "disclosed_username = CASE WHEN m.stays THEN r.disclosed_username END "
        "FROM membership m WHERE r.conversation_id = $1 AND r.recipient_id = "
        "m.recipient_id "
        "AND (m.stays OR m.can_remove)",
      4, NULL, values, lengths, formats, 0);
  bool ok = res && PQresultStatus(res) == PGRES_COMMAND_OK;
  PQclear(res);

  return ok ? STILL_OK : STILL_ERR_IO;
}

static still_status_code_t _group_stamp_message(conversation_job_t *job) {
  struct timespec now;

  if (clock_gettime(CLOCK_REALTIME, &now) != 0 || now.tv_sec <= 0)
    return STILL_ERR_IO;

  uint64_t sent_at_ms = (uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
  size_t   offset = job->payload_size - STILL_GROUP_EVENT_TIMESTAMP_SIZE;
  STILL_ENCODE_U64_BE_RETURN(job->payload, job->payload_size, offset,
                             sent_at_ms);

  return STILL_OK;
}

static still_status_code_t _group_create(still_db_t *db, void *data) {
  conversation_job_t *job = data;

  if (!_group_command(db, "BEGIN"))
    return STILL_ERR_IO;

  still_status_code_t rc = _group_check_approvals(db, job);

  if (rc == STILL_OK) {
    if (job->kind == STILL_GROUP_MESSAGE)
      rc = _group_stamp_message(job);
    else
      rc = _group_remove_members(db, job);
  }

  for (size_t target = 0; target < job->n_targets && rc == STILL_OK; target++) {
    db_user_device_list_t devices = {0};
    rc = db_device_repo_get_device_list(db, &job->targets[target], &devices);

    if (rc == STILL_OK && !devices.n_devices)
      rc = STILL_ERR_NOT_FOUND;

    for (size_t i = 0; i < devices.n_devices && rc == STILL_OK; i++) {
      /* TOOD: remove this arbitrary limit*/
      if (arrlenu(job->events) >= 128) {
        rc = STILL_ERR_OVERFLOW;
        break;
      }

      db_events_job_t event = {.operation = DB_EVENTS_INSERT,
                               .in_transaction = true,
                               .auth_id = job->targets[target],
                               .device_id = devices.devices[i].device_id,
                               .event = {.type = STILL_EVENT_GROUP_PACKET,
                                         .data = job->payload,
                                         .data_size = job->payload_size}};

      rc = db_events_repo_execute(db, &event);

      if (rc == STILL_OK)
        arrput(job->events, event);
    }

    db_device_repo_destroy_device_list(&devices);
  }

  if (rc == STILL_OK) {
    if (!_group_command(db, "COMMIT")) {
      job->uncertain = true;
      rc = STILL_ERR_IO;
    }
  } else if (!_group_command(db, "ROLLBACK"))
    job->uncertain = true;

  return rc;
}

static void _group_complete(void *owner, void *data,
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
      s, cl, &job->command_id, STILL_COMMAND_GROUP_DELIVER,
      status == STILL_OK                 ? STILL_COMMAND_ERR_NONE
      : status == STILL_ERR_NOT_FOUND    ? STILL_COMMAND_ERR_USER_NOT_FOUND
      : status == STILL_ERR_UNAUTHORIZED ? STILL_COMMAND_ERR_UNAUTHORIZED
                                         : STILL_COMMAND_ERR_INTERNAL_ERROR,
      status == STILL_OK ? STILL_COMMAND_RESULT_ACCEPTED
                         : STILL_COMMAND_RESULT_REJECTED);
}

static void _group_destroy(void *data) {
  conversation_job_t *job = data;
  arrfree(job->events);
  free(job->payload);
  free(job);
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t
conv_handle_group_delivery(server_state_t *s, client_conn_t *cl,
                           const still_envl_cts_command_t *cmd) {
  if (cmd->payload_size < 2)
    return STILL_ERR_INVALID;

  uint16_t       header = ((uint16_t)cmd->payload[0] << 8) | cmd->payload[1];
  const bool     mls = (header & STILL_GROUP_DELIVERY_MLS) != 0;
  const uint16_t count = header & ~STILL_GROUP_DELIVERY_MLS;
  size_t         offset = 2 + 16u * count;

  if (!count || count > STILL_GROUP_MAX_TARGETS || offset > cmd->payload_size)
    return STILL_ERR_INVALID;

  still_group_packet_t packet;

  _ST_CHECK_RETURN(still_group_decode(cmd->payload + offset,
                                      cmd->payload_size - offset, &packet));

  if ((mls && packet.kind != STILL_GROUP_CREATE) ||
      (packet.kind != STILL_GROUP_UPDATE && count != packet.n_members))
    return STILL_ERR_INVALID;

  bool member = false, target = false;

  for (size_t i = 0; i < packet.n_members; i++)
    if (still_client_id_equal(packet.members[i], cl->ident.auth_id))
      member = true;

  /*a non-member trying to do a group operation or a non-creator trying
   * to do something else then sending a message must be rejected. */
  if (!member || (packet.kind != STILL_GROUP_MESSAGE &&
                  !still_client_id_equal(packet.members[0], cl->ident.auth_id)))
    return STILL_ERR_UNAUTHORIZED;

  conversation_job_t *job = calloc(1, sizeof(*job));

  if (!job)
    return STILL_ERR_NOMEM;

  job->mls = mls;
  job->device = cl->ident.device_id;
  job->owner = packet.members[0];
  job->kind = packet.kind;
  job->revision = packet.revision;
  job->n_members = packet.n_members;
  memcpy(job->members, packet.members,
         packet.n_members * sizeof(packet.members[0]));
  memcpy(job->conversation_id, packet.conversation_id,
         sizeof(job->conversation_id));
  job->n_targets = count;
  /* the outer payload holds the group targets, after the uint16_t count */
  memcpy(job->targets, cmd->payload + 2, 16u * count);

  for (size_t i = 0; i < count; i++) {
    if (still_client_id_equal(job->targets[i], cl->ident.auth_id))
      target = true;

    for (size_t j = 0; j < i; j++)
      /* there must be no duplicate targets */
      if (still_client_id_equal(job->targets[i], job->targets[j])) {
        free(job);

        return STILL_ERR_INVALID;
      }
  }

  for (size_t i = 0; i < packet.n_members; i++) {
    bool found = false;

    for (size_t j = 0; j < count; j++)
      /* each member of the group must be a target. this disallows someone to
       * send an operation to only a subset of the group. */
      if (still_client_id_equal(packet.members[i], job->targets[j]))
        found = true;

    if (!found) {
      free(job);

      return STILL_ERR_INVALID;
    }
  }

  if (packet.kind == STILL_GROUP_UPDATE) {
    for (size_t i = 0; i < count; i++) {
      bool stays = false;

      for (size_t j = 0; j < packet.n_members; j++)
        if (still_client_id_equal(job->targets[i], packet.members[j]))
          stays = true;

      if (!stays)
        job->removed[job->n_removed++] = job->targets[i];
    }
  }

  /* we must be a target (senders are also expected to be targets) */
  if (!target) {
    free(job);

    return STILL_ERR_INVALID;
  }

  job->client_id = cl->conn.id;
  job->command_id = cmd->cmd_id;
  job->payload_size =
      STILL_GROUP_EVENT_SENDER_SIZE + cmd->payload_size - offset;

  if (job->kind == STILL_GROUP_MESSAGE)
    job->payload_size += STILL_GROUP_EVENT_TIMESTAMP_SIZE;

  job->payload = malloc(job->payload_size);

  if (!job->payload) {
    free(job);

    return STILL_ERR_NOMEM;
  }

  memcpy(job->payload, cl->ident.auth_id.bytes, STILL_GROUP_EVENT_SENDER_SIZE);
  memcpy(job->payload + STILL_GROUP_EVENT_SENDER_SIZE, cmd->payload + offset,
         cmd->payload_size - offset);
  db_async_job_t task = {.run = _group_create,
                         .complete = _group_complete,
                         .destroy = _group_destroy,
                         .data = job};

  still_status_code_t rc = db_async_submit(&s->db_pool, &task);

  if (rc != STILL_OK)
    _group_destroy(job);

  return rc;
}
