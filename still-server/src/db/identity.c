#include "identity.h"

static bool _identity_command(still_db_t *db, const char *sql);

static bool _identity_command(still_db_t *db, const char *sql) {
  PGresult *res = PQexec(db->conn, sql);
  bool      ok = res && PQresultStatus(res) == PGRES_COMMAND_OK;
  PQclear(res);

  return ok;
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t db_identity_resolve(still_db_t        *db,
                                        db_identity_job_t *job) {
  if (!db || !db->conn || !job)
    return STILL_ERR_INVALID;

  if (!_identity_command(db, "BEGIN") ||
      !_identity_command(db, "SET LOCAL statement_timeout = '3000ms'") ||
      !_identity_command(db, "SET LOCAL lock_timeout = '2000ms'")) {
    _identity_command(db, "ROLLBACK");

    return STILL_ERR_IO;
  }

  /* when this function gets called, the client using the provided auth_id has
   * already been authorized. */
  const char         *values[] = {(const char *)job->auth_id.bytes};
  const int           lengths[] = {STILL_AUTH_ID_SIZE};
  const int           formats[] = {1};
  PGresult           *res = NULL;
  bool                created = false;
  still_status_code_t rc = STILL_ERR_IO;

  /* only the transaction that claims the id gets to choose its first key, not a
   * linking device */
  if (!job->link) {
    res = PQexecParams(db->conn,
                       "INSERT INTO users (auth_id) VALUES ($1) "
                       "ON CONFLICT DO NOTHING RETURNING auth_id",
                       1, NULL, values, lengths, formats, 1);

    if (!res || PQresultStatus(res) != PGRES_TUPLES_OK)
      goto done;

    created = PQntuples(res) == 1;
    PQclear(res);
    res = NULL;
  }

  res = PQexecParams(db->conn,
                     "SELECT auth_id FROM users WHERE auth_id = $1 FOR UPDATE",
                     1, NULL, values, lengths, formats, 1);

  if (!res || PQresultStatus(res) != PGRES_TUPLES_OK || PQntuples(res) != 1)
    goto done;

  PQclear(res);
  res = NULL;

  db_user_device_list_t list = {0};
  rc = db_device_repo_get_device_list(db, &job->auth_id, &list);

  if (rc != STILL_OK)
    goto done;

  bool approved = false;
  bool found = false;
  bool matches = false;

  for (size_t i = 0; i < list.n_devices; i++) {
    db_user_device_t *device = &list.devices[i];

    if (still_device_id_equal(device->device_id, job->device.device_id)) {
      found = true;
      matches = memcmp(device->public_key, job->device.public_key,
                       STILL_ED25519_PUBLIC_KEY_SIZE) == 0;
    }

    if (still_device_id_equal(device->device_id, job->approver_id) &&
        memcmp(device->public_key, job->approver_key,
               STILL_ED25519_PUBLIC_KEY_SIZE) == 0)
      approved = true;
  }

  db_device_repo_destroy_device_list(&list);

  if (found)
    rc = matches ? STILL_OK : STILL_ERR_UNAUTHORIZED;
  else if (created || (job->link && approved))
    rc = db_device_repo_insert(db, &job->auth_id, &job->device);
  else
    rc = job->link ? STILL_ERR_UNAUTHORIZED : STILL_ERR_NOT_FOUND;

  if (rc == STILL_OK && job->username[0]) {
    const char *username_values[] = {values[0], job->username};
    const int   username_lengths[] = {lengths[0], 0};
    const int   username_formats[] = {1, 0};

    res = PQexecParams(db->conn,
                       "UPDATE users SET username = $2 WHERE auth_id = $1 "
                       "AND username IS DISTINCT FROM $2",
                       2, NULL, username_values, username_lengths,
                       username_formats, 0);

    if (!res || PQresultStatus(res) != PGRES_COMMAND_OK) {
      const char *sqlstate =
          res ? PQresultErrorField(res, PG_DIAG_SQLSTATE) : NULL;
      rc = sqlstate && strcmp(sqlstate, "23505") == 0 ? STILL_ERR_ALREADY_EXISTS
                                                      : STILL_ERR_IO;
    }
  }

done:
  PQclear(res);

  if (rc == STILL_OK) {
    if (!_identity_command(db, "COMMIT"))
      rc = STILL_ERR_IO;
  } else {
    _identity_command(db, "ROLLBACK");
  }

  return rc;
}
