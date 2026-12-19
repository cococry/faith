#pragma once

#include <libpq-fe.h>

#include <still-proto/core/core.h>

typedef struct {
  PGconn *conn;
} still_db_t;

still_status_code_t db_connect(const char *connection_str, still_db_t *o_db);

still_status_code_t db_disconnect(still_db_t *db);
