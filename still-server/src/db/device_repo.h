#pragma once

#include "conn.h"

#include <still-proto/codec/auth.h>
#include <still-proto/core/crypto.h>

typedef enum {
  DB_DEVICE_FIELD_DEVICE_ID,
  DB_DEVICE_FIELD_PUBLIC_KEY,
  DB_DEVICE_REPO_USER_DEVICE_FIELDS,
} db_user_device_fields_t;

typedef struct {
  still_device_id_t device_id;
  uint8_t           public_key[STILL_ED25519_PUBLIC_KEY_SIZE];
} db_user_device_t;

typedef struct {
  db_user_device_t *devices;
  size_t            n_devices;
} db_user_device_list_t;

still_status_code_t db_device_repo_insert(still_db_t             *db,
                                          const still_auth_id_t  *auth_id,
                                          const db_user_device_t *device);

still_status_code_t db_device_repo_delete(still_db_t              *db,
                                          const still_auth_id_t   *auth_id,
                                          const still_device_id_t *device_id);

still_status_code_t
db_device_repo_get_device_list(still_db_t *db, const still_auth_id_t *auth_id,
                               db_user_device_list_t *o_list);

still_status_code_t
db_device_repo_destroy_device_list(db_user_device_list_t *list);
