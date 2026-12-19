#pragma once

#include "device_repo.h"

typedef struct {
  uint64_t            client_id;
  still_auth_id_t     auth_id;
  db_user_device_t    device;
  bool                link;
  char                username[STILL_USERNAME_MAX + 1];
  still_device_id_t   approver_id;
  uint8_t             approver_key[STILL_ED25519_PUBLIC_KEY_SIZE];
  still_status_code_t status;
} db_identity_job_t;

still_status_code_t db_identity_resolve(still_db_t *db, db_identity_job_t *job);
