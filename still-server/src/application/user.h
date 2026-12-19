#pragma once

#include <still-proto/codec/auth.h>

typedef struct {
  still_auth_id_t   auth_id;
  still_device_id_t device_id;
  uint8_t           public_key[STILL_ED25519_PUBLIC_KEY_SIZE];
} application_user_identity_t;
