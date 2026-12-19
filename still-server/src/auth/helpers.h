#pragma once

#include <stdbool.h>
#include <stdint.h>

#include <still-proto/core/core.h>
#include <still-proto/core/crypto.h>

#include <still-proto/codec/auth.h>

typedef struct {
  uint64_t          nonce;
  uint64_t          server_nonce;
  uint8_t           public_key[STILL_ED25519_PUBLIC_KEY_SIZE];
  still_auth_id_t   sender_auth_id;
  still_device_id_t device_id;
  char              username[STILL_USERNAME_MAX + 1];
} client_auth_handshake_params_t;

#define _ST_FOR_EACH_AUTH_DEVICE_CONNECTION(SERVER, AUTH_ID, RECIPIENT,        \
                                            STATUS_OUT, BODY)                  \
  do {                                                                         \
    server_state_t          *_st_iter_server = (SERVER);                       \
    const still_auth_id_t   *_st_iter_auth_id = (AUTH_ID);                     \
    client_session_device_t *_st_iter_devices = NULL;                          \
                                                                               \
    (STATUS_OUT) = sess_registry_get_devices(                                  \
        &_st_iter_server->rt, _st_iter_auth_id, &_st_iter_devices);            \
                                                                               \
    if ((STATUS_OUT) == STILL_ERR_NOT_FOUND) {                                 \
      (STATUS_OUT) = STILL_OK;                                                 \
    } else if ((STATUS_OUT) == STILL_OK) {                                     \
      ptrdiff_t _st_iter_count = hmlen(_st_iter_devices);                      \
                                                                               \
      for (ptrdiff_t _st_iter_i = 0; _st_iter_i < _st_iter_count;              \
           _st_iter_i++) {                                                     \
        if (!_st_iter_devices[_st_iter_i].value ||                             \
            !_st_iter_devices[_st_iter_i].value->conn)                         \
          continue;                                                            \
                                                                               \
        struct client_conn_t *(RECIPIENT) =                                    \
            _st_iter_devices[_st_iter_i].value->conn;                          \
                                                                               \
        if ((RECIPIENT)->closing || !(RECIPIENT)->authorized ||                \
            (RECIPIENT)->state != CLIENT_OPEN)                                 \
          continue;                                                            \
                                                                               \
        BODY                                                                   \
      }                                                                        \
    }                                                                          \
  } while (0)

#define _ST_FOR_EACH_AUTH_DEVICE_SESSION(SERVER, AUTH_ID, DEVICE_SESSION,      \
                                         STATUS_OUT, BODY)                     \
  do {                                                                         \
    server_state_t          *_st_iter_server = (SERVER);                       \
    const still_auth_id_t   *_st_iter_auth_id = (AUTH_ID);                     \
    client_session_device_t *_st_iter_devices = NULL;                          \
                                                                               \
    if (!_st_iter_server || !_st_iter_auth_id) {                               \
      (STATUS_OUT) = STILL_ERR_INVALID;                                        \
      break;                                                                   \
    }                                                                          \
                                                                               \
    (STATUS_OUT) = sess_registry_get_devices(                                  \
        &_st_iter_server->rt, _st_iter_auth_id, &_st_iter_devices);            \
                                                                               \
    if ((STATUS_OUT) == STILL_ERR_NOT_FOUND) {                                 \
      (STATUS_OUT) = STILL_OK;                                                 \
    } else if ((STATUS_OUT) == STILL_OK) {                                     \
      ptrdiff_t _st_iter_count = hmlen(_st_iter_devices);                      \
                                                                               \
      for (ptrdiff_t _st_iter_i = 0; _st_iter_i < _st_iter_count;              \
           _st_iter_i++) {                                                     \
        if (!_st_iter_devices[_st_iter_i].value)                               \
          continue;                                                            \
                                                                               \
        client_device_session_data_t *(DEVICE_SESSION) =                       \
            _st_iter_devices[_st_iter_i].value;                                \
                                                                               \
        BODY                                                                   \
      }                                                                        \
    }                                                                          \
  } while (0)
