#pragma once

#include "../application/user.h"

#include "../delivery/event_inbox.h"
#include <still-proto/codec/auth.h>
#include <still-proto/core/core.h>

typedef struct {
  struct client_conn_t       *conn;
  application_user_identity_t ident;
  device_event_inbox_t        inbox;
  uint64_t                    verified_at_ms;
  bool                        events_loaded;
  bool                        sync_pending;
  uint64_t                    command_window_ms;
  unsigned                    command_count;
  uint8_t                     recent_command_ids[64][16];
  size_t                      recent_command_count;
  size_t                      recent_command_next;
} client_device_session_data_t;

typedef struct {
  still_device_id_t             key; /* device id */
  client_device_session_data_t *value;
} client_session_device_t;

/* nested hashmap [auth id -> device id -> conn/sess data] */
typedef struct {
  still_auth_id_t key; /* client/auth id */
  client_session_device_t
      *value; /* a hashmap of device id -> client conn/sess data*/
} client_session_user_t;

typedef struct {
  client_session_user_t *active_users;
} sess_registry_state_t;

still_status_code_t
sess_registry_get_user_from_auth_id(sess_registry_state_t  *rt,
                                    const still_auth_id_t  *auth_id,
                                    client_session_user_t **o_user);

bool sess_registry_auth_id_registered(sess_registry_state_t *rt,
                                      const still_auth_id_t *auth_id);

still_status_code_t
sess_registry_get_devices(sess_registry_state_t    *rt,
                          const still_auth_id_t    *auth_id,
                          client_session_device_t **o_devmap);

still_status_code_t sess_registry_register_session(
    sess_registry_state_t *rt, const still_auth_id_t *auth_id,
    const still_device_id_t *device_id, struct client_conn_t *cl,
    const uint8_t public_key[STILL_ED25519_PUBLIC_KEY_SIZE]);

still_status_code_t sess_registry_get_session(
    sess_registry_state_t *rt, const still_auth_id_t *auth_id,
    const still_device_id_t *device_id, client_device_session_data_t **o_sess);

still_status_code_t
sess_registry_unregister_session(sess_registry_state_t   *rt,
                                 const still_auth_id_t   *auth_id,
                                 const still_device_id_t *device_id);

still_status_code_t sess_registry_destroy(sess_registry_state_t *rt);
