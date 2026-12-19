#pragma once

#include "../db/events_repo.h"
#include "../server/server.h"
#include <still-proto/codec/envelopes.h>
#include <still-proto/codec/events.h>
#include <still-proto/core/core.h>

still_status_code_t delivery_queue_event(server_state_t          *s,
                                         const still_auth_id_t   *auth_id,
                                         const still_device_id_t *device_id,
                                         still_event_codec_type_t type,
                                         uint8_t                 *data,
                                         still_body_size_t        data_size);

still_status_code_t delivery_queue_pending_events(server_state_t *s,
                                                  client_conn_t  *cl);

still_status_code_t delivery_handle_event_acked(server_state_t   *s,
                                                client_conn_t    *cl,
                                                still_envelope_t *envl);

still_status_code_t delivery_load_events(server_state_t *s, client_conn_t *cl);

void delivery_event_complete(server_state_t *s, db_events_job_t *job,
                             still_status_code_t status);

void delivery_expire_events(server_state_t *s);

void delivery_sync_events(server_state_t *s);
