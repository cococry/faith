#include "events.h"

#include "../auth/handshake.h"
#include "../db/events_repo.h"
#include "../server/client_io.h"
#include "../server/client_lifecycle.h"
#include "event_inbox.h"
#include <still-proto/codec/codec.h>

#include <third_party/stb_ds.h>

#define DIV_UP(x, y) (((x) + (y) - 1) / (y))

#define _MODULE_NAME "delivery/events"

static still_status_code_t
_events_queue_event_online_user(server_state_t *s, client_conn_t *cl,
                                const still_envl_stc_event_t *event);

static still_status_code_t
_events_queue_event_batch_envl(server_state_t *s, client_conn_t *cl,
                               const still_envl_stc_event_batch_t *batch_envl);

static still_status_code_t
_events_open_stream(server_state_t *s, client_conn_t *cl,
                    client_device_session_data_t *sess);

static void                _events_event_complete(void *owner, void *data,
                                                  still_status_code_t status);
static still_status_code_t _events_submit_event(server_state_t  *s,
                                                db_events_job_t *job);

static still_status_code_t
_events_queue_event_online_user(server_state_t *s, struct client_conn_t *cl,
                                const still_envl_stc_event_t *event) {
  if (!s || !cl || !event)
    return STILL_ERR_INVALID;

  still_status_code_t _st_result = STILL_OK;

  size_t   cap = STILL_ENVL_STC_EVENT_BODY_SIZE_FIXED + event->data_size;
  uint8_t *body = malloc(cap);
  still_body_size_t body_size = 0;

  if (!body)
    return STILL_ERR_NOMEM;

  _ST_CHECK_DEFER(still_encode_event_body(body, &body_size, cap, event));

  still_envelope_t envl = {0};
  envl.type = STILL_ENVELOPE_EVENT;
  envl.recipient_id = cl->ident.auth_id;
  envl.body = body;
  envl.body_size = body_size;

  _ST_CHECK_DEFER(server_queue_envelope_or_mark_dead(s, cl, &envl));

defer:
  free(body);

  return _st_result;
}

static still_status_code_t
_events_queue_event_batch_envl(server_state_t *s, struct client_conn_t *cl,
                               const still_envl_stc_event_batch_t *batch_envl) {
  if (!batch_envl)
    return STILL_ERR_INVALID;

  size_t batch_data_cap =
      STILL_ENVL_STC_EVENT_BATCH_BODY_SIZE_FIXED + batch_envl->events_data_size;

  uint8_t *body = malloc(batch_data_cap);

  if (!body) {
    return STILL_ERR_NOMEM;
  }

  still_status_code_t _st_result = STILL_OK;
  still_body_size_t   body_size = 0;
  _ST_CHECK_DEFER(still_encode_event_batch_body(body, &body_size,
                                                batch_data_cap, batch_envl));

  still_envelope_t envl = {0};
  envl.type = STILL_ENVELOPE_EVENT_BATCH;
  envl.recipient_id = cl->ident.auth_id;
  envl.body = body;
  envl.body_size = body_size;

  _ST_CHECK_DEFER(server_queue_envelope_or_mark_dead(s, cl, &envl));

defer:
  free(body);

  return _st_result;
}

static still_status_code_t
_events_open_stream(server_state_t *s, client_conn_t *cl,
                    client_device_session_data_t *sess) {
  if (auth_handshake_ready(s, cl, &cl->ident.auth_id, &cl->ident.device_id) !=
      STILL_OK) {
    return STILL_ERR_IO;
  }

  uint8_t                    resume[8];
  still_body_size_t          size = 0;
  still_envl_cts_event_ack_t base = {
      .seq_num = sess->inbox.last_acked_seq == UINT64_MAX
                     ? 0
                     : sess->inbox.last_acked_seq + 1};

  still_encode_event_ack_body(resume, &size, sizeof(resume), &base);
  cl->event_send_next = base.seq_num;
  cl->event_last_sent = UINT64_MAX;
  still_envelope_t envl = {.type = STILL_ENVELOPE_EVENT_RESUME,
                           .recipient_id = cl->ident.auth_id,
                           .body = resume,
                           .body_size = size};

  if (server_queue_envelope_or_mark_dead(s, cl, &envl) != STILL_OK ||
      delivery_queue_pending_events(s, cl) != STILL_OK)
    return STILL_ERR_IO;

  return STILL_OK;
}

static void _events_event_complete(void *owner, void *data,
                                   still_status_code_t status) {
  server_state_t  *s = owner;
  db_events_job_t *job = data;

  if (job->operation == DB_EVENTS_EXPIRE) {
    s->event_cleanup_pending = false;

    if (status != STILL_OK)
      return;

    for (size_t i = 0; i < arrlenu(job->expired); i++) {
      db_expired_inbox_t           *entry = &job->expired[i];
      client_device_session_data_t *expired = NULL;
      sess_registry_get_session(&s->rt, &entry->auth_id, &entry->device_id,
                                &expired);

      if (!expired || !expired->events_loaded)
        continue;

      size_t before = expired->inbox.bytes;
      device_event_inbox_remove_until(&expired->inbox, entry->until);
      s->event_cached_bytes -= before - expired->inbox.bytes;

      if (expired->conn)
        server_client_queue_disconnect(
            s, expired->conn, STILL_DISCONNECT_TEMPORARY_FAILURE,
            STILL_CLIENT_RECONNECT_ALLOWED, 0, 0,
            "Event retention window expired; reconnect to resume.");
    }

    return;
  }

  client_device_session_data_t *sess = NULL;
  sess_registry_get_session(&s->rt, &job->auth_id, &job->device_id, &sess);

  if (!sess)
    return;

  if (job->operation == DB_EVENTS_SYNC) {
    sess->sync_pending = false;

    if (status != STILL_OK || !sess->events_loaded)
      return;

    for (size_t i = 0; i < arrlenu(job->inbox.events); i++) {
      still_envl_stc_event_t *event = &job->inbox.events[i];

      if (event->seq_num < sess->inbox.next_seq)
        continue;

      if (event->seq_num > sess->inbox.next_seq) {
        sess->events_loaded = false;

        if (sess->conn)
          server_client_queue_disconnect(
              s, sess->conn, STILL_DISCONNECT_TEMPORARY_FAILURE,
              STILL_CLIENT_RECONNECT_ALLOWED, 0, 0,
              "Event stream advanced; reconnect to recover.");

        return;
      }

      db_events_job_t insert = {.operation = DB_EVENTS_INSERT,
                                .auth_id = job->auth_id,
                                .device_id = job->device_id,
                                .event = *event};

      _events_event_complete(s, &insert, STILL_OK);
    }

    return;
  }

  client_conn_t *cl = sess->conn;

  if (status != STILL_OK) {
    sess->events_loaded = false;

    if (cl)
      server_client_queue_disconnect(s, cl, STILL_DISCONNECT_INTERNAL_ERROR,
                                     STILL_CLIENT_RECONNECT_ALLOWED, 0, 0,
                                     "Event database operation failed.");

    nob_log(ERROR, "[delivery/events] Database event operation failed: %s",
            still_status_code_name(status));

    return;
  }

  if (job->operation == DB_EVENTS_LOAD) {
    if (!cl || cl->conn.id != job->client_id || cl->closing ||
        cl->close_after_flush)
      return;

    if (job->inbox.bytes >
        67108864u - s->event_cached_bytes + sess->inbox.bytes) {
      server_client_queue_disconnect(s, cl, STILL_DISCONNECT_TEMPORARY_FAILURE,
                                     STILL_CLIENT_RECONNECT_ALLOWED, 1000, 0,
                                     "Event cache is busy; retry later.");

      return;
    }

    s->event_cached_bytes -= sess->inbox.bytes;
    device_event_inbox_destroy(&sess->inbox);
    sess->inbox = job->inbox;
    s->event_cached_bytes += sess->inbox.bytes;
    job->inbox.events = NULL;

    sess->events_loaded = true;

    if (_events_open_stream(s, cl, sess) != STILL_OK)
      cl->closing = 1;

  } else if (job->operation == DB_EVENTS_INSERT) {
    if (!sess->events_loaded || job->event.seq_num < sess->inbox.next_seq)
      return;

    if (job->event.seq_num > sess->inbox.next_seq) {
      if (!sess->sync_pending) {
        db_events_job_t *sync = calloc(1, sizeof(*sync));

        if (sync) {
          sync->operation = DB_EVENTS_SYNC;
          sync->auth_id = job->auth_id;
          sync->device_id = job->device_id;
          sync->event.seq_num = sess->inbox.next_seq;

          if (_events_submit_event(s, sync) == STILL_OK)
            sess->sync_pending = true;
        }
      }

      return;
    }

    if (job->event.data_size + 16u > 67108864u - s->event_cached_bytes ||
        device_event_inbox_push_event(&sess->inbox, &job->event) != STILL_OK) {
      sess->events_loaded = false;

      if (cl)
        server_client_queue_disconnect(s, cl, STILL_DISCONNECT_INTERNAL_ERROR,
                                       STILL_CLIENT_RECONNECT_ALLOWED, 0, 0,
                                       "Event stream needs recovery.");

      return;
    }

    s->event_cached_bytes += job->event.data_size + 16u;

    if (cl && cl->state == CLIENT_OPEN && !cl->closing &&
        !cl->close_after_flush) {
      if (cl->event_send_next == job->event.seq_num &&
          cl->conn.out.size < 131072) {
        if (_events_queue_event_online_user(s, cl, &job->event) == STILL_OK) {
          cl->event_send_next = job->event.seq_num + 1;
          cl->event_last_sent = job->event.seq_num;
        }

      } else {
        delivery_queue_pending_events(s, cl);
      }
    }

  } else {
    size_t before = sess->inbox.bytes;
    device_event_inbox_remove_until(&sess->inbox, job->event.seq_num);
    s->event_cached_bytes -= before - sess->inbox.bytes;
  }
}

static still_status_code_t _events_submit_event(server_state_t  *s,
                                                db_events_job_t *job) {
  db_async_job_t task = {.run = db_events_repo_execute,
                         .complete = _events_event_complete,
                         .destroy = db_events_repo_destroy,
                         .data = job};

  still_status_code_t rc = db_async_submit(&s->db_pool, &task);

  if (rc != STILL_OK)
    db_events_repo_destroy(job);

  return rc;
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t delivery_queue_event(server_state_t          *s,
                                         const still_auth_id_t   *auth_id,
                                         const still_device_id_t *device_id,
                                         const still_event_codec_type_t type,
                                         uint8_t                       *data,
                                         still_body_size_t data_size) {
  if (!s || !auth_id || !device_id || (!data && data_size != 0) ||
      (data && data_size == 0))
    return STILL_ERR_INVALID;

  client_device_session_data_t *sess = NULL;
  _ST_CHECK_RETURN(
      sess_registry_get_session(&s->rt, auth_id, device_id, &sess));

  if (!sess)
    return STILL_ERR_NOT_FOUND;

  bool online = sess->conn != NULL;

  if (online && !sess->conn->authorized)
    return STILL_ERR_UNAUTHORIZED;

  db_events_job_t *job = calloc(1, sizeof(*job));

  if (!job)
    return STILL_ERR_NOMEM;

  job->operation = DB_EVENTS_INSERT;
  job->auth_id = *auth_id;
  job->device_id = *device_id;
  job->event.type = type;
  job->event.data_size = data_size;

  if (data_size) {
    job->event.data = malloc(data_size);

    if (!job->event.data) {
      free(job);

      return STILL_ERR_NOMEM;
    }

    memcpy(job->event.data, data, data_size);
  }

  return _events_submit_event(s, job);
}

still_status_code_t delivery_load_events(server_state_t *s, client_conn_t *cl) {
  client_device_session_data_t *sess = NULL;
  _ST_CHECK_RETURN(sess_registry_get_session(&s->rt, &cl->ident.auth_id,
                                             &cl->ident.device_id, &sess));

  if (!sess)
    return STILL_ERR_NOT_FOUND;

  if (sess->events_loaded)
    return _events_open_stream(s, cl, sess);

  db_events_job_t *job = calloc(1, sizeof(*job));

  if (!job)
    return STILL_ERR_NOMEM;

  job->operation = DB_EVENTS_LOAD;
  job->auth_id = cl->ident.auth_id;
  job->device_id = cl->ident.device_id;
  job->client_id = cl->conn.id;
  _ST_CHECK_RETURN(_events_submit_event(s, job));
  server_set_client_state(s, cl, CLIENT_WAIT_FOR_EVENTS);

  return STILL_OK;
}

still_status_code_t delivery_queue_pending_events(server_state_t *s,
                                                  client_conn_t  *cl) {
  if (!s || !cl) {
    return STILL_ERR_INVALID;
  }

  client_device_session_data_t *sess = NULL;
  _ST_CHECK_RETURN(sess_registry_get_session(&s->rt, &cl->ident.auth_id,
                                             &cl->ident.device_id, &sess));

  if (!sess)
    return STILL_ERR_NOT_FOUND;

  if (cl->closing || cl->close_after_flush || cl->state != CLIENT_OPEN ||
      cl->conn.out.size >= 131072)
    return STILL_OK;

  size_t count = arrlenu(sess->inbox.events);
  size_t low = 0, high = count;

  while (low < high) {
    size_t middle = low + (high - low) / 2;

    if (sess->inbox.events[middle].seq_num < cl->event_send_next)
      low = middle + 1;
    else
      high = middle;
  }

  if (low == count)
    return STILL_OK;

  still_envl_stc_event_t *events = &sess->inbox.events[low];

  if (events[0].seq_num != cl->event_send_next)
    return STILL_ERR_RESYNC_REQUIRED;

  size_t            remaining = count - low;
  uint16_t          n = remaining < 64 ? (uint16_t)remaining : 64;
  still_body_size_t data_size = 0;
  size_t            fitting = 0;
  _ST_CHECK_RETURN(still_codec_event_batch_data_size_fit(
      events, n, &data_size, &fitting, 131072 - 54));

  if (!fitting)
    return STILL_ERR_TOO_LARGE;

  still_envl_stc_event_batch_t batch = {
      .events = events, .n_events = fitting, .events_data_size = data_size};

  _ST_CHECK_RETURN(_events_queue_event_batch_envl(s, cl, &batch));
  cl->event_last_sent = events[fitting - 1].seq_num;
  cl->event_send_next = cl->event_last_sent + 1;

  return STILL_OK;
}

still_status_code_t delivery_handle_event_acked(server_state_t   *s,
                                                client_conn_t    *cl,
                                                still_envelope_t *envl) {
  if (!s || !cl || !envl)
    return STILL_ERR_INVALID;

  if (envl->type != STILL_ENVELOPE_EVENT_ACK)
    return STILL_ERR_BAD_ENVELOPE;

  if (!cl->authorized || cl->state != CLIENT_OPEN)
    return STILL_ERR_UNAUTHORIZED;

  client_device_session_data_t *sess = NULL;
  _ST_CHECK_RETURN(sess_registry_get_session(&s->rt, &cl->ident.auth_id,
                                             &cl->ident.device_id, &sess));

  if (!sess)
    return STILL_ERR_NOT_FOUND;

  still_envl_cts_event_ack_t ack = {0};
  _ST_CHECK_RETURN(
      still_decode_event_ack_body(envl->body, envl->body_size, &ack));

  if (sess->inbox.last_acked_seq != UINT64_MAX &&
      ack.seq_num <= sess->inbox.last_acked_seq)
    return STILL_OK;

  if (cl->event_last_sent == UINT64_MAX || ack.seq_num > cl->event_last_sent)
    return STILL_ERR_BAD_ENVELOPE;

  db_events_job_t *job = calloc(1, sizeof(*job));

  if (!job)
    return STILL_ERR_NOMEM;

  job->operation = DB_EVENTS_ACK;
  job->auth_id = cl->ident.auth_id;
  job->device_id = cl->ident.device_id;
  job->event.seq_num = ack.seq_num;

  return _events_submit_event(s, job);
}

void delivery_event_complete(server_state_t *s, db_events_job_t *job,
                             still_status_code_t status) {
  _events_event_complete(s, job, status);
}

void delivery_expire_events(server_state_t *s) {
  if (s->event_cleanup_pending)
    return;

  db_events_job_t *job = calloc(1, sizeof(*job));

  if (!job)
    return;

  job->operation = DB_EVENTS_EXPIRE;

  if (_events_submit_event(s, job) == STILL_OK)
    s->event_cleanup_pending = true;
}

void delivery_sync_events(server_state_t *s) {
  size_t         submitted = 0;
  client_conn_t *start = s->clients;

  while (start && start->conn.id != s->event_sync_cursor)
    start = start->next;
  client_conn_t *cl = start && start->next ? start->next : s->clients;

  while (cl && submitted < 32) {
    s->event_sync_cursor = cl->conn.id;

    if (cl->state == CLIENT_OPEN && !cl->closing && !cl->close_after_flush) {
      client_device_session_data_t *sess = NULL;
      sess_registry_get_session(&s->rt, &cl->ident.auth_id,
                                &cl->ident.device_id, &sess);

      if (sess && sess->events_loaded && !sess->sync_pending) {
        db_events_job_t *job = calloc(1, sizeof(*job));

        if (!job)
          return;
        job->operation = DB_EVENTS_SYNC;
        job->auth_id = cl->ident.auth_id;
        job->device_id = cl->ident.device_id;
        job->event.seq_num = sess->inbox.next_seq;

        if (_events_submit_event(s, job) != STILL_OK)
          return;
        sess->sync_pending = true;
        submitted++;
      }
    }

    cl = cl->next;
  }
}
