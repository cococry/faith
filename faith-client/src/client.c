#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <faith-client/client.h>
#include <fcntl.h>
#include <linux/limits.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "mls_internal.h"
#include "mls_session.h"

#define STB_DS_IMPLEMENTATION
#include <third_party/stb_ds.h>

#define NOB_IMPLEMENTATION
#include <third_party/nob.h>

#include <faith-proto/codec/auth.h>
#include <faith-proto/codec/codec.h>
#include <faith-proto/codec/msg.h>
#include <faith-proto/codec/server.h>
#include <faith-proto/codec/signatures.h>

#define MAX_QUEUED_EVENTS 512

static bool g_log_enable_tracing = true;

typedef atomic_uint_fast64_t client_request_id_t;

typedef enum {
  CLIENT_RECONNECT_STOP = 0,
  CLIENT_RECONNECT_AUTOMATIC,
  CLIENT_RECONNECT_MANUAL,
} client_reconnect_action_t;

typedef struct {
  EVP_PKEY *keypair;
  uint8_t   public_key[FAITH_ED25519_PUBLIC_KEY_SIZE];
  uint8_t   private_key[FAITH_ED25519_PRIVATE_KEY_SIZE];

  faith_auth_id_t   auth_id;
  faith_device_id_t device_id;
} client_side_identity_t;

typedef struct {
  uint64_t             deadline_ms;
  faith_command_type_t type;
  void (*on_result)(faith_client_t                        *client,
                    const faith_envl_stc_command_result_t *res);
  bool                    offer_keypackage;
  faith_conversation_id_t conversation;
} pending_command_t;

typedef struct {
  faith_command_id_t key;
  pending_command_t  value;
} pending_command_entry_t;

typedef struct {
  bool                   occupied;
  faith_envl_stc_event_t event;
} buffered_event_slot_t;

#define EV_REORDER_WINDOW_SIZE 256

struct faith_client {
  char     host[256];
  uint16_t port;

  char server_name[256];
  char ca_file[512];
  int  insecure_skip_verify;

  int       running;
  pthread_t thread;

  int sockfd;
  int event_fd;

  pthread_mutex_t lock;
  pthread_mutex_t write_lock;
  pthread_mutex_t ping_lock;
  pthread_mutex_t command_lock;

  pthread_t reader_thread;
  pthread_t pinger_thread;

  uint64_t ping_nonce;
  uint64_t ping_sent_at_ms;
  int      ping_active;

  atomic_bool connected;

  faith_event_t ev_queue[MAX_QUEUED_EVENTS];
  uint16_t      ev_queue_front;
  uint16_t      ev_queue_back;
  uint16_t      ev_queue_len;

  SSL     *ssl;
  SSL_CTX *ssl_ctx;

  uint16_t proto_ver;

  faith_mls_pending_keypackage_t *mls_keypackages;
  size_t                          mls_keypackage_count;
  faith_mls_sessions_t           *mls_sessions;
  bool                            enable_mls;

  client_side_identity_t ident;
  char                   username[FAITH_USERNAME_MAX + 1];

  faith_envl_stc_device_link_req_t *pending_device_link_req;

  uint64_t server_reconnect_after;

  uint64_t nonce_tmp;

  faith_client_reconnect_policy_t  reconnect_policy;
  faith_client_disconnect_reason_t disconnect_reason;

  uint64_t reconnect_after_ms;
  uint64_t banned_until_ms;

  int manual_reconnect_requested, auto_reconnect_allowed;

  pthread_mutex_t reconnect_lock;
  pthread_cond_t  reconnect_cond;

  pending_command_entry_t *pending_command_map;

  atomic_uint_fast64_t        ev_last_dispatched_seq;
  atomic_bool                 event_stream_ready;
  faith_client_store_event_fn store_event;
  void                       *store_event_context;
  buffered_event_slot_t       ev_reorder_window[EV_REORDER_WINDOW_SIZE];
};

static void
_client_notify_command_result(faith_client_t                        *client,
                              const faith_envl_stc_command_result_t *res);
static faith_status_code_t
_client_pending_command_insert(faith_client_t           *client,
                               const faith_command_id_t *id,
                               const pending_command_t  *cmd);
static faith_status_code_t
_client_pending_command_take(faith_client_t           *client,
                             const faith_command_id_t *id,
                             pending_command_t        *o_cmd);
static faith_status_code_t
_client_write_bytes_sync(SSL *ssl, const uint8_t *buf, size_t size);
static faith_status_code_t _client_read_bytes_sync(SSL *ssl, uint8_t *buf,
                                                   size_t size);
static faith_status_code_t _client_read_frame_sync(SSL           *ssl,
                                                   faith_frame_t *out);
static faith_status_code_t _client_write_frame_sync(SSL                   *ssl,
                                                    faith_frame_msg_type_t type,
                                                    uint8_t *payload,
                                                    size_t   payload_size);
static faith_status_code_t _client_client_push_event_ex(
    faith_client_t *client, faith_event_type_t type, uint64_t value0,
    uint64_t value1, uint8_t value0_128[16], uint8_t value1_128[16],
    const char *message, char *chat_message, size_t chat_message_size);
static faith_status_code_t _client_client_push_event(faith_client_t    *client,
                                                     faith_event_type_t type,
                                                     uint64_t           value0,
                                                     uint64_t           value1,
                                                     const char *message);
static int                 _client_client_is_running(faith_client_t *client);
static int                 _client_client_init_sock(const char *host, int port);
static void                _client_sleep_ms(unsigned ms);
static faith_status_code_t
                _client_pending_commands_expire(faith_client_t *client);
static void     _client_sleep_heartbeat_interval(faith_client_t *client);
static uint32_t _client_client_next_backoff_ms(uint32_t current);
static faith_status_code_t _client_client_send_command(
    faith_client_t *client, uint8_t *payload, size_t payload_size,
    faith_command_type_t type,
    void (*on_result)(faith_client_t                        *client,
                      const faith_envl_stc_command_result_t *res),
    const faith_conversation_id_t *offer_keypackage_for);
static SSL_CTX *_client_client_create_ssl_ctx(faith_client_t *client);
static SSL *_client_client_create_ssl_conn(faith_client_t *client, SSL_CTX *ctx,
                                           int sockfd);
static void _client_client_cleanup_connection(faith_client_t *client);
static faith_status_code_t _client_client_init_ssl(faith_client_t *client);
static faith_status_code_t
_client_client_send_ping_sync(SSL *ssl, uint64_t nonce, uint64_t sent_at_ms);
static void *_client_pinger(void *arg);
static void
_client_client_clear_pending_device_link_request(faith_client_t *client);
static void _client_client_handle_pong(faith_client_t *client,
                                       faith_frame_t  *frame);
static faith_status_code_t
_client_client_handle_disconnect(faith_client_t         *client,
                                 const faith_envelope_t *envl);
static faith_status_code_t _client_client_send_ack_until(faith_client_t *client,
                                                         uint64_t seq_num);
static faith_status_code_t _client_client_handle_event_conversation_created(
    faith_client_t *client, const faith_envl_stc_event_t *event);
static faith_status_code_t
_client_client_dispatch_event(faith_client_t               *client,
                              const faith_envl_stc_event_t *event);
static faith_status_code_t
_client_client_buffer_event(faith_client_t               *client,
                            const faith_envl_stc_event_t *event);
static faith_status_code_t
_client_client_drain_reorder_buffer(faith_client_t *client);
static faith_status_code_t
_client_client_process_event(faith_client_t               *client,
                             const faith_envl_stc_event_t *event,
                             bool *o_saw_duplicate, bool *o_made_progress);
static faith_status_code_t
_client_client_handle_event(faith_client_t         *client,
                            const faith_envelope_t *envl);
static faith_status_code_t
_client_client_handle_event_batch(faith_client_t         *client,
                                  const faith_envelope_t *envl);
static faith_status_code_t
_client_client_handle_command_result(faith_client_t         *client,
                                     const faith_envelope_t *envl);
static faith_status_code_t
_client_client_handle_hello_ok(faith_client_t *client, faith_envelope_t *envl);
static faith_status_code_t
_client_client_handle_msg_send(faith_client_t *client, faith_envelope_t *envl);
static faith_status_code_t
_client_client_handle_device_link_request(faith_client_t   *client,
                                          faith_envelope_t *envl);
static faith_status_code_t
_client_client_handle_device_auth_response_ack(faith_client_t   *client,
                                               faith_envelope_t *envl);
static faith_status_code_t
_client_client_handle_device_auth_response_failed(faith_client_t   *client,
                                                  faith_envelope_t *envl);
static faith_status_code_t
_client_client_handle_device_link_cancelled(faith_client_t   *client,
                                            faith_envelope_t *envl);
static faith_status_code_t
_client_client_handle_envelope(faith_client_t *client, faith_frame_t *frame);
static void *_client_reader(void *arg);
static void  _client_client_run_connected(faith_client_t *client);
static faith_status_code_t
_client_client_send_envelope(SSL *ssl, const faith_envelope_t *envl);
static faith_status_code_t
_client_client_send_envelope_locked(faith_client_t         *client,
                                    const faith_envelope_t *envl);
static faith_status_code_t
_client_faith_client_send_hello(faith_client_t *client);
static faith_status_code_t
_client_client_handle_challenge(faith_client_t   *client,
                                faith_envelope_t *challenge_envl);
static faith_status_code_t _client_client_make_handshake(faith_client_t *client,
                                                         int *authorized);
static client_reconnect_action_t
_client_client_wait_for_reconnect_permission(faith_client_t *client);
static void *_client_faith_client_thread_routine(void *arg);
static void  _client_ignore_sigpipe(void);
static int   _client_write_identity(const char                   *path,
                                    const client_side_identity_t *ident);
static int   _client_read_identity(const char             *path,
                                   client_side_identity_t *ident);
static faith_status_code_t
_client_client_new_identity(client_side_identity_t *o_ident,
                            const char             *identity_path);
static faith_status_code_t _client_client_gen_device_auth_respone_signature(
    faith_client_t *client, const faith_envl_stc_device_link_req_t *req,
    uint8_t o_signature[FAITH_ED25519_SIGNATURE_SIZE], size_t *o_signature_size,
    faith_device_link_response_type_t type);
static faith_status_code_t
_client_send_command_result_event(faith_client_t                        *client,
                                  const faith_envl_stc_command_result_t *res);

static void
_client_notify_command_result(faith_client_t                        *client,
                              const faith_envl_stc_command_result_t *res) {
  _client_send_command_result_event(client, res);
}

static faith_status_code_t
_client_pending_command_insert(faith_client_t           *client,
                               const faith_command_id_t *id,
                               const pending_command_t  *cmd) {
  if (!client || !id || !cmd)
    return FAITH_ERR_INVALID;

  faith_status_code_t _fh_result = FAITH_OK;
  pthread_mutex_lock(&client->command_lock);

  pending_command_entry_t *existing =
      hmgetp_null(client->pending_command_map, *id);
  if (existing)
    _FH_RETURN_DEFER(FAITH_ERR_ALREADY_EXISTS);

  hmput(client->pending_command_map, *id, *cmd);

defer:
  pthread_mutex_unlock(&client->command_lock);
  return _fh_result;
}

static faith_status_code_t
_client_pending_command_take(faith_client_t           *client,
                             const faith_command_id_t *id,
                             pending_command_t        *o_cmd) {
  if (!client || !id || !o_cmd)
    return FAITH_ERR_INVALID;

  faith_status_code_t _fh_result = FAITH_OK;
  pthread_mutex_lock(&client->command_lock);

  pending_command_entry_t *cmd = hmgetp_null(client->pending_command_map, *id);
  if (!cmd)
    _FH_RETURN_DEFER(FAITH_ERR_NOT_FOUND);

  *o_cmd = cmd->value;
  (void)hmdel(client->pending_command_map, *id);

defer:
  pthread_mutex_unlock(&client->command_lock);
  return _fh_result;
}

static faith_status_code_t
_client_write_bytes_sync(SSL *ssl, const uint8_t *buf, size_t size) {
  if (!ssl || !buf)
    return FAITH_ERR_INVALID;

  size_t total = 0;

  while (total < size) {
    size_t written = 0;

    int ok = SSL_write_ex(ssl, buf + total, size - total, &written);

    if (ok != 1) {
      int err = SSL_get_error(ssl, ok);

      if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
        continue;

      if (err == SSL_ERROR_ZERO_RETURN)
        return FAITH_ERR_CLOSED;

      ERR_print_errors_fp(stderr);

      return FAITH_ERR_IO;
    }

    total += written;
  }

  return FAITH_OK;
}

static faith_status_code_t _client_read_bytes_sync(SSL *ssl, uint8_t *buf,
                                                   size_t size) {
  if (!ssl || !buf) {
    return FAITH_ERR_INVALID;
  }

  size_t total = 0;

  while (total < size) {
    size_t nread = 0;
    int    ok = SSL_read_ex(ssl, buf + total, size - total, &nread);

    if (ok == 1) {
      total += nread;
      continue;
    }

    int err = SSL_get_error(ssl, 0);

    switch (err) {
    case SSL_ERROR_WANT_READ:
    case SSL_ERROR_WANT_WRITE:
      continue;

    case SSL_ERROR_ZERO_RETURN:
      return FAITH_ERR_CLOSED;

    case SSL_ERROR_SYSCALL:
      return FAITH_ERR_CLOSED;

    case SSL_ERROR_SSL: {
      unsigned long e = ERR_peek_error();

      if (ERR_GET_REASON(e) == SSL_R_UNEXPECTED_EOF_WHILE_READING) {
        ERR_clear_error();

        return FAITH_ERR_CLOSED;
      }

      nob_log(ERROR,
              "SSL_read_ex failed: ssl_err=%d, nread=%zu, total=%zu, want=%zu, "
              "errno=%d (%s)\n",
              err, nread, total, size - total, errno, strerror(errno));

      ERR_print_errors_fp(stderr);

      return FAITH_ERR_SSL;
    }

    default: {

      nob_log(ERROR,
              "SSL_read_ex failed: ssl_err=%d, nread=%zu, total=%zu, want=%zu, "
              "errno=%d (%s)\n",
              err, nread, total, size - total, errno, strerror(errno));

      return FAITH_ERR_IO;
    }
    }
  }

  return FAITH_OK;
}

static faith_status_code_t _client_read_frame_sync(SSL           *ssl,
                                                   faith_frame_t *out) {
  if (!ssl || !out)
    return FAITH_ERR_INVALID;

  uint8_t len_buf[4];
  uint8_t hdr_buf[4];

  memset(out, 0, sizeof(*out));

  faith_status_code_t read_rc =
      _client_read_bytes_sync(ssl, len_buf, sizeof(len_buf));

  if (read_rc == FAITH_ERR_SSL || read_rc == FAITH_ERR_INVALID ||
      read_rc == FAITH_ERR_IO)
    return read_rc;

  else if (read_rc == FAITH_ERR_CLOSED) {
    return FAITH_ERR_CLOSED;
  }

  const uint32_t frame_size = faith_read_u32_be(len_buf);

  if (frame_size < FAITH_FRAME_METADATA_SIZE)
    return FAITH_ERR_BAD_FRAME;

  if (frame_size > FAITH_MAX_STC_FRAME_SIZE) {
    nob_log(ERROR,
            "Failed to read frame; Frame is too large, "
            "frame_size=%i MAX_FRAME_LEN=%i",
            (int32_t)frame_size, (int32_t)FAITH_MAX_CTS_FRAME_SIZE);

    return FAITH_ERR_TOO_LARGE;
  }

  _FH_CHECK_RETURN(_client_read_bytes_sync(ssl, hdr_buf, sizeof(hdr_buf)));

  out->frame_size = frame_size;
  out->proto_ver = faith_read_u16_be(hdr_buf);
  out->msg_type = faith_read_u16_be(hdr_buf + sizeof(uint16_t));
  out->payload_size = frame_size - FAITH_FRAME_METADATA_SIZE;

  if (out->proto_ver != FAITH_PROTO_VERSION)
    return FAITH_ERR_UNSUPPORTED_VER;

  if (out->payload_size > FAITH_MAX_STC_PAYLOAD_SIZE) {
    nob_log(ERROR,
            "Failed to read frame; Frame is too large, "
            "frame_size=%u MAX_FRAME_LEN=%i",
            out->payload_size, (int32_t)FAITH_MAX_CTS_FRAME_SIZE);

    return FAITH_ERR_TOO_LARGE;
  }

  if (out->payload_size == 0)
    return FAITH_OK;

  out->payload = malloc(out->payload_size);

  if (!out->payload)
    return FAITH_ERR_NOMEM;

  faith_status_code_t rc =
      _client_read_bytes_sync(ssl, out->payload, out->payload_size);

  if (rc != FAITH_OK) {
    faith_free_frame(out);

    return rc;
  }

  return FAITH_OK;
}

static faith_status_code_t _client_write_frame_sync(SSL                   *ssl,
                                                    faith_frame_msg_type_t type,
                                                    uint8_t *payload,
                                                    size_t   payload_size) {
  if (!ssl)
    return FAITH_ERR_INVALID;

  size_t   wire_size = FAITH_FRAME_HEADER_SIZE + payload_size;
  uint8_t *wire_data = malloc(wire_size);

  faith_frame_t frame = {0};
  frame.msg_type = type;
  frame.payload = payload;
  frame.payload_size = payload_size;
  frame.proto_ver = FAITH_PROTO_VERSION;

  faith_status_code_t _fh_result = FAITH_OK;

  size_t wire_size_returned = 0;
  _FH_CHECK_DEFER(
      faith_encode_frame(wire_data, &wire_size_returned, wire_size, &frame));

  if (wire_size_returned != wire_size) {
    _FH_RETURN_DEFER(FAITH_ERR_IO);
  }

  _FH_RETURN_DEFER(_client_write_bytes_sync(ssl, wire_data, wire_size));

  free(wire_data);

  return FAITH_OK;

defer:
  free(wire_data);

  return _fh_result;
}

static faith_status_code_t _client_client_push_event_ex(
    faith_client_t *client, faith_event_type_t type, uint64_t value0,
    uint64_t value1, uint8_t value0_128[16], uint8_t value1_128[16],
    const char *message, char *chat_message, size_t chat_message_size) {
  if (!client)
    return FAITH_ERR_INVALID;

  pthread_mutex_lock(&client->lock);

  /* Enqueue event */

  if (client->ev_queue_len == MAX_QUEUED_EVENTS ||
      client->ev_queue_back > MAX_QUEUED_EVENTS - 1) {
    pthread_mutex_unlock(&client->lock);
    nob_log(ERROR, "Event queue overflow.");

    return FAITH_ERR_OVERFLOW;
  }

  faith_event_t ev = {0};
  ev.value0 = value0;
  ev.value1 = value1;

  if (value0_128 != NULL)
    memcpy(ev.value0_128, value0_128, 16);

  if (value1_128 != NULL)
    memcpy(ev.value1_128, value1_128, 16);

  ev.type = type;

  ev.chat_message = chat_message;
  ev.chat_message_size = chat_message_size;

  if (message != NULL) {
    snprintf(ev.message, sizeof(ev.message), "%s", message);
  } else {
    ev.message[0] = '\0';
  }

  client->ev_queue[client->ev_queue_back] = ev;
  client->ev_queue_back = (client->ev_queue_back + 1) % MAX_QUEUED_EVENTS;
  client->ev_queue_len++;

  uint64_t one = 1;
  ssize_t  wr = write(client->event_fd, &one, sizeof(one));

  if (wr < 0 && errno != EAGAIN) {
    nob_log(ERROR, "eventfd write failed: %s", strerror(errno));
  }

  pthread_mutex_unlock(&client->lock);

  return FAITH_OK;
}

static faith_status_code_t _client_client_push_event(faith_client_t    *client,
                                                     faith_event_type_t type,
                                                     uint64_t           value0,
                                                     uint64_t           value1,
                                                     const char *message) {
  return _client_client_push_event_ex(client, type, value0, value1, NULL, NULL,
                                      message, NULL, 0);
}

static int _client_client_is_running(faith_client_t *client) {
  int running;

  pthread_mutex_lock(&client->lock);
  running = client->running;
  pthread_mutex_unlock(&client->lock);

  return running;
}

static int _client_client_init_sock(const char *host, int port) {
  int                sockfd = -1;
  struct sockaddr_in serveraddr;

  sockfd = socket(AF_INET, SOCK_STREAM, 0);

  if (sockfd < 0) {
    nob_log(ERROR, "Client socket creation failed: %s", strerror(errno));

    return -1;
  }

  memset(&serveraddr, 0, sizeof(serveraddr));
  serveraddr.sin_family = AF_INET;
  serveraddr.sin_port = htons((uint16_t)port);

  if (inet_pton(AF_INET, host, &serveraddr.sin_addr) != 1) {
    nob_log(ERROR, "Invalid IPv4 address: %s", host);
    close(sockfd);

    return -1;
  }

  if (connect(sockfd, (struct sockaddr *)&serveraddr, sizeof(serveraddr)) < 0) {
    nob_log(ERROR, "Connection to server failed: %s", strerror(errno));
    close(sockfd);

    return -1;
  }

  if (g_log_enable_tracing)
    nob_log(INFO, "[faith] Client connected");

  return sockfd;
}

static void _client_sleep_ms(unsigned ms) {
  struct timespec ts;

  ts.tv_sec = ms / 1000;
  ts.tv_nsec = (long)(ms % 1000) * 1000000L;

  while (nanosleep(&ts, &ts) < 0 && errno == EINTR)
    ;
}

static faith_status_code_t
_client_pending_commands_expire(faith_client_t *client) {
  if (!client)
    return FAITH_ERR_INVALID;

  uint64_t now_ms = faith_now_ms();

  faith_command_id_t *expired_ids = NULL;

  pthread_mutex_lock(&client->command_lock);

  ptrdiff_t len = hmlen(client->pending_command_map);

  for (ptrdiff_t i = 0; i < len; i++) {
    pending_command_entry_t *entry = &client->pending_command_map[i];

    if (entry->value.deadline_ms <= now_ms)
      arrput(expired_ids, entry->key);
  }

  pthread_mutex_unlock(&client->command_lock);

  for (ptrdiff_t i = 0; i < arrlen(expired_ids); i++) {
    pending_command_t pending;

    if (_client_pending_command_take(client, &expired_ids[i], &pending) !=
        FAITH_OK) {
      continue;
    }

    if (pending.on_result) {
      faith_envl_stc_command_result_t res = {
          .cmd_id = expired_ids[i],
          .result = FAITH_COMMAND_RESULT_NOT_HANDLED,
          .err = FAITH_COMMAND_ERR_TIMED_OUT,
          .type = pending.type};

      pending.on_result(client, &res);
    }
  }

  arrfree(expired_ids);

  return FAITH_OK;
}

static void _client_sleep_heartbeat_interval(faith_client_t *client) {
  const uint64_t interval_ms = 10 * 1000;
  const uint64_t poll_ms = 250;
  const uint64_t deadline_ms = faith_now_ms() + interval_ms;

  while (_client_client_is_running(client) && atomic_load(&client->connected)) {
    _client_pending_commands_expire(client);

    uint64_t now_ms = faith_now_ms();

    if (now_ms >= deadline_ms)
      return;

    uint64_t remaining_ms = deadline_ms - now_ms;
    _client_sleep_ms(remaining_ms < poll_ms ? remaining_ms : poll_ms);
  }
}

static uint32_t _client_client_next_backoff_ms(uint32_t current) {
  if (current < 250)
    return 250;

  if (current >= 30000)
    return 30000;

  current *= 2;

  if (current > 30000)
    return 30000;

  return current;
}

static faith_status_code_t _client_client_send_command(
    faith_client_t *client, uint8_t *payload, size_t payload_size,
    faith_command_type_t type,
    void (*on_result)(faith_client_t                        *client,
                      const faith_envl_stc_command_result_t *res),
    const faith_conversation_id_t *offer_keypackage_for) {
  if (!client)
    return FAITH_ERR_INVALID;

  if (payload_size > FAITH_COMMAND_PAYLOAD_SIZE_MAX)
    return FAITH_ERR_OVERFLOW;

  size_t cmd_data_size = FAITH_ENVL_CTS_COMMAND_BODY_SIZE_FIXED + payload_size;

  faith_envl_cts_command_t cmd = {0};
  cmd.payload = payload;
  cmd.payload_size = payload_size;
  cmd.type = type;

  _FH_CHECK_RETURN(faith_random_bytes((uint8_t *)&cmd.cmd_id.bytes,
                                      sizeof(cmd.cmd_id.bytes)));

  uint8_t *body = malloc(cmd_data_size);

  if (!body) {
    return FAITH_ERR_NOMEM;
  }

  faith_status_code_t _fh_result = FAITH_OK;
  bool                command_pending = false;

  faith_body_size_t body_size = 0;
  _FH_CHECK_DEFER(
      faith_encode_command_body(body, &body_size, cmd_data_size, &cmd));

  pending_command_t pending = {0};
  pending.deadline_ms = faith_now_ms() + FAITH_CLIENT_COMMAND_TIMEOUT;
  pending.type = type;
  pending.on_result = on_result;

  if (offer_keypackage_for) {
    pending.offer_keypackage = true;
    pending.conversation = *offer_keypackage_for;
  }

  _FH_CHECK_DEFER(
      _client_pending_command_insert(client, &cmd.cmd_id, &pending));

  command_pending = true;

  faith_envelope_t cmd_envl = {0};
  cmd_envl.type = FAITH_ENVELOPE_COMMAND;
  cmd_envl.sender_id = client->ident.auth_id;
  cmd_envl.body = body;
  cmd_envl.body_size = body_size;
  _FH_CHECK_DEFER(_client_client_send_envelope_locked(client, &cmd_envl));

  free(body);

  if (g_log_enable_tracing) {
    char cmd_id_hex[33];
    _FH_CHECK_RETURN(faith_id128_to_hex(cmd.cmd_id.bytes, cmd_id_hex));
    nob_log(INFO, "[client] Successfully queued command %s (ID: %s)",
            faith_command_type_name(cmd.type), cmd_id_hex);
  }

  return FAITH_OK;

defer:
  if (command_pending) {
    pending_command_t ignored;
    _FH_CHECK(_client_pending_command_take(client, &cmd.cmd_id, &ignored));

    if (_fh_rc != FAITH_OK) {
      _fh_result = _fh_rc;
    }
  }

  free(body);

  return _fh_result;
}

static SSL_CTX *_client_client_create_ssl_ctx(faith_client_t *client) {
  SSL_CTX *ctx = NULL;

  ctx = SSL_CTX_new(TLS_client_method());

  if (ctx == NULL) {
    nob_log(ERROR, "failed to create client SSL_CTX");
    ERR_print_errors_fp(stderr);

    return NULL;
  }

  if (!SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)) {
    nob_log(ERROR, "failed to set minimum TLS version");
    ERR_print_errors_fp(stderr);
    SSL_CTX_free(ctx);

    return NULL;
  }

  long opts = SSL_OP_NO_RENEGOTIATION;
  SSL_CTX_set_options(ctx, opts);

  if (client->insecure_skip_verify) {
    // nob_log(WARNING, "[faith]: TLS certificate verification is disabled");
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

    return ctx;
  }

  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

  if (client->ca_file[0] != '\0') {
    if (SSL_CTX_load_verify_locations(ctx, client->ca_file, NULL) != 1) {
      nob_log(ERROR, "failed to load CA file: %s", client->ca_file);
      ERR_print_errors_fp(stderr);
      SSL_CTX_free(ctx);

      return NULL;
    }
  } else {
    if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
      nob_log(ERROR, "failed to load default CA paths");
      ERR_print_errors_fp(stderr);
      SSL_CTX_free(ctx);

      return NULL;
    }
  }

  return ctx;
}

static SSL *_client_client_create_ssl_conn(faith_client_t *client, SSL_CTX *ctx,
                                           int sockfd) {
  if (!client || !ctx || sockfd < 0)
    return NULL;

  SSL *ssl = NULL;

  ssl = SSL_new(ctx);

  if (ssl == NULL) {
    nob_log(ERROR, "Failed to create SSL object for client");

    return NULL;
  }

  if (SSL_set_fd(ssl, sockfd) != 1) {
    nob_log(ERROR, "Failed to set FD of SSL connection for client");

    return NULL;
  }

  if (!client->insecure_skip_verify && client->server_name[0] != '\0') {
    if (SSL_set_tlsext_host_name(ssl, client->server_name) != 1) {
      nob_log(ERROR, "Failed to set TLS hostname to '%s'", client->server_name);

      return NULL;
    }

    if (SSL_set1_host(ssl, client->server_name) != 1) {
      nob_log(ERROR, "Failed to set TLS hostname to '%s'", client->server_name);

      return NULL;
    }
  }

  if (SSL_connect(ssl) <= 0) {
    nob_log(ERROR, "TLS handshake failed");

    return NULL;
  }

  return ssl;
}

static void _client_client_cleanup_connection(faith_client_t *client) {
  if (!client) {
    return;
  }

  pthread_mutex_lock(&client->write_lock);

  if (client->ssl) {
    SSL_free(client->ssl);
    client->ssl = NULL;
  }

  if (client->ssl_ctx) {
    SSL_CTX_free(client->ssl_ctx);
    client->ssl_ctx = NULL;
  }

  pthread_mutex_unlock(&client->write_lock);

  pthread_mutex_lock(&client->lock);
  int fd = client->sockfd;
  client->sockfd = -1;
  pthread_mutex_unlock(&client->lock);

  if (fd >= 0) {
    close(fd);
  }
}

static faith_status_code_t _client_client_init_ssl(faith_client_t *client) {
  if (!client)
    return FAITH_ERR_INVALID;

  int fd = _client_client_init_sock(client->host, client->port);

  if (fd < 0) {
    _client_client_push_event(client, FAITH_EVENT_ERROR, 0, 0,
                              "Client connection failed. Server down?");

    return FAITH_ERR_IO;
  }

  pthread_mutex_lock(&client->lock);
  client->sockfd = fd;
  pthread_mutex_unlock(&client->lock);

  SSL_CTX *ctx = NULL;
  ctx = _client_client_create_ssl_ctx(client);

  if (!ctx) {
    _client_client_push_event(client, FAITH_EVENT_ERROR, 0, 0,
                              "TLS context creation failed");

    return FAITH_ERR_SSL;
  }

  SSL *ssl = _client_client_create_ssl_conn(client, ctx, fd);

  if (!ssl) {
    _client_client_push_event(client, FAITH_EVENT_ERROR, 0, 0,
                              "TLS connection failed");

    return FAITH_ERR_SSL;
  }

  client->ssl = ssl;
  client->ssl_ctx = ctx;

  return FAITH_OK;
}

static faith_status_code_t
_client_client_send_ping_sync(SSL *ssl, uint64_t nonce, uint64_t sent_at_ms) {

  if (!ssl)
    return FAITH_ERR_INVALID;

  uint8_t payload[FAITH_MSG_PING_PAYLOAD_SIZE];

  faith_body_size_t payload_size = 0;

  faith_msg_ping_t ping = {.nonce = nonce, .client_sent_at_ms = sent_at_ms};
  _FH_CHECK_RETURN(
      faith_encode_ping(payload, &payload_size, sizeof(payload), &ping));

  _FH_CHECK_RETURN(
      _client_write_frame_sync(ssl, FAITH_MSG_PING, payload, payload_size));

  return FAITH_OK;
}

static void *_client_pinger(void *arg) {
  faith_client_t *client = arg;

  while (atomic_load(&client->connected) && _client_client_is_running(client)) {
    uint64_t sent_at_ms = faith_now_ms();
    uint64_t nonce;
    _FH_CHECK(faith_random_bytes((uint8_t *)&nonce, sizeof(nonce)));

    if (_fh_rc != FAITH_OK) {
      goto fail;
    }

    pthread_mutex_lock(&client->ping_lock);
    client->ping_active = true;
    client->ping_sent_at_ms = sent_at_ms;
    client->ping_nonce = nonce;
    pthread_mutex_unlock(&client->ping_lock);

    if (g_log_enable_tracing)
      nob_log(INFO, "[client - _client_pinger]: Sending PING to server...");

    pthread_mutex_lock(&client->write_lock);
    faith_status_code_t rc =
        _client_client_send_ping_sync(client->ssl, nonce, sent_at_ms);

    pthread_mutex_unlock(&client->write_lock);

    if (rc != FAITH_OK) {
      goto fail;
    }

    if (g_log_enable_tracing)
      nob_log(INFO,
              "[client - _client_pinger]: Sent PING to server successfully.");

    // 10 seconds after each ping
    _client_sleep_heartbeat_interval(client);

    continue;

  fail: {
    _FH_CHECK(_client_client_push_event(client, FAITH_EVENT_DISCONNECTED, 0, 0,
                                        "Failed to send ping"));

    atomic_store(&client->connected, false);
    break;
  }
  }

  return NULL;
}

static void
_client_client_clear_pending_device_link_request(faith_client_t *client) {
  if (!client)
    return;

  free(client->pending_device_link_req);
  client->pending_device_link_req = NULL;
}

static void _client_client_handle_pong(faith_client_t *client,
                                       faith_frame_t  *frame) {

  faith_msg_pong_t pong = {0};

  _FH_CHECK(faith_decode_pong(frame->payload, frame->payload_size, &pong));

  pthread_mutex_lock(&client->ping_lock);

  int ok = _fh_rc == FAITH_OK && pong.nonce == client->ping_nonce &&
           client->ping_active;

  uint64_t ping_sent_at_ms = client->ping_sent_at_ms;

  if (ok) {
    client->ping_active = false;
  }

  pthread_mutex_unlock(&client->ping_lock);

  if (ok) {
    if (g_log_enable_tracing)
      nob_log(INFO, "[client - _client_pinger]: Heartbeat successful.");

    uint64_t now = faith_now_ms();
    _FH_CHECK(_client_client_push_event(client, FAITH_EVENT_PONG,
                                        now - ping_sent_at_ms,
                                        pong.server_sent_at_ms, NULL));
  } else {
    _FH_CHECK(_client_client_push_event(client, FAITH_EVENT_DISCONNECTED, 0, 0,
                                        "Invalid pong response from server"));

    atomic_store(&client->connected, false);
  }
}

static faith_status_code_t
_client_client_handle_disconnect(faith_client_t         *client,
                                 const faith_envelope_t *envl) {
  if (!client || !envl)
    return FAITH_ERR_INVALID;

  faith_envl_stc_client_disconnect_t disconnect = {0};

  _FH_CHECK_RETURN(faith_decode_client_disconnect_body(
      envl->body, envl->body_size, &disconnect));

  pthread_mutex_lock(&client->reconnect_lock);

  client->reconnect_policy = disconnect.reconnect_policy;
  client->disconnect_reason = disconnect.reason;
  client->reconnect_after_ms = disconnect.retry_after_ms;
  client->manual_reconnect_requested = false;
  client->auto_reconnect_allowed =
      disconnect.reconnect_policy != FAITH_CLIENT_RECONNECT_FORBIDDEN;

  pthread_mutex_unlock(&client->reconnect_lock);

  _FH_CHECK_RETURN(
      _client_client_push_event(client, FAITH_EVENT_SERVER_DISCONNECT,
                                (uint64_t)disconnect.reconnect_policy,
                                (uint64_t)disconnect.reason, disconnect.msg));

  atomic_store(&client->connected, false);

  pthread_mutex_lock(&client->lock);
  int fd = client->sockfd;
  pthread_mutex_unlock(&client->lock);

  if (fd >= 0 && shutdown(fd, SHUT_RDWR) < 0) {
    if (errno != ENOTCONN && errno != EINVAL && errno != EBADF) {
      nob_log(WARNING,
              "[client] Failed to shut down socket after server disconnect: "
              "fd=%d, errno=%d (%s)",
              fd, errno, strerror(errno));
    }
  }

  return FAITH_OK;
}

static faith_status_code_t _client_client_send_ack_until(faith_client_t *client,
                                                         uint64_t seq_num) {

  if (!client || seq_num == UINT64_MAX)
    return FAITH_ERR_INVALID;

  uint8_t           body[FAITH_ENVL_CTS_EVENT_ACK_BODY_SIZE] = {0};
  faith_body_size_t body_size = 0;

  faith_envl_cts_event_ack_t ack = {0};
  ack.seq_num = seq_num;

  _FH_CHECK_RETURN(
      faith_encode_event_ack_body(body, &body_size, sizeof(body), &ack));

  faith_envelope_t envl = {0};
  envl.type = FAITH_ENVELOPE_EVENT_ACK;
  envl.body = body;
  envl.body_size = body_size;

  _FH_CHECK_RETURN(_client_client_send_envelope_locked(client, &envl));

  return FAITH_OK;
}

static faith_status_code_t _client_client_handle_event_conversation_created(
    faith_client_t *client, const faith_envl_stc_event_t *event) {
  if (!client || !event)
    return FAITH_ERR_INVALID;

  faith_event_conversation_created_t conv_created = {0};
  _FH_CHECK_RETURN(faith_decode_event_conversation_created(
      event->data, event->data_size, &conv_created));

  char buf[33];
  _FH_CHECK_RETURN(faith_id128_to_hex(conv_created.conversation_id.bytes, buf));

  if (client->store_event) {
    _FH_CHECK_RETURN(
        client->store_event(client->store_event_context, &client->ident.auth_id,
                            &client->ident.device_id, event->seq_num,
                            event->type, event->data, event->data_size));
  }

  return _client_client_push_event_ex(
      client, FAITH_EVENT_CONVERSATION_READY, event->seq_num, 0,
      conv_created.conversation_id.bytes, NULL, buf, NULL, 0);
}

static faith_status_code_t
_client_client_dispatch_event(faith_client_t               *client,
                              const faith_envl_stc_event_t *event) {
  if (!client || !event)
    return FAITH_ERR_INVALID;

  faith_status_code_t _fh_result = FAITH_OK;

  if (g_log_enable_tracing) {
    nob_log(INFO,
            "[client] Dispatching server event %s (sequence number: %" PRIu64
            ")...",
            faith_event_codec_type_name(event->type), event->seq_num);
  }

  switch (event->type) {
  case FAITH_EVENT_GROUP_PACKET: {
    faith_group_packet_t packet;
    uint64_t             sent_at_ms;
    _FH_CHECK_RETURN(faith_group_event_decode(event->data, event->data_size,
                                              &packet, &sent_at_ms));

    _FH_CHECK_RETURN(_faith_mls_sessions_group_event(client->mls_sessions,
                                                     client, &packet, false));

    if (client->store_event) {
      _FH_CHECK_RETURN(client->store_event(
          client->store_event_context, &client->ident.auth_id,
          &client->ident.device_id, event->seq_num, event->type, event->data,
          event->data_size));
    }

    char *copy = malloc(event->data_size);

    if (!copy)
      return FAITH_ERR_NOMEM;
    memcpy(copy, event->data, event->data_size);
    faith_status_code_t rc = _client_client_push_event_ex(
        client, FAITH_EVENT_GROUP_RECEIVED, event->seq_num, packet.kind,
        packet.conversation_id, NULL, "plaintext-v1", copy, event->data_size);

    if (rc != FAITH_OK)
      free(copy);

    if (rc != FAITH_OK)
      return rc;
    break;
  }

  case FAITH_EVENT_CONVERSATION_REQUEST:
  case FAITH_EVENT_CONVERSATION_RESPONSE: {
    bool    request = event->type == FAITH_EVENT_CONVERSATION_REQUEST;
    uint8_t flags = 0;
    char    inviter[FAITH_USERNAME_MAX + 1] = {0};

    if (request) {
      if (event->data_size < FAITH_CONVERSATION_REQUEST_SIZE)
        return FAITH_ERR_BAD_ENVELOPE;

      if (event->data_size > FAITH_CONVERSATION_REQUEST_SIZE) {
        flags = event->data[FAITH_CONVERSATION_REQUEST_SIZE];
        size_t size = event->data_size - FAITH_CONVERSATION_POLICY_REQUEST_SIZE;
        const char *name =
            (const char *)event->data + FAITH_CONVERSATION_POLICY_REQUEST_SIZE;

        if (!flags ||
            (flags & ~(FAITH_CONVERSATION_REQUEST_FORCE |
                       FAITH_CONVERSATION_REQUEST_MLS)) ||
            (flags & FAITH_CONVERSATION_REQUEST_FORCE
                 ? !size || !faith_username_valid(name, size)
                 : size != 0))
          return FAITH_ERR_BAD_ENVELOPE;

        memcpy(inviter, name, size);
      }

      if (flags & FAITH_CONVERSATION_REQUEST_MLS) {
        faith_conversation_id_t conversation;
        memcpy(conversation.bytes, event->data, sizeof(conversation.bytes));
        _FH_CHECK_RETURN(
            _faith_mls_sessions_enable(client->mls_sessions, &conversation));
      }

    } else if (event->data_size != FAITH_CONVERSATION_RESPONSE_SIZE ||
               event->data[FAITH_CONVERSATION_REQUEST_SIZE] > 1) {
      return FAITH_ERR_BAD_ENVELOPE;
    }

    if (client->store_event) {
      _FH_CHECK_RETURN(client->store_event(
          client->store_event_context, &client->ident.auth_id,
          &client->ident.device_id, event->seq_num, event->type, event->data,
          event->data_size));
    }

    _FH_CHECK_RETURN(_client_client_push_event_ex(
        client,
        request ? FAITH_EVENT_CONVERSATION_REQUEST_RECEIVED
                : FAITH_EVENT_CONVERSATION_RESPONSE_RECEIVED,
        event->seq_num,
        request ? flags : event->data[FAITH_CONVERSATION_REQUEST_SIZE],
        event->data, event->data + FAITH_CONVERSATION_ID_SIZE, inviter, NULL,
        0));
    break;
  }

  case FAITH_EVENT_CONVERSATION_USERNAMES: {
    size_t offset = FAITH_CONVERSATION_ID_SIZE;

    if (event->data_size <= offset)
      return FAITH_ERR_BAD_ENVELOPE;

    while (offset < event->data_size) {
      if (event->data_size - offset < FAITH_CONVERSATION_USERNAME_ENTRY_FIXED)
        return FAITH_ERR_BAD_ENVELOPE;

      size_t size = event->data[offset + FAITH_AUTH_ID_SIZE];
      offset += FAITH_CONVERSATION_USERNAME_ENTRY_FIXED;

      if (!size || size > event->data_size - offset ||
          !faith_username_valid((const char *)event->data + offset, size))
        return FAITH_ERR_BAD_ENVELOPE;

      offset += size;
    }

    if (client->store_event) {
      _FH_CHECK_RETURN(client->store_event(
          client->store_event_context, &client->ident.auth_id,
          &client->ident.device_id, event->seq_num, event->type, event->data,
          event->data_size));
    }

    char *copy = malloc(event->data_size);

    if (!copy)
      return FAITH_ERR_NOMEM;

    memcpy(copy, event->data, event->data_size);
    faith_status_code_t rc = _client_client_push_event_ex(
        client, FAITH_EVENT_CONVERSATION_USERNAMES_RECEIVED, event->seq_num, 0,
        event->data, NULL, NULL, copy, event->data_size);

    if (rc != FAITH_OK) {
      free(copy);

      return rc;
    }

    break;
  }

  case FAITH_EVENT_MLS_KEYPACKAGE:
  case FAITH_EVENT_MLS_PROPOSAL:
  case FAITH_EVENT_MLS_COMMIT:
  case FAITH_EVENT_MLS_WELCOME:
  case FAITH_EVENT_MLS_APPLICATION:
  case FAITH_EVENT_MLS_GROUP_INFO: {
    faith_mls_message_wrapper_t wrapper;
    _FH_CHECK_RETURN(faith_mls_message_wrapper_decode(
        event->data, event->data_size, &wrapper));

    _FH_CHECK_RETURN(_faith_mls_sessions_message_event(
        client->mls_sessions, client, event->type, &wrapper));

    if (client->store_event) {
      _FH_CHECK_RETURN(client->store_event(
          client->store_event_context, &client->ident.auth_id,
          &client->ident.device_id, event->seq_num, event->type, event->data,
          event->data_size));
    }

    char *copy = malloc(wrapper.message_size);

    if (!copy)
      return FAITH_ERR_NOMEM;

    memcpy(copy, wrapper.message, wrapper.message_size);
    faith_status_code_t rc = _client_client_push_event_ex(
        client, FAITH_EVENT_MLS_RECEIVED, event->seq_num, event->type,
        wrapper.conversation_id.bytes, NULL, NULL, copy, wrapper.message_size);

    if (rc != FAITH_OK) {
      free(copy);

      return rc;
    }

    break;
  }

  case FAITH_EVENT_CONVERSATION_CREATED:
    _FH_CHECK_RETURN(
        _client_client_handle_event_conversation_created(client, event));
    break;

  default:
    return FAITH_ERR_BAD_ENVELOPE;
  }

  client->ev_last_dispatched_seq = event->seq_num;

  if (g_log_enable_tracing) {
    nob_log(INFO,
            "[client] Dispatched server event %s (sequence number: %" PRIu64
            ")",
            faith_event_codec_type_name(event->type), event->seq_num);
  }

  return _fh_result;
}

static faith_status_code_t
_client_client_buffer_event(faith_client_t               *client,
                            const faith_envl_stc_event_t *event) {
  if (!client || !event)
    return FAITH_ERR_INVALID;

  size_t                 index = event->seq_num % EV_REORDER_WINDOW_SIZE;
  buffered_event_slot_t *slot = &client->ev_reorder_window[index];

  if (slot->occupied) {
    /* duplicate buffered event */
    if (event->seq_num == slot->event.seq_num)
      return FAITH_OK;

    /* invalid state */
    return FAITH_ERR_INVALID;
  }

  uint8_t *data_copy = NULL;

  if (event->data_size > 0) {
    data_copy = malloc(event->data_size);

    if (!data_copy)
      return FAITH_ERR_NOMEM;

    memcpy(data_copy, event->data, event->data_size);
  }

  slot->event = *event;
  slot->event.data = data_copy;
  slot->occupied = true;

  nob_log(INFO,
          "[client] Buffered out-of-order event (sequence number: %" PRIu64 ")",
          event->seq_num);

  return FAITH_OK;
}

static faith_status_code_t
_client_client_drain_reorder_buffer(faith_client_t *client) {
  for (;;) {
    if (client->ev_last_dispatched_seq == UINT64_MAX)
      return FAITH_ERR_OVERFLOW;

    uint64_t next_seq = client->ev_last_dispatched_seq + 1;
    size_t   index = next_seq % EV_REORDER_WINDOW_SIZE;

    buffered_event_slot_t *slot = &client->ev_reorder_window[index];

    if (!slot->occupied || slot->event.seq_num != next_seq)
      return FAITH_OK;

    nob_log(
        INFO,
        "[client] Dispatching buffered out-of-order event in sequence order "
        "(original sequence number: %" PRIu64 ")",
        slot->event.seq_num);

    /* advances <ev_last_dispatched_seq> of the client */
    _FH_CHECK_RETURN(_client_client_dispatch_event(client, &slot->event));

    free(slot->event.data);
    memset(slot, 0, sizeof(*slot));
  }
}

static faith_status_code_t
_client_client_process_event(faith_client_t               *client,
                             const faith_envl_stc_event_t *event,
                             bool *o_saw_duplicate, bool *o_made_progress) {
  if (!client || !event || !o_saw_duplicate || !o_made_progress)
    return FAITH_ERR_INVALID;

  if (event->seq_num == UINT64_MAX) {
    nob_log(ERROR, "[client] Received event (%s) with invalid sequence number.",
            faith_event_codec_type_name(event->type));

    return FAITH_ERR_INVALID;
  }

  /* duplicate event */
  if (client->ev_last_dispatched_seq != UINT64_MAX &&
      event->seq_num <= client->ev_last_dispatched_seq) {

    nob_log(WARNING,
            "[client] Saw duplicate or stale event (sequence number: %" PRIu64
            ", current sequence: %" PRIu64 ")",
            event->seq_num, client->ev_last_dispatched_seq);

    *o_saw_duplicate = true;

    return FAITH_OK;
  }

  uint64_t expected_seq = client->ev_last_dispatched_seq == UINT64_MAX
                              ? 0
                              : client->ev_last_dispatched_seq + 1;

  if (event->seq_num == expected_seq) {
    _FH_CHECK_RETURN(_client_client_dispatch_event(client, event));
    _FH_CHECK_RETURN(_client_client_drain_reorder_buffer(client));

    *o_made_progress = true;

    return FAITH_OK;
  }

  if (event->seq_num - expected_seq >= EV_REORDER_WINDOW_SIZE)
    return FAITH_ERR_BAD_ENVELOPE;

  /* event->seq_num > expected_seq */
  _FH_CHECK_RETURN(_client_client_buffer_event(client, event));

  return FAITH_OK;
}

static faith_status_code_t
_client_client_handle_event(faith_client_t         *client,
                            const faith_envelope_t *envl) {
  if (!client || !envl)
    return FAITH_ERR_INVALID;

  faith_envl_stc_event_t event = {0};
  faith_status_code_t    _fh_result = FAITH_OK;

  _FH_CHECK_DEFER(faith_decode_event_body(envl->body, envl->body_size, &event));

  bool saw_duplicate = false;
  bool made_progress = false;
  _FH_CHECK_DEFER(_client_client_process_event(client, &event, &saw_duplicate,
                                               &made_progress));

  if (client->store_event && (saw_duplicate || made_progress)) {
    _FH_CHECK_DEFER(
        _client_client_send_ack_until(client, client->ev_last_dispatched_seq));
  }

defer:
  free(event.data);

  return _fh_result;
}

static faith_status_code_t
_client_client_handle_event_batch(faith_client_t         *client,
                                  const faith_envelope_t *envl) {
  if (!client || !envl)
    return FAITH_ERR_INVALID;

  faith_status_code_t          _fh_result = FAITH_OK;
  faith_envl_stc_event_batch_t batch = {0};
  _FH_CHECK_DEFER(
      faith_decode_event_batch_body(envl->body, envl->body_size, &batch));

  bool saw_duplicate = false;
  bool made_progress = false;

  for (uint16_t i = 0; i < batch.n_events; i++) {
    faith_envl_stc_event_t *event = &batch.events[i];
    _FH_CHECK_DEFER(_client_client_process_event(client, event, &saw_duplicate,
                                                 &made_progress));
  }

  if (client->store_event && (made_progress || saw_duplicate) &&
      client->ev_last_dispatched_seq != UINT64_MAX) {
    _FH_CHECK_DEFER(
        _client_client_send_ack_until(client, client->ev_last_dispatched_seq));
  }

defer:
  for (size_t i = 0; i < batch.n_events; i++) {
    free(batch.events[i].data);
  }

  arrfree(batch.events);

  return _fh_result;
}

static faith_status_code_t
_client_client_handle_command_result(faith_client_t         *client,
                                     const faith_envelope_t *envl) {
  if (!client || !envl)
    return FAITH_ERR_INVALID;

  faith_envl_stc_command_result_t res = {0};

  _FH_CHECK_RETURN(
      faith_decode_command_result_body(envl->body, envl->body_size, &res));

  pending_command_t   cmd = {0};
  faith_status_code_t rc =
      _client_pending_command_take(client, &res.cmd_id, &cmd);

  if (rc == FAITH_ERR_NOT_FOUND) {
    char buf[33];
    _FH_CHECK_RETURN(faith_id128_to_hex(res.cmd_id.bytes, buf));
    nob_log(WARNING,
            "[client] Got result for command with ID: %s that has no result "
            "pending.",
            buf);

    return FAITH_OK;
  }

  if (rc != FAITH_OK)
    return rc;

  if (res.type != cmd.type) {
    char buf[33];
    _FH_CHECK_RETURN(faith_id128_to_hex(res.cmd_id.bytes, buf));
    nob_log(ERROR,
            "[client] Got invalid command type for command with ID: %s "
            "(Expected %s, got %s).",
            buf, faith_command_type_name(cmd.type),
            faith_command_type_name(res.type));

    return FAITH_ERR_INVALID;
  }

  if (cmd.on_result) {
    cmd.on_result(client, &res);
  }

  if (cmd.offer_keypackage && res.result == FAITH_COMMAND_RESULT_ACCEPTED) {
    rc = _faith_mls_offer_invite_keypackage(client, &cmd.conversation);

    if (rc != FAITH_OK)
      return _client_client_push_event_ex(
          client, FAITH_EVENT_COMMAND_FAILED, FAITH_COMMAND_MLS_KEYPACKAGE, rc,
          cmd.conversation.bytes, NULL, faith_status_code_name(rc), NULL, 0);
  }

  return FAITH_OK;
}

static faith_status_code_t
_client_client_handle_hello_ok(faith_client_t *client, faith_envelope_t *envl) {
  if (!client || !envl)
    return FAITH_ERR_INVALID;

  if (envl->body_size != 0)
    return FAITH_ERR_BAD_ENVELOPE;

  _FH_CHECK_RETURN(_faith_mls_sessions_reconnect(client->mls_sessions, client));

  _FH_CHECK_RETURN(
      _client_client_push_event(client, FAITH_EVENT_AUTHORIZED, 0, 0,
                                "The client was successfully authorized."));

  return FAITH_OK;
}

static faith_status_code_t
_client_client_handle_msg_send(faith_client_t *client, faith_envelope_t *envl) {
  if (!client || !envl)
    return FAITH_ERR_INVALID;
  /*if (envl->body_size > FAITH_MAX_MSG_SIZE) {
    nob_log(ERROR, "[client - _client_reader] Got sent too large message.");
    return FAITH_ERR_OVERFLOW;
  }*/
  char *msg = malloc(envl->body_size + 1);

  if (!msg) {
    nob_log(ERROR, "[client - _client_reader] Failed to allocate memory for "
                   "received message.");

    return FAITH_ERR_NOMEM;
  }

  memcpy(msg, envl->body, envl->body_size);
  msg[envl->body_size] = '\0';

  _FH_CHECK_RETURN(
      _client_client_push_event_ex(client, FAITH_EVENT_MESSAGE_RECEIVED, 0, 0,
                                   0, NULL, NULL, msg, envl->body_size));

  return FAITH_OK;
}

static faith_status_code_t
_client_client_handle_device_link_request(faith_client_t   *client,
                                          faith_envelope_t *envl) {
  if (client->pending_device_link_req != NULL) {
    if (g_log_enable_tracing) {
      nob_log(WARNING,
              "[client - _client_reader] Rejecting new DEVICE_LINK_REQUEST; "
              "A link request is already pending for this client.");
    }

    return FAITH_OK;
  }

  // Allocate pending device link request
  faith_envl_stc_device_link_req_t *req = calloc(1, sizeof(*req));

  if (!req)
    return FAITH_ERR_NOMEM;

  {
    _FH_CHECK(
        faith_decode_device_link_req_body(envl->body, envl->body_size, req));

    if (_fh_rc != FAITH_OK) {
      free(req);

      return _fh_rc;
    }
  }

  client->pending_device_link_req = req;

  char msg[512];
  char device_id_hex[33];

  _FH_CHECK_RETURN(faith_id128_to_hex(req->device_id_new.bytes, device_id_hex));

  snprintf(msg, sizeof(msg),
           "A new device requested to log in (device_id=%s). Accept?",
           device_id_hex);

  _FH_CHECK_RETURN(_client_client_push_event(
      client, FAITH_EVENT_DEVICE_LINK_REQUEST, 0, 0, msg));

  return FAITH_OK;
}

static faith_status_code_t
_client_client_handle_device_auth_response_ack(faith_client_t   *client,
                                               faith_envelope_t *envl) {
  if (envl->body_size != 0)
    return FAITH_ERR_BAD_ENVELOPE;

  if (!client->pending_device_link_req)
    return FAITH_OK;

  _client_client_clear_pending_device_link_request(client);

  _FH_CHECK_RETURN(_client_client_push_event(
      client, FAITH_EVENT_DEVICE_AUTH_RESPONSE_ACK, 0, 0,
      "The device-link response was successfully acknowledged."));

  return FAITH_OK;
}

static faith_status_code_t
_client_client_handle_device_auth_response_failed(faith_client_t   *client,
                                                  faith_envelope_t *envl) {
  if (!client || !envl)
    return FAITH_ERR_INVALID;

  if (envl->type != FAITH_ENVELOPE_DEVICE_AUTH_RESPONSE_FAILED)
    return FAITH_ERR_INVALID;

  if (envl->body || envl->body_size != 0)
    return FAITH_ERR_BAD_ENVELOPE;

  _FH_CHECK_RETURN(_client_client_push_event(
      client, FAITH_EVENT_DEVICE_AUTH_RESPONSE_FAILED, 0, 0,
      "The device-link response was not accepted by the server."));

  return FAITH_OK;
}

static faith_status_code_t
_client_client_handle_device_link_cancelled(faith_client_t   *client,
                                            faith_envelope_t *envl) {
  if (envl->body || envl->body_size != 0)
    return FAITH_ERR_BAD_ENVELOPE;

  if (!client->pending_device_link_req)
    return FAITH_OK;

  _client_client_clear_pending_device_link_request(client);

  _FH_CHECK_RETURN(_client_client_push_event(
      client, FAITH_EVENT_DEVICE_LINK_CANCELLED, 0, 0,
      "The pending device-link request was cancelled because the requesting "
      "device disconnected."));

  return FAITH_OK;
}

static faith_status_code_t
_client_client_handle_envelope(faith_client_t *client, faith_frame_t *frame) {
  faith_envelope_t    envl = {0};
  faith_status_code_t _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(
      faith_decode_envelope(frame->payload, frame->payload_size, &envl));

  if (!faith_client_id_equal(envl.recipient_id, client->ident.auth_id)) {
    char recipient_id_hex[33];
    char auth_id_hex[33];
    _FH_CHECK_DEFER(
        faith_id128_to_hex(envl.recipient_id.bytes, recipient_id_hex));

    _FH_CHECK_DEFER(
        faith_id128_to_hex(client->ident.auth_id.bytes, auth_id_hex));

    nob_log(ERROR,
            "[client - _client_reader] Got sent invalid %s envelope recipient. "
            "Expected "
            "envelope recipient_id to be %s but got %s.",
            faith_envelope_name(envl.type), auth_id_hex, recipient_id_hex);

    _FH_RETURN_DEFER(FAITH_ERR_BAD_ENVELOPE);
  }

  switch (envl.type) {
  case FAITH_ENVELOPE_HELLO_OK:
    _FH_CHECK_DEFER(_client_client_handle_hello_ok(client, &envl));
    break;

  case FAITH_ENVELOPE_MSG_SEND:
    _FH_CHECK_DEFER(_client_client_handle_msg_send(client, &envl));
    break;

  case FAITH_ENVELOPE_DEVICE_LINK_REQUEST:
    _FH_CHECK_DEFER(_client_client_handle_device_link_request(client, &envl));
    break;

  case FAITH_ENVELOPE_DEVICE_AUTH_RESPONSE_ACK:
    _FH_CHECK_DEFER(
        _client_client_handle_device_auth_response_ack(client, &envl));
    break;

  case FAITH_ENVELOPE_DEVICE_AUTH_RESPONSE_FAILED:
    _FH_CHECK_DEFER(
        _client_client_handle_device_auth_response_failed(client, &envl));
    break;

  case FAITH_ENVELOPE_DEVICE_LINK_CANCELLED:
    _FH_CHECK_DEFER(_client_client_handle_device_link_cancelled(client, &envl));
    break;

  case FAITH_ENVELOPE_CLIENT_DISCONNECT:
    _FH_CHECK_DEFER(_client_client_handle_disconnect(client, &envl));
    break;

  case FAITH_ENVELOPE_COMMAND_RESULT:
    _FH_CHECK_DEFER(_client_client_handle_command_result(client, &envl));
    break;

  case FAITH_ENVELOPE_EVENT:
    if (!atomic_load(&client->event_stream_ready))
      _FH_RETURN_DEFER(FAITH_ERR_BAD_ENVELOPE);

    _FH_CHECK_DEFER(_client_client_handle_event(client, &envl));
    break;

  case FAITH_ENVELOPE_EVENT_RESUME: {
    if (atomic_load(&client->event_stream_ready))
      _FH_RETURN_DEFER(FAITH_ERR_BAD_ENVELOPE);

    faith_envl_cts_event_ack_t base = {0};
    faith_status_code_t        rc =
        faith_decode_event_ack_body(envl.body, envl.body_size, &base);
    _FH_CHECK_DEFER(rc);

    if (base.seq_num > INT64_MAX)
      _FH_RETURN_DEFER(FAITH_ERR_BAD_ENVELOPE);

    for (size_t i = 0; i < EV_REORDER_WINDOW_SIZE; i++) {
      if (client->ev_reorder_window[i].occupied)
        free(client->ev_reorder_window[i].event.data);

      memset(&client->ev_reorder_window[i], 0,
             sizeof(client->ev_reorder_window[i]));
    }

    client->ev_last_dispatched_seq =
        base.seq_num ? base.seq_num - 1 : UINT64_MAX;
    atomic_store(&client->event_stream_ready, true);
    break;
  }

  case FAITH_ENVELOPE_EVENT_BATCH:
    if (!atomic_load(&client->event_stream_ready))
      _FH_RETURN_DEFER(FAITH_ERR_BAD_ENVELOPE);

    _FH_CHECK_DEFER(_client_client_handle_event_batch(client, &envl));
    break;

  default:
    break;
  }

defer:
  free(envl.body);

  return _fh_result;
}

static void *_client_reader(void *arg) {
  faith_client_t *client = arg;

  while (atomic_load(&client->connected) && _client_client_is_running(client)) {
    if (g_log_enable_tracing)
      nob_log(INFO, "[client - _client_reader]: Waiting on server frame ...");

    faith_frame_t frame;

    if (_client_read_frame_sync(client->ssl, &frame) != FAITH_OK) {
      break;
    }

    switch (frame.msg_type) {
    case FAITH_MSG_PONG: {
      _client_client_handle_pong(client, &frame);
      break;
    }

    case FAITH_MSG_ENVL: {
      faith_status_code_t rc = _client_client_handle_envelope(client, &frame);

      if (rc != FAITH_OK) {
        faith_free_frame(&frame);
        atomic_store(&client->connected, false);

        return NULL;
      }

      break;
    }

    default:
      break;
    }

    if (g_log_enable_tracing)
      nob_log(INFO,
              "[client - _client_reader]: Read server frame successfully.\n");

    faith_free_frame(&frame);
  }

  return NULL;
}

static void _client_client_run_connected(faith_client_t *client) {
  if (!client || !client->ssl)
    return;

  atomic_store(&client->connected, true);

  if (pthread_create(&client->reader_thread, NULL, _client_reader, client) !=
      0) {
    faith_client_destroy(client);
    return;
  }

  if (pthread_create(&client->pinger_thread, NULL, _client_pinger, client) !=
      0) {
    faith_client_destroy(client);
    return;
  }

  pthread_join(client->reader_thread, NULL);

  atomic_store(&client->connected, false);

  pthread_join(client->pinger_thread, NULL);
}

static faith_status_code_t
_client_client_send_envelope(SSL *ssl, const faith_envelope_t *envl) {
  if (!ssl || !envl)
    return FAITH_ERR_INVALID;

  if (envl->body_size > UINT32_MAX - FAITH_ENVL_HEADER_SIZE)
    return FAITH_ERR_OVERFLOW;

  size_t cap = FAITH_ENVL_HEADER_SIZE + envl->body_size;

  uint8_t *payload = malloc(cap);

  if (!payload)
    return FAITH_ERR_NOMEM;

  size_t payload_size = 0;

  faith_status_code_t rc;
  {
    _FH_CHECK(faith_encode_envelope(payload, &payload_size, cap, envl));
    rc = _fh_rc;
  }

  if (rc == FAITH_OK) {
    _FH_CHECK(
        _client_write_frame_sync(ssl, FAITH_MSG_ENVL, payload, payload_size));
    rc = _fh_rc;
  }

  free(payload);

  return rc;
}

static faith_status_code_t
_client_client_send_envelope_locked(faith_client_t         *client,
                                    const faith_envelope_t *envl) {
  if (!client || !envl) {
    return FAITH_ERR_INVALID;
  }

  pthread_mutex_lock(&client->write_lock);

  if (!atomic_load(&client->connected) || !client->ssl) {
    pthread_mutex_unlock(&client->write_lock);

    return FAITH_ERR_NOT_CONNECTED;
  }

  _FH_CHECK(_client_client_send_envelope(client->ssl, envl));
  faith_status_code_t rc = _fh_rc;

  if (rc != FAITH_OK) {
    nob_log(ERROR,
            "[client] Failed to send envelope (type=%s, body_size=%" PRIu32
            ") to server.",
            faith_envelope_name(envl->type), envl->body_size);
  }

  pthread_mutex_unlock(&client->write_lock);

  return rc;
}

static faith_status_code_t
_client_faith_client_send_hello(faith_client_t *client) {
  if (!client)
    return FAITH_ERR_INVALID;

  // HELLO {
  // header: {
  // sender_id: auth_id
  // }
  //  body: {
  //    device_id,
  //    public_key,
  //    client_nonce
  //  }
  // }
  //

  faith_envl_cts_hello_t hello = {0};
  hello.device_id = client->ident.device_id;
  memcpy(hello.username, client->username, sizeof(hello.username));
  memcpy(hello.public_key, client->ident.public_key,
         FAITH_ED25519_PUBLIC_KEY_SIZE);

  _FH_CHECK_RETURN(faith_random_bytes((uint8_t *)&hello.client_nonce,
                                      sizeof(hello.client_nonce)));

  uint8_t           body[FAITH_ENVL_CTS_HELLO_BODY_SIZE_MAX] = {0};
  faith_body_size_t body_size = 0;

  _FH_CHECK_RETURN(
      faith_encode_hello_body(body, &body_size, sizeof(body), &hello));

  /* Store nonce in temporary client state */
  client->nonce_tmp = hello.client_nonce;

  faith_envelope_t envl = {0};
  envl.type = FAITH_ENVELOPE_HELLO;
  envl.sender_id = client->ident.auth_id;

  envl.body = body;
  envl.body_size = body_size;

  _FH_CHECK(_client_client_send_envelope_locked(client, &envl));

  return _fh_rc;
}

static faith_status_code_t
_client_client_handle_challenge(faith_client_t   *client,
                                faith_envelope_t *challenge_envl) {
  if (!client || !challenge_envl)
    return FAITH_ERR_INVALID;

  int ok =
      challenge_envl->type == FAITH_ENVELOPE_CHALLENGE &&
      challenge_envl->body &&
      challenge_envl->body_size == FAITH_ENVL_STC_HELLO_CHALLENGE_BODY_SIZE;

  if (!ok) {
    nob_log(ERROR,
            "Unexpected or malformed server envelope response to HELLO "
            "envelope. Expected: "
            "type=FAITH_ENVELOPE_CHALLENGE, body_size=%" PRIu32
            ", Got: type=%s, body_size=%" PRIu32,
            FAITH_ENVL_STC_HELLO_CHALLENGE_BODY_SIZE,
            faith_envelope_name(challenge_envl->type),
            challenge_envl->body_size);

    return FAITH_ERR_INVALID;
  }

  /* Bail if the CHALLENGE recipient ID does not equal the client auth ID */
  if (!faith_client_id_equal(challenge_envl->recipient_id,
                             client->ident.auth_id)) {
    char auth_id_hex[33];
    char recipient_id_hex[33];

    _FH_CHECK_RETURN(
        faith_id128_to_hex(client->ident.auth_id.bytes, auth_id_hex));

    _FH_CHECK_RETURN(faith_id128_to_hex(challenge_envl->recipient_id.bytes,
                                        recipient_id_hex));

    nob_log(ERROR,
            "Invalid Auth ID in CHALLENGE envelope. Recipient auth ID (%s) "
            "does not "
            "match our own one (%s).",
            recipient_id_hex, auth_id_hex);

    return FAITH_ERR_INVALID;
  }

  /* 1. Read CHALLENGE contents from server: 64 bit integer server nonce */

  uint64_t server_nonce = faith_read_u64_be(challenge_envl->body);

  /* 2. Construct message buffer for signature generation
   *    Message Buffer {
   *      client_id,
   *      public_key,
   *      client_nonce,
   *      server_nonce
   *    } */

  faith_signature_hello_handshake_t sign_msg = {0};

  sign_msg.auth_id = client->ident.auth_id;
  sign_msg.device_id = client->ident.device_id;

  memcpy(sign_msg.public_key, client->ident.public_key,
         FAITH_ED25519_PUBLIC_KEY_SIZE);

  sign_msg.client_nonce = client->nonce_tmp;
  sign_msg.server_nonce = server_nonce;
  memcpy(sign_msg.username, client->username, sizeof(sign_msg.username));

  size_t  msg_size = 0;
  uint8_t msg_buf[FAITH_SIGNATURE_HELLO_HANDSHAKE_SIZE_MAX];
  {
    _FH_CHECK(faith_gen_sign_buf_hello_handshake(msg_buf, &msg_size,
                                                 sizeof(msg_buf), &sign_msg));

    if (_fh_rc != FAITH_OK) {
      nob_log(ERROR,
              "Failed to generate HELLO handshake signing message buffer.");

      return _fh_rc;
    }
  }

  /* 3. Generating the 64 byte cryptographic signature from the message buffer
   */
  uint8_t signature[FAITH_ED25519_SIGNATURE_SIZE] = {0};
  size_t  signature_size = 0;
  {

    /* This returns FAITH_ERR_SSL if signature_size !=
     * FAITH_ED25519_SIGNATURE_SIZE */
    _FH_CHECK(faith_gen_signature(client->ident.keypair, signature,
                                  &signature_size, msg_buf, msg_size));

    if (_fh_rc != FAITH_OK) {
      nob_log(ERROR, "Failed to generate signature for CHALLENGE_RESPONSE.");

      return _fh_rc;
    }
  }

  /* 4. Send CHALLENGE_RESPONSE back to server. Contains 64 byte client
   * signature in envelope body*/

  faith_envelope_t envl = {0};
  envl.type = FAITH_ENVELOPE_CHALLENGE_RESPONSE;
  envl.sender_id = client->ident.auth_id;

  envl.body = signature;
  envl.body_size = sizeof(signature);

  _FH_CHECK(_client_client_send_envelope_locked(client, &envl));

  return _fh_rc;
}

static faith_status_code_t _client_client_make_handshake(faith_client_t *client,
                                                         int *authorized) {
  if (!authorized)
    return FAITH_ERR_INVALID;

  *authorized = 0;

  if (!client)
    return FAITH_ERR_INVALID;

  if (g_log_enable_tracing)
    nob_log(INFO, "[client] Sending HELLO...");

  faith_status_code_t _fh_result = FAITH_OK;

  /* 1. Send HELLO envelope to the server */
  _FH_CHECK_RETURN(_client_faith_client_send_hello(client));

  /* If successful, push CONNECTED event */
  _FH_CHECK_RETURN(_client_client_push_event(
      client, FAITH_EVENT_CONNECTED, 0, 0,
      "The client successfully connected to the server."));

  if (g_log_enable_tracing)
    nob_log(INFO, "[client] Sent HELLO.");

  /* 2. Wait for server response by synchronously reading the next server
   * frame. An evelope frame of type CHALLENGE is expected. */
  if (g_log_enable_tracing)
    nob_log(INFO, "[client] Waiting for server CHALLENGE response ...");

  faith_frame_t frame = {0};

  _FH_CHECK_RETURN(_client_read_frame_sync(client->ssl, &frame));

  if (g_log_enable_tracing)
    nob_log(INFO, "[client] Got new server response.");

  if (frame.msg_type != FAITH_MSG_ENVL) {
    nob_log(ERROR,
            "[client] Server response is not of expected type FAITH_MSG_ENVL, "
            "got: %s. (payload size: %u)",
            faith_frame_msg_name(frame.msg_type), frame.payload_size);

    _FH_RETURN_DEFER(FAITH_ERR_INVALID);
  }

  if (g_log_enable_tracing)
    nob_log(INFO, "[client] Decoding envelope ...");

  faith_envelope_t envl;
  _FH_CHECK_DEFER(
      faith_decode_envelope(frame.payload, frame.payload_size, &envl));

  if (g_log_enable_tracing)
    nob_log(INFO, "[client] Successfully Decoded envelope.");

  /* 3. Handle the CHALLENGE envelope sent by the server. This verifies the type
   * of the envelope (ensures CHALLENGE). */
  _FH_CHECK_DEFER(_client_client_handle_challenge(client, &envl));

  faith_free_frame(&frame);

  /* ========================== */
  /* Read next frame */
  /* ========================== */

  _FH_CHECK_RETURN(_client_read_frame_sync(client->ssl, &frame));

  _FH_CHECK_DEFER(
      faith_decode_envelope(frame.payload, frame.payload_size, &envl));

  switch (envl.type) {
  case FAITH_ENVELOPE_HELLO_OK: {
    /* Authorization successful */
    if (g_log_enable_tracing)
      nob_log(INFO,
              "[client] Got HELLO_OK response. Server acknowledged client "
              "successfully.");

    _FH_CHECK_RETURN(
        _client_client_push_event(client, FAITH_EVENT_AUTHORIZED, 0, 0,
                                  "The client was successfully authorized."));

    *authorized = 1;
    _FH_RETURN_DEFER(FAITH_OK);
  }

  case FAITH_ENVELOPE_DEVICE_AUTH_PENDING: {
    /* Authorization pending */
    if (g_log_enable_tracing)
      nob_log(
          INFO,
          "Device authorization pending. Waiting for an already authorization "
          "device to respond to the request.");

    _FH_CHECK_RETURN(_client_client_push_event(
        client, FAITH_EVENT_DEVICE_AUTH_PENDING, 0, 0,
        "Client is waiting for device-link response by authorized device."));

    _FH_RETURN_DEFER(FAITH_OK);
  }

  case FAITH_ENVELOPE_CLIENT_DISCONNECT: {
    _FH_CHECK_DEFER(_client_client_handle_disconnect(client, &envl));
    _FH_RETURN_DEFER(FAITH_OK);
  }

  default:
    nob_log(ERROR,
            "Received invalid server envelope response to "
            "CHALLENGE_RESPONSE. Got %s",
            faith_envelope_name(envl.type));

    _FH_RETURN_DEFER(FAITH_ERR_INVALID);
  }

  return FAITH_OK;

defer:
  faith_free_frame(&frame);

  return _fh_result;
}

static client_reconnect_action_t
_client_client_wait_for_reconnect_permission(faith_client_t *client) {
  pthread_mutex_lock(&client->reconnect_lock);

  while (_client_client_is_running(client) && !client->auto_reconnect_allowed &&
         !client->manual_reconnect_requested) {
    pthread_cond_wait(&client->reconnect_cond, &client->reconnect_lock);
  }

  client_reconnect_action_t action = CLIENT_RECONNECT_STOP;

  if (_client_client_is_running(client)) {
    if (client->manual_reconnect_requested)
      action = CLIENT_RECONNECT_MANUAL;
    else if (client->auto_reconnect_allowed)
      action = CLIENT_RECONNECT_AUTOMATIC;
  }

  /*A manual request permits one connection attempt. It does not permanently
   * override the server's automatic-reconnect policy. */
  client->manual_reconnect_requested = false;

  pthread_mutex_unlock(&client->reconnect_lock);

  return action;
}

static void *_client_faith_client_thread_routine(void *arg) {
  faith_client_t *client = arg;
  uint32_t        backoff_ms = 250;

  while (_client_client_is_running(client)) {
    {
      _FH_CHECK(_client_client_push_event(client, FAITH_EVENT_CONNECTING, 0, 0,
                                          NULL));
    }

    /* Init SSL for client connection (SSL* and SSL_CTX*) */
    {
      _FH_CHECK(_client_client_init_ssl(client));

      if (_fh_rc != FAITH_OK) {
        ERR_print_errors_fp(stderr);
        goto disconnect;
      }
    }

    atomic_store(&client->connected, true);

    atomic_store(&client->event_stream_ready, false);

    /* Make protocol handshake with server */
    {
      int authorized = 0;
      _FH_CHECK(_client_client_make_handshake(client, &authorized));

      if (_fh_rc != FAITH_OK || !atomic_load(&client->connected)) {
        goto disconnect;
      }

      if (authorized) {
        backoff_ms =
            client->reconnect_after_ms == 0 ? 250 : client->reconnect_after_ms;
      }
    }

    /* Main client loop, starts reader_thread and pinger_thread */
    _client_client_run_connected(client);

    atomic_store(&client->connected, false);

    _FH_CHECK(_client_client_push_event(client, FAITH_EVENT_DISCONNECTED, 0, 0,
                                        "Connection closed."));

  disconnect:
    _client_client_cleanup_connection(client);

    client_reconnect_action_t action =
        _client_client_wait_for_reconnect_permission(client);

    if (action == CLIENT_RECONNECT_STOP)
      break;

    if (action == CLIENT_RECONNECT_AUTOMATIC) {
      // When <reconnect_after_ms> is 0, it means the server does not
      // care when we reconnect. This client uses a backoff timer to
      // reconnect in that case.
      if (client->reconnect_after_ms == 0) {
        _client_sleep_ms(backoff_ms);
        backoff_ms = _client_client_next_backoff_ms(backoff_ms);
      } else {
        backoff_ms = client->reconnect_after_ms;
      }
    } else {
      backoff_ms =
          client->reconnect_after_ms == 0 ? 250 : client->reconnect_after_ms;
    }

    continue;
  }

  return NULL;
}

static void _client_ignore_sigpipe(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = SIG_IGN;

  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;

  sigaction(SIGPIPE, &sa, NULL);
}

static int _client_write_identity(const char                   *path,
                                  const client_side_identity_t *ident) {
  int fd =
      open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);

  if (fd < 0)
    return 0;
  FILE *f = fdopen(fd, "wb");

  if (!f) {
    close(fd);
    return 0;
  }

  int ok =
      fwrite(ident->auth_id.bytes, sizeof ident->auth_id.bytes, 1, f) == 1 &&
      fwrite(ident->device_id.bytes, sizeof ident->device_id.bytes, 1, f) ==
          1 &&
      fwrite(ident->private_key, sizeof ident->private_key, 1, f) == 1 &&
      fwrite(ident->public_key, sizeof ident->public_key, 1, f) == 1;

  if (fflush(f) != 0 || fsync(fd) != 0)
    ok = 0;

  if (fclose(f) != 0)
    ok = 0;
  char directory[PATH_MAX];

  if (strlen(path) >= sizeof(directory))
    return 0;
  strcpy(directory, path);
  char *slash = strrchr(directory, '/');

  if (slash) {
    if (slash == directory)
      slash[1] = 0;
    else
      *slash = 0;
  } else
    strcpy(directory, ".");
  int parent = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);

  if (parent < 0 || fsync(parent) != 0)
    ok = 0;

  if (parent >= 0)
    close(parent);

  return ok;
}

static int _client_read_identity(const char             *path,
                                 client_side_identity_t *ident) {
  FILE *f = fopen(path, "rb");

  if (!f)
    return 0;

  int ok =
      fread(ident->auth_id.bytes, sizeof ident->auth_id.bytes, 1, f) == 1 &&
      fread(ident->device_id.bytes, sizeof ident->device_id.bytes, 1, f) == 1 &&
      fread(ident->private_key, sizeof ident->private_key, 1, f) == 1 &&
      fread(ident->public_key, sizeof ident->public_key, 1, f) == 1;

  fclose(f);

  if (!ok)
    return 0;

  ident->keypair = EVP_PKEY_new_raw_private_key(
      EVP_PKEY_ED25519, NULL, ident->private_key, sizeof ident->private_key);

  return 1;
}

static faith_status_code_t
_client_client_new_identity(client_side_identity_t *o_ident,
                            const char             *identity_path) {
  if (!o_ident)
    return FAITH_ERR_INVALID;

  if (identity_path && access(identity_path, F_OK) == 0) {
    struct stat st;

    if (lstat(identity_path, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 077) ||
        !_client_read_identity(identity_path, o_ident) || !o_ident->keypair)
      return FAITH_ERR_IO;

    uint8_t public_key[32];
    size_t  size = sizeof(public_key);

    if (EVP_PKEY_get_raw_public_key(o_ident->keypair, public_key, &size) != 1 ||
        size != 32 || memcmp(public_key, o_ident->public_key, 32))
      return FAITH_ERR_UNAUTHORIZED;

    return FAITH_OK;
  }

  /* Generate 128 bit random device & auth identities */

#ifdef READ_IDENT
  _client_read_identity(READ_IDENT, o_ident);
#else
  _FH_CHECK_RETURN(faith_random_bytes(o_ident->auth_id.bytes,
                                      sizeof(o_ident->auth_id.bytes)));

  _FH_CHECK_RETURN(faith_random_bytes(o_ident->device_id.bytes,
                                      sizeof(o_ident->device_id.bytes)));

  /* Generate client identity keypair */
  _FH_CHECK_RETURN(faith_gen_ed25519_keypair(
      &o_ident->keypair, o_ident->private_key, o_ident->public_key));

  if (g_log_enable_tracing) {
    char auth_id_hex[33];
    char device_id_hex[33];
    _FH_CHECK_RETURN(faith_id128_to_hex(o_ident->auth_id.bytes, auth_id_hex));
    _FH_CHECK_RETURN(
        faith_id128_to_hex(o_ident->device_id.bytes, device_id_hex));

    nob_log(INFO,
            "[faith] Generated new client identity (auth_id=%s, device_id=%s).",
            auth_id_hex, device_id_hex);
  }

  char buf[33];
  _FH_CHECK_RETURN(faith_id128_to_hex(o_ident->auth_id.bytes, buf));
  char filepath[PATH_MAX];
  snprintf(filepath, sizeof(filepath), "ident/%s.bin", buf);

  if (identity_path) {
    if (!_client_write_identity(identity_path, o_ident))
      return FAITH_ERR_IO;
  } else {
    _client_write_identity(filepath, o_ident);
  }
#endif

  return FAITH_OK;
}

static faith_status_code_t _client_client_gen_device_auth_respone_signature(
    faith_client_t *client, const faith_envl_stc_device_link_req_t *req,
    uint8_t o_signature[FAITH_ED25519_SIGNATURE_SIZE], size_t *o_signature_size,
    faith_device_link_response_type_t type) {
  if (!client || !req || !o_signature || !o_signature_size)
    return FAITH_ERR_INVALID;

  /* Construct message buffer for signature generation
   *    Message Buffer {
   *      auth_id,
   *      device_id_new,
   *      public_key_new_device,
   *      code,
   *      expires_at_ms,
   *      device_id_approving (device ID of the approving device),
   *      type (response decision)
   *    } */

  faith_signature_device_link_response_t sign_msg = {0};
  sign_msg.auth_id = req->auth_id;
  sign_msg.device_id_new = req->device_id_new;

  memcpy(sign_msg.public_key_new_device, req->public_key_new_device,
         FAITH_ED25519_PUBLIC_KEY_SIZE);

  memcpy(sign_msg.code, req->code, sizeof(req->code));

  sign_msg.expires_at_ms = req->expires_at_ms;
  sign_msg.device_id_responding = client->ident.device_id;

  sign_msg.type = type;

  size_t  msg_size = 0;
  uint8_t msg_buf[FAITH_SIGNATURE_DEVICE_LINK_RESPONSE_SIZE];
  {
    _FH_CHECK(faith_gen_sign_buf_device_link_response(
        msg_buf, &msg_size, sizeof(msg_buf), &sign_msg));

    if (_fh_rc != FAITH_OK) {
      nob_log(ERROR, "Failed to generate signing message buffer for device "
                     "auth response.");

      return _fh_rc;
    }
  }

  /* Generating the 64 byte cryptographic signature from the message buffer */

  /* This returns FAITH_ERR_SSL if signature_size !=
   * FAITH_ED25519_SIGNATURE_SIZE */
  _FH_CHECK(faith_gen_signature(client->ident.keypair, o_signature,
                                o_signature_size, msg_buf, sizeof(msg_buf)));

  if (_fh_rc != FAITH_OK) {
    nob_log(ERROR, "Failed to generate signature for DEVICE_AUTH_APPROE.");

    return _fh_rc;
  }

  return FAITH_OK;
}

static faith_status_code_t
_client_send_command_result_event(faith_client_t                        *client,
                                  const faith_envl_stc_command_result_t *res) {

  char cmd_id_hex[33];
  _FH_CHECK_RETURN(faith_id128_to_hex(res->cmd_id.bytes, cmd_id_hex));

  char error_msg[128];
  snprintf(error_msg, sizeof(error_msg), " (Error: %s)",
           faith_command_result_err_name(res->err));

  char msg[256];

  snprintf(msg, sizeof(msg), "Got result of command %s (ID: %s): %s%s",
           faith_command_type_name(res->type), cmd_id_hex,
           faith_command_result_name(res->result),
           res->err != FAITH_COMMAND_ERR_NONE ? error_msg : "");

  _FH_CHECK_RETURN(_client_client_push_event(client, FAITH_EVENT_COMMAND_RESULT,
                                             (uint64_t)res->type,
                                             (uint64_t)res->result, msg));

  return FAITH_OK;
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

faith_status_code_t faith_client_init_global(int log_enable_tracing) {
  _client_ignore_sigpipe();

  g_log_enable_tracing = log_enable_tracing;

  return FAITH_OK;
}

// #define READ_IDENT "ident/c6923af794ef6aa62012539a4ec45d26.bin"

faith_client_t *faith_client_create(const faith_client_config_t *cfg) {
  if (!cfg || !cfg->host)
    return NULL;

  size_t username_size =
      cfg->username ? strnlen(cfg->username, FAITH_USERNAME_MAX + 1) : 0;

  if (!faith_username_valid(cfg->username, username_size))
    return NULL;

  faith_client_t *client = calloc(1, sizeof(*client));

  if (!client)
    return NULL;

  nob_set_log_handler(faith_log_handler);

  if (username_size)
    memcpy(client->username, cfg->username, username_size);

  client->sockfd = -1;
  client->event_fd = -1;

  client->ev_last_dispatched_seq = UINT64_MAX;

  snprintf(client->host, sizeof(client->host), "%s", cfg->host);
  client->port = cfg->port;

  if (cfg->server_name) {
    snprintf(client->server_name, sizeof(client->server_name), "%s",
             cfg->server_name);
  }

  if (cfg->ca_file) {
    snprintf(client->ca_file, sizeof(client->ca_file), "%s", cfg->ca_file);
  }

  client->insecure_skip_verify = cfg->insecure_skip_verify;
  client->store_event = cfg->store_event;
  client->store_event_context = cfg->store_event_context;
  client->enable_mls = cfg->enable_mls;

  if (pthread_mutex_init(&client->lock, NULL) != 0)
    goto fail_client;

  if (pthread_mutex_init(&client->write_lock, NULL) != 0)
    goto fail_lock;

  if (pthread_mutex_init(&client->ping_lock, NULL) != 0)
    goto fail_write_lock;

  if (pthread_mutex_init(&client->command_lock, NULL) != 0)
    goto fail_ping_lock;

  client->event_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);

  if (client->event_fd < 0)
    goto fail_command_lock;

  _FH_CHECK(_client_client_new_identity(&client->ident, cfg->identity_path));

  if (_fh_rc != FAITH_OK) {
    goto fail_event_fd;
  }

  {
    _FH_CHECK(_faith_mls_sessions_create(&client->mls_sessions));

    if (_fh_rc != FAITH_OK)
      goto fail_event_fd;
  }

  char state_path[PATH_MAX];
  int  path_size;
  if (cfg->identity_path) {
    path_size =
        snprintf(state_path, sizeof(state_path), "%s.mls", cfg->identity_path);
  } else {
    char auth_hex[33];
    if (faith_id128_to_hex(client->ident.auth_id.bytes, auth_hex) != FAITH_OK)
      goto fail_event_fd;
    path_size =
        snprintf(state_path, sizeof(state_path), "ident/%s.bin.mls", auth_hex);
  }
  if (path_size < 0 || (size_t)path_size >= sizeof(state_path))
    goto fail_event_fd;

  {
    faith_status_code_t rc = _faith_mls_sessions_storage(
        client->mls_sessions, state_path, client->ident.private_key);
    if (rc != FAITH_OK)
      goto fail_event_fd;
  }

  if (pthread_mutex_init(&client->reconnect_lock, NULL) != 0)
    goto fail_event_fd;

  if (pthread_cond_init(&client->reconnect_cond, NULL) != 0)
    goto fail_reconnect_cond;

  client->auto_reconnect_allowed = true;
  client->manual_reconnect_requested = false;
  client->reconnect_policy = FAITH_CLIENT_RECONNECT_ALLOWED;
  client->disconnect_reason = FAITH_DISCONNECT_REASON_NONE;

  return client;

fail_reconnect_cond:
  pthread_mutex_destroy(&client->reconnect_lock);

fail_event_fd:
  _faith_mls_sessions_destroy(client->mls_sessions);
  close(client->event_fd);

fail_command_lock:
  pthread_mutex_destroy(&client->command_lock);

fail_ping_lock:
  pthread_mutex_destroy(&client->ping_lock);

fail_write_lock:
  pthread_mutex_destroy(&client->write_lock);

fail_lock:
  pthread_mutex_destroy(&client->lock);

fail_client:
  EVP_PKEY_free(client->ident.keypair);
  OPENSSL_cleanse(client->ident.private_key, sizeof(client->ident.private_key));
  free(client);

  return NULL;
}

void faith_client_destroy(faith_client_t *client) {
  if (!client)
    return;

  faith_client_stop(client);

  pthread_mutex_lock(&client->lock);

  if (client->sockfd >= 0) {
    close(client->sockfd);
    client->sockfd = -1;
  }

  pthread_mutex_unlock(&client->lock);

  if (client->event_fd >= 0) {
    close(client->event_fd);
    client->event_fd = -1;
  }

  for (size_t i = 0; i < EV_REORDER_WINDOW_SIZE; i++) {
    if (client->ev_reorder_window[i].occupied)
      free(client->ev_reorder_window[i].event.data);
  }

  for (size_t i = 0; i < client->ev_queue_len; i++) {
    size_t index = (client->ev_queue_front + i) % MAX_QUEUED_EVENTS;
    free(client->ev_queue[index].chat_message);
  }

  _faith_mls_keypackages_destroy(client->mls_keypackages);
  _faith_mls_sessions_destroy(client->mls_sessions);
  hmfree(client->pending_command_map);
  free(client->pending_device_link_req);
  pthread_mutex_destroy(&client->command_lock);
  pthread_mutex_destroy(&client->write_lock);
  pthread_mutex_destroy(&client->ping_lock);
  pthread_mutex_destroy(&client->lock);
  pthread_mutex_destroy(&client->reconnect_lock);

  pthread_cond_destroy(&client->reconnect_cond);

  EVP_PKEY_free(client->ident.keypair);
  OPENSSL_cleanse(client->ident.private_key, sizeof(client->ident.private_key));
  free(client);
  client = NULL;
}

faith_status_code_t faith_client_start(faith_client_t *client) {
  if (!client)
    return FAITH_ERR_INVALID;

  pthread_mutex_lock(&client->lock);

  if (client->running) {
    pthread_mutex_unlock(&client->lock);

    return FAITH_ERR_ALREADY_STARTED;
  }

  client->running = 1;

  if (pthread_create(&client->thread, NULL, _client_faith_client_thread_routine,
                     client) != 0) {

    client->running = 0;
    pthread_mutex_unlock(&client->lock);

    return FAITH_ERR_THREAD;
  }

  pthread_mutex_unlock(&client->lock);

  return FAITH_OK;
}

faith_status_code_t faith_client_stop(faith_client_t *client) {
  if (!client) {
    return FAITH_ERR_INVALID;
  }

  if (pthread_equal(pthread_self(), client->thread)) {
    nob_log(ERROR, "faith_client_stop called from client thread."
                   "Use faith_client_cleanup_connection instead.");

    return FAITH_ERR_INVALID;
  }

  pthread_mutex_lock(&client->lock);

  int was_running = client->running;
  client->running = 0;
  int fd = client->sockfd;

  pthread_mutex_unlock(&client->lock);

  if (was_running) {
    /* wake the client if the server told it to wait for a manual reconnect */
    pthread_mutex_lock(&client->reconnect_lock);
    pthread_cond_broadcast(&client->reconnect_cond);
    pthread_mutex_unlock(&client->reconnect_lock);
  }

  if (was_running && fd >= 0) {
    shutdown(fd, SHUT_RDWR);
  }

  if (was_running) {
    int err = pthread_join(client->thread, NULL);

    if (err != 0) {
      nob_log(ERROR,
              "Failed to join client thread during client stop: "
              "pthread_join returned %d.",
              err);

      return FAITH_ERR_THREAD;
    }
  }

  _client_client_cleanup_connection(client);

  return FAITH_OK;
}

faith_status_code_t faith_client_send_msg(faith_client_t *client,
                                          faith_auth_id_t recipient_auth_id,
                                          const char     *msg) {
  (void)client;
  (void)recipient_auth_id;
  (void)msg;

  return FAITH_ERR_INVALID;
}

int faith_client_event_fd(faith_client_t *client) {
  return client ? client->event_fd : -1;
}

faith_status_code_t faith_client_next_event(faith_client_t *client,
                                            faith_event_t  *out) {
  if (!client || !out)
    return FAITH_ERR_INVALID;

  pthread_mutex_lock(&client->lock);

  if (client->ev_queue_len == 0) {
    pthread_mutex_unlock(&client->lock);

    return FAITH_ERR_UNDERFLOW;
  }

  *out = client->ev_queue[client->ev_queue_front];

  client->ev_queue_front = (client->ev_queue_front + 1) % MAX_QUEUED_EVENTS;
  client->ev_queue_len--;

  pthread_mutex_unlock(&client->lock);

  return FAITH_OK;
}

faith_status_code_t faith_client_free_event(faith_event_t *ev) {
  if (!ev)
    return FAITH_ERR_INVALID;

  free(ev->chat_message);

  memset(ev, 0, sizeof(*ev));

  return FAITH_OK;
}

faith_status_code_t
faith_client_approve_pending_device_auth(faith_client_t *client) {
  if (!client)
    return FAITH_ERR_INVALID;

  faith_envl_stc_device_link_req_t *req = client->pending_device_link_req;

  if (!req) {
    nob_log(ERROR, "[client] Cannot approve pending device authorization; No "
                   "authorization pending.");

    return FAITH_ERR_INVALID;
  }

  if (faith_now_ms() > req->expires_at_ms) {
    return FAITH_ERR_EXPIRED;
  }

  uint8_t signature[FAITH_ED25519_SIGNATURE_SIZE] = {0};
  size_t  signature_size = 0;

  faith_status_code_t _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(_client_client_gen_device_auth_respone_signature(
      client, req, signature, &signature_size, FAITH_DEVICE_LINK_APPROVE));

  /* Serialize faith_envl_cts_device_link_response_t */

  faith_envl_cts_device_link_response_t response_body = {0};
  response_body.device_id_new = req->device_id_new;
  memcpy(response_body.signature_response, signature, signature_size);

  faith_body_size_t body_size = 0;
  uint8_t           body[FAITH_ENVL_CTS_DEVICE_LINK_RESPONSE_BODY_SIZE];

  _FH_CHECK_DEFER(faith_encode_device_link_response_body(
      body, &body_size, sizeof(body), &response_body));

  faith_envelope_t approval_envl = {0};
  approval_envl.type = FAITH_ENVELOPE_DEVICE_AUTH_APPROVE;

  approval_envl.body = body;
  approval_envl.body_size = body_size;

  _FH_CHECK_DEFER(_client_client_send_envelope_locked(client, &approval_envl));

  return FAITH_OK;

defer: {
  /* This frees the allocated pending device link request */
  _FH_CHECK(faith_client_deny_pending_device_auth(client));

  _fh_result = _fh_result == FAITH_OK ? _fh_rc : _fh_result;

  return _fh_result;
}
}

faith_status_code_t
faith_client_deny_pending_device_auth(faith_client_t *client) {
  if (!client)
    return FAITH_ERR_INVALID;

  faith_envl_stc_device_link_req_t *req = client->pending_device_link_req;

  if (!req) {
    nob_log(ERROR, "[client] Cannot deny pending device authorization; No "
                   "authorization pending.");

    return FAITH_ERR_INVALID;
  }

  if (faith_now_ms() > req->expires_at_ms) {
    return FAITH_ERR_EXPIRED;
  }

  uint8_t signature[FAITH_ED25519_SIGNATURE_SIZE] = {0};
  size_t  signature_size = 0;

  _FH_CHECK_RETURN(_client_client_gen_device_auth_respone_signature(
      client, req, signature, &signature_size, FAITH_DEVICE_LINK_DENY));

  /* Serialize faith_envl_cts_device_link_response_t */

  faith_envl_cts_device_link_response_t response_body = {0};
  response_body.device_id_new = req->device_id_new;
  memcpy(response_body.signature_response, signature, signature_size);

  faith_body_size_t body_size = 0;
  uint8_t           body[FAITH_ENVL_CTS_DEVICE_LINK_RESPONSE_BODY_SIZE];

  faith_encode_device_link_response_body(body, &body_size, sizeof(body),
                                         &response_body);

  faith_envelope_t approval_envl = {0};
  approval_envl.type = FAITH_ENVELOPE_DEVICE_AUTH_DENY;

  approval_envl.body = body;
  approval_envl.body_size = body_size;

  _FH_CHECK_RETURN(_client_client_send_envelope_locked(client, &approval_envl));

  return FAITH_OK;
}

faith_status_code_t faith_client_reconnect(faith_client_t *client) {
  if (!client)
    return FAITH_ERR_INVALID;

  if (!_client_client_is_running(client))
    return FAITH_ERR_NOT_STARTED;

  if (atomic_load(&client->connected))
    return FAITH_ERR_ALREADY_CONNECTED;

  pthread_mutex_lock(&client->reconnect_lock);

  client->manual_reconnect_requested = true;
  pthread_cond_signal(&client->reconnect_cond);

  pthread_mutex_unlock(&client->reconnect_lock);

  return FAITH_OK;
}

const char *faith_event_name(faith_event_type_t ev) {
  switch (ev) {
#define X(name, value)                                                         \
  case name:                                                                   \
    return #name;

    FAITH_EVENT_TYPES(X)
#undef X
  default:
    return "FAITH_EVENT_UNKNOWN";
  }
}

faith_status_code_t faith_client_ack_events(faith_client_t *client,
                                            uint64_t        sequence) {
  if (!client || !atomic_load(&client->event_stream_ready) ||
      sequence == UINT64_MAX)
    return FAITH_ERR_INVALID;

  uint64_t dispatched = atomic_load(&client->ev_last_dispatched_seq);

  if (dispatched == UINT64_MAX || sequence > dispatched)
    return FAITH_ERR_INVALID;

  return _client_client_send_ack_until(client, sequence);
}

faith_status_code_t faith_client_identity(faith_client_t    *client,
                                          faith_auth_id_t   *auth,
                                          faith_device_id_t *device) {
  if (!client || !auth || !device)
    return FAITH_ERR_INVALID;
  *auth = client->ident.auth_id;
  *device = client->ident.device_id;

  return FAITH_OK;
}

faith_status_code_t
faith_client_request_conversation(faith_client_t                *client,
                                  const faith_conversation_id_t *conversation,
                                  const faith_auth_id_t         *recipient) {
  return faith_client_request_conversation_with_policy(client, conversation,
                                                       recipient, false);
}

faith_status_code_t faith_client_request_conversation_with_policy(
    faith_client_t *client, const faith_conversation_id_t *conversation,
    const faith_auth_id_t *recipient, bool force_username_disclosure) {
  return faith_client_request_conversation_with_disclosure(
      client, conversation, recipient, force_username_disclosure, false);
}

faith_status_code_t faith_client_request_conversation_with_disclosure(
    faith_client_t *client, const faith_conversation_id_t *conversation,
    const faith_auth_id_t *recipient, bool force_username_disclosure,
    bool disclose_username) {
  if (!client)
    return FAITH_ERR_INVALID;

  return faith_client_request_conversation_with_options(
      client, conversation, recipient, force_username_disclosure,
      disclose_username, client->enable_mls);
}

faith_status_code_t faith_client_request_conversation_with_options(
    faith_client_t *client, const faith_conversation_id_t *conversation,
    const faith_auth_id_t *recipient, bool force_username_disclosure,
    bool disclose_username, bool mls) {
  if (!client || !conversation || !recipient ||
      faith_client_id_equal(*recipient, client->ident.auth_id))
    return FAITH_ERR_INVALID;

  uint8_t payload[FAITH_CONVERSATION_POLICY_REQUEST_SIZE];
  memcpy(payload, conversation->bytes, FAITH_CONVERSATION_ID_SIZE);
  memcpy(payload + FAITH_CONVERSATION_ID_SIZE, recipient->bytes,
         FAITH_AUTH_ID_SIZE);
  uint8_t flags = force_username_disclosure ? FAITH_CONVERSATION_REQUEST_FORCE
                  : disclose_username ? FAITH_CONVERSATION_REQUEST_DISCLOSE
                                      : 0;
  if (mls)
    flags |= FAITH_CONVERSATION_REQUEST_MLS;

  if (mls)
    _FH_CHECK_RETURN(
        _faith_mls_sessions_enable(client->mls_sessions, conversation));

  payload[FAITH_CONVERSATION_REQUEST_SIZE] = flags;

  return _client_client_send_command(
      client, payload,
      flags ? sizeof(payload) : FAITH_CONVERSATION_REQUEST_SIZE,
      FAITH_COMMAND_CONVERSATION_REQUEST, _client_notify_command_result, NULL);
}

faith_status_code_t faith_client_respond_conversation(
    faith_client_t *client, const faith_conversation_id_t *conversation,
    const faith_auth_id_t *requester, bool accepted) {
  return faith_client_respond_conversation_with_policy(
      client, conversation, requester, accepted, false, false);
}

faith_status_code_t faith_client_respond_conversation_with_policy(
    faith_client_t *client, const faith_conversation_id_t *conversation,
    const faith_auth_id_t *requester, bool accepted,
    bool force_username_disclosure, bool disclose_username) {
  return faith_client_respond_conversation_with_request_flags(
      client, conversation, requester, accepted,
      force_username_disclosure ? FAITH_CONVERSATION_REQUEST_FORCE : 0,
      disclose_username);
}

faith_status_code_t faith_client_respond_conversation_with_request_flags(
    faith_client_t *client, const faith_conversation_id_t *conversation,
    const faith_auth_id_t *requester, bool accepted, uint8_t request_flags,
    bool disclose_username) {
  const bool force_username_disclosure =
      (request_flags & FAITH_CONVERSATION_REQUEST_FORCE) != 0;

  if (!client || !conversation || !requester ||
      faith_client_id_equal(*requester, client->ident.auth_id) ||
      (request_flags &
       ~(FAITH_CONVERSATION_REQUEST_FORCE | FAITH_CONVERSATION_REQUEST_MLS)) ||
      (disclose_username && (!accepted || force_username_disclosure)))
    return FAITH_ERR_INVALID;

  uint8_t payload[FAITH_CONVERSATION_SIGNED_POLICY_RESPONSE_SIZE];
  memcpy(payload, conversation->bytes, FAITH_CONVERSATION_ID_SIZE);
  memcpy(payload + FAITH_CONVERSATION_ID_SIZE, requester->bytes,
         FAITH_AUTH_ID_SIZE);
  payload[FAITH_CONVERSATION_REQUEST_SIZE] = accepted;
  payload[FAITH_CONVERSATION_RESPONSE_SIZE] = force_username_disclosure;
  payload[FAITH_CONVERSATION_RESPONSE_SIZE + 1] = disclose_username;

  uint8_t msg[FAITH_SIGNATURE_CONVERSATION_POLICY_RESPONSE_SIZE];
  size_t  msg_size = FAITH_SIGNATURE_CONVERSATION_RESPONSE_SIZE;
  size_t  signature_offset = FAITH_CONVERSATION_RESPONSE_SIZE;

  if (force_username_disclosure || disclose_username) {
    faith_gen_sign_buf_conversation_policy_response(
        msg, payload, &client->ident.auth_id, &client->ident.device_id);
    msg_size = FAITH_SIGNATURE_CONVERSATION_POLICY_RESPONSE_SIZE;
    signature_offset = FAITH_CONVERSATION_POLICY_RESPONSE_SIZE;
  } else {
    faith_gen_sign_buf_conversation_response(
        msg, payload, &client->ident.auth_id, &client->ident.device_id);
  }

  size_t signature_size = 0;
  _FH_CHECK_RETURN(faith_gen_signature(client->ident.keypair,
                                       payload + signature_offset,
                                       &signature_size, msg, msg_size));

  const bool offer_keypackage =
      accepted && (request_flags & FAITH_CONVERSATION_REQUEST_MLS);

  return _client_client_send_command(
      client, payload, signature_offset + signature_size,
      FAITH_COMMAND_CONVERSATION_RESPONSE, _client_notify_command_result,
      offer_keypackage ? conversation : NULL);
}

faith_status_code_t
faith_client_deliver_group(faith_client_t             *client,
                           const faith_group_packet_t *packet,
                           const faith_auth_id_t *targets, size_t count) {
  if (!client || !packet || !targets || !count ||
      count > FAITH_GROUP_MAX_TARGETS)
    return FAITH_ERR_INVALID;

  if (packet->kind == FAITH_GROUP_CREATE && client->enable_mls) {
    faith_conversation_id_t conversation;
    memcpy(conversation.bytes, packet->conversation_id,
           sizeof(conversation.bytes));
    _FH_CHECK_RETURN(
        _faith_mls_sessions_enable(client->mls_sessions, &conversation));
  }

  if (packet->kind == FAITH_GROUP_UPDATE) {
    bool handled = false;
    _FH_CHECK_RETURN(_faith_mls_sessions_group_update(
        client->mls_sessions, client, packet, targets, count, &handled));
    if (handled)
      return FAITH_OK;
  }

  return _faith_client_deliver_group_immediate(client, packet, targets, count);
}

faith_status_code_t _faith_client_deliver_group_immediate(
    faith_client_t *client, const faith_group_packet_t *packet,
    const faith_auth_id_t *targets, size_t count) {
  if (!client || !packet || !targets || !count ||
      count > FAITH_GROUP_MAX_TARGETS)
    return FAITH_ERR_INVALID;

  uint8_t payload[2 + 16 * FAITH_GROUP_MAX_TARGETS + FAITH_GROUP_MAX_PACKET];
  payload[0] = count >> 8;
  payload[1] = count;
  memcpy(payload + 2, targets, count * 16);
  size_t size = 0, offset = 2 + count * 16;
  _FH_CHECK_RETURN(faith_group_encode(payload + offset,
                                      sizeof(payload) - offset, &size, packet));

  return _client_client_send_command(client, payload, offset + size,
                                     FAITH_COMMAND_GROUP_DELIVER,
                                     _client_notify_command_result, NULL);
}

faith_status_code_t faith_client_create_group(faith_client_t        *client,
                                              const faith_auth_id_t *peers,
                                              size_t                 count,
                                              uint8_t conversation_id[16]) {
  if (!client || count >= FAITH_GROUP_MAX_MEMBERS || (count && !peers))
    return FAITH_ERR_INVALID;
  faith_group_packet_t packet = {.format = FAITH_GROUP_PLAINTEXT_V1,
                                 .kind = FAITH_GROUP_CREATE,
                                 .n_members = count + 1};

  packet.members[0] = client->ident.auth_id;

  if (count)
    memcpy(packet.members + 1, peers, count * sizeof(*peers));
  _FH_CHECK_RETURN(faith_random_bytes(packet.conversation_id, 16));
  _FH_CHECK_RETURN(faith_random_bytes(packet.message_id, 16));
  if (count) {
    if (!conversation_id)
      return FAITH_ERR_INVALID;

    faith_conversation_id_t id;
    memcpy(id.bytes, packet.conversation_id, sizeof(id.bytes));
    memcpy(conversation_id, id.bytes, sizeof(id.bytes));

    for (size_t i = 0; i < count; i++)
      _FH_CHECK_RETURN(
          faith_client_request_conversation(client, &id, &peers[i]));

    return FAITH_OK;
  }

  _FH_CHECK_RETURN(faith_client_deliver_group(client, &packet, packet.members,
                                              packet.n_members));

  if (conversation_id)
    memcpy(conversation_id, packet.conversation_id, 16);

  return FAITH_OK;
}

faith_status_code_t
_faith_client_mls_keypackage_add(faith_client_t                 *client,
                                 faith_mls_pending_keypackage_t *package) {
  if (!client || !package)
    return FAITH_ERR_INVALID;

  pthread_mutex_lock(&client->lock);

  if (client->mls_keypackage_count >= 64) {
    pthread_mutex_unlock(&client->lock);

    return FAITH_ERR_TOO_LARGE;
  }

  package->next = client->mls_keypackages;
  client->mls_keypackages = package;
  client->mls_keypackage_count++;
  pthread_mutex_unlock(&client->lock);

  faith_status_code_t rc =
      _faith_mls_sessions_keypackage_add(client->mls_sessions, &package->join);
  if (rc != FAITH_OK) {
    pthread_mutex_lock(&client->lock);
    faith_mls_pending_keypackage_t **link = &client->mls_keypackages;
    while (*link && *link != package)
      link = &(*link)->next;
    if (*link == package) {
      *link = package->next;
      client->mls_keypackage_count--;
      package->next = NULL;
    }
    pthread_mutex_unlock(&client->lock);
    return rc;
  }

  return FAITH_OK;
}

faith_status_code_t _faith_client_mls_keypackage_export(
    faith_client_t *client, const uint8_t ref[FAITH_MLS_KEYPACKAGE_REF_SIZE],
    uint8_t *out, size_t cap, size_t *out_size) {
  if (!out_size)
    return FAITH_ERR_INVALID;

  *out_size = 0;

  if (!client || !ref || !out)
    return FAITH_ERR_INVALID;

  if (cap < FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE)
    return FAITH_ERR_OVERFLOW;

  faith_status_code_t rc = FAITH_ERR_NOT_FOUND;
  pthread_mutex_lock(&client->lock);

  for (faith_mls_pending_keypackage_t *p = client->mls_keypackages; p;
       p = p->next) {
    if (!memcmp(ref, p->ref, FAITH_MLS_KEYPACKAGE_REF_SIZE)) {
      memcpy(out, p->join.package, sizeof(p->join.package));
      *out_size = sizeof(p->join.package);
      rc = FAITH_OK;
      break;
    }
  }

  pthread_mutex_unlock(&client->lock);

  if (rc == FAITH_ERR_NOT_FOUND) {
    faith_mls_join_key_t key;
    rc = _faith_mls_sessions_keypackage_get(client->mls_sessions, ref, &key);
    if (rc == FAITH_OK) {
      memcpy(out, key.package, sizeof(key.package));
      *out_size = sizeof(key.package);
      OPENSSL_cleanse(&key, sizeof(key));
    }
  }

  return rc;
}

faith_status_code_t
_faith_client_mls_join_key_get(faith_client_t *client,
                               const uint8_t ref[FAITH_MLS_KEYPACKAGE_REF_SIZE],
                               faith_mls_join_key_t *out) {
  if (!client || !ref || !out)
    return FAITH_ERR_INVALID;

  faith_status_code_t rc = FAITH_ERR_NOT_FOUND;
  pthread_mutex_lock(&client->lock);
  for (faith_mls_pending_keypackage_t *p = client->mls_keypackages; p;
       p = p->next) {
    if (!memcmp(ref, p->ref, FAITH_MLS_KEYPACKAGE_REF_SIZE)) {
      *out = p->join;
      rc = FAITH_OK;
      break;
    }
  }
  pthread_mutex_unlock(&client->lock);

  if (rc == FAITH_ERR_NOT_FOUND)
    rc = _faith_mls_sessions_keypackage_get(client->mls_sessions, ref, out);

  return rc;
}

faith_status_code_t
faith_mls_update_group(faith_client_t                *client,
                       const faith_conversation_id_t *conversation) {
  if (!client || !conversation)
    return FAITH_ERR_INVALID;

  return _faith_mls_sessions_update(client->mls_sessions, client, conversation);
}

faith_status_code_t _faith_client_mls_keypackage_discard(
    faith_client_t *client, const uint8_t ref[FAITH_MLS_KEYPACKAGE_REF_SIZE]) {
  if (!client || !ref)
    return FAITH_ERR_INVALID;

  faith_mls_pending_keypackage_t *removed = NULL;
  pthread_mutex_lock(&client->lock);
  faith_mls_pending_keypackage_t **link = &client->mls_keypackages;

  while (*link) {
    if (!memcmp(ref, (*link)->ref, FAITH_MLS_KEYPACKAGE_REF_SIZE)) {
      removed = *link;
      *link = removed->next;
      removed->next = NULL;
      client->mls_keypackage_count--;
      break;
    }

    link = &(*link)->next;
  }

  pthread_mutex_unlock(&client->lock);
  faith_status_code_t rc = removed ? FAITH_OK : FAITH_ERR_NOT_FOUND;
  faith_status_code_t stored =
      _faith_mls_sessions_keypackage_discard(client->mls_sessions, ref);
  if (stored != FAITH_OK && stored != FAITH_ERR_NOT_FOUND && rc == FAITH_OK)
    rc = stored;
  _faith_mls_keypackages_destroy(removed);

  return rc;
}

faith_status_code_t _faith_client_send_command(faith_client_t *client,
                                               uint8_t *data, size_t size,
                                               faith_command_type_t type) {
  return _client_client_send_command(client, data, size, type,
                                     _client_notify_command_result, NULL);
}
