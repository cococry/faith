#include <ctype.h>
#include <errno.h>
#include <faith-client/client.h>
#include <faith-proto/codec/commands.h>
#include <faith-proto/codec/events.h>
#include <faith-proto/core/crypto.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <sqlite3.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
  sqlite3        *db;
  pthread_mutex_t lock;
} local_store_t;

static bool parse_id(const char *text, uint8_t id[16]) {
  if (!text || strlen(text) != 32)
    return false;

  for (size_t i = 0; i < 16; i++) {
    char  pair[3] = {text[i * 2], text[i * 2 + 1], 0};
    char *end;
    long  value = strtol(pair, &end, 16);

    if (*end || value < 0 || value > 255 || !isxdigit((unsigned char)pair[0]) ||
        !isxdigit((unsigned char)pair[1]))
      return false;

    id[i] = value;
  }

  return true;
}

static void print_id(const uint8_t id[16]) {
  char hex[33];
  faith_id128_to_hex(id, hex);
  printf("%s", hex);
}

static bool execute(sqlite3 *db, const char *sql) {
  return sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK;
}

static sqlite3_stmt *prepare(sqlite3 *db, const char *sql) {
  sqlite3_stmt *st = NULL;

  if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK)
    return NULL;

  return st;
}

static void blob(sqlite3_stmt *st, int n, const void *data, int size) {
  sqlite3_bind_blob(st, n, data, size, SQLITE_TRANSIENT);
}

static bool member(const faith_group_packet_t *p, const uint8_t id[16]) {
  for (size_t i = 0; i < p->n_members; i++)
    if (!memcmp(p->members[i].bytes, id, 16))
      return true;

  return false;
}

static bool load_group(sqlite3 *db, const uint8_t id[16],
                       faith_group_packet_t *p, bool *active) {
  sqlite3_stmt *st = prepare(
      db, "SELECT revision,members,active FROM conversations WHERE id=?");

  if (!st)
    return false;

  blob(st, 1, id, 16);
  bool found = sqlite3_step(st) == SQLITE_ROW;

  if (found) {
    memset(p, 0, sizeof(*p));
    p->format = FAITH_GROUP_PLAINTEXT_V1;
    p->revision = sqlite3_column_int64(st, 0);
    int size = sqlite3_column_bytes(st, 1);
    found = size >= 16 && size <= (int)(16 * FAITH_GROUP_MAX_MEMBERS) &&
            size % 16 == 0;

    if (found) {
      p->n_members = size / 16;
      memcpy(p->members, sqlite3_column_blob(st, 1), size);
      memcpy(p->conversation_id, id, 16);
      *active = sqlite3_column_int(st, 2);
    }
  }

  sqlite3_finalize(st);

  return found;
}

static faith_status_code_t store_event(void                    *context,
                                       const faith_auth_id_t   *auth,
                                       const faith_device_id_t *device,
                                       uint64_t seq, uint32_t type,
                                       const uint8_t *data, size_t size) {
  local_store_t *store = context;
  sqlite3       *db = store->db;
  pthread_mutex_lock(&store->lock);
  bool          ok = execute(db, "BEGIN IMMEDIATE");
  sqlite3_stmt *st = NULL;

  if (!ok)
    goto done;

  st = prepare(db, "SELECT seq FROM cursors WHERE device=?");

  if (!st) {
    ok = false;
    goto finish;
  }

  blob(st, 1, device->bytes, 16);
  bool duplicate = sqlite3_step(st) == SQLITE_ROW &&
                   seq <= (uint64_t)sqlite3_column_int64(st, 0);

  sqlite3_finalize(st);
  st = NULL;

  if (duplicate)
    goto finish;

  if (type == FAITH_EVENT_GROUP_PACKET && size >= 16) {
    faith_group_packet_t p, old;
    bool                 active = false;

    if (faith_group_decode(data + 16, size - 16, &p) != FAITH_OK) {
      ok = false;
      goto finish;
    }

    bool known = load_group(db, p.conversation_id, &old, &active);
    bool accepted = false;

    if (p.kind == FAITH_GROUP_MESSAGE) {
      accepted = known && active && p.revision == old.revision &&
                 p.n_members == old.n_members &&
                 !memcmp(p.members, old.members, p.n_members * 16) &&
                 member(&old, data) && member(&old, auth->bytes);

      if (accepted) {
        st = prepare(db,
                     "INSERT OR IGNORE INTO "
                     "messages(conversation,sender,id,body) VALUES(?,?,?,?)");

        if (!st) {
          ok = false;
          goto finish;
        }

        blob(st, 1, p.conversation_id, 16);
        blob(st, 2, data, 16);
        blob(st, 3, p.message_id, 16);
        sqlite3_bind_text(st, 4, (const char *)p.text, p.text_size,
                          SQLITE_TRANSIENT);
      }
    } else {
      accepted = !memcmp(data, p.members[0].bytes, 16) &&
                 ((!known && member(&p, auth->bytes)) ||
                  (known && !memcmp(old.members[0].bytes, data, 16) &&
                   p.revision > old.revision));

      if (accepted) {
        st =
            prepare(db, "INSERT INTO conversations(id,revision,members,active) "
                        "VALUES(?,?,?,?) "
                        "ON CONFLICT(id) DO UPDATE SET "
                        "revision=excluded.revision,members=excluded.members,"
                        "active=excluded.active");

        if (!st) {
          ok = false;
          goto finish;
        }

        blob(st, 1, p.conversation_id, 16);
        sqlite3_bind_int64(st, 2, p.revision);
        blob(st, 3, p.members, p.n_members * 16);
        sqlite3_bind_int(st, 4, member(&p, auth->bytes));
      }
    }

    if (st) {
      ok = sqlite3_step(st) == SQLITE_DONE;
      sqlite3_finalize(st);
      st = NULL;
    }

    if (!accepted)
      fprintf(
          stderr,
          "Ignored duplicate or unauthorized plaintext conversation packet.\n");
  } else if (type != FAITH_EVENT_CONVERSATION_CREATED) {
    ok = false;
    goto finish;
  }

  if (ok) {
    st = prepare(db, "INSERT INTO cursors(device,seq) VALUES(?,?) ON "
                     "CONFLICT(device) DO UPDATE SET seq=excluded.seq");

    if (!st) {
      ok = false;
      goto finish;
    }

    blob(st, 1, device->bytes, 16);
    sqlite3_bind_int64(st, 2, seq);
    ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    st = NULL;
  }

finish:
  sqlite3_finalize(st);

  if (ok)
    ok = execute(db, "COMMIT");

  if (!ok)
    execute(db, "ROLLBACK");

done:
  pthread_mutex_unlock(&store->lock);

  return ok ? FAITH_OK : FAITH_ERR_IO;
}

static void show_store(local_store_t *store, const uint8_t *conversation) {
  pthread_mutex_lock(&store->lock);
  sqlite3_stmt *st = prepare(
      store->db,
      conversation
          ? "SELECT hex(sender),body FROM messages WHERE conversation=? ORDER "
            "BY rowid"
          : "SELECT hex(id),revision,active FROM conversations ORDER BY rowid");

  if (st) {
    if (conversation)
      blob(st, 1, conversation, 16);

    while (sqlite3_step(st) == SQLITE_ROW) {
      printf("%s | ", sqlite3_column_text(st, 0));

      if (conversation) {
        const unsigned char *text = sqlite3_column_text(st, 1);

        for (int i = 0; i < sqlite3_column_bytes(st, 1); i++) {
          unsigned char c = text[i];

          if (c >= 32 && c != 127)
            putchar(c);
        }

        putchar('\n');
      } else
        printf("revision=%lld %s\n", sqlite3_column_int64(st, 1),
               sqlite3_column_int(st, 2) ? "active" : "removed");
    }

    sqlite3_finalize(st);
  }

  pthread_mutex_unlock(&store->lock);
}

static void show_message(local_store_t *store, const faith_event_t *event) {
  if (event->chat_message_size < 16)
    return;

  faith_group_packet_t packet;

  if (faith_group_decode((uint8_t *)event->chat_message + 16,
                         event->chat_message_size - 16, &packet) != FAITH_OK)
    return;

  pthread_mutex_lock(&store->lock);
  sqlite3_stmt *st = prepare(
      store->db,
      "SELECT body FROM messages WHERE conversation=? AND sender=? AND id=?");

  if (st) {
    blob(st, 1, packet.conversation_id, 16);
    blob(st, 2, event->chat_message, 16);
    blob(st, 3, packet.message_id, 16);

    if (sqlite3_step(st) == SQLITE_ROW) {
      print_id((uint8_t *)event->chat_message);
      printf(" | ");
      const unsigned char *text = sqlite3_column_text(st, 0);

      for (int i = 0; i < sqlite3_column_bytes(st, 0); i++)
        if (text[i] >= 32 && text[i] != 127)
          putchar(text[i]);

      putchar('\n');
    }

    sqlite3_finalize(st);
  }

  pthread_mutex_unlock(&store->lock);
}

