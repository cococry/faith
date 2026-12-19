#include "codec/auth.h"

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

bool still_client_id_equal(still_auth_id_t a, still_auth_id_t b) {
  return memcmp(a.bytes, b.bytes, 16) == 0;
}

bool still_device_id_equal(still_device_id_t a, still_device_id_t b) {
  return memcmp(a.bytes, b.bytes, 16) == 0;
}

bool still_username_valid(const char *username, size_t size) {
  if (size > STILL_USERNAME_MAX || (!username && size))
    return false;

  for (size_t i = 0; i < size; i++) {
    char c = username[i];

    if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
          (c >= '1' && c <= '9') || c == '_'))
      return false;
  }

  return true;
}
