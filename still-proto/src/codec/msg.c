#include "codec/msg.h"

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

const char *still_frame_msg_name(still_frame_msg_type_t msg) {
  switch (msg) {
#define X(name, value)                                                         \
  case name:                                                                   \
    return #name;

    STILL_MSG_TYPES(X)
#undef X
  default:
    return "STILL_MSG_UNKNOWN";
  }
}
