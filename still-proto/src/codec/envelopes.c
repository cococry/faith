#include "codec/envelopes.h"

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

const char *still_envelope_name(still_envelope_type_t env) {
  switch (env) {
#define X(name, value)                                                         \
  case name:                                                                   \
    return #name;

    STILL_ENVELOPE_TYPES(X)
#undef X
  default:
    return "STILL_ENVELOPE_UNKNOWN";
  }
}
