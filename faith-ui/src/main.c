#include "core/app.h"
#include "core/log.h"
#include "faith-proto/core/core.h"
#include <stdlib.h>

int main(void) {
  struct application_state_t *app = calloc(1, sizeof(*app));
  if (!app) {
    FH_ERROR("cannot allocate application state");
    return EXIT_FAILURE;
  }

  faith_status_code_t _fh_result = FAITH_OK;
  (void)_fh_result;
  _FH_CHECK_DEFER(application_init(app));
  _FH_CHECK_DEFER(application_run(app));
  application_fini(&app);

  return EXIT_SUCCESS;
defer:
  return EXIT_FAILURE;
}
