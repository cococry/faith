#pragma once

#include "faith-proto/core/core.h"
#include <stddef.h>

#include "core/profiles.h"
#include "runara/runara.h"
#include "ui/window.h"

struct application_state_t {
  char *profiles_root_dir;

  struct profile_t *profiles;
  size_t            n_profiles;

  struct window_t *win;

  struct rn_state_t *rn;
};

faith_status_code_t application_init(struct application_state_t *app);
faith_status_code_t application_run(struct application_state_t *app);
void                application_fini(struct application_state_t **app);
