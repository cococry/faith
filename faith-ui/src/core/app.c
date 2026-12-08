#define _SUBSYS_NAME "APP"
#include "app.h"
#include "core/log.h"
#include "ui/window.h"
#include "faith-proto/core/core.h"
#include "runara/runara.h"

struct application_state_t {
  char *profiles_root_dir;

  struct profile_t *profiles;
  size_t            n_profiles;

  struct window_t *win;
  bool             running;
  bool             needs_redraw;

  struct rn_state_t *rn;
};

static faith_status_code_t _app_init_profiles(struct application_state_t *app);
static faith_status_code_t _app_init_window(struct application_state_t *app);
static faith_status_code_t _app_init_render(struct application_state_t *app);

static faith_status_code_t _app_init_profiles(struct application_state_t *app) {
  assert(app);

  app->profiles_root_dir = profiles_get_or_create_root_dir_path();
  if (!app->profiles_root_dir)
    return FAITH_ERR_IO;

  faith_status_code_t rc = profiles_discover(app->profiles_root_dir,
                                             &app->profiles, &app->n_profiles);

  if (rc != FAITH_OK) {
    FH_ERROR("failed to discover profiles");
    return rc;
  }

  FH_INFO("discovered %zu profiles:", app->n_profiles);
  FH_INFO("-----------------------");
  for (size_t i = 0; i < app->n_profiles; i++) {
    FH_INFO("[%zu] alias: %s", i + 1, app->profiles[i].alias);
    FH_INFO("path: %s", app->profiles[i].path);
  }
  FH_INFO("-----------------------");

  return FAITH_OK;
}

static faith_status_code_t _app_init_window(struct application_state_t *app) {
  assert(app);

  faith_status_code_t rc = window_init_windowing();
  if (rc != FAITH_OK) {
    FH_ERROR("failed to initialize the windowing backend");
    return rc;
  }

  app->win = window_create(1280, 720, "faith messanger", app);
  if (!app->win) {
    FH_ERROR("failed to create the application window window for faith");
    return FAITH_ERR_INVALID;
  }

  return FAITH_OK;
}

static faith_status_code_t _app_init_render(struct application_state_t *app) {
  assert(app);

  struct rn_init_options_t options = {
      .render_backend = RN_RENDER_BACKEND_OPENGL,
      .gl_load_proc = window_gl_load_proc,
      .log = log_runara_options(),
  };

  app->rn = rn_state_init(&options);

  if (!app->rn) {
    FH_ERROR("failed to initialize Runara");
    return FAITH_ERR_INVALID;
  }

  return FAITH_OK;
}

faith_status_code_t
application_init(struct application_state_t        **o_app,
                 const struct application_options_t *options) {
  assert(o_app && options);
  *o_app = NULL;

  if (!log_init(options->logfile, options->log_verbose, options->log_quiet))
    return FAITH_ERR_IO;

  struct application_state_t *app = calloc(1, sizeof(*app));
  if (!app) {
    FH_ERROR("cannot allocate application state");
    log_close();
    return FAITH_ERR_NOMEM;
  }

  app->running = true;

  faith_status_code_t rc = _app_init_profiles(app);
  if (rc == FAITH_OK)
    rc = _app_init_window(app);

  if (rc == FAITH_OK)
    rc = _app_init_render(app);

  if (rc != FAITH_OK)
    application_fini(&app);

  *o_app = app;
  return rc;
}

faith_status_code_t application_run(struct application_state_t *app) {
  app->needs_redraw = true;

  while (app->running) {
    if (!app->needs_redraw) {
      window_wait_events();
      continue;
    }

    app->needs_redraw = false;
    _FH_CHECK_SCOPED(application_render_frame(app));
  }

  return FAITH_OK;
}

void application_request_close(struct application_state_t *app) {
  app->running = false;
}

void application_request_redraw(struct application_state_t *app) {
  app->needs_redraw = true;
}

void application_fini(struct application_state_t **app) {
  assert(app && *app);

  struct application_state_t *app_val = *app;

  if (app_val->rn)
    rn_state_fini(app_val->rn);

  window_fini(&app_val->win);
  window_fini_windowing();

  profiles_fini(&app_val->profiles, app_val->n_profiles);
  free(app_val->profiles_root_dir);

  free(*app);
  *app = NULL;
  log_close();
}

faith_status_code_t application_render_frame(struct application_state_t *app) {
  int w, h;
  glfwGetFramebufferSize(app->win->glfw, &w, &h);

  struct rn_box_u32_t box = {
      .x = 0, .y = 0, .width = (uint32_t)w, .height = (uint32_t)h};

  rn_canvas_set_bounds(app->rn, &box);

  rn_begin(app->rn);

  if (rn_clear_color(app->rn, (rn_color_t){0.2, 0.2, 0.2, 1.0}) != RN_OK) {
    return FAITH_ERR_INVALID;
  }

  if (rn_draw_rect(app->rn, (struct rn_rect_t){50, 50, 100, 100},
                   (rn_color_t){1, 0, 0, 1}) != RN_OK) {
    return FAITH_ERR_INVALID;
  }

  if (rn_end(app->rn) != RN_OK) {
    return FAITH_ERR_INVALID;
  }

  window_swap_buffers(app->win);

  return FAITH_OK;
}
