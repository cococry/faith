#include "app.h"
#include "core/log.h"
#include "faith-proto/core/core.h"
#include "runara/runara.h"

static faith_status_code_t _app_init_profiles(struct application_state_t *app);
static faith_status_code_t _app_init_window(struct application_state_t *app);
static faith_status_code_t _app_init_render(struct application_state_t *app);

static faith_status_code_t _app_init_profiles(struct application_state_t *app) {
  assert(app);

  app->profiles_root_dir = profiles_get_or_create_root_dir_path();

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

  app->win = window_create(1280, 720, "faith messanger");
  if (!app->win) {
    FH_ERROR("failed to create the application window window for faith");
    return FAITH_ERR_INVALID;
  }

  return FAITH_OK;
}

static faith_status_code_t _app_init_render(struct application_state_t *app) {
  assert(app);

  struct rn_init_options_t options = {.render_backend =
                                          RN_RENDER_BACKEND_OPENGL,
                                      .gl_load_proc = window_gl_load_proc,
                                      .log = {.verbose = true}};

  app->rn = rn_state_init(&options);

  if (!app->rn) {
    return FAITH_ERR_INVALID;
  }
  return FAITH_OK;
}

faith_status_code_t application_init(struct application_state_t *app) {
  assert(app);

  faith_status_code_t _fh_result = FAITH_OK;
  _FH_CHECK_DEFER(_app_init_profiles(app));
  _FH_CHECK_DEFER(_app_init_window(app));
  _FH_CHECK_DEFER(_app_init_render(app));

defer:
  if (_fh_result != FAITH_OK)
    application_fini(&app);
  return _fh_result;
}

faith_status_code_t application_run(struct application_state_t *app) {

  while (!window_should_close(app->win)) {
    int w, h;
    glfwGetFramebufferSize(app->win->glfw, &w, &h);

    if (w > 0 && h > 0) {
      rn_begin(app->rn);

      struct rn_box_u32_t box = {.x = 0, .y = 0, .width = w, .height = h};

      rn_canvas_set_bounds(app->rn, &box);

      rn_clear_color(app->rn, (rn_color_t){0.2, 0.2, 0.2, 1.0});

      rn_draw_rect(app->rn, (struct rn_rect_t){50, 50, 100, 100},
                   (rn_color_t){1, 0, 0, 1});

      rn_end(app->rn);

      window_swap_buffers(app->win);
    }

    window_wait_events();
  }

  return FAITH_OK;
}
void application_fini(struct application_state_t **app) {
  assert(app && *app);

  struct application_state_t *app_val = *app;

  rn_state_fini(app_val->rn);

  window_fini(&app_val->win);
  window_fini_windowing();

  profiles_fini(&app_val->profiles, app_val->n_profiles);
  free(app_val->profiles_root_dir);

  free(*app);
  *app = NULL;
}
