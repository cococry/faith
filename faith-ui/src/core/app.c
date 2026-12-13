#define _SUBSYS_NAME "APP"

#ifdef _WIN32
#include <windows.h>
#endif

#include "app.h"
#include "core/log.h"
#include "faith-proto/core/core.h"
#include "runara/runara.h"
#include "runara/vulkan.h"
#include "ui/window.h"

#define LEIF_IMPLEMENTATION
#include "leif.h"

#ifndef FAITH_UI_SOURCE_DIR
#define FAITH_UI_SOURCE_DIR "."
#endif
#define FAITH_UI_FONT_PATH                                                     \
  FAITH_UI_SOURCE_DIR "/vendor/runara/examples/IosevkaNerdFont-Regular.ttf"

struct application_state_t {
  char *profiles_root_dir;

  struct profile_t *profiles;
  size_t            n_profiles;

  struct window_t *win;
  bool             running;
  bool             needs_ui_update;

  struct lf_state_t *leif;

  struct rn_vk_managed_surface_t *vk_surface;
};

static faith_status_code_t _app_init_leif(struct application_state_t *app,
                                          struct rn_init_options_t   *rn_opts);
static faith_status_code_t _app_init_profiles(struct application_state_t *app);
static bool                _app_init_vulkan(struct application_state_t *app);
static faith_status_code_t _app_init_render(struct application_state_t *app);
static void                _app_button_clicked(void                      *user_data,
                                               struct lf_element_event_t *event);
static void                _app_button_hovered(void                      *user_data,
                                               struct lf_element_event_t *event);
static void _app_button_held(void *user_data, struct lf_element_event_t *event);

static faith_status_code_t _app_init_leif(struct application_state_t *app,
                                          struct rn_init_options_t   *rn_opts) {
  assert(app && rn_opts);
  bool opengl = rn_opts->render_backend == RN_RENDER_BACKEND_OPENGL;
  struct lf_init_options_t leif_options = {
      .log_verbose = rn_opts->log.verbose,
      .log_quiet = rn_opts->log.quiet,
      .runara_options = rn_opts,
      .present = opengl ? window_swap_buffers : NULL,
      .present_user_data = app->win,
  };

  app->leif = lf_state_init(&leif_options);
  if (!app->leif)
    return FAITH_ERR_INVALID;

  if (app->win->cursor_inside)
    lf_cursor_pos_event(app->leif, app->win->cursor_x, app->win->cursor_y);

  lf_set_clear_color(app->leif, UINT32_C(0x1a1a1aff));
  return FAITH_OK;
}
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

static bool _app_init_vulkan(struct application_state_t *app) {
  if (!glfwVulkanSupported())
    return false;

  app->win = window_create(1280, 720, GLFW_NO_API, "faith messanger", app);
  if (!app->win)
    return false;

  const struct rn_vk_init_options_t vk = {
      .mode = RN_VK_TARGET_MANAGED,
      .user = app->win->glfw,
      .instance_extensions = window_vk_get_extensions,
  };

  const struct rn_vk_surface_impl_t surface_impl = {
      .user = app->win->glfw,
      .create_vk_surface = window_vk_create_surface,
      .framebuffer_size = window_get_framebuffer_size_cb,
  };

  struct rn_init_options_t runara_options = {
      .render_backend = RN_RENDER_BACKEND_VULKAN,
      .vk_options = &vk,
      .log = log_runara_options(),
  };

  if (_app_init_leif(app, &runara_options) != FAITH_OK)
    return false;

  struct rn_state_t *rn = lf_runara_state(app->leif);
  return rn_vk_surface_create(rn, &surface_impl, &app->vk_surface) == RN_OK;
}

static faith_status_code_t _app_init_render(struct application_state_t *app) {
  assert(app);

  faith_status_code_t rc = window_init_windowing();
  if (rc != FAITH_OK) {
    FH_ERROR("failed to initialize the windowing backend");
    return rc;
  }

  if (!_app_init_vulkan(app)) {
    FH_WARN("failed to initialize Vulkan rendering. Trying OpenGL...");
    lf_state_fini(app->leif);
    app->leif = NULL;
    window_fini(&app->win);

    app->win =
        window_create(1280, 720, GLFW_OPENGL_API, "faith messanger", app);
    if (!app->win)
      return FAITH_ERR_INVALID;

    struct rn_init_options_t runara_options = {
        .render_backend = RN_RENDER_BACKEND_OPENGL,
        .gl_load_proc = window_gl_load_proc,
        .log = log_runara_options(),
    };

    if (_app_init_leif(app, &runara_options) != FAITH_OK)
      return FAITH_ERR_INVALID;

    FH_INFO("OpenGL fallback renderer successfully initialized.");
  }

  void *font = lf_font_load(app->leif, FAITH_UI_FONT_PATH, 24, 0);
  if (!font) {
    FH_ERROR("failed to load the UI font at '%s'", FAITH_UI_FONT_PATH);
    return FAITH_ERR_INVALID;
  }

  lf_use_font(app->leif, font);
  return FAITH_OK;
}

static void _app_button_clicked(void                      *user_data,
                                struct lf_element_event_t *event) {
  event->properties.style.color = LF_BLUE;
  bool *show_message = user_data;
  *show_message = !*show_message;
  printf("clicked.\n");
}

static void _app_button_hovered(void                      *user_data,
                                struct lf_element_event_t *event) {
  (void)user_data;
  event->properties.style.color = LF_GREEN;
}

static void _app_button_held(void                      *user_data,
                             struct lf_element_event_t *event) {
  (void)user_data;
  event->properties.style.color = LF_RED;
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
    rc = _app_init_render(app);

  if (rc != FAITH_OK)
    application_fini(&app);

  *o_app = app;
  return rc;
}

faith_status_code_t application_run(struct application_state_t *app) {
  app->needs_ui_update = true;

  while (app->running) {
    if (!app->needs_ui_update) {
      if (lf_take_update_request(app->leif)) {
        window_set_event_interval(0.1);
        app->needs_ui_update = true;
      } else {
        window_wait_events();
      }

      continue;
    }

    app->needs_ui_update = false;
    _FH_CHECK_SCOPED(application_render_frame(app));
  }

  return FAITH_OK;
}

void application_request_close(struct application_state_t *app) {
  app->running = false;
}

void application_request_ui_update(struct application_state_t *app) {
  app->needs_ui_update = true;
}

void application_cursor_pos_event(struct application_state_t *app, float x,
                                  float y) {
  if (app->leif)
    lf_cursor_pos_event(app->leif, x, y);

  application_request_ui_update(app);
}

void application_mouse_button_event(struct application_state_t *app,
                                    uint8_t button, bool pressed) {
  if (app->leif)
    lf_mouse_button_event(app->leif, button, pressed);

  application_request_ui_update(app);
}

void application_request_redraw(struct application_state_t *app) {
  if (app->leif)
    lf_invalidate_frame(app->leif);

  application_request_ui_update(app);
}

void application_fini(struct application_state_t **app) {
  assert(app && *app);

  struct application_state_t *app_val = *app;

  lf_state_fini(app_val->leif);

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
  if (w <= 0 || h <= 0) {
    lf_cancel_mouse_input(app->leif);
    return FAITH_OK;
  }

  lf_resize_canvas(app->leif, (uint32_t)w, (uint32_t)h);

  LF_STYLE(app->leif, direction, LF_LAYOUT_VERTICAL);
  lf_begin(app->leif);

  static bool                      show_message = false;
  const struct lf_button_options_t button = {
      .on_click = _app_button_clicked,
      .on_hover = _app_button_hovered,
      .on_hold = _app_button_held,
      .user_data = &show_message,
  };
  for (uint32_t i = 0; i < 2; i++) {
    LF_STYLE(app->leif, padding, 100);
    LF_STYLE(app->leif, margin, 20);
    lf_button_ex(app->leif, "Click me!", &button);
  }

  if (show_message) {
    LF_STYLE(app->leif, text_color, LF_WHITE);
    lf_text(app->leif, "You clicked me :3");
  }

  if (lf_end(app->leif)) {
    printf("frame was rendered.\n");
  }

  return FAITH_OK;
}

struct window_t *application_get_window(struct application_state_t *app) {
  return app->win;
}
