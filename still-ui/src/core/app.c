#define _SUBSYS_NAME "APP"

#ifdef _WIN32
#include <windows.h>
#endif

#include "app.h"
#include "core/log.h"
#include "still-proto/core/core.h"
#include "runara/opengl.h"
#include "runara/vulkan.h"
#include "ui/renderer.h"
#include "ui/window.h"
#include <inttypes.h>

#define LEIF_IMPLEMENTATION
#include "leif.h"

#ifndef STILL_UI_SOURCE_DIR
#define STILL_UI_SOURCE_DIR "."
#endif
#ifndef STILL_UI_RUNARA_DIR
#define STILL_UI_RUNARA_DIR "vendor/runara"
#endif
#define STILL_UI_FONT_PATH                                                     \
  STILL_UI_SOURCE_DIR "/" STILL_UI_RUNARA_DIR                                   \
      "/examples/IosevkaNerdFont-Regular.ttf"

struct application_state_t {
  char *profiles_root_dir;

  struct profile_t *profiles;
  size_t            n_profiles;

  struct window_t *win;
  bool             running;
  bool             needs_ui_update;

  struct lf_state_t *leif;
  struct renderer_t  renderer;
};

static rn_result_t _app_swap_gl(void *user, uint32_t width, uint32_t height,
                                const struct rn_damage_t *damage);
static bool        _app_init_leif(struct application_state_t *app, bool vulkan);
static still_status_code_t _app_init_profiles(struct application_state_t *app);
static bool                _app_init_vulkan(struct application_state_t *app);
static still_status_code_t _app_init_render(struct application_state_t *app);
static void                _app_button_clicked(void                      *user_data,
                                               struct lf_element_event_t *event);
static void                _app_button_hovered(void                      *user_data,
                                               struct lf_element_event_t *event);
static void _app_button_held(void *user_data, struct lf_element_event_t *event);
static void _app_render_rounded_rect(void *user, float x, float y, float width,
                                     float height, float radius,
                                     uint32_t color);
static void _app_scroll_test(struct lf_state_t *leif);

static rn_result_t _app_swap_gl(void *user, uint32_t width, uint32_t height,
                                const struct rn_damage_t *damage) {
  (void)width;
  (void)height;
  (void)damage;
  window_swap_buffers(user);
  return RN_OK;
}

static bool _app_init_leif(struct application_state_t *app, bool vulkan) {
  const struct rn_vk_init_options_t vk = {
      .mode = RN_VK_TARGET_MANAGED,
      .user = app->win->glfw,
      .instance_extensions = window_vk_get_extensions,
      .shader_fragment_dedicated_spirv = renderer_vulkan_fragment_shaders(),
  };
  const struct rn_init_options_t runara = {
      .render_backend =
          vulkan ? RN_RENDER_BACKEND_VULKAN : RN_RENDER_BACKEND_OPENGL,
      .enable_damage = true,
      .gl_load_proc = vulkan ? NULL : window_gl_load_proc,
      .vk_options = vulkan ? &vk : NULL,
      .log = log_runara_options(),
      .shader_fragment_dedicated_src =
          vulkan ? NULL : renderer_fragment_shader(RN_RENDER_BACKEND_OPENGL),
  };
  struct lf_init_options_t leif_options = {
      .runara_options = &runara,
      .render_impl = {.render_rounded_rect = _app_render_rounded_rect},
      .render_state = app,
  };
  log_configure_leif(&leif_options);

  struct lf_state_t *leif = lf_state_init(&leif_options);
  if (!leif)
    return false;

  struct rn_state_t         *rn = lf_runara_state(leif);
  struct rn_damage_target_t *target;
  rn_result_t                result;
  if (vulkan) {
    const struct rn_vk_surface_impl_t impl = {
        .user = app->win->glfw,
        .create_vk_surface = window_vk_create_surface,
        .framebuffer_size = window_get_framebuffer_size_cb,
    };
    struct rn_vk_managed_surface_t *surface;
    result = rn_vk_surface_create(rn, &impl, &surface);
    if (result == RN_OK)
      result = rn_damage_target_create(rn, NULL, &target);
  } else {
    void *display, *surface;
    result = window_get_egl_surface(app->win, &display, &surface)
                 ? rn_gl_egl_damage_target_create(rn, display, surface, &target)
                 : RN_ERROR_BACKEND;
    if (result != RN_OK) {
      const struct rn_present_impl_t present = {.user = app->win,
                                                .present = _app_swap_gl};
      result = rn_damage_target_create(rn, &present, &target);
    }
  }

  if (result == RN_OK)
    result = rn_damage_target_set(rn, target);

  if (result == RN_OK)
    result = renderer_init(&app->renderer, rn);

  if (result != RN_OK) {
    lf_state_fini(leif);
    return false;
  }

  app->leif = leif;
  lf_set_clear_color(leif, UINT32_C(0x1a1a1aff));
  if (app->win->cursor_inside)
    lf_cursor_pos_event(app->leif, app->win->cursor_x, app->win->cursor_y);

  return true;
}

static still_status_code_t _app_init_profiles(struct application_state_t *app) {
  assert(app);

  app->profiles_root_dir = profiles_get_or_create_root_dir_path();
  if (!app->profiles_root_dir)
    return STILL_ERR_IO;

  still_status_code_t rc = profiles_discover(app->profiles_root_dir,
                                             &app->profiles, &app->n_profiles);

  if (rc != STILL_OK) {
    ST_ERROR("failed to discover profiles");
    return rc;
  }

  ST_INFO("discovered %zu profiles:", app->n_profiles);
  ST_INFO("-----------------------");
  for (size_t i = 0; i < app->n_profiles; i++) {
    ST_INFO("[%zu] alias: %s", i + 1, app->profiles[i].alias);
    ST_INFO("path: %s", app->profiles[i].path);
  }
  ST_INFO("-----------------------");

  return STILL_OK;
}

static bool _app_init_vulkan(struct application_state_t *app) {
  if (!glfwVulkanSupported())
    return false;

  app->win = window_create(1280, 720, GLFW_NO_API, "still messanger", app);
  if (!app->win)
    return false;

  return _app_init_leif(app, true);
}

static still_status_code_t _app_init_render(struct application_state_t *app) {
  assert(app);

  still_status_code_t rc = window_init_windowing();
  if (rc != STILL_OK) {
    ST_ERROR("failed to initialize the windowing backend");
    return rc;
  }

  if (!_app_init_vulkan(app)) {
    ST_WARN("failed to initialize Vulkan rendering. Trying OpenGL...");
    window_fini(&app->win);

    app->win =
        window_create(1280, 720, GLFW_OPENGL_API, "still messanger", app);
    if (!app->win)
      return STILL_ERR_INVALID;

    if (!_app_init_leif(app, false))
      return STILL_ERR_INVALID;

    ST_INFO("OpenGL fallback renderer successfully initialized.");
  }

  void *font = lf_font_load(app->leif, STILL_UI_FONT_PATH, 24, 0);
  if (!font) {
    ST_ERROR("failed to load the UI font at '%s'", STILL_UI_FONT_PATH);
    return STILL_ERR_INVALID;
  }

  lf_use_font(app->leif, font);
  return STILL_OK;
}

static void _app_button_clicked(void                      *user_data,
                                struct lf_element_event_t *event) {
  bool *show_message = user_data;
  *show_message = !*show_message;
  printf("clicked.\n");
}

static void _app_button_hovered(void                      *user_data,
                                struct lf_element_event_t *event) {
  (void)user_data;
  LF_STYLE_EX(&event->properties.style, padding, 40);
}

static void _app_button_held(void                      *user_data,
                             struct lf_element_event_t *event) {
  (void)user_data;
  LF_STYLE_EX(&event->properties.style, color, LF_RED);
}

static void _app_render_rounded_rect(void *user, float x, float y, float width,
                                     float height, float radius,
                                     uint32_t color) {
  struct application_state_t *app = user;
  rn_result_t                 result = renderer_rounded_rect(
      &app->renderer, (struct rn_rect_t){x, y, width, height}, radius, color);
  if (result != RN_OK) {
    ST_ERROR("failed to render a rounded rectangle: %s",
             rn_result_to_str(result));
    lf_invalidate_frame(app->leif);
  }
}

static void _app_scroll_test(struct lf_state_t *leif) {
  const char       *labels[] = {"First", "Second", "Third", "Fourth", "Fifth"};
  struct lf_style_t scrollbar = {0};
  LF_STYLE_EX(&scrollbar, color, UINT32_C(0xb9c9deff));
  LF_STYLE_EX(&scrollbar, corner_radius, 4);
  LF_STYLE_EX(&scrollbar, margin, 4);
  LF_STYLE(leif, scrollbar_style, &scrollbar);
  LF_STYLE(leif, scrollable, true);
  LF_STYLE(leif, fixed_width, 320);
  LF_STYLE(leif, fixed_height, 320);
  LF_STYLE(leif, color, UINT32_C(0x282c33ff));
  LF_STYLE(leif, margin, 20);
  LF_STYLE(leif, padding, 8);
  LF_STYLE(leif, direction, LF_LAYOUT_VERTICAL);
  lf_div(leif);
  for (size_t i = 0; i < 1000; i++) {
    LF_STYLE(leif, sizing, LF_SIZING_FIT_CONTENT);
    lf_div(leif);
    for (size_t j = 0; j < sizeof(labels) / sizeof(*labels); j++) {
      LF_STYLE(leif, color, UINT32_C(0x394554ff));
      if (i == 3) {
        LF_STYLE(leif, fixed_width, 200);
      }

      LF_STYLE(leif, text_color, LF_WHITE);
      LF_STYLE(leif, padding, 8);
      LF_STYLE(leif, margin_left, 6);
      LF_STYLE(leif, margin_top, 6);
      lf_button(leif, labels[j]);
    }

    lf_div_end(leif);
  }

  lf_div_end(leif);
}

still_status_code_t
application_init(struct application_state_t        **o_app,
                 const struct application_options_t *options) {
  assert(o_app && options);
  *o_app = NULL;

  if (!log_init(options->logfile, options->log_verbose, options->log_quiet))
    return STILL_ERR_IO;

  struct application_state_t *app = calloc(1, sizeof(*app));
  if (!app) {
    ST_ERROR("cannot allocate application state");
    log_close();
    return STILL_ERR_NOMEM;
  }

  app->running = true;

  still_status_code_t rc = _app_init_profiles(app);
  if (rc == STILL_OK)
    rc = _app_init_render(app);

  if (rc != STILL_OK)
    application_fini(&app);

  *o_app = app;
  return rc;
}

still_status_code_t application_run(struct application_state_t *app) {
  app->needs_ui_update = true;
  double frame_started = 0;

  while (app->running) {
    if (!app->needs_ui_update) {
      if (lf_take_update_request(app->leif)) {
        double wait = window_get_refresh_interval(app->win) -
                      (glfwGetTime() - frame_started);
        if (wait > 0) {
          window_set_event_interval(wait);
        } else {
          window_poll_events();
        }

        app->needs_ui_update = true;
      } else {
        window_wait_events();
      }

      continue;
    }

    app->needs_ui_update = false;
    frame_started = glfwGetTime();
    _ST_CHECK_SCOPED(application_render_frame(app));
  }

  return STILL_OK;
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

void application_scroll_event(struct application_state_t *app, float x,
                              float y) {
  if (app->leif)
    lf_scroll_event(app->leif, x, y);

  application_request_ui_update(app);
}

void application_request_redraw(struct application_state_t *app) {
  if (app->leif) {
    rn_invalidate_damage(lf_runara_state(app->leif));
    lf_invalidate_frame(app->leif);
  }

  application_request_ui_update(app);
}

void application_fini(struct application_state_t **app) {
  assert(app && *app);

  struct application_state_t *app_val = *app;

  renderer_fini(&app_val->renderer);
  lf_state_fini(app_val->leif);
  app_val->leif = NULL;

  window_fini(&app_val->win);
  window_fini_windowing();

  profiles_fini(&app_val->profiles, app_val->n_profiles);
  free(app_val->profiles_root_dir);

  free(*app);
  *app = NULL;
  log_close();
}

still_status_code_t application_render_frame(struct application_state_t *app) {
  int w, h;
  glfwGetFramebufferSize(app->win->glfw, &w, &h);
  if (w <= 0 || h <= 0) {
    lf_cancel_mouse_input(app->leif);
    rn_invalidate_damage(lf_runara_state(app->leif));
    lf_invalidate_frame(app->leif);
    return STILL_OK;
  }

  lf_resize_canvas(app->leif, (uint32_t)w, (uint32_t)h);
  struct rn_state_t *rn = lf_runara_state(app->leif);

  LF_STYLE(app->leif, direction, LF_LAYOUT_VERTICAL);
  lf_begin(app->leif);

  static bool                      show_message = false;
  const struct lf_button_options_t button = {
      .on_click = _app_button_clicked,
      .on_hover = _app_button_hovered,
      .user_data = &show_message,
  };
  for (uint32_t i = 0; i < 2; i++) {
    LF_STYLE(app->leif, corner_radius, 12.0f);
    LF_STYLE(app->leif, animated, true);
    LF_STYLE(app->leif, padding, 10);
    LF_STYLE(app->leif, margin, 20);
    lf_button_ex(app->leif, "Click me!", &button);
  }

  _app_scroll_test(app->leif);

  if (show_message) {
    LF_STYLE(app->leif, text_color, LF_WHITE);
    LF_STYLE(app->leif, margin, 20);
    lf_text(app->leif, "You clicked me :3");
  }

  const struct lf_damage_t *damage = lf_get_damage_rects(app->leif);
  struct rn_damage_rect_t   rects[LF_MAX_DAMAGE_RECTS];
  struct rn_damage_t        frame_damage = {.rects = rects};
  if (damage) {
    frame_damage.count = damage->count;
    for (size_t i = 0; i < damage->count; i++) {
      const struct lf_damage_rect_t *rect = &damage->rects[i];
      rects[i] = (struct rn_damage_rect_t){rect->x, rect->y, rect->width,
                                           rect->height};
    }
  }

  if (rn_set_frame_damage(rn, damage ? &frame_damage : NULL) != RN_OK)
    return STILL_ERR_INVALID;

  if (lf_end(app->leif)) {
    if (rn_frame_skipped(rn)) {
      lf_invalidate_frame(app->leif);
    } else {
      struct rn_damage_rect_t redrawn;
      ST_INFO("===================================");
      for (size_t i = 0; rn_get_frame_damage_rect(rn, i, &redrawn); i++) {
        ST_INFO("REDRAWING REGION %zu x=%" PRId32 " y=%" PRId32
                " width=%" PRIu32 " height=%" PRIu32,
                i + 1, redrawn.x, redrawn.y, redrawn.width, redrawn.height);
      }
      ST_INFO("===================================");
    }
  }

  rn_set_frame_damage(rn, NULL);
  return STILL_OK;
}

struct window_t *application_get_window(struct application_state_t *app) {
  return app->win;
}
