#include "core/log.h"
#include "core/profiles.h"
#include "faith-proto/core/core.h"
#include "runara/runara.h"
#include "ui/window.h"
#include <GLFW/glfw3.h>
#include <stdlib.h>

struct global_state_t {
  char *profiles_root_dir;

  struct profile_t *profiles;
  size_t            n_profiles;

  struct window_t *win;
};

faith_status_code_t global_init_profiles(struct global_state_t *gs) {
  assert(gs);

  char *path = profiles_get_or_create_root_dir_path();

  faith_status_code_t rc =
      profiles_discover(path, &gs->profiles, &gs->n_profiles);

  if (rc != FAITH_OK) {
    FH_ERROR("failed to discover profiles");
    return rc;
  }

  FH_INFO("discovered %zu profiles:", gs->n_profiles);
  FH_INFO("-----------------------");
  for (size_t i = 0; i < gs->n_profiles; i++) {
    FH_INFO("[%zu] alias: %s", i + 1, gs->profiles[i].alias);
    FH_INFO("path: %s", gs->profiles[i].path);
  }
  FH_INFO("-----------------------");

  return FAITH_OK;
}

faith_status_code_t global_init_window(struct global_state_t *gs) {
  assert(gs);

  faith_status_code_t rc = window_init_windowing();
  if (rc != FAITH_OK) {
    FH_ERROR("failed to initialize the windowing backend");
    return rc;
  }

  gs->win = window_create(1280, 720, "faith messanger");
  if (!gs->win) {
    FH_ERROR("failed to create the application window window for faith");
    return FAITH_ERR_INVALID;
  }

  return FAITH_OK;
}

void global_fini(struct global_state_t **gs) {
  assert(gs && *gs);

  struct global_state_t *gs_val = *gs;

  profiles_fini(&gs_val->profiles, gs_val->n_profiles);
  window_fini(&gs_val->win);

  window_fini_windowing();

  free(*gs);
  *gs = NULL;
}

int main(void) {
  struct global_state_t *gs = calloc(1, sizeof(*gs));
  if (!gs) {
    FH_ERROR("failed to allocate global state");
    return EXIT_FAILURE;
  }

  global_init_profiles(gs);
  global_init_window(gs);

  struct rn_init_options_t options = {.render_backend =
                                          RN_RENDER_BACKEND_OPENGL,
                                      .gl_load_proc = window_gl_load_proc,
                                      .log = {.verbose = true}};

  struct rn_state_t *state = rn_state_init(&options);

  if (!state) {
    global_fini(&gs);
    return EXIT_FAILURE;
  }

  while (!window_should_close(gs->win)) {
    int w, h;
    glfwGetFramebufferSize(gs->win->glfw, &w, &h);

    if (w > 0 && h > 0) {
      rn_begin(state);

      struct rn_box_u32_t box = {.x = 0, .y = 0, .width = w, .height = h};

      rn_canvas_set_bounds(state, &box);

      rn_clear_color(state, (rn_color_t){0.2, 0.2, 0.2, 1.0});

      rn_draw_rect(state, (struct rn_rect_t){50, 50, 100, 100},
                   (rn_color_t){1, 0, 0, 1});

      rn_end(state);

      window_swap_buffers(gs->win);
    }

    window_wait_events();
  }

  rn_state_fini(state);
  global_fini(&gs);

  return EXIT_SUCCESS;
}
