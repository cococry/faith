#pragma once

#include "core/app.h"
#include "faith-proto/core/core.h"
#include <GLFW/glfw3.h>
#include <stdbool.h>

struct window_t {
  GLFWwindow *glfw;
};

faith_status_code_t window_init_windowing(void);

void window_fini_windowing(void);

struct window_t *window_create(uint32_t width, uint32_t height,
                               const char                 *title,
                               struct application_state_t *app);

bool window_should_close(struct window_t *win);

void window_set_event_interval(double interval);

void window_wake_event_loop(void);

void window_wait_events(void);

void window_swap_buffers(struct window_t *win);

void window_fini(struct window_t **win);

void *window_gl_load_proc(const char *name);
