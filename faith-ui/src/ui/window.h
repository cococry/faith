#pragma once

#include "core/app.h"
#include "faith-proto/core/core.h"
#define GLFW_INCLUDE_VULKAN
#include <GLFW/glfw3.h>
#include <stdbool.h>

struct window_t {
  GLFWwindow *glfw;

  float  cursor_x, cursor_y;
  bool   cursor_inside;
  double refresh_interval;
};

faith_status_code_t window_init_windowing(void);

void window_fini_windowing(void);

struct window_t *window_create(uint32_t width, uint32_t height, int client_api,
                               const char                 *title,
                               struct application_state_t *app);

void   window_set_event_interval(double interval);
double window_get_refresh_interval(const struct window_t *win);
void   window_poll_events(void);

void window_wake_event_loop(void);

void window_wait_events(void);

void window_swap_buffers(void *user_data);
bool window_get_egl_surface(struct window_t *win, void **display,
                            void **surface);

void window_fini(struct window_t **win);

void *window_gl_load_proc(const char *name);

const char *const *window_vk_get_extensions(void *user, uint32_t *count);

VkResult window_vk_create_surface(void *user, VkInstance instance,
                                  VkSurfaceKHR *vk_surface);

void window_get_framebuffer_size_cb(void *user, uint32_t *width,
                                    uint32_t *height);
