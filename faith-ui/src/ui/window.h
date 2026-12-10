#pragma once

#include "core/app.h"
#include "faith-proto/core/core.h"
#define GLFW_INCLUDE_VULKAN
#include <GLFW/glfw3.h>
#include <stdbool.h>

struct window_t {
  GLFWwindow *glfw;

  float cursor_x, cursor_y;
  uint8_t mouse_button_states[GLFW_MOUSE_BUTTON_LAST];
};

faith_status_code_t window_init_windowing(void);

void window_fini_windowing(void);

struct window_t *window_create(uint32_t width, uint32_t height, int client_api,
                               const char                 *title,
                               struct application_state_t *app);

void window_set_event_interval(double interval);

void window_wake_event_loop(void);

void window_wait_events(struct window_t* win);

void window_swap_buffers(struct window_t *win);

void window_fini(struct window_t **win);

void *window_gl_load_proc(const char *name);


const char *const *window_vk_get_extensions(void *user, uint32_t *count);

VkResult window_vk_create_surface(void *user, VkInstance instance,
                                   VkSurfaceKHR *vk_surface);

void window_get_framebuffer_size_cb(void *user, uint32_t *width,
                                  uint32_t *height);

void window_get_cursor_pos(void *user_data, float *o_x, float *o_y);
bool window_is_button_down(void *user_data, uint8_t button);
bool window_button_went_down(void *user_data, uint8_t button);
bool window_button_released(void *user_data, uint8_t button);
