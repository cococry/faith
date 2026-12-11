#include "core/app.h"
#define _SUBSYS_NAME "WINDOW"

#include "window.h"
#include <GLFW/glfw3.h>
#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "core/log.h"

#include "faith-proto/core/core.h"

enum {
  WINDOW_MOUSE_PRESSED = 1 << 0,
  WINDOW_MOUSE_RELEASED = 1 << 1,
};

static void _window_close_callback(GLFWwindow *window);
static void _window_refresh_callback(GLFWwindow *window);
static void _window_framebuffer_resize_callback(GLFWwindow *window, int width,
                                                int height);
static void _window_mouse_button_callback(GLFWwindow *window, int button,
                                          int action, int mods);

static void _window_cursor_pos_callback(GLFWwindow *window, double xpos,
                                        double ypos);

static void _window_close_callback(GLFWwindow *window) {
  struct application_state_t *state = glfwGetWindowUserPointer(window);

  if (state)
    application_request_close(state);
}

static void _window_refresh_callback(GLFWwindow *window) {
  struct application_state_t *state = glfwGetWindowUserPointer(window);

  if (state)
    application_request_redraw(state);
}

static void _window_framebuffer_resize_callback(GLFWwindow *window, int width,
                                                int height) {
  (void)width;
  (void)height;

  _window_refresh_callback(window);
}

static void _window_mouse_button_callback(GLFWwindow *window, int button,
                                          int action, int mods) {
  (void)mods;
  struct application_state_t *state = glfwGetWindowUserPointer(window);

  struct window_t *win = application_get_window(state);

  if (action == GLFW_PRESS) {
    win->mouse_button_events[button] |= WINDOW_MOUSE_PRESSED;
  } else if (action == GLFW_RELEASE) {
    win->mouse_button_events[button] |= WINDOW_MOUSE_RELEASED;
  }

  application_request_ui_update(state);
}

static void _window_cursor_pos_callback(GLFWwindow *window, double xpos,
                                        double ypos) {
  struct application_state_t *state = glfwGetWindowUserPointer(window);

  struct window_t *win = application_get_window(state);

  win->cursor_x = xpos;
  win->cursor_y = ypos;
}

faith_status_code_t window_init_windowing(void) {
  if (glfwInit() != GLFW_TRUE)
    return FAITH_ERR_INVALID;
  return FAITH_OK;
}

void window_fini_windowing(void) { glfwTerminate(); }

struct window_t *window_create(uint32_t width, uint32_t height, int client_api,
                               const char                 *title,
                               struct application_state_t *app) {
  assert(width != 0 && height != 0 && app);

  struct window_t *win = calloc(1, sizeof(*win));
  if (!win) {
    FH_ERROR("cannot allocate window");
    return NULL;
  }

  glfwWindowHint(GLFW_CLIENT_API, client_api);
  win->glfw = glfwCreateWindow(width, height, title, NULL, NULL);
  if (!win->glfw) {
    FH_ERROR("failed to create GLFW window");
    free(win);
    return NULL;
  }

  if (client_api == GLFW_OPENGL_API)
    glfwMakeContextCurrent(win->glfw);

  glfwSetWindowUserPointer(win->glfw, app);

  glfwSetWindowCloseCallback(win->glfw, _window_close_callback);
  glfwSetWindowRefreshCallback(win->glfw, _window_refresh_callback);

  glfwSetFramebufferSizeCallback(win->glfw,
                                 _window_framebuffer_resize_callback);
  
  glfwSetMouseButtonCallback(win->glfw,
                                 _window_mouse_button_callback);
  glfwSetCursorPosCallback(win->glfw, _window_cursor_pos_callback);

  return win;
}

void window_set_event_interval(double interval) {
  glfwWaitEventsTimeout(interval);
}

void window_wake_event_loop(void) { glfwPostEmptyEvent(); }

void window_wait_events(void) { glfwWaitEvents(); }

void window_clear_mouse_button_events(struct window_t *win) {
  memset(win->mouse_button_events, 0, sizeof(win->mouse_button_events));
}

void window_swap_buffers(void *user_data) {
  struct window_t *win = user_data;
  glfwSwapBuffers(win->glfw);
}

void window_fini(struct window_t **win) {
  if (!win || !(*win))
    return;

  glfwDestroyWindow((*win)->glfw);
  free(*win);
  *win = NULL;
}

void *window_gl_load_proc(const char *name) {

  union {
    GLFWglproc function;
    void      *pointer;
  } proc = {.function = glfwGetProcAddress(name)};

  return proc.pointer;
}

const char *const *window_vk_get_extensions(void *user, uint32_t *count) {
  (void)user;
  return glfwGetRequiredInstanceExtensions(count);
}
VkResult window_vk_create_surface(void *user, VkInstance instance,
                                  VkSurfaceKHR *vk_surface) {
  return glfwCreateWindowSurface(instance, (GLFWwindow *)user, NULL,
                                 vk_surface);
}

void window_get_framebuffer_size_cb(void *user, uint32_t *width,
                                    uint32_t *height) {
  int w = 0, h = 0;
  glfwGetFramebufferSize((GLFWwindow *)user, &w, &h);
  *width = w > 0 ? (uint32_t)w : 0;
  *height = h > 0 ? (uint32_t)h : 0;
}

void window_get_cursor_pos(void *user_data, float *o_x, float *o_y) {
  assert(user_data && o_x && o_y);
  struct window_t *window = user_data;

  *o_x = window->cursor_x;
  *o_y = window->cursor_y;
}

bool window_button_went_down(void *user_data, uint8_t button) {
  assert(user_data);
  struct window_t *window = user_data;

  return button <= GLFW_MOUSE_BUTTON_LAST &&
         (window->mouse_button_events[button] & WINDOW_MOUSE_PRESSED);
}

bool window_button_released(void *user_data, uint8_t button) {
  assert(user_data);
  struct window_t *window = user_data;

  return button <= GLFW_MOUSE_BUTTON_LAST &&
         (window->mouse_button_events[button] & WINDOW_MOUSE_RELEASED);
}
