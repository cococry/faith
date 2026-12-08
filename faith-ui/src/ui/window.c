#define _SUBSYS_NAME "WINDOW"

#include "window.h"
#include <GLFW/glfw3.h>
#include <assert.h>
#include <stdlib.h>

#include "core/log.h"

#include "faith-proto/core/core.h"

static void _window_close_callback(GLFWwindow *window);
static void _window_refresh_callback(GLFWwindow *window);
static void _window_framebuffer_resize_callback(GLFWwindow *window, int width,
                                                int height);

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

faith_status_code_t window_init_windowing(void) {
  if (glfwInit() != GLFW_TRUE)
    return FAITH_ERR_INVALID;
  return FAITH_OK;
}

void window_fini_windowing(void) { glfwTerminate(); }

struct window_t *window_create(uint32_t width, uint32_t height,
                               const char                 *title,
                               struct application_state_t *app) {
  assert(width != 0 && height != 0 && app);

  struct window_t *win = calloc(1, sizeof(*win));
  if (!win) {
    FH_ERROR("cannot allocate window");
    return NULL;
  }

  win->glfw = glfwCreateWindow(width, height, title, NULL, NULL);
  if (!win->glfw) {
    FH_ERROR("failed to create GLFW window");
    free(win);
    glfwTerminate();
    return NULL;
  }

  glfwMakeContextCurrent(win->glfw);

  glfwSetWindowUserPointer(win->glfw, app);

  glfwSetWindowCloseCallback(win->glfw, _window_close_callback);
  glfwSetWindowRefreshCallback(win->glfw, _window_refresh_callback);

  glfwSetFramebufferSizeCallback(win->glfw,
                                 _window_framebuffer_resize_callback);

  return win;
}

void window_set_event_interval(double interval) {
  glfwWaitEventsTimeout(interval);
}

void window_wake_event_loop(void) { glfwPostEmptyEvent(); }

void window_wait_events(void) { glfwWaitEvents(); }

void window_swap_buffers(struct window_t *win) { glfwSwapBuffers(win->glfw); }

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
