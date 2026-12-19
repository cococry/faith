#ifdef _WIN32
#include <windows.h>
#include <windowsx.h>
#endif

#include "core/app.h"
#define _SUBSYS_NAME "WINDOW"

#include "window.h"
#include <GLFW/glfw3.h>
#include <assert.h>
#include <math.h>
#include <stdlib.h>

#define GLFW_NATIVE_INCLUDE_NONE
#define GLFW_EXPOSE_NATIVE_EGL
typedef void *EGLDisplay;
typedef void *EGLContext;
typedef void *EGLSurface;
#ifdef _WIN32
#define GLFW_EXPOSE_NATIVE_WIN32
#endif
#include <GLFW/glfw3native.h>

#include "core/log.h"

#include "still-proto/core/core.h"

static void _window_close_callback(GLFWwindow *window);
static void _window_refresh_callback(GLFWwindow *window);
static void _window_framebuffer_resize_callback(GLFWwindow *window, int width,
                                                int height);
static void _window_publish_cursor_pos(struct application_state_t *state,
                                       const struct window_t      *win);
static void _window_mouse_button_callback(GLFWwindow *window, int button,
                                          int action, int mods);
static void _window_scroll_callback(GLFWwindow *window, double x, double y);

static void _window_cursor_pos_callback(GLFWwindow *window, double xpos,
                                        double ypos);
static void _window_cursor_enter_callback(GLFWwindow *window, int entered);
static void _window_update_refresh_interval(struct window_t *win);
static void _window_pos_callback(GLFWwindow *window, int x, int y);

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

  struct application_state_t *state = glfwGetWindowUserPointer(window);
  if (state)
    _window_update_refresh_interval(application_get_window(state));

  _window_refresh_callback(window);
}

static void _window_publish_cursor_pos(struct application_state_t *state,
                                       const struct window_t      *win) {
  application_cursor_pos_event(state, win->cursor_inside ? win->cursor_x : NAN,
                               win->cursor_inside ? win->cursor_y : NAN);
}

static void _window_mouse_button_callback(GLFWwindow *window, int button,
                                          int action, int mods) {
  (void)mods;
  struct application_state_t *state = glfwGetWindowUserPointer(window);
  if (!state || (action != GLFW_PRESS && action != GLFW_RELEASE))
    return;

#ifdef _WIN32
  const struct window_t *win = application_get_window(state);
  if (!win)
    return;

  /* the queued message has the edge position even if the cursor has moved */
  DWORD message_pos = GetMessagePos();
  POINT point = {GET_X_LPARAM(message_pos), GET_Y_LPARAM(message_pos)};
  bool  has_edge_pos = ScreenToClient(glfwGetWin32Window(window), &point);
  if (has_edge_pos)
    application_cursor_pos_event(state, (float)point.x, (float)point.y);
#endif

  application_mouse_button_event(state, (uint8_t)button, action == GLFW_PRESS);
#ifdef _WIN32
  if (has_edge_pos)
    _window_publish_cursor_pos(state, win);
#endif
}

static void _window_scroll_callback(GLFWwindow *window, double x, double y) {
  struct application_state_t *state = glfwGetWindowUserPointer(window);
  if (state)
    application_scroll_event(state, (float)x, (float)y);
}

static void _window_cursor_pos_callback(GLFWwindow *window, double xpos,
                                        double ypos) {
  struct application_state_t *state = glfwGetWindowUserPointer(window);
  struct window_t            *win = application_get_window(state);
  if (!win)
    return;

  win->cursor_x = xpos;
  win->cursor_y = ypos;
  if (win->cursor_inside)
    application_cursor_pos_event(state, win->cursor_x, win->cursor_y);
}

static void _window_cursor_enter_callback(GLFWwindow *window, int entered) {
  struct application_state_t *state = glfwGetWindowUserPointer(window);
  struct window_t            *win = application_get_window(state);
  if (!win)
    return;

  win->cursor_inside = entered == GLFW_TRUE;
  _window_publish_cursor_pos(state, win);
}

static void _window_update_refresh_interval(struct window_t *win) {
  if (!win)
    return;

  GLFWmonitor *selected = glfwGetWindowMonitor(win->glfw);
  if (!selected) {
    int x, y, width, height, count;
    glfwGetWindowPos(win->glfw, &x, &y);
    glfwGetWindowSize(win->glfw, &width, &height);
    GLFWmonitor **monitors = glfwGetMonitors(&count);
    int64_t       largest = 0;
    selected = glfwGetPrimaryMonitor();
    for (int i = 0; i < count; i++) {
      int mx, my, mw, mh;
      glfwGetMonitorWorkarea(monitors[i], &mx, &my, &mw, &mh);
      int64_t left = x > mx ? x : mx;
      int64_t top = y > my ? y : my;
      int64_t right = (int64_t)x + width < (int64_t)mx + mw ? (int64_t)x + width
                                                            : (int64_t)mx + mw;
      int64_t bottom = (int64_t)y + height < (int64_t)my + mh
                           ? (int64_t)y + height
                           : (int64_t)my + mh;
      int64_t area =
          right > left && bottom > top ? (right - left) * (bottom - top) : 0;
      if (area > largest) {
        largest = area;
        selected = monitors[i];
      }
    }
  }

  const GLFWvidmode *mode = selected ? glfwGetVideoMode(selected) : NULL;
  float              new_interval =
      mode && mode->refreshRate > 0 ? 1.0 / mode->refreshRate : 1.0 / 60.0;
  if (win->refresh_interval != new_interval)
    ST_INFO("Rendering animations at %iHz", mode->refreshRate);
  win->refresh_interval = new_interval;
}

static void _window_pos_callback(GLFWwindow *window, int x, int y) {
  (void)x;
  (void)y;
  struct application_state_t *state = glfwGetWindowUserPointer(window);
  if (state)
    _window_update_refresh_interval(application_get_window(state));
}

still_status_code_t window_init_windowing(void) {
  if (glfwInit() != GLFW_TRUE)
    return STILL_ERR_INVALID;
  return STILL_OK;
}

void window_fini_windowing(void) { glfwTerminate(); }

struct window_t *window_create(uint32_t width, uint32_t height, int client_api,
                               const char                 *title,
                               struct application_state_t *app) {
  assert(width != 0 && height != 0 && app);

  struct window_t *win = calloc(1, sizeof(*win));
  if (!win) {
    ST_ERROR("cannot allocate window");
    return NULL;
  }

  glfwWindowHint(GLFW_CLIENT_API, client_api);
  if (client_api == GLFW_OPENGL_API) {
    glfwWindowHint(GLFW_STENCIL_BITS, 8);
    glfwWindowHint(GLFW_CONTEXT_CREATION_API, GLFW_EGL_CONTEXT_API);
  }

  win->glfw = glfwCreateWindow(width, height, title, NULL, NULL);
  if (!win->glfw && client_api == GLFW_OPENGL_API) {
    glfwWindowHint(GLFW_CONTEXT_CREATION_API, GLFW_NATIVE_CONTEXT_API);
    win->glfw = glfwCreateWindow(width, height, title, NULL, NULL);
  }

  if (!win->glfw) {
    ST_ERROR("failed to create GLFW window");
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

  glfwSetMouseButtonCallback(win->glfw, _window_mouse_button_callback);
  glfwSetScrollCallback(win->glfw, _window_scroll_callback);
  glfwSetCursorPosCallback(win->glfw, _window_cursor_pos_callback);
  glfwSetCursorEnterCallback(win->glfw, _window_cursor_enter_callback);
  glfwSetWindowPosCallback(win->glfw, _window_pos_callback);
  _window_update_refresh_interval(win);
  double x = 0, y = 0;
  glfwGetCursorPos(win->glfw, &x, &y);
  win->cursor_x = (float)x;
  win->cursor_y = (float)y;
  win->cursor_inside =
      glfwGetWindowAttrib(win->glfw, GLFW_HOVERED) == GLFW_TRUE;

  return win;
}

void window_set_event_interval(double interval) {
  glfwWaitEventsTimeout(interval);
}

double window_get_refresh_interval(const struct window_t *win) {
  return win->refresh_interval;
}

void window_poll_events(void) { glfwPollEvents(); }

void window_wake_event_loop(void) { glfwPostEmptyEvent(); }

void window_wait_events(void) { glfwWaitEvents(); }

void window_swap_buffers(void *user_data) {
  struct window_t *win = user_data;
  glfwSwapBuffers(win->glfw);
}

bool window_get_egl_surface(struct window_t *win, void **display,
                            void **surface) {
  if (glfwGetWindowAttrib(win->glfw, GLFW_CONTEXT_CREATION_API) !=
      GLFW_EGL_CONTEXT_API)
    return false;

  *display = glfwGetEGLDisplay();
  *surface = glfwGetEGLSurface(win->glfw);
  return *display && *surface;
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
