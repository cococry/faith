#pragma once

#include "faith-proto/core/core.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/profiles.h"
#include "runara/runara.h"

struct application_options_t {
  bool logfile;
  bool log_verbose;
  bool log_quiet;
};

struct application_state_t;

faith_status_code_t
                    application_init(struct application_state_t        **o_app,
                                     const struct application_options_t *options);
faith_status_code_t application_run(struct application_state_t *app);
void                application_fini(struct application_state_t **app);

void application_request_close(struct application_state_t *app);
void application_request_ui_update(struct application_state_t *app);
void application_request_redraw(struct application_state_t *app);
void application_cursor_pos_event(struct application_state_t *app, float x, float y);
void application_mouse_button_event(struct application_state_t *app,
                                    uint8_t button, bool pressed);

/* a null damage list leaves frame skipping to leif and redraws the whole
 * framebuffer when it changes. an explicit list describes scene changes.
 */
faith_status_code_t application_render_frame(struct application_state_t *app,
                                              const struct rn_damage_t *damage);

struct window_t* application_get_window(struct application_state_t *app);
