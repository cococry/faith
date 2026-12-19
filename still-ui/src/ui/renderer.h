#pragma once

#include "runara/runara.h"
#include "runara/vulkan.h"

/* zero-initialize before renderer_init. the Runara state remains borrowed. */
struct renderer_t {
  struct rn_state_t *runara;
  struct rn_image_t  rounded_marker;
  bool               initialized;
};

/* OpenGL GLSL for shader_fragment_dedicated_src; other backends return NULL.
 * Vulkan uses the build-time SPIR-V below. Normal rectangles and text keep
 * their original atlas shader.
 */
const char *renderer_fragment_shader(enum rn_backend_type_t backend);
/* assign to rn_vk_init_options_t.shader_fragment_dedicated_spirv. */
struct rn_vk_dedicated_spirv_t renderer_vulkan_fragment_shaders(void);
rn_result_t                    renderer_init(struct renderer_t *renderer,
                                             struct rn_state_t *runara);
/* call before destroying the borrowed Runara state, outside a frame. */
void renderer_fini(struct renderer_t *renderer);

/* call between rn_begin/rn_end. coordinates and radius are framebuffer pixels;
 * color is 0xRRGGBBAA. radius is clamped to half the shorter side. nonpositive
 * radius delegates to rn_draw_rect. empty or transparent rectangles are no-ops.
 * antialias coverage stays inside the supplied box, preserving its damage
 * bounds. rounded draws share one texture and use Runara's normal ordered
 * batching.
 */
rn_result_t renderer_rounded_rect(struct renderer_t *renderer,
                                  struct rn_rect_t rect, float radius,
                                  uint32_t color);
