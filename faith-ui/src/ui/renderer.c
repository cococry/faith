#include "renderer.h"

#include <math.h>

#include "faith_ui_shaders.h"

static struct rn_color_t _renderer_color(uint32_t color);

static struct rn_color_t _renderer_color(uint32_t color) {
  const float scale = 1.0f / 255.0f;
  return (struct rn_color_t){
      (color >> 24) * scale, ((color >> 16) & 0xff) * scale,
      ((color >> 8) & 0xff) * scale, (color & 0xff) * scale};
}

const char *renderer_fragment_shader(enum rn_backend_type_t backend) {
  switch (backend) {
  case RN_RENDER_BACKEND_OPENGL:
    return _gl_fragment;
  default:
    return NULL;
  }
}

struct rn_vk_dedicated_spirv_t renderer_vulkan_fragment_shaders(void) {
  return (struct rn_vk_dedicated_spirv_t){
      .slots_4 = {_vk_fragment_4, sizeof(_vk_fragment_4)},
      .slots_8 = {_vk_fragment_8, sizeof(_vk_fragment_8)},
      .slots_16 = {_vk_fragment_16, sizeof(_vk_fragment_16)},
  };
}

rn_result_t renderer_init(struct renderer_t *renderer,
                          struct rn_state_t *runara) {
  if (!renderer || !runara)
    return RN_ERROR_INVALID_ARGUMENT;

  if (renderer->initialized)
    return RN_ERROR_BAD_STATE;

  const uint8_t     white[] = {255, 255, 255, 255};
  struct rn_image_t marker;
  rn_result_t       result =
      rn_image_dedicated(runara, 1, 1, white, sizeof(white), &marker);
  if (result != RN_OK)
    return result;

  *renderer = (struct renderer_t){
      .runara = runara, .rounded_marker = marker, .initialized = true};
  return RN_OK;
}

void renderer_fini(struct renderer_t *renderer) {
  if (!renderer || !renderer->initialized)
    return;

  rn_texture_release(renderer->runara, &renderer->rounded_marker);
  *renderer = (struct renderer_t){0};
}

rn_result_t renderer_rounded_rect(struct renderer_t *renderer,
                                  struct rn_rect_t rect, float radius,
                                  uint32_t color) {
  if (!renderer || !renderer->initialized)
    return RN_ERROR_BAD_STATE;

  if (!isfinite(rect.x) || !isfinite(rect.y) || !isfinite(rect.width) ||
      !isfinite(rect.height) || !isfinite(rect.x + rect.width) ||
      !isfinite(rect.y + rect.height) || !isfinite(radius))
    return RN_ERROR_INVALID_ARGUMENT;

  if (rect.width <= 0 || rect.height <= 0 || !(color & 0xff))
    return RN_OK;

  struct rn_color_t tint = _renderer_color(color);
  if (radius <= 0)
    return rn_draw_rect(renderer->runara, rect, tint);

  radius = fminf(radius, fminf(rect.width, rect.height) * 0.5f);
  float radius_squared = radius * radius;
  if (!isfinite(radius_squared))
    return RN_ERROR_OVERFLOW;

  /* layer one marks our procedural quads. the constant UVs carry r and r
   * squared */
  struct rn_image_t image = renderer->rounded_marker;
  image.layer = 1;
  image.uv[0] = image.uv[2] = radius;
  image.uv[1] = image.uv[3] = radius_squared;
  return rn_draw_texture(renderer->runara, &image, rect, tint);
}
