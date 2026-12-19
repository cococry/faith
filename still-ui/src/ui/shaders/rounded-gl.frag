#version 330 core
#define RN_TEXTURE_SLOTS 16
in vec2 v_uv;
in vec4 v_color;
flat in int v_layer;
flat in int v_texture_slot;
flat in vec4 v_rect;
uniform sampler2D u_textures[16];
uniform vec2 u_screen_size;
out vec4 out_color;
#include "rounded.glsl"
#include "sample_texture.glsl"
void main() {
  if (v_layer == 1) {
    vec2 pixel = vec2(gl_FragCoord.x, u_screen_size.y - gl_FragCoord.y);
    float coverage = rounded_coverage(pixel);
    out_color = vec4(v_color.rgb, v_color.a * coverage);
  } else {
    out_color = sample_texture(v_texture_slot, v_uv) * v_color;
  }
}
