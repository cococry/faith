vec4 sample_texture(int slot, vec2 uv) {
  switch (slot) {
    case 0: return texture(u_textures[0], uv);
    case 1: return texture(u_textures[1], uv);
    case 2: return texture(u_textures[2], uv);
    case 3: return texture(u_textures[3], uv);
#if RN_TEXTURE_SLOTS > 4
    case 4: return texture(u_textures[4], uv);
#endif
#if RN_TEXTURE_SLOTS > 5
    case 5: return texture(u_textures[5], uv);
#endif
#if RN_TEXTURE_SLOTS > 6
    case 6: return texture(u_textures[6], uv);
#endif
#if RN_TEXTURE_SLOTS > 7
    case 7: return texture(u_textures[7], uv);
#endif
#if RN_TEXTURE_SLOTS > 8
    case 8: return texture(u_textures[8], uv);
#endif
#if RN_TEXTURE_SLOTS > 9
    case 9: return texture(u_textures[9], uv);
#endif
#if RN_TEXTURE_SLOTS > 10
    case 10: return texture(u_textures[10], uv);
#endif
#if RN_TEXTURE_SLOTS > 11
    case 11: return texture(u_textures[11], uv);
#endif
#if RN_TEXTURE_SLOTS > 12
    case 12: return texture(u_textures[12], uv);
#endif
#if RN_TEXTURE_SLOTS > 13
    case 13: return texture(u_textures[13], uv);
#endif
#if RN_TEXTURE_SLOTS > 14
    case 14: return texture(u_textures[14], uv);
#endif
#if RN_TEXTURE_SLOTS > 15
    case 15: return texture(u_textures[15], uv);
#endif
    default: return vec4(1.0, 0.0, 1.0, 1.0);
  }
}
