float rounded_coverage(vec2 pixel) {
  float r = v_uv.x;
  vec2 q = abs(pixel - v_rect.xy - v_rect.zw * 0.5)
           - v_rect.zw * 0.5 + vec2(r);
  if (min(q.x, q.y) <= 0.0)
    return clamp(r + 0.5 - max(q.x, q.y), 0.0, 1.0);
  float d2 = dot(q, q);
  if (d2 >= v_uv.y + r + 0.25) discard;
  if (r >= 0.5 && d2 <= v_uv.y - r + 0.25) return 1.0;
  return clamp(r + 0.5 - sqrt(d2), 0.0, 1.0);
}
