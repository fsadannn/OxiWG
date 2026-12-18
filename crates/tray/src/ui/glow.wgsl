// Animated background of the tunnel status card: slow drifting light blobs and soft wave bands
// in the state's colour, clipped to a rounded rectangle with a lit rim.

struct Uniforms {
    origin: vec2<f32>,      // card's top-left corner, physical pixels
    size: vec2<f32>,        // card's size, physical pixels
    base: vec4<f32>,        // background colour (linear)
    accent: vec4<f32>,      // state colour (linear)
    accent2: vec4<f32>,     // secondary colour (linear)
    time: f32,
    radius: f32,            // corner radius, physical pixels
    energy: f32,            // 0 idle … 1 connected; speeds up and brightens the motion
    scale: f32,
};

@group(0) @binding(0) var<uniform> u: Uniforms;

@vertex
fn vs_main(@builtin(vertex_index) i: u32) -> @builtin(position) vec4<f32> {
    // One triangle that covers the viewport (the card).
    let uv = vec2<f32>(f32((i << 1u) & 2u), f32(i & 2u));
    return vec4<f32>(uv * 2.0 - 1.0, 0.0, 1.0);
}

fn rounded_box(p: vec2<f32>, half: vec2<f32>, r: f32) -> f32 {
    let q = abs(p) - half + vec2<f32>(r, r);
    return length(max(q, vec2<f32>(0.0, 0.0))) + min(max(q.x, q.y), 0.0) - r;
}

fn blob(p: vec2<f32>, c: vec2<f32>, r: f32) -> f32 {
    let d = length(p - c) / r;
    return exp(-d * d);
}

@fragment
fn fs_main(@builtin(position) pos: vec4<f32>) -> @location(0) vec4<f32> {
    let p = pos.xy - u.origin;
    let aspect = u.size.x / max(u.size.y, 1.0);
    let uv = p / u.size;
    let q = vec2<f32>(uv.x * aspect, uv.y);
    let t = u.time * (0.35 + 0.65 * u.energy);

    // Drifting light.
    var light = 0.0;
    light += 0.95 * blob(q, vec2<f32>(0.10 + 0.08 * sin(t * 0.43), 0.35 + 0.30 * sin(t * 0.31)), 0.55);
    light += 0.65 * blob(q, vec2<f32>(aspect * (0.55 + 0.25 * sin(t * 0.27 + 1.3)), 1.05 + 0.15 * cos(t * 0.37)), 0.70);
    light += 0.45 * blob(q, vec2<f32>(aspect * (0.92 + 0.05 * cos(t * 0.51)), -0.1 + 0.20 * sin(t * 0.23 + 2.0)), 0.60);
    let second = 0.55 * blob(q, vec2<f32>(aspect * (0.35 + 0.20 * cos(t * 0.19 + 0.7)), 0.05 + 0.25 * cos(t * 0.29)), 0.45);

    // Soft wave bands, like a signal.
    let w1 = sin(uv.x * 9.0 - t * 1.6 + sin(uv.y * 4.0 + t * 0.8) * 1.2);
    let w2 = sin(uv.x * 5.0 + t * 1.1 + uv.y * 6.0);
    let band = smoothstep(0.92, 1.0, w1) * 0.18 + smoothstep(0.95, 1.0, w2) * 0.10;

    let glow = clamp(light * (0.30 + 0.25 * u.energy) + band * (0.4 + 0.6 * u.energy), 0.0, 1.0);
    var col = mix(u.base.rgb, u.accent.rgb, glow);
    col = mix(col, u.accent2.rgb, clamp(second * 0.22, 0.0, 1.0));

    // Fine grain so the gradients don't band.
    let n = fract(sin(dot(pos.xy, vec2<f32>(12.9898, 78.233))) * 43758.5453);
    col += (n - 0.5) / 255.0;

    // Rounded rectangle with a lit rim, antialiased.
    let d = rounded_box(p - u.size * 0.5, u.size * 0.5, u.radius);
    let aa = u.scale;
    let inside = clamp(0.5 - d / aa, 0.0, 1.0);
    let rim = clamp(1.0 - abs(d + 0.75 * aa) / (1.25 * aa), 0.0, 1.0);
    let rim_light = 0.35 + 0.65 * (1.0 - uv.y) * (0.6 + 0.4 * sin(t * 0.9 + uv.x * 3.0));
    col = mix(col, u.accent.rgb, rim * rim_light * 0.7);

    let a = inside;
    return vec4<f32>(col * a, a);
}
