//! Icons, rendered from `assets/icons/*.svg` by `assets/icons/render.sh` into raw RGBA and
//! embedded, so the app needs no image decoder.
//!
//! The tray icon has the wave from 24 px up; the 16 px one drops it so "Ox" stays readable.

/// What the tray icon shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Look {
    /// No tunnel, or the service isn't reachable.
    Idle,
    Connected,
    /// Connecting, reconnecting, or the last attempt failed.
    Warning,
}

/// Tray sizes available, in pixels.
pub const TRAY_SIZES: [u32; 4] = [16, 24, 32, 48];

macro_rules! rgba {
    ($file:literal) => {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../assets/icons/rgba/",
            $file
        ))
    };
}

static IDLE: [&[u8]; 4] = [
    rgba!("tray-disconnected-16.rgba"),
    rgba!("tray-disconnected-24.rgba"),
    rgba!("tray-disconnected-32.rgba"),
    rgba!("tray-disconnected-48.rgba"),
];
static CONNECTED: [&[u8]; 4] = [
    rgba!("tray-connected-16.rgba"),
    rgba!("tray-connected-24.rgba"),
    rgba!("tray-connected-32.rgba"),
    rgba!("tray-connected-48.rgba"),
];
static WARNING: [&[u8]; 4] = [
    rgba!("tray-connecting-16.rgba"),
    rgba!("tray-connecting-24.rgba"),
    rgba!("tray-connecting-32.rgba"),
    rgba!("tray-connecting-48.rgba"),
];

/// App icon for windows, 64×64 RGBA.
pub const APP_SIZE: u32 = 64;
pub static APP: &[u8] = rgba!("oxiwg-64.rgba");

/// Smallest available tray size that is at least `px` (the largest one if none is).
pub fn tray_size(px: u32) -> u32 {
    TRAY_SIZES.iter().copied().find(|&s| s >= px).unwrap_or(48)
}

/// Tray icon pixels at `size` (one of [`TRAY_SIZES`]; others are rounded up), RGBA.
pub fn tray_rgba(look: Look, size: u32) -> (&'static [u8], u32) {
    let size = tray_size(size);
    let i = TRAY_SIZES.iter().position(|&s| s == size).unwrap_or(3);
    let set = match look {
        Look::Idle => &IDLE,
        Look::Connected => &CONNECTED,
        Look::Warning => &WARNING,
    };
    (set[i], size)
}

/// Same pixels as ARGB32 in network byte order (StatusNotifierItem on Linux).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn argb(rgba: &[u8]) -> Vec<u8> {
    rgba.chunks_exact(4)
        .flat_map(|p| [p[3], p[0], p[1], p[2]])
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_icons_have_the_right_size() {
        for look in [Look::Idle, Look::Connected, Look::Warning] {
            for s in TRAY_SIZES {
                let (px, size) = tray_rgba(look, s);
                assert_eq!(size, s);
                assert_eq!(px.len(), (s * s * 4) as usize);
                assert_eq!(px[3], 0, "corners are transparent");
            }
        }
        assert_eq!(APP.len(), (APP_SIZE * APP_SIZE * 4) as usize);
        assert_eq!((tray_size(20), tray_size(22), tray_size(100)), (24, 24, 48));
        assert_eq!(argb(&[1, 2, 3, 4]), [4, 1, 2, 3]);
    }
}
