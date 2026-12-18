//! How much the window animates: the user's choice (Settings → Appearance) and the system's
//! "reduce motion" accessibility setting.

use std::fmt;
use std::time::{Duration, Instant};

/// How long the status card animates after a tunnel changes state, in "reduced" mode.
pub const TRANSITION: Duration = Duration::from_millis(1600);

/// The user's choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Animations {
    /// The status card's background moves all the time while the window has the focus.
    Full,
    /// It moves only for a moment when a tunnel connects or disconnects, then stays still.
    #[default]
    Reduced,
    /// Nothing moves and the card is a plain gradient (no shader).
    None,
}

impl Animations {
    pub const ALL: [Self; 3] = [Self::Full, Self::Reduced, Self::None];

    pub fn key(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Reduced => "reduced",
            Self::None => "none",
        }
    }

    pub fn from_key(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.key() == s.trim())
    }
}

impl fmt::Display for Animations {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Full => "Full",
            Self::Reduced => "Reduced",
            Self::None => "None",
        })
    }
}

/// What the window does right now, from the choice and the system setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Motion {
    /// Animate continuously (while focused, on the Tunnels page).
    Continuous,
    /// Animate only during a state transition.
    Transitions,
    /// Draw the shader, but never move it.
    Still,
    /// No shader at all.
    Off,
}

pub fn motion(choice: Animations, system_reduces: bool) -> Motion {
    match (choice, system_reduces) {
        (Animations::None, _) => Motion::Off,
        (_, true) => Motion::Still,
        (Animations::Full, false) => Motion::Continuous,
        (Animations::Reduced, false) => Motion::Transitions,
    }
}

/// A burst of animation after a state change: the card's energy eases from `from` to the new
/// state's level.
#[derive(Debug, Clone, Copy)]
pub struct Transition {
    pub started: Instant,
    pub from: f32,
}

impl Transition {
    /// 0 at the start … 1 at the end, eased.
    pub fn progress(&self, now: Instant) -> f32 {
        let t = (now.saturating_duration_since(self.started).as_secs_f32() / TRANSITION.as_secs_f32())
            .clamp(0.0, 1.0);
        t * t * (3.0 - 2.0 * t)
    }

    pub fn done(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.started) >= TRANSITION
    }
}

/// Whether the system asks apps to reduce motion. Best effort: `false` when it can't tell.
pub fn system_reduces_motion() -> bool {
    imp::reduces_motion()
}

#[cfg(windows)]
mod imp {
    #[allow(unsafe_code)]
    pub fn reduces_motion() -> bool {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SPI_GETCLIENTAREAANIMATION, SystemParametersInfoW,
        };
        // Settings → Accessibility → Visual effects → "Animation effects".
        let mut on: i32 = 1;
        // SAFETY: SPI_GETCLIENTAREAANIMATION writes one BOOL to the pointer we pass.
        let ok = unsafe { SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, (&raw mut on).cast(), 0) };
        ok != 0 && on == 0
    }
}

#[cfg(target_os = "macos")]
mod imp {
    pub fn reduces_motion() -> bool {
        // System Settings → Accessibility → Display → "Reduce motion".
        std::process::Command::new("defaults")
            .args(["read", "com.apple.universalaccess", "reduceMotion"])
            .stderr(std::process::Stdio::null())
            .output()
            .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "1")
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
mod imp {
    use std::path::PathBuf;

    pub fn reduces_motion() -> bool {
        gnome_animations_off() || kde_animations_off()
    }

    /// GNOME (and desktops that follow its settings): Accessibility → "Reduce animation".
    fn gnome_animations_off() -> bool {
        std::process::Command::new("gsettings")
            .args(["get", "org.gnome.desktop.interface", "enable-animations"])
            .stderr(std::process::Stdio::null())
            .output()
            .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "false")
    }

    /// KDE Plasma: animation speed set to "Instant".
    fn kde_animations_off() -> bool {
        let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
        let Some(path) = env("XDG_CONFIG_HOME")
            .or_else(|| env("HOME").map(|h| h.join(".config")))
            .map(|d| d.join("kdeglobals"))
        else {
            return false;
        };
        std::fs::read_to_string(path).is_ok_and(|s| kde_factor_zero(&s))
    }

    pub(super) fn kde_factor_zero(ini: &str) -> bool {
        let mut in_kde = false;
        for line in ini.lines().map(str::trim) {
            if line.starts_with('[') {
                in_kde = line == "[KDE]";
            } else if in_kde
                && let Some((k, v)) = line.split_once('=')
                && k.trim() == "AnimationDurationFactor"
            {
                return v.trim().parse::<f32>().is_ok_and(|f| f == 0.0);
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_round_trip() {
        for a in Animations::ALL {
            assert_eq!(Animations::from_key(a.key()), Some(a));
        }
        assert_eq!(Animations::from_key("reduced\n"), Some(Animations::Reduced));
        assert_eq!(Animations::from_key("bogus"), None);
        assert_eq!(Animations::default(), Animations::Reduced);
    }

    #[test]
    fn system_setting_stops_motion_but_keeps_the_look() {
        assert_eq!(motion(Animations::Full, false), Motion::Continuous);
        assert_eq!(motion(Animations::Reduced, false), Motion::Transitions);
        assert_eq!(motion(Animations::Full, true), Motion::Still);
        assert_eq!(motion(Animations::Reduced, true), Motion::Still);
        assert_eq!(motion(Animations::None, false), Motion::Off);
        assert_eq!(motion(Animations::None, true), Motion::Off);
    }

    #[test]
    fn transition_eases_from_zero_to_one() {
        let t = Transition {
            started: Instant::now(),
            from: 0.0,
        };
        assert_eq!(t.progress(t.started), 0.0);
        assert!((t.progress(t.started + TRANSITION / 2) - 0.5).abs() < 1e-3);
        assert_eq!(t.progress(t.started + TRANSITION * 2), 1.0);
        assert!(!t.done(t.started));
        assert!(t.done(t.started + TRANSITION));
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    #[test]
    fn kde_instant_animations() {
        assert!(imp::kde_factor_zero(
            "[General]\nx=1\n[KDE]\nAnimationDurationFactor=0\n"
        ));
        assert!(!imp::kde_factor_zero("[KDE]\nAnimationDurationFactor=0.5\n"));
        assert!(!imp::kde_factor_zero("[Other]\nAnimationDurationFactor=0\n"));
    }
}
