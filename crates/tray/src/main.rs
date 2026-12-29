//! OxiWG tray app: an icon with a menu, and a window opened on demand that is destroyed
//! when closed. Unprivileged: everything goes through the service over IPC.
//!
//! Built with iced in daemon mode, so no window exists until the user opens one.

#![cfg_attr(windows, windows_subsystem = "windows")]

mod autostart;
mod bridge;
mod elevate;
mod icon;
mod motion;
mod notify;
mod prefs;
mod reports;
mod single;
mod tray;
mod ui;

use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use iced::futures::channel::mpsc::{UnboundedReceiver, UnboundedSender, unbounded};
use iced::futures::stream::{self, BoxStream, StreamExt};
use iced::{Subscription, Task, window as iwindow};
use oxiwg_ipc::{CrashReport, HistoryEntry, Request, ServiceMode, TunnelSettings, TunnelState, TunnelStatus};
use oxiwg_platform::{Engine, NetInterface};

use crate::bridge::Command;
use crate::icon::Look;
use crate::tray::{MenuAction, Tray, TrayView};
use crate::ui::Page;
use crate::ui::editor::Editor;
use crate::ui::graph::Speeds;

#[derive(Debug, Clone)]
pub enum Message {
    /// First message after the event loop starts: the tray icon is created here.
    Boot,
    // From the IPC thread.
    Status(Vec<TunnelStatus>),
    Engines(Vec<Engine>),
    /// How the service runs, and its data folder.
    Mode(ServiceMode, PathBuf),
    /// The service's crash reports.
    CrashReports(Vec<CrashReport>),
    Interfaces(Vec<NetInterface>),
    ServiceDown(String),
    Failed(String),
    // From the tray menu.
    Menu(MenuAction),
    // From the window.
    Connect(String),
    Disconnect,
    SetSettings(String, TunnelSettings),
    Remove(String),
    Navigate(Page),
    Select(String),
    Search(String),
    /// Animation frame.
    Frame(Instant),
    /// Open the file picker to import a `.conf`.
    PickFile,
    FileDropped(PathBuf),
    RefreshLog,
    Log(String),
    // History page.
    History(Vec<HistoryEntry>),
    ClearHistory,
    // Tunnel editor.
    NewTunnel,
    EditTunnel(String),
    /// The `.conf` asked for with `EditTunnel`.
    ConfigLoaded(String),
    EditorAction(iced::widget::text_editor::Action),
    EditorName(String),
    EditorNewKey,
    EditorSave,
    EditorCancel,
    CopyText(String),
    // Latency target field: (tunnel, text) while typing; Enter saves.
    LatencyInput(String, String),
    LatencySubmit,
    // Network routes page.
    Routes(Vec<oxiwg_platform::RouteEntry>),
    RefreshRoutes,
    RoutesFilter(String),
    RoutesTunnelOnly(bool),
    // DNS leak test page.
    DnsCheck(oxiwg_dnsleak::DnsCheck),
    RunDnsLeakTest,
    DnsOnline(Result<oxiwg_dnsleak::OnlineResult, String>),
    DismissError,
    WindowClosed(iwindow::Id),
    /// The window gained (`true`) or lost focus.
    Focus(bool),
    // Starting and registering the service.
    StartService,
    SetServiceInstalled(bool),
    SetAutostart(bool),
    SetLightRenderer(bool),
    SetNotifications(bool),
    SetAnimations(motion::Animations),
    /// An elevated `oxiwg-service` call finished.
    Elevated(Result<(), String>),
    // Diagnostics report.
    SaveDiagnostics,
    DiagnosticsSaved(Result<PathBuf, String>),
    /// Hide the crash reports shown so far.
    DismissCrashes,
    /// Open a file or folder in the system's file manager.
    OpenPath(PathBuf),
    // Usage log (usage-log build).
    #[cfg(feature = "usage-log")]
    UsageLog(oxiwg_ipc::UsageLogInfo),
    #[cfg(feature = "usage-log")]
    SetUsageLog(bool),
    /// Verbose mode on for the chosen hours (`true`) or off.
    #[cfg(feature = "usage-log")]
    SetVerbose(bool),
    #[cfg(feature = "usage-log")]
    VerboseHours(u32),
    #[cfg(feature = "usage-log")]
    ExportUsage,
    /// Where the zip was saved, and how many old files didn't fit.
    #[cfg(feature = "usage-log")]
    UsageExported(Result<(PathBuf, u32), String>),
}

/// Channel into the app, shared by the IPC thread and the tray menu.
type Events = (
    UnboundedSender<Message>,
    Mutex<Option<UnboundedReceiver<Message>>>,
);
static EVENTS: OnceLock<Events> = OnceLock::new();

fn events() -> &'static Events {
    EVENTS.get_or_init(|| {
        let (tx, rx) = unbounded();
        (tx, Mutex::new(Some(rx)))
    })
}

/// Sends a message to the app from any thread.
pub fn post(msg: Message) {
    let _ = events().0.unbounded_send(msg);
}

fn event_stream() -> BoxStream<'static, Message> {
    match events().1.lock().ok().and_then(|mut r| r.take()) {
        Some(rx) => rx.boxed(),
        None => stream::empty().boxed(),
    }
}

pub(crate) struct App {
    ipc: Sender<Command>,
    tray: Option<Tray>,
    window: Option<iwindow::Id>,
    tunnels: Vec<TunnelStatus>,
    engines: Vec<Engine>,
    /// Network adapters, for the kill switch's "let through" list (fetched when the window opens).
    interfaces: Vec<NetInterface>,
    /// `None` while the service answers; otherwise why it doesn't.
    service_error: Option<String>,
    /// The service sent its tunnels at least once: an empty list means there are none.
    loaded: bool,
    /// How the service runs, once it has said so.
    mode: Option<ServiceMode>,
    /// An elevated call in progress, described for the window.
    busy: Option<&'static str>,
    /// The helper was already started automatically once; later ones are up to the user.
    auto_started: bool,
    /// The tray starts at login.
    autostart: bool,
    /// Saved choice of the light (CPU) renderer; applies from the next start.
    light_renderer: bool,
    /// Desktop notifications are on.
    notifications: bool,
    /// Renderer this run actually asked for.
    light_now: bool,
    /// Last failed action, shown in the window until dismissed.
    error: Option<String>,
    page: Page,
    /// Tunnel picked in the list; `None` follows the active one.
    selected: Option<String>,
    search: String,
    /// Live speeds of the active tunnel, for the graph.
    speeds: Speeds,
    /// Last byte counters seen: tunnel, rx, tx, when.
    sample: Option<(String, u64, u64, Instant)>,
    /// Tail of the service log, for the Logs page.
    log: String,
    history: Vec<HistoryEntry>,
    routes: Vec<oxiwg_platform::RouteEntry>,
    routes_filter: String,
    /// Whether the window has the focus; animations run only then.
    focused: bool,
    /// Last automatic refresh of the Logs or History page.
    page_refreshed: std::time::Instant,
    /// DNS leak test: the service's local check and the online half.
    dns_check: Option<oxiwg_dnsleak::DnsCheck>,
    dns_online: ui::dnsleak::Online,
    routes_tunnel_only: bool,
    /// Latency target being typed: (tunnel, text).
    latency_edit: Option<(String, String)>,
    /// The tunnel editor, shown instead of the detail pane while open.
    editor: Option<Editor>,
    /// Tunnel whose `.conf` was asked for, to open in the editor when it arrives.
    pending_edit: Option<String>,
    /// Animation clock in seconds: advances only while frames are drawn, so the shader resumes
    /// where it stopped instead of jumping.
    anim_time: f32,
    /// When the last animation frame was drawn.
    last_frame: Option<Instant>,
    /// Time of the frame being drawn (or of the last update while still).
    frame_now: Instant,
    /// The user's animation level (Settings → Appearance).
    animations: motion::Animations,
    /// The system asks apps to reduce motion.
    system_reduces_motion: bool,
    /// A state change being animated.
    transition: Option<motion::Transition>,
    /// The speed graph's drawing, redrawn only when a new sample arrives.
    graph_cache: iced::widget::canvas::Cache,
    /// A diagnostics report is being collected.
    diag_running: bool,
    /// Where the last diagnostics report was saved.
    diag_saved: Option<PathBuf>,
    /// The service's data folder (log, crash reports), once it said.
    data_dir: Option<PathBuf>,
    /// Crash reports not dismissed yet, newest first (the service's and the tray's).
    crashes: Vec<CrashReport>,
    #[cfg(feature = "usage-log")]
    usage: ui::usage::UsageState,
}

impl App {
    fn boot() -> (Self, Task<Message>) {
        let mut app = App {
            ipc: bridge::spawn(),
            tray: None,
            window: None,
            tunnels: Vec::new(),
            engines: Vec::new(),
            interfaces: Vec::new(),
            service_error: None,
            loaded: false,
            mode: None,
            busy: None,
            auto_started: false,
            autostart: autostart::is_enabled(),
            light_renderer: prefs::light_renderer(),
            notifications: prefs::notifications(),
            light_now: std::env::var("ICED_BACKEND").is_ok_and(|b| b == "tiny-skia"),
            error: None,
            page: Page::default(),
            selected: None,
            search: String::new(),
            speeds: Speeds::default(),
            sample: None,
            log: String::new(),
            history: Vec::new(),
            routes: Vec::new(),
            routes_filter: String::new(),
            page_refreshed: std::time::Instant::now(),
            focused: true,
            dns_check: None,
            dns_online: ui::dnsleak::Online::default(),
            routes_tunnel_only: false,
            latency_edit: None,
            editor: None,
            pending_edit: None,
            anim_time: 0.0,
            last_frame: None,
            frame_now: Instant::now(),
            animations: prefs::animations(),
            system_reduces_motion: motion::system_reduces_motion(),
            transition: None,
            graph_cache: iced::widget::canvas::Cache::new(),
            diag_running: false,
            diag_saved: None,
            data_dir: None,
            crashes: Vec::new(),
            #[cfg(feature = "usage-log")]
            usage: ui::usage::UsageState::default(),
        };
        if let Some(dir) = reports::crash_dir() {
            reports::merge_unseen(&mut app.crashes, oxiwg_reports::crash::list(&dir));
        }
        let _ = app.ipc.send(Command::Refresh);
        (app, Task::done(Message::Boot))
    }

    /// Runs an elevated `oxiwg-service` call off the UI thread.
    fn elevate(&mut self, what: &'static str, f: fn() -> Result<(), String>) {
        if self.busy.is_some() {
            return;
        }
        self.busy = Some(what);
        std::thread::spawn(move || post(Message::Elevated(f())));
    }

    /// Stops the helper when the tray quits, like closing an app that started it. An
    /// installed service keeps running (it refuses the request).
    fn stop_helper(&self) {
        if self.mode == Some(ServiceMode::Helper)
            && let Ok(mut c) = oxiwg_ipc::transport::connect(&oxiwg_ipc::transport::default_endpoint())
        {
            let _ = c.request(&Request::Shutdown);
        }
    }

    fn send(&self, req: Request) {
        let _ = self.ipc.send(Command::Send(req));
    }

    fn tray_view(&self) -> TrayView {
        let active = self.tunnels.iter().find(|t| t.state != TunnelState::Disconnected);
        let (look, summary) = match (&self.service_error, active) {
            (Some(_), _) => (Look::Warning, "Service not running".to_owned()),
            (None, Some(t)) if t.state == TunnelState::Reconnecting => {
                (Look::Warning, format!("Reconnecting: {}", t.name))
            }
            (None, Some(t)) if t.state == TunnelState::Connecting => {
                (Look::Warning, format!("Connecting: {}", t.name))
            }
            (None, Some(t)) => (Look::Connected, format!("Connected: {}", t.name)),
            (None, None) => (Look::Idle, "Disconnected".to_owned()),
        };
        TrayView {
            look,
            summary,
            tunnels: self
                .tunnels
                .iter()
                .map(|t| (t.name.clone(), t.state != TunnelState::Disconnected))
                .collect(),
            service_up: self.service_error.is_none(),
        }
    }

    /// Shows a desktop notification, unless they are off or the window, which shows the same,
    /// is in front.
    fn notify(&self, n: Option<notify::Notification>) {
        let Some(n) = n else { return };
        if !self.notifications || (self.window.is_some() && self.focused) {
            return;
        }
        #[cfg(windows)]
        if let Some(t) = &self.tray {
            t.notify(&n);
        }
        #[cfg(not(windows))]
        notify::show(n);
    }

    fn refresh_tray(&mut self) {
        let view = self.tray_view();
        if let Some(t) = &mut self.tray
            && let Err(e) = t.update(&view)
        {
            eprintln!("oxiwg-tray: {e}");
        }
    }

    fn open_window(&mut self) -> Task<Message> {
        if let Some(id) = self.window {
            return iwindow::gain_focus(id);
        }
        let (id, open) = iwindow::open(iwindow::Settings {
            size: iced::Size::new(1180.0, 780.0),
            min_size: Some(iced::Size::new(980.0, 620.0)),
            icon: iwindow::icon::from_rgba(icon::APP.to_vec(), icon::APP_SIZE, icon::APP_SIZE).ok(),
            ..Default::default()
        });
        self.window = Some(id);
        self.focused = true;
        // Re-read on every open: the user may have changed it since.
        self.system_reduces_motion = motion::system_reduces_motion();
        let _ = self.ipc.send(Command::Window(true));
        self.send(Request::Interfaces);
        open.discard()
    }

    /// Imports a `.conf`, named after the file.
    fn import(&mut self, path: &std::path::Path) {
        let name = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        match std::fs::read_to_string(path) {
            Ok(conf) => {
                self.selected = Some(name.clone());
                self.page = Page::Tunnels;
                self.send(Request::ImportTunnel { name, conf });
            }
            Err(e) => self.error = Some(format!("{}: {e}", path.display())),
        }
    }

    /// What the window's animations do now.
    pub fn motion(&self) -> motion::Motion {
        motion::motion(self.animations, self.system_reduces_motion)
    }

    /// Whether animation frames are drawn now. Animations (the status card's shader, pulsing
    /// dots) only live on the Tunnels page, and are paused while the window isn't focused
    /// (behind other windows, minimized): no frames, no wake-ups.
    pub fn animating(&self) -> bool {
        let visible =
            self.window.is_some() && self.focused && self.page == Page::Tunnels && !self.tunnels.is_empty();
        visible
            && match self.motion() {
                motion::Motion::Continuous => true,
                motion::Motion::Transitions => self.transition.is_some(),
                motion::Motion::Still | motion::Motion::Off => false,
            }
    }

    /// Starts a short animation when the shown tunnel changes state.
    fn note_transition(&mut self, new: &[TunnelStatus]) {
        if !matches!(
            self.motion(),
            motion::Motion::Continuous | motion::Motion::Transitions
        ) {
            return;
        }
        let Some(old) = ui::selected(self) else { return };
        let Some(now) = new.iter().find(|t| t.name == old.name) else {
            return;
        };
        if now.state == old.state {
            return;
        }
        let at = Instant::now();
        // Mid-transition, start from where the card is now.
        let from = ui::card_energy(self, old.state);
        self.transition = Some(motion::Transition { started: at, from });
        self.frame_now = at;
    }

    /// Drops a transition whose time is up, so frames stop.
    fn end_finished_transition(&mut self) {
        let now = Instant::now();
        if self.transition.is_some_and(|t| t.done(now)) {
            self.transition = None;
            self.frame_now = now;
        }
    }

    /// Turns the active tunnel's byte counters into a speed sample for the graph.
    fn sample_speeds(&mut self) {
        let active = self.tunnels.iter().find(|t| t.state != TunnelState::Disconnected);
        let Some((name, rx, tx)) = active.and_then(|t| {
            let s = t.stats.as_ref()?;
            let (rx, tx) = s
                .peers
                .iter()
                .fold((0, 0), |(r, w), p| (r + p.rx_bytes, w + p.tx_bytes));
            Some((t.name.clone(), rx, tx))
        }) else {
            self.sample = None;
            return;
        };
        let now = Instant::now();
        match &self.sample {
            Some((n, r0, t0, at)) if *n == name => {
                let dt = now.duration_since(*at).as_secs_f32().max(0.2);
                self.speeds.push(
                    rx.saturating_sub(*r0) as f32 / dt,
                    tx.saturating_sub(*t0) as f32 / dt,
                );
            }
            // A new tunnel: start a new graph.
            _ => self.speeds = Speeds::default(),
        }
        self.graph_cache.clear();
        self.sample = Some((name, rx, tx, now));
    }

    fn update(&mut self, msg: Message) -> Task<Message> {
        match msg {
            Message::Boot => match Tray::new() {
                Ok(t) => {
                    self.tray = Some(t);
                    self.refresh_tray();
                }
                // Without a tray (e.g. a desktop with no StatusNotifierItem host) the window
                // is the only way in, so open it and keep it as the main window.
                Err(e) => {
                    eprintln!("oxiwg-tray: {e}");
                    return self.open_window();
                }
            },
            Message::Status(t) => {
                self.end_finished_transition();
                self.note_transition(&t);
                self.notify(notify::changes(&self.tunnels, &t));
                // A tunnel that came up (e.g. reconnecting by itself after a failed attempt)
                // makes the failed attempt's error stale.
                if t.iter().any(|n| {
                    n.state == TunnelState::Connected
                        && !self
                            .tunnels
                            .iter()
                            .any(|o| o.name == n.name && o.state == TunnelState::Connected)
                }) {
                    self.error = None;
                }
                self.tunnels = t;
                self.loaded = true;
                self.service_error = None;
                self.sample_speeds();
                self.refresh_tray();
                // The IPC thread answers every request with a fresh Status too, so refreshing
                // on each Status would loop as fast as the service answers. Once per period.
                if self.window.is_some() && self.page_refreshed.elapsed() >= bridge::REFRESH {
                    self.page_refreshed = std::time::Instant::now();
                    match self.page {
                        Page::Logs => self.send(Request::Log { lines: 1000 }),
                        Page::History => self.send(Request::History),
                        _ => {}
                    }
                }
            }
            Message::Engines(e) => self.engines = e,
            Message::Mode(m, dir) => {
                self.mode = Some(m);
                self.data_dir = Some(dir);
            }
            Message::CrashReports(r) => reports::merge_unseen(&mut self.crashes, r),
            Message::DismissCrashes => {
                if let Err(e) = reports::dismiss(&self.crashes) {
                    self.error = Some(e);
                }
                self.crashes.clear();
            }
            Message::OpenPath(p) => {
                if let Err(e) = reports::open_path(&p) {
                    self.error = Some(e);
                }
            }
            #[cfg(feature = "usage-log")]
            Message::UsageLog(info) => self.usage.info = Some(info),
            #[cfg(feature = "usage-log")]
            Message::SetUsageLog(enabled) => self.send(Request::SetUsageLog { enabled }),
            #[cfg(feature = "usage-log")]
            Message::SetVerbose(on) => self.send(Request::SetVerbose {
                hours: if on { self.usage.hours } else { 0 },
            }),
            #[cfg(feature = "usage-log")]
            Message::VerboseHours(h) => self.usage.hours = h,
            #[cfg(feature = "usage-log")]
            Message::ExportUsage => {
                if !self.usage.exporting {
                    self.usage.exporting = true;
                    self.usage.saved = None;
                    self.send(Request::ExportUsageLog);
                }
            }
            #[cfg(feature = "usage-log")]
            Message::UsageExported(r) => {
                self.usage.exporting = false;
                match r {
                    Ok(saved) => self.usage.saved = Some(saved),
                    Err(e) => self.error = Some(e),
                }
                self.send(Request::UsageLog);
            }
            Message::Interfaces(i) => self.interfaces = i,
            Message::ServiceDown(e) => {
                // The first time only, and not while the user is switching how it runs.
                if self.service_error.is_none() && self.busy.is_none() {
                    self.notify(notify::service_gone(&self.tunnels));
                }
                self.service_error = Some(e);
                self.mode = None;
                self.refresh_tray();
                // No installed service: start the helper, asking for administrator rights
                // once. If the user says no, the menu and the window offer it again.
                if !self.auto_started {
                    self.auto_started = true;
                    self.elevate("Starting the service…", elevate::start_helper);
                }
            }
            Message::StartService | Message::Menu(MenuAction::StartService) => {
                self.auto_started = true;
                self.elevate("Starting the service…", elevate::start_helper);
            }
            Message::SetServiceInstalled(true) => {
                self.elevate("Installing the service…", elevate::install_service);
            }
            Message::SetServiceInstalled(false) => {
                self.elevate("Removing the service…", elevate::uninstall_service);
            }
            Message::Elevated(result) => {
                self.busy = None;
                if let Err(e) = result {
                    self.error = Some(e);
                }
                let _ = self.ipc.send(Command::Refresh);
            }
            Message::SetAutostart(on) => {
                if let Err(e) = autostart::set(on) {
                    self.error = Some(e);
                }
                self.autostart = autostart::is_enabled();
            }
            Message::SetAnimations(a) => {
                if let Err(e) = prefs::set_animations(a) {
                    self.error = Some(e);
                }
                self.animations = prefs::animations();
                self.transition = None;
            }
            Message::SetLightRenderer(on) => {
                if let Err(e) = prefs::set_light_renderer(on) {
                    self.error = Some(e);
                }
                self.light_renderer = prefs::light_renderer();
            }
            Message::SetNotifications(on) => {
                if let Err(e) = prefs::set_notifications(on) {
                    self.error = Some(e);
                }
                self.notifications = prefs::notifications();
            }
            Message::SaveDiagnostics => {
                if !self.diag_running {
                    self.diag_running = true;
                    self.diag_saved = None;
                    self.send(Request::Diagnostics);
                }
            }
            Message::DiagnosticsSaved(result) => {
                self.diag_running = false;
                match result {
                    Ok(path) => self.diag_saved = Some(path),
                    Err(e) => self.error = Some(e),
                }
            }
            Message::Failed(e) => {
                // A failed diagnostics request comes back as a plain error.
                self.diag_running = false;
                #[cfg(feature = "usage-log")]
                {
                    self.usage.exporting = false;
                }
                self.notify(Some(notify::failed(&e)));
                self.error = Some(e);
            }
            Message::DismissError => self.error = None,
            Message::Menu(MenuAction::Open) => return self.open_window(),
            Message::Menu(MenuAction::Connect(name)) => {
                // Choosing the active tunnel again disconnects it, like a checkbox.
                let active = self
                    .tunnels
                    .iter()
                    .any(|t| t.name == name && t.state != TunnelState::Disconnected);
                if active {
                    self.send(Request::Disconnect);
                } else {
                    // A new attempt: an earlier attempt's error no longer applies.
                    self.error = None;
                    self.send(Request::Connect { name });
                }
            }
            Message::Menu(MenuAction::Disconnect) | Message::Disconnect => self.send(Request::Disconnect),
            Message::Menu(MenuAction::Quit) => {
                self.stop_helper();
                return iced::exit();
            }
            Message::Connect(name) => {
                // A new attempt: an earlier attempt's error no longer applies.
                self.error = None;
                self.send(Request::Connect { name });
            }
            Message::SetSettings(name, settings) => {
                // Show the change right away; the next status confirms it.
                if let Some(t) = self.tunnels.iter_mut().find(|t| t.name == name) {
                    t.settings = settings.clone();
                }
                self.send(Request::SetSettings { name, settings });
            }
            Message::Remove(name) => self.send(Request::RemoveTunnel { name }),
            Message::FileDropped(p) => self.import(&p),
            Message::PickFile => {
                std::thread::spawn(|| {
                    if let Some(p) = rfd::FileDialog::new()
                        .set_title("Import a WireGuard tunnel")
                        .add_filter("WireGuard configuration", &["conf"])
                        .pick_file()
                    {
                        post(Message::FileDropped(p));
                    }
                });
            }
            Message::Navigate(p) => {
                self.page = p;
                match p {
                    Page::Logs => self.send(Request::Log { lines: 1000 }),
                    Page::History => self.send(Request::History),
                    Page::Routes => self.send(Request::Routes),
                    Page::DnsLeak => self.send(Request::DnsCheck),
                    #[cfg(feature = "usage-log")]
                    Page::Settings => self.send(Request::UsageLog),
                    _ => {}
                }
            }
            Message::Routes(r) => self.routes = r,
            Message::RefreshRoutes => self.send(Request::Routes),
            Message::RoutesFilter(f) => self.routes_filter = f,
            Message::DnsCheck(c) => self.dns_check = Some(c),
            Message::RunDnsLeakTest => {
                self.dns_online = ui::dnsleak::Online::Running;
                self.send(Request::DnsCheck);
                // Unprivileged, here rather than in the service: it only needs the system
                // resolver and HTTPS.
                std::thread::spawn(|| {
                    let r = oxiwg_dnsleak::run_online(&oxiwg_dnsleak::OnlineTest::default());
                    post(Message::DnsOnline(r.map_err(|e| e.to_string())));
                });
            }
            Message::DnsOnline(r) => {
                self.dns_online = match r {
                    Ok(r) => ui::dnsleak::Online::Done(r),
                    Err(e) => ui::dnsleak::Online::Failed(e),
                };
                // The tunnel may have changed meanwhile.
                self.send(Request::DnsCheck);
            }
            Message::RoutesTunnelOnly(on) => self.routes_tunnel_only = on,
            Message::LatencyInput(name, v) => self.latency_edit = Some((name, v)),
            Message::LatencySubmit => {
                if let Some((name, v)) = self.latency_edit.take()
                    && let Some(t) = self.tunnels.iter_mut().find(|t| t.name == name)
                {
                    let v = v.trim();
                    t.settings.latency_target = (!v.is_empty()).then(|| v.to_owned());
                    let settings = t.settings.clone();
                    self.send(Request::SetSettings { name, settings });
                }
            }
            Message::Select(name) => {
                self.selected = Some(name);
                self.editor = None;
            }
            Message::History(h) => self.history = h,
            Message::ClearHistory => {
                self.history.clear();
                self.send(Request::ClearHistory);
            }
            Message::NewTunnel => {
                let names: Vec<&str> = self.tunnels.iter().map(|t| t.name.as_str()).collect();
                match Editor::new_tunnel(&names) {
                    Ok(ed) => {
                        self.page = Page::Tunnels;
                        self.editor = Some(ed);
                    }
                    Err(e) => self.error = Some(e),
                }
            }
            Message::EditTunnel(name) => {
                self.pending_edit = Some(name.clone());
                self.send(Request::GetConfig { name });
            }
            Message::ConfigLoaded(conf) => {
                if let Some(name) = self.pending_edit.take() {
                    self.editor = Some(Editor::edit(&name, &conf));
                }
            }
            Message::EditorAction(a) => {
                if let Some(ed) = &mut self.editor {
                    ed.perform(a);
                }
            }
            Message::EditorName(n) => {
                if let Some(ed) = &mut self.editor {
                    ed.name = n;
                }
            }
            Message::EditorNewKey => {
                if let Some(ed) = &mut self.editor
                    && let Err(e) = ed.regenerate_key()
                {
                    self.error = Some(e);
                }
            }
            Message::EditorSave => {
                if let Some(ed) = self.editor.take() {
                    let name = ed.name.trim().to_owned();
                    self.selected = Some(name.clone());
                    self.send(Request::SaveTunnel {
                        name,
                        conf: ed.content.text(),
                        replaces: ed.original,
                    });
                }
            }
            Message::EditorCancel => self.editor = None,
            Message::CopyText(t) => return iced::clipboard::write(t),
            Message::Search(s) => self.search = s,
            Message::Frame(now) => {
                // A long gap means frames were paused: carry on from where the clock stopped.
                let dt = self
                    .last_frame
                    .map_or(0.0, |l| now.saturating_duration_since(l).as_secs_f32());
                self.anim_time += if dt > 0.25 { 1.0 / 30.0 } else { dt };
                self.last_frame = Some(now);
                self.frame_now = now;
                self.end_finished_transition();
            }
            Message::RefreshLog => self.send(Request::Log { lines: 1000 }),
            Message::Log(text) => self.log = text,
            Message::Focus(f) => {
                self.focused = f;
                self.end_finished_transition();
            }
            Message::WindowClosed(id) => {
                if self.window == Some(id) {
                    self.window = None;
                    self.error = None;
                    let _ = self.ipc.send(Command::Window(false));
                }
                // Without a tray, closing the window is the only way to quit.
                if self.tray.is_none() {
                    self.stop_helper();
                    return iced::exit();
                }
            }
        }
        Task::none()
    }

    fn subscription(&self) -> Subscription<Message> {
        let mut subs = vec![
            Subscription::run(event_stream),
            iwindow::close_events().map(Message::WindowClosed),
        ];
        if self.window.is_some() {
            // Animation frames, when the status card is moving (see `animating`). Without
            // them the window redraws only when something changes (about every 2 s).
            if self.animating() {
                let live = self.tunnels.iter().any(|t| t.state != TunnelState::Disconnected);
                // A transition gets smooth frames; the "full" idle drift a calmer rate.
                let fps = if live || self.transition.is_some() { 30 } else { 12 };
                subs.push(
                    iced::time::every(std::time::Duration::from_millis(1000 / fps)).map(Message::Frame),
                );
            }
            subs.push(iced::event::listen_with(|event, _status, _id| match event {
                iced::Event::Window(iwindow::Event::FileDropped(p)) => Some(Message::FileDropped(p)),
                iced::Event::Window(iwindow::Event::Focused) => Some(Message::Focus(true)),
                iced::Event::Window(iwindow::Event::Unfocused) => Some(Message::Focus(false)),
                _ => None,
            }));
        }
        Subscription::batch(subs)
    }
}

#[allow(unsafe_code)]
fn main() -> iced::Result {
    if let Some(dir) = reports::crash_dir() {
        oxiwg_reports::crash::install(dir, "oxiwg-tray");
    }
    // `--quit` closes the running instance (the Windows installer runs it before replacing
    // the files). Exit code: 0 it quit, 2 none was running, 1 it is still running.
    if std::env::args().nth(1).as_deref() == Some("--quit") {
        std::process::exit(match single::quit_running(std::time::Duration::from_secs(20)) {
            single::QuitOutcome::Quit => 0,
            single::QuitOutcome::StillRunning => 1,
            single::QuitOutcome::NotRunning => 2,
        });
    }
    // Launching OxiWG again shows the running one's window instead of a second tray icon.
    let wake = |w| {
        post(Message::Menu(match w {
            single::Wake::Show => MenuAction::Open,
            single::Wake::Quit => MenuAction::Quit,
        }))
    };
    if let single::Instance::Other = single::claim(wake) {
        return Ok(());
    }
    // iced picks its renderer from ICED_BACKEND; an explicit variable wins over the setting.
    if prefs::light_renderer() && std::env::var_os("ICED_BACKEND").is_none() {
        // SAFETY: first thing in main, before any other thread exists.
        unsafe { std::env::set_var("ICED_BACKEND", "tiny-skia") };
    }
    let mut d = iced::daemon(App::boot, App::update, ui::view)
        .title(|_: &App, _| "OxiWG".to_owned())
        .theme(|_: &App, _| ui::theme::theme())
        .default_font(ui::theme::INTER);
    for f in ui::theme::FONTS {
        d = d.font(f);
    }
    d.subscription(App::subscription).run()
}
