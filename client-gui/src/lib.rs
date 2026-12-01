//! gui: the native GPUI client library behind the `cardinal-gui` application,
//! monitoring and managing the cardinal gateway.
//!
//! The gateway relay is a **separate process** (`cardinal-gateway`); the GUI
//! is a pure HTTP client of its loopback admin API — plus an SSE subscription
//! to the live activity feed — via the tokio runtime bridge in [`runtime`].
//!
//! UI foundation: gpui-kit 0.7 (`gpui_kit::*` re-exports gpui-pre; styled
//! components come from `gpui_kit::component`, initialized via [`init`] and
//! wrapped in a [`Root`]).

mod activity;
mod app;
mod assets;
mod fmt;
pub mod gateway_client;
pub mod load;
mod pages;
mod payment_status;
mod portal_settings;
mod runtime;
mod sales_mode;
#[cfg(feature = "screenshot-test")]
mod screenshots;
mod time;
mod ui_tz;

use app::App;

/// Render the GUI's key screens offscreen from a fixed mock fixture and write
/// PNGs for pre-commit visual review. See `docs/screenshots.md`. Hidden from
/// docs: this is a developer tool, not part of the application's public API.
#[cfg(feature = "screenshot-test")]
#[doc(hidden)]
pub fn run_screenshots() -> Result<(), String> {
    screenshots::run()
}

use crate::assets::GuiAssets;
use gpui::{AppContext as _, WindowBounds, px, size};
use gpui_kit::{application, component::Root, init, open_window};

/// Install the light palette (GitHub-light family) onto the component
/// library's light theme. This is the single color definition point — every
/// view reads `cx.theme()`. Light-only: no theme switching.
fn apply_light_theme(cx: &mut gpui::App) {
    use gpui_kit::component::{Theme, ThemeMode};

    const BG: u32 = 0xFFFFFF;
    const SIDEBAR: u32 = 0xF6F8FA;
    const CARD: u32 = 0xF6F8FA;
    const SELECTED: u32 = 0xE4E9EE;
    const MUTED: u32 = 0xEAEEF2;
    const BORDER: u32 = 0xD8DEE4;
    const TEXT: u32 = 0x1F2328;
    const TEXT_DIMMED: u32 = 0x656D76;
    const PRIMARY: u32 = 0x0969DA;
    const GREEN: u32 = 0x1A7F37;
    const DESTRUCTIVE: u32 = 0xCF222E;
    const SIDEBAR_FG: u32 = 0x24292F;

    Theme::change(ThemeMode::Light, None, cx);
    Theme::update(cx, |theme| {
        let c = &mut theme.colors;
        c.background = gpui::rgb(BG).into();
        c.foreground = gpui::rgb(TEXT).into();
        c.border = gpui::rgb(BORDER).into();
        c.muted = gpui::rgb(MUTED).into();
        c.muted_foreground = gpui::rgb(TEXT_DIMMED).into();
        c.primary = gpui::rgb(PRIMARY).into();
        c.primary_foreground = gpui::rgb(BG).into();
        c.accent = gpui::rgb(SELECTED).into();
        c.accent_foreground = gpui::rgb(TEXT).into();
        c.secondary = gpui::rgb(MUTED).into();
        c.secondary_foreground = gpui::rgb(TEXT_DIMMED).into();
        c.popover = gpui::rgb(CARD).into();
        c.popover_foreground = gpui::rgb(TEXT).into();
        c.sidebar = gpui::rgb(SIDEBAR).into();
        c.sidebar_foreground = gpui::rgb(SIDEBAR_FG).into();
        c.sidebar_border = gpui::rgb(BORDER).into();
        c.sidebar_accent = gpui::rgb(SELECTED).into();
        c.sidebar_accent_foreground = gpui::rgb(SIDEBAR_FG).into();
        c.sidebar_primary = gpui::rgb(PRIMARY).into();
        c.sidebar_primary_foreground = gpui::rgb(BG).into();
        c.input = gpui::rgb(BORDER).into();
        c.ring = gpui::rgb(PRIMARY).into();
        c.caret = gpui::rgb(PRIMARY).into();
        c.selection = gpui::rgb(SELECTED).into();
        c.success = gpui::rgb(GREEN).into();
        c.danger = gpui::rgb(DESTRUCTIVE).into();
        c.scrollbar_thumb = gpui::rgb(MUTED).into();
        c.list_active = gpui::rgb(SELECTED).into();
        c.list_active_border = gpui::rgb(PRIMARY).into();

        // Prefer MiSans VF when installed. The registered family name is
        // "MiSans VF" (the file is MiSansVF.ttf) — GPUI matches by family name.
        // On systems without it, GPUI's own fallback font stack takes over.
        // theme.font_family = "阿里妈妈方圆体 VF".into();
        // theme.font_family = "MiSans VF".into();

        // Match the app's 13px base / 12px mono type scale.
        theme.font_size = px(13.);
        theme.mono_font_size = px(12.);
    });
}

/// Set the Dock / app-switcher icon from the bundled icns. macOS-only: the
/// binary runs without an .app bundle, so the icon must be injected at
/// runtime through AppKit (gpui exposes no icon API).
///
/// Must run **inside** gpui's `run` closure: gpui-pre-macos registers a
/// `GPUIApplication` subclass carrying its `platform` ivar, and the shared
/// application instance must be created through that subclass. Touching
/// `NSApplication::sharedApplication` before gpui boots would create a
/// base-class instance and crash gpui with "Ivar platform not found".
#[cfg(target_os = "macos")]
fn set_dock_icon() {
    use objc2::{AnyThread, MainThreadMarker};
    use objc2_app_kit::{NSApplication, NSImage};
    use objc2_foundation::NSData;

    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    let data = NSData::from_vec(crate::assets::APP_ICON.to_vec());
    let Some(image) = NSImage::initWithData(NSImage::alloc(), &data) else {
        return;
    };
    unsafe { NSApplication::sharedApplication(mtm).setApplicationIconImage(Some(&image)) };
}

#[cfg(not(target_os = "macos"))]
fn set_dock_icon() {}

#[cfg(target_os = "macos")]
struct MotionObserver {
    center: objc2::rc::Retained<objc2_foundation::NSNotificationCenter>,
    token:
        objc2::rc::Retained<objc2::runtime::ProtocolObject<dyn objc2_foundation::NSObjectProtocol>>,
}

#[cfg(target_os = "macos")]
impl Drop for MotionObserver {
    fn drop(&mut self) {
        // SAFETY: The token was returned by this center's observer registration.
        unsafe { self.center.removeObserver(self.token.as_ref()) };
    }
}

#[cfg(target_os = "macos")]
fn observe_reduced_motion() -> (MotionObserver, tokio::sync::mpsc::UnboundedReceiver<()>) {
    use block2::RcBlock;
    use objc2_app_kit::{NSWorkspace, NSWorkspaceAccessibilityDisplayOptionsDidChangeNotification};
    use objc2_foundation::NSNotification;

    let center = NSWorkspace::sharedWorkspace().notificationCenter();
    let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
    let callback = RcBlock::new(move |_: std::ptr::NonNull<NSNotification>| {
        let _ = sender.send(());
    });
    // SAFETY: The block is sendable (it captures only a thread-safe sender),
    // and no object or operation queue is supplied.
    let token = unsafe {
        center.addObserverForName_object_queue_usingBlock(
            Some(NSWorkspaceAccessibilityDisplayOptionsDidChangeNotification),
            None,
            None,
            &callback,
        )
    };
    (MotionObserver { center, token }, receiver)
}

#[cfg(target_os = "macos")]
struct MotionSync {
    _task: gpui::Task<()>,
}

#[cfg(target_os = "macos")]
impl gpui::Global for MotionSync {}

#[cfg(target_os = "macos")]
fn sync_reduced_motion(cx: &mut gpui::App) {
    use objc2_app_kit::NSWorkspace;

    let (observer, mut changes) = observe_reduced_motion();
    cx.set_reduce_motion(NSWorkspace::sharedWorkspace().accessibilityDisplayShouldReduceMotion());
    let task = cx.spawn(async move |cx| {
        let _observer = observer;
        while changes.recv().await.is_some() {
            cx.update(|cx| {
                cx.set_reduce_motion(
                    NSWorkspace::sharedWorkspace().accessibilityDisplayShouldReduceMotion(),
                );
            });
        }
    });
    cx.set_global(MotionSync { _task: task });
}

#[cfg(not(target_os = "macos"))]
fn sync_reduced_motion(_cx: &mut gpui::App) {}

#[cfg(all(test, target_os = "macos"))]
mod reduced_motion_tests {
    #[test]
    fn workspace_notification_stops_after_observer_drop() {
        use objc2_app_kit::{
            NSWorkspace, NSWorkspaceAccessibilityDisplayOptionsDidChangeNotification,
        };

        let (observer, mut changes) = super::observe_reduced_motion();
        let center = NSWorkspace::sharedWorkspace().notificationCenter();
        // SAFETY: This notification has no required object and is sent to its workspace center.
        unsafe {
            center.postNotificationName_object(
                NSWorkspaceAccessibilityDisplayOptionsDidChangeNotification,
                None,
            );
        }
        assert!(
            changes.try_recv().is_ok(),
            "workspace notification must be delivered"
        );
        drop(observer);
        // SAFETY: As above, no object is required for this notification.
        unsafe {
            center.postNotificationName_object(
                NSWorkspaceAccessibilityDisplayOptionsDidChangeNotification,
                None,
            );
        }
        assert!(
            changes.try_recv().is_err(),
            "dropping the observer must unregister it"
        );
    }
}

/// Per-feature configs handed to the GUI by the caller: each leaf feature
/// owns a section of the main config file (`~/.ox/config.toml`).
pub struct Configs {
    /// `[gateway]` — the GUI reads the relay's listen address and admin key
    /// from it (it no longer hosts the relay).
    pub gateway: load::GatewayClientConfig,
    /// `[gui]` — GUI-specific settings (display timezone), from the same file.
    pub gui: load::GuiSection,
    /// The open config file's path (for the settings page's write-back); `None`
    /// only when startup never resolved one.
    pub config_path: Option<std::path::PathBuf>,
}

/// Launch the GUI: owns the main thread (macOS AppKit requirement) and never
/// returns until the window quits. `configs` bundles the per-feature sections
/// of the main config file.
pub fn run(configs: Configs) {
    // Install the display timezone and the open config path before any page
    // renders — every timestamp formatter reads `ui_tz::display_tz()`, the 概览
    // page reads `sales_mode::enabled()`, and the settings page writes back to
    // `load::config_path()`.
    ui_tz::init(&configs.gui);
    sales_mode::init(&configs.gui);
    if let Some(path) = configs.config_path {
        load::set_config_path(path);
    }
    application()
        .with_assets(GuiAssets)
        // Single-window management GUI: closing the window exits the process.
        // GPUI's `QuitMode::Default` on macOS follows the HIG and keeps the app
        // in the Dock after the last window closes — correct for document apps,
        // wrong for a tool like this where there is no "reopen" entry point.
        .with_quit_mode(gpui::QuitMode::LastWindowClosed)
        .run(|cx: &mut gpui::App| {
            // Initialize the component library (themes, icons, assets) before any
            // component is used, then restyle it as GitHub-light.
            init(cx);
            apply_light_theme(cx);
            set_dock_icon();
            sync_reduced_motion(cx);

            // Probe the standalone gateway on its own tokio thread before any page
            // can ask for data; an unreachable gateway is a rendered state, never a
            // blocked window.
            let gateway_runtime = runtime::spawn(configs.gateway);
            cx.set_global(gateway_runtime);

            let bounds = gpui::Bounds::centered(None, size(px(1160.), px(1020.)), cx);
            // Fixed-size window: the layout (300px cards, sidebar) is designed for this
            // exact size, so edge-drag resizing and the zoom button are disabled.
            // Full-size content: the native titlebar is transparent, so the tab
            // row is the window's only header. Keep AppKit's traffic lights and
            // place them on that row, left of the first tab (x 16..68; the
            // header leaves an 80px span plus a 16px gap before the tabs).
            // y 24 centers the 12px buttons on the tab labels.
            let options = gpui::WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                is_resizable: true,
                titlebar: Some(gpui::TitlebarOptions {
                    title: None,
                    appears_transparent: true,
                    traffic_light_position: Some(gpui::point(gpui::px(16.), gpui::px(24.))),
                }),
                // The tab row now lives inside AppKit's title region, so it
                // must own its clicks; the row's blank spans drag the window.
                app_owns_titlebar_drag: true,
                ..Default::default()
            };
            open_window(options, cx, |window, cx| {
                window.set_window_title("Cardinal GUI");
                let view = cx.new(|cx| App::new(window, cx));
                // `Root` is the component library's required window wrapper.
                cx.new(|cx| Root::new(view, window, cx))
            })
            .expect("open main window");
            cx.activate(true);
        });
}
