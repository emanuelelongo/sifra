use crate::autostart;
use eframe::egui::{self, ViewportCommand};
use std::sync::mpsc::{self, Receiver};

#[derive(Clone, Copy)]
pub(crate) enum Action {
    Open,
    Sync,
    Quit,
    ToggleAutostart,
    #[cfg(target_os = "linux")]
    Unavailable,
}

pub(crate) struct Tray {
    pub(crate) actions: Receiver<Action>,
    pub(crate) quitting: bool,
    #[cfg(target_os = "linux")]
    icon: Option<ksni::blocking::Handle<LinuxTray>>,
    #[cfg(not(target_os = "linux"))]
    icon: Option<tray_icon::TrayIcon>,
    #[cfg(not(target_os = "linux"))]
    autostart_item: Option<tray_icon::menu::CheckMenuItem>,
}

impl Tray {
    pub(crate) fn new(ctx: &egui::Context) -> Self {
        let (sender, actions) = mpsc::channel();
        #[cfg(target_os = "linux")]
        let icon = {
            use ksni::blocking::TrayMethods as _;
            let mut icon = tray_image();
            for pixel in icon.rgba.chunks_exact_mut(4) {
                pixel.rotate_right(1);
            }
            LinuxTray {
                ctx: ctx.clone(),
                sender,
                icon: ksni::Icon {
                    width: icon.width as i32,
                    height: icon.height as i32,
                    data: icon.rgba,
                },
            }
            .spawn()
            .ok()
        };
        #[cfg(not(target_os = "linux"))]
        let (icon, autostart_item) = {
            let ctx = ctx.clone();
            match Self::native_icon(move |action| {
                if sender.send(action).is_ok() {
                    ctx.request_repaint();
                }
            }) {
                Ok((icon, item)) => (Some(icon), Some(item)),
                Err(error) => {
                    eprintln!("Sifra tray is unavailable: {error}");
                    (None, None)
                }
            }
        };
        Self {
            actions,
            icon,
            #[cfg(not(target_os = "linux"))]
            autostart_item,
            quitting: false,
        }
    }

    pub(crate) fn toggle_autostart(&self) -> Result<(), String> {
        let result = autostart::enabled().and_then(|enabled| autostart::set_enabled(!enabled));
        #[cfg(not(target_os = "linux"))]
        if let Some(item) = &self.autostart_item {
            item.set_checked(autostart::enabled().unwrap_or(false));
        }
        #[cfg(target_os = "linux")]
        if let Some(icon) = &self.icon {
            let _ = icon.update(|_| {});
        }
        result
    }

    pub(crate) fn hide_window(&self, ctx: &egui::Context, frame: &eframe::Frame) {
        #[cfg(not(target_os = "linux"))]
        let available = self.icon.is_some();
        #[cfg(target_os = "linux")]
        let available = self.icon.as_ref().is_some_and(|icon| !icon.is_closed());
        let command = close_command(available, is_wayland(frame));
        #[cfg(target_os = "macos")]
        if matches!(command, ViewportCommand::Visible(false)) {
            update_macos_activation(false);
        }
        ctx.send_viewport_cmd(command);
    }

    #[cfg(not(target_os = "linux"))]
    fn native_icon(
        notify: impl Fn(Action) + Send + Sync + 'static,
    ) -> Result<(tray_icon::TrayIcon, tray_icon::menu::CheckMenuItem), Box<dyn std::error::Error>>
    {
        use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem};

        let icon = tray_image();
        let icon = tray_icon::Icon::from_rgba(icon.rgba, icon.width, icon.height)?;
        let menu = Menu::new();
        let open = MenuItem::new("Open Sifra", true, None);
        let sync = MenuItem::new("Sync", true, None);
        let status = autostart::enabled();
        let startup = CheckMenuItem::new(
            "Launch at login",
            status.is_ok(),
            status.unwrap_or(false),
            None,
        );
        let quit = MenuItem::new("Quit Sifra", true, None);
        menu.append_items(&[&open, &sync, &startup, &quit])?;
        let builder = tray_icon::TrayIconBuilder::new()
            .with_tooltip("Sifra")
            .with_menu(Box::new(menu));
        #[cfg(target_os = "macos")]
        let builder = builder.with_icon_templated(icon);
        #[cfg(target_os = "windows")]
        let builder = builder.with_icon(icon);
        let icon = builder.build()?;
        let open = open.id().clone();
        let sync = sync.id().clone();
        let quit = quit.id().clone();
        let startup_id = startup.id().clone();
        MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |event: MenuEvent| {
            if event.id == open {
                notify(Action::Open);
            } else if event.id == sync {
                notify(Action::Sync);
            } else if event.id == quit {
                notify(Action::Quit);
            } else if event.id == startup_id {
                notify(Action::ToggleAutostart);
            }
        })));
        Ok((icon, startup))
    }
}

fn tray_image() -> egui::IconData {
    #[cfg(target_os = "linux")]
    let png = include_bytes!("../assets/SifraTrayIcon-Linux-64.png");
    #[cfg(not(target_os = "linux"))]
    let png = include_bytes!("../assets/SifraTrayIcon-36.png");
    eframe::icon_data::from_png_bytes(png)
        .expect("Sifra tray icon asset is a valid PNG")
}

fn close_command(tray_available: bool, wayland: bool) -> ViewportCommand {
    // Wayland does not support hiding a window through winit.
    if tray_available && !wayland {
        ViewportCommand::Visible(false)
    } else {
        ViewportCommand::Minimized(true)
    }
}

#[cfg(target_os = "linux")]
struct LinuxTray {
    ctx: egui::Context,
    sender: mpsc::Sender<Action>,
    icon: ksni::Icon,
}

#[cfg(target_os = "linux")]
impl LinuxTray {
    fn notify(&self, action: Action) {
        if self.sender.send(action).is_ok() {
            self.ctx.request_repaint();
        }
    }
}

#[cfg(target_os = "linux")]
impl ksni::Tray for LinuxTray {
    fn id(&self) -> String {
        "sifra".into()
    }
    fn title(&self) -> String {
        "Sifra".into()
    }
    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        vec![self.icon.clone()]
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        self.notify(Action::Open);
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        let status = autostart::enabled();
        vec![
            ksni::menu::StandardItem {
                label: "Open Sifra".into(),
                activate: Box::new(|tray: &mut Self| tray.notify(Action::Open)),
                ..Default::default()
            }
            .into(),
            ksni::menu::StandardItem {
                label: "Sync".into(),
                activate: Box::new(|tray: &mut Self| tray.notify(Action::Sync)),
                ..Default::default()
            }
            .into(),
            ksni::menu::CheckmarkItem {
                label: "Launch at login".into(),
                checked: status.as_ref().is_ok_and(|enabled| *enabled),
                enabled: status.is_ok(),
                activate: Box::new(|tray: &mut Self| tray.notify(Action::ToggleAutostart)),
                ..Default::default()
            }
            .into(),
            ksni::menu::StandardItem {
                label: "Quit Sifra".into(),
                activate: Box::new(|tray: &mut Self| tray.notify(Action::Quit)),
                ..Default::default()
            }
            .into(),
        ]
    }

    fn watcher_offline(&self, _reason: ksni::OfflineReason) -> bool {
        self.notify(Action::Unavailable);
        false
    }
}

#[cfg(target_os = "linux")]
impl Drop for Tray {
    fn drop(&mut self) {
        if let Some(icon) = &self.icon {
            icon.shutdown();
        }
    }
}

fn is_wayland(_frame: &eframe::Frame) -> bool {
    #[cfg(target_os = "linux")]
    {
        use raw_window_handle::{HasDisplayHandle, RawDisplayHandle};
        return _frame
            .display_handle()
            .is_ok_and(|handle| matches!(handle.as_raw(), RawDisplayHandle::Wayland(_)));
    }
    #[cfg(not(target_os = "linux"))]
    false
}

#[cfg(target_os = "macos")]
fn update_macos_activation(visible: bool) {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy};

    let mtm = MainThreadMarker::new().expect("The macOS window runs on the main thread");
    let app = NSApplication::sharedApplication(mtm);
    let policy = if visible {
        NSApplicationActivationPolicy::Regular
    } else {
        NSApplicationActivationPolicy::Accessory
    };
    if app.activationPolicy() != policy {
        app.setActivationPolicy(policy);
    }
    if visible {
        app.unhide(None);
        #[allow(deprecated)]
        app.activateIgnoringOtherApps(true);
    }
}

pub(crate) fn show_window(ctx: &egui::Context, frame: &eframe::Frame) -> bool {
    #[cfg(target_os = "macos")]
    update_macos_activation(true);
    ctx.send_viewport_cmd(ViewportCommand::Visible(true));
    if is_wayland(frame) {
        ctx.send_viewport_cmd(ViewportCommand::RequestUserAttention(
            egui::UserAttentionType::Informational,
        ));
        return true;
    }
    ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
    ctx.send_viewport_cmd(ViewportCommand::Focus);
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_only_hides_a_window_with_a_tray_that_can_restore_it() {
        assert_eq!(close_command(true, false), ViewportCommand::Visible(false));
        assert_eq!(
            close_command(false, false),
            ViewportCommand::Minimized(true)
        );
        assert_eq!(close_command(true, true), ViewportCommand::Minimized(true));
    }
}
