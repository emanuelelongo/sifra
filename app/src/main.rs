mod about;
mod app;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
mod autostart;
mod backup;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod browser_bridge;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod browser_login;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod browser_site;
mod cloud;
mod crypto;
#[allow(dead_code)]
mod vault_file;
#[allow(dead_code)]
mod pairing;
mod favicon;
mod icon_cache;
mod icons;
mod entry_import;
mod markdown;
mod model;
mod password_audit;
use storage::write_bytes_atomic as password_audit_write;
mod oauth;
mod secrets;
mod storage;
mod theme;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
mod tray;
mod trash;

use eframe::egui;

#[cfg(not(test))]
fn local_key_file() -> Result<std::path::PathBuf, String> {
    Ok(storage::config_dir().join("vault-keys"))
}

fn main() -> Result<(), eframe::Error> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if let Some(argument) = std::env::args().nth(1) {
        if browser_bridge::is_native_host_argument(&argument) {
            let extension_id = std::env::args().nth(2);
            if let Err(error) = browser_bridge::native_host(&argument, extension_id.as_deref()) {
                eprintln!("Sifra browser connection failed: {error}");
            }
            return Ok(());
        }
        if argument == "--install-browser-integration" {
            if let Err(error) = browser_bridge::configure(true) {
                eprintln!("{error}");
                std::process::exit(1);
            }
            return Ok(());
        }
    }

    let mut screenshot: Option<std::path::PathBuf> = None;
    let mut mobile = std::env::var("SIFRA_IOS")
        .map(|v| matches!(v.trim(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false);
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--screenshot" {
            if let Some(path) = args.next() {
                screenshot = Some(std::path::PathBuf::from(path));
            } else {
                eprintln!("--screenshot needs a file path, for example --screenshot shots/now.png");
            }
        } else if let Some(path) = arg.strip_prefix("--screenshot=") {
            screenshot = Some(std::path::PathBuf::from(path));
        } else if arg == "--ios" || arg == "--mobile" {
            mobile = true;
        }
    }

    let shot_mode = screenshot.is_some();
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let server = if !shot_mode && !mobile {
        match browser_bridge::Server::bind() {
            Ok(server) => Some(server),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                browser_bridge::activate_existing();
                return Ok(());
            }
            Err(error) => {
                eprintln!("Sifra browser integration is unavailable: {error}");
                None
            }
        }
    } else {
        None
    };
    let options = native_options(shot_mode, mobile);
    let result = eframe::run_native(
        if mobile { "Sifra for iPhone" } else { "Sifra" },
        options,
        Box::new(move |cc| {
            #[allow(unused_mut)]
            let mut sifra = app::SifraApp::new(cc, screenshot.clone(), mobile);
            #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
            if !shot_mode && !mobile {
                sifra.tray = Some(tray::Tray::new(&cc.egui_ctx));
            }
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            if let Some(server) = server {
                sifra.browser = server.start(cc.egui_ctx.clone()).ok();
            }
            Ok(Box::new(sifra))
        }),
    );
    result
}

fn native_options(screenshot: bool, mobile: bool) -> eframe::NativeOptions {
    let fallback_w = if mobile { 402.0 } else { 1200.0 };
    let fallback_h = if mobile { 874.0 } else { 780.0 };
    let width = std::env::var("SIFRA_SHOT_WIDTH")
        .ok()
        .and_then(|v| v.parse::<f32>().ok())
        .filter(|w| *w >= if mobile { 320.0 } else { 800.0 })
        .unwrap_or(fallback_w);
    let height = std::env::var("SIFRA_SHOT_HEIGHT")
        .ok()
        .and_then(|v| v.parse::<f32>().ok())
        .filter(|h| *h >= if mobile { 560.0 } else { 500.0 })
        .unwrap_or(fallback_h);
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([width, height])
        .with_min_inner_size(if mobile {
            [320.0, 560.0]
        } else {
            [1000.0, 640.0]
        })
        .with_title(if mobile { "Sifra for iPhone" } else { "Sifra" })
        .with_app_id("sifra")
        .with_icon(theme::app_icon())
        .with_resizable(true);

    if screenshot {
        viewport = viewport.with_active(false);
        #[cfg(target_os = "windows")]
        {
            viewport = viewport.with_window_level(egui::WindowLevel::AlwaysOnBottom);
        }
    }

    #[allow(unused_mut)]
    let mut options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    #[cfg(target_os = "linux")]
    if ["WAYLAND_DISPLAY", "WAYLAND_SOCKET"]
        .iter()
        .any(|name| std::env::var(name).is_ok_and(|value| !value.is_empty()))
    {
        if !screenshot
            && !mobile
            && std::env::var_os("DISPLAY").is_some_and(|display| !display.is_empty())
            && ["libxkbcommon-x11.so.0", "libxkbcommon-x11.so"]
                .iter()
                .any(|name| unsafe { libloading::Library::new(name).is_ok() })
        {
            use winit::platform::x11::EventLoopBuilderExtX11;
            // XWayland can unmap the window and restore it from the tray.
            options.event_loop_builder = Some(Box::new(|builder| {
                builder.with_x11();
            }));
        } else {
            // A covered Wayland window can stall a synchronized buffer swap and block the browser bridge.
            options.vsync = false;
        }
    }

    #[cfg(target_os = "macos")]
    if screenshot {
        use winit::platform::macos::EventLoopBuilderExtMacOS;
        options.event_loop_builder = Some(Box::new(|builder| {
            builder.with_activate_ignoring_other_apps(false);
        }));
    }

    options
}
