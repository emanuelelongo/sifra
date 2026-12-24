#[cfg(target_os = "macos")]
use objc2_service_management::{SMAppService, SMAppServiceStatus};

#[cfg(target_os = "macos")]
fn service() -> Result<objc2::rc::Retained<SMAppService>, String> {
    if objc2::runtime::AnyClass::get(c"SMAppService").is_none() {
        return Err("Launch at login requires macOS 13 or later.".into());
    }
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    if !exe
        .ancestors()
        .any(|path| path.extension().is_some_and(|ext| ext == "app"))
    {
        return Err("Install Sifra as a macOS app to use Launch at login.".into());
    }
    Ok(unsafe { SMAppService::mainAppService() })
}

#[cfg(target_os = "macos")]
pub(crate) fn enabled() -> Result<bool, String> {
    let status = unsafe { service()?.status() };
    Ok(matches!(
        status,
        SMAppServiceStatus::Enabled | SMAppServiceStatus::RequiresApproval
    ))
}

#[cfg(target_os = "macos")]
pub(crate) fn set_enabled(enabled: bool) -> Result<(), String> {
    let service = service()?;
    unsafe {
        if enabled {
            let result = service.registerAndReturnError();
            if service.status() == SMAppServiceStatus::RequiresApproval {
                SMAppService::openSystemSettingsLoginItems();
                return Ok(());
            }
            result.map_err(|error| error.to_string())
        } else {
            service
                .unregisterAndReturnError()
                .map_err(|error| error.to_string())
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn launcher() -> Result<auto_launch::AutoLaunch, String> {
    let path = std::env::current_exe().map_err(|error| error.to_string())?;
    let path = path
        .to_str()
        .ok_or("The Sifra executable path is not valid UTF-8.")?;
    #[cfg(target_os = "linux")]
    let mode = auto_launch::LinuxLaunchMode::XdgAutostart;
    #[cfg(target_os = "windows")]
    let mode = auto_launch::WindowsEnableMode::CurrentUser;
    Ok(auto_launch::AutoLaunch::new(
        "Sifra",
        path,
        mode,
        &[] as &[&str],
    ))
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn enabled() -> Result<bool, String> {
    launcher()?.is_enabled().map_err(|error| error.to_string())
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn set_enabled(enabled: bool) -> Result<(), String> {
    let launcher = launcher()?;
    if enabled {
        launcher.enable()
    } else {
        launcher.disable()
    }
    .map_err(|error| error.to_string())
}
