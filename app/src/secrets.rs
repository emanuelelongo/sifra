//! Small wrapper around the operating system's credential store.
//!
//! OAuth refresh tokens and S3 key pairs never live in the vault or in the
//! plain settings file. On macOS they go to the login Keychain, on Linux to
//! Secret Service (`secret-tool`), and on Windows to the PasswordVault. When a
//! store is missing, Sifra falls back to a private file with owner-only
//! permissions and says so in the UI, so the app still works on headless
//! Linux machines.

use std::fs;
#[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
use std::io::Write;
use std::path::PathBuf;

const SERVICE: &str = "Sifra Cloud";
#[cfg(target_os = "macos")]
const BIOMETRIC_SERVICE: &str = "Sifra Vault Unlock";

#[cfg(target_os = "linux")]
mod keyring;
#[cfg(target_os = "linux")]
pub(crate) use keyring::{delete_keychain_archive, load_keychain_archive};

pub(crate) fn supports_device_archive() -> bool {
    #[cfg(target_os = "linux")]
    { keyring::available() }
    #[cfg(not(target_os = "linux"))]
    { cfg!(target_os = "macos") }
}

#[cfg(target_os = "macos")]
pub fn confirm_vault_management(reason: &str) -> Option<bool> {
    confirm_device_access(reason, security_framework::passwords::AccessControlOptions::DEVICE_PASSCODE)
}

#[cfg(target_os = "macos")]
pub fn confirm_passkey_use(reason: &str) -> Option<bool> {
    confirm_device_access(reason, security_framework::passwords::AccessControlOptions::USER_PRESENCE)
}

#[cfg(target_os = "macos")]
fn confirm_device_access(reason: &str, access: security_framework::passwords::AccessControlOptions) -> Option<bool> {
    use block2::RcBlock;
    use core_foundation::base::TCFType;
    use objc2::{encode::{Encoding, RefEncode}, extern_class, msg_send, rc::Retained, runtime::{AnyObject, Bool}, ClassType};
    use objc2_foundation::{NSObject, NSString};
    use security_framework::access_control::{ProtectionMode, SecAccessControl};

    #[link(name = "LocalAuthentication", kind = "framework")]
    unsafe extern "C" {}

    extern_class!(
        #[unsafe(super(NSObject))]
        struct LAContext;
    );

    #[repr(C)]
    struct SecAccessControlOpaque {
        _opaque: [u8; 0],
    }

    // SecAccessControlRef is a pointer to the opaque Security.framework type.
    unsafe impl RefEncode for SecAccessControlOpaque {
        const ENCODING_REF: Encoding = Encoding::Pointer(&Encoding::Struct("__SecAccessControl", &[]));
    }

    objc2::rc::autoreleasepool(|_| {
        let context: Retained<LAContext> = unsafe { msg_send![LAContext::class(), new] };
        let owner_authentication_policy = 2_isize;
        let available: Bool = unsafe {
            msg_send![&*context, canEvaluatePolicy: owner_authentication_policy, error: std::ptr::null_mut::<*mut AnyObject>()]
        };
        if !available.as_bool() {
            return None;
        }
        let access = SecAccessControl::create_with_protection(Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly), access.bits()).ok()?;
        // LocalAuthentication's UseItem operation.
        let use_item = 1_isize;
        let reason = NSString::from_str(reason);
        let (sender, receiver) = std::sync::mpsc::channel();
        let reply = RcBlock::new(move |accepted: Bool, error: *mut AnyObject| {
            // LAErrorPasscodeNotSet and LAErrorNotInteractive mean the system could not authenticate.
            let unavailable = !error.is_null() && {
                let code: isize = unsafe { msg_send![error, code] };
                matches!(code, -5 | -1004)
            };
            let _ = sender.send((!unavailable).then(|| accepted.as_bool()));
        });
        unsafe {
            let control = access.as_CFTypeRef().cast::<SecAccessControlOpaque>();
            let _: () = msg_send![&*context, evaluateAccessControl: control, operation: use_item, localizedReason: &*reason, reply: &*reply];
        }
        let result = receiver.recv_timeout(std::time::Duration::from_secs(120)).unwrap_or(Some(false));
        unsafe { let _: () = msg_send![&*context, invalidate]; }
        result
    })
}

/// Stable, device-local Keychain account identifier for a vault file.
#[cfg(target_os = "macos")]
pub fn biometric_account(vault_path: &std::path::Path) -> String {
    use sha2::{Digest, Sha256};
    let path = crate::storage::normalize_path(vault_path);
    let digest = Sha256::digest(path.to_string_lossy().as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(target_os = "macos")]
pub fn biometric_delete(vault_path: &std::path::Path) -> Result<(), String> {
    use security_framework::passwords::{delete_generic_password_options, PasswordOptions};

    let mut options = PasswordOptions::new_generic_password(
        BIOMETRIC_SERVICE,
        &biometric_account(vault_path),
    );
    options.use_protected_keychain();
    delete_generic_password_options(options)
        .map_err(|error| format!("Could not remove the Touch ID credential: {error}"))
}

#[cfg(target_os = "macos")]
fn device_key_options() -> security_framework::passwords::PasswordOptions {
    let account = biometric_account(&config_dir());
    let mut options = security_framework::passwords::PasswordOptions::new_generic_password(
        "Sifra Local Key V1", &account,
    );
    options.use_protected_keychain();
    options
}

#[cfg(target_os = "macos")]
pub(crate) fn store_device_unlock_key(key: &[u8; 32]) -> Result<(), String> {
    use security_framework::{
        access_control::{ProtectionMode, SecAccessControl},
        passwords::{set_generic_password_options, AccessControlOptions},
    };
    let mut options = device_key_options();
    let access = SecAccessControl::create_with_protection(
        Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
        AccessControlOptions::BIOMETRY_CURRENT_SET.bits(),
    ).map_err(|error| error.to_string())?;
    options.set_access_control(access);
    delete_device_unlock_key()?;
    set_generic_password_options(key, options)
        .map_err(|error| format!("Could not enable Touch ID: {error}"))
}

#[cfg(target_os = "macos")]
pub(crate) fn load_device_unlock_key() -> Result<crate::vault_file::VaultKey, String> {
    let bytes = security_framework::passwords::generic_password(device_key_options())
        .map_err(|error| format!("Could not unlock with Touch ID: {error}"))?;
    let bytes = zeroize::Zeroizing::new(bytes);
    Ok(zeroize::Zeroizing::new(bytes.as_slice().try_into().map_err(|_| "Invalid Touch ID key.")?))
}

#[cfg(target_os = "macos")]
pub(crate) fn delete_device_unlock_key() -> Result<(), String> {
    match security_framework::passwords::delete_generic_password_options(device_key_options()) {
        Ok(()) => Ok(()),
        Err(error) if error.code() == -25300 => Ok(()),
        Err(error) => Err(format!("Could not remove the Touch ID key: {error}")),
    }
}

#[cfg(target_os = "macos")]
fn keychain_only_options(id: &str) -> security_framework::passwords::PasswordOptions {
    let account = format!("{}-{id}", biometric_account(&config_dir()));
    let mut options = security_framework::passwords::PasswordOptions::new_generic_password(
        "Sifra Keychain Vault Keys V1", &account,
    );
    options.use_protected_keychain();
    options
}

#[cfg(target_os = "macos")]
pub(crate) fn load_keychain_archive(id: &str) -> Result<crate::vault_file::VaultKey, String> {
    let bytes = security_framework::passwords::generic_password(keychain_only_options(id))
        .map_err(|error| format!("Could not authenticate with the Keychain: {error}"))?;
    let bytes = zeroize::Zeroizing::new(bytes);
    Ok(zeroize::Zeroizing::new(bytes.as_slice().try_into().map_err(|_| "Invalid Keychain key.")?))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn use_keychain_archive(
    current: Option<&[u8; 32]>, biometrics: bool,
) -> Result<crate::vault_file::VaultKey, String> {
    if let Some(id) = crate::crypto::device_archive_id()? {
        if current.is_none() { return load_keychain_archive(&id); }
    }
    if current.is_none() && crate::crypto::archive_exists()? {
        return Err("Unlock Sifra before changing protection.".into());
    }
    let previous = crate::crypto::device_archive_id()?;
    let key = create_keychain_archive(current, biometrics)?;
    if let Some(id) = previous { let _ = delete_keychain_archive(&id); }
    Ok(key)
}

#[cfg(target_os = "linux")]
fn create_keychain_archive(
    current: Option<&[u8; 32]>, _biometrics: bool,
) -> Result<crate::vault_file::VaultKey, String> {
    let id = data_encoding::HEXLOWER.encode(&crate::vault_file::random::<16>()?);
    let key = zeroize::Zeroizing::new(crate::vault_file::random::<32>()?);
    keyring::store(&id, &key)?;
    let result = (|| {
        if *load_keychain_archive(&id)? != *key {
            return Err("The system keyring returned an unexpected key.".into());
        }
        crate::crypto::install_device_archive(&id, &key, current)?;
        Ok(key)
    })();
    if result.is_err() { let _ = delete_keychain_archive(&id); }
    result
}

#[cfg(target_os = "macos")]
fn create_keychain_archive(
    current: Option<&[u8; 32]>, biometrics: bool,
) -> Result<crate::vault_file::VaultKey, String> {
    use security_framework::{
        access_control::{ProtectionMode, SecAccessControl},
        passwords::{set_generic_password_options, AccessControlOptions},
    };
    let id = data_encoding::HEXLOWER.encode(&crate::vault_file::random::<16>()?);
    let key = zeroize::Zeroizing::new(crate::vault_file::random::<32>()?);
    let flags = if biometrics { AccessControlOptions::USER_PRESENCE } else { AccessControlOptions::DEVICE_PASSCODE };
    let access = SecAccessControl::create_with_protection(
        Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly), flags.bits(),
    ).map_err(|error| error.to_string())?;
    let mut options = keychain_only_options(&id);
    options.set_access_control(access);
    set_generic_password_options(key.as_ref(), options).map_err(|error| {
        if error.code() == -34018 {
            "Keychain unlock requires a Sifra build signed with a macOS provisioning profile.".into()
        } else {
            format!("Could not store the Keychain key: {error}")
        }
    })?;
    let result = (|| {
        let authorized = load_keychain_archive(&id)?;
        crate::crypto::install_device_archive(&id, &authorized, current)?;
        Ok(authorized)
    })();
    if result.is_err() { let _ = delete_keychain_archive(&id); }
    result
}

#[cfg(target_os = "macos")]
pub(crate) fn delete_keychain_archive(id: &str) -> Result<(), String> {
    security_framework::passwords::delete_generic_password_options(keychain_only_options(id))
        .map_err(|error| format!("Could not remove the old Keychain key: {error}"))
}

fn config_dir() -> PathBuf {
    crate::storage::config_dir()
}

fn fallback_path() -> PathBuf {
    config_dir().join("credentials.json")
}

#[allow(dead_code)]
pub fn store_name() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "the macOS Keychain"
    }
    #[cfg(target_os = "windows")]
    {
        "Windows Credential Manager"
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        "the system keyring"
    }
}

pub fn load(account: &str) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        if let Some(value) = macos_load(account) {
            return Some(value);
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(value) = windows_load(account) {
            return Some(value);
        }
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        if let Some(value) = linux_load(account) {
            return Some(value);
        }
    }
    fallback_load(account)
}

pub fn save(account: &str, value: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        match macos_save(account, value) {
            Ok(()) => return Ok(()),
            Err(e) => {
                let _ = e;
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        match windows_save(account, value) {
            Ok(()) => return Ok(()),
            Err(e) => {
                let _ = e;
            }
        }
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        match linux_save(account, value) {
            Ok(()) => return Ok(()),
            Err(e) => {
                let _ = e;
            }
        }
    }
    fallback_save(account, value)
}

pub fn delete(account: &str) {
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("security")
            .args(["delete-generic-password", "-s", SERVICE, "-a", account])
            .output();
    }
    #[cfg(target_os = "windows")]
    {
        let _ = windows_delete(account);
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        let _ = std::process::Command::new("secret-tool")
            .args(["clear", "service", SERVICE, "account", account])
            .output();
    }
    fallback_delete(account);
}

#[cfg(target_os = "macos")]
fn macos_load(account: &str) -> Option<String> {
    let out = std::process::Command::new("security")
        .args(["find-generic-password", "-s", SERVICE, "-a", account, "-w"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let value = String::from_utf8(out.stdout).ok()?;
    Some(value.trim_end_matches(['\r', '\n']).to_string())
}

#[cfg(target_os = "macos")]
fn macos_save(account: &str, value: &str) -> Result<(), String> {
    let out = std::process::Command::new("security")
        .args([
            "add-generic-password",
            "-U",
            "-s",
            SERVICE,
            "-a",
            account,
            "-w",
            value,
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

#[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
fn linux_load(account: &str) -> Option<String> {
    let out = std::process::Command::new("secret-tool")
        .args(["lookup", "service", SERVICE, "account", account])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let value = String::from_utf8(out.stdout).ok()?;
    Some(value.trim_end_matches(['\r', '\n']).to_string())
}

#[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
fn linux_save(account: &str, value: &str) -> Result<(), String> {
    let mut child = std::process::Command::new("secret-tool")
        .args([
            "store",
            "--label",
            "Sifra cloud credentials",
            "service",
            SERVICE,
            "account",
            account,
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(stdin) = child.stdin.as_mut() {
        stdin
            .write_all(value.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err("The system keyring refused the secret.".into())
    }
}

#[cfg(target_os = "windows")]
fn windows_load(account: &str) -> Option<String> {
    let script = format!(
        "[Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime] | Out-Null; \
         $v = New-Object Windows.Security.Credentials.PasswordVault; \
         try {{ $c = $v.FindAllByResource('{}') | Where-Object {{ $_.UserName -eq '{}' }} | Select-Object -First 1; if ($c) {{ $c.RetrievePassword(); [Console]::Out.Write($c.Password) }} }} catch {{ }}",
        SERVICE, account
    );
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let value = String::from_utf8(out.stdout).ok()?;
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

#[cfg(target_os = "windows")]
fn windows_save(account: &str, value: &str) -> Result<(), String> {
    let value = value.replace('\'', "''");
    let script = format!(
        "[Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime] | Out-Null; \
         $v = New-Object Windows.Security.Credentials.PasswordVault; \
         try {{ $v.Remove($v.FindAllByResource('{}') | Where-Object {{ $_.UserName -eq '{}' }} | Select-Object -First 1) }} catch {{ }}; \
         $v.Add((New-Object Windows.Security.Credentials.PasswordCredential('{}','{}','{}')))",
        SERVICE, account, SERVICE, account, value
    );
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

#[cfg(target_os = "windows")]
fn windows_delete(account: &str) -> Result<(), String> {
    let script = format!(
        "[Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime] | Out-Null; \
         $v = New-Object Windows.Security.Credentials.PasswordVault; \
         try {{ $v.Remove($v.FindAllByResource('{}') | Where-Object {{ $_.UserName -eq '{}' }} | Select-Object -First 1) }} catch {{ }}",
        SERVICE, account
    );
    std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn fallback_load(account: &str) -> Option<String> {
    let text = fs::read_to_string(fallback_path()).ok()?;
    let map: serde_json::Value = serde_json::from_str(&text).ok()?;
    map.get(account)?.as_str().map(|s| s.to_string())
}

fn fallback_save(account: &str, value: &str) -> Result<(), String> {
    let dir = config_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Could not create the settings folder: {e}"))?;
    let path = fallback_path();
    let mut map = fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    map.insert(
        account.to_string(),
        serde_json::Value::String(value.to_string()),
    );
    let text = serde_json::to_string_pretty(&map).map_err(|e| e.to_string())?;
    fs::write(&path, text).map_err(|e| format!("Could not save the connection secret: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn fallback_delete(account: &str) {
    let path = fallback_path();
    let Ok(text) = fs::read_to_string(&path) else {
        return;
    };
    let Ok(mut map) = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&text)
    else {
        return;
    };
    if map.remove(account).is_some() {
        if let Ok(text) = serde_json::to_string_pretty(&map) {
            let _ = fs::write(path, text);
        }
    }
}
