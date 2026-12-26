//! A small C interface around the same vault format the desktop app uses.
//! The SwiftUI app owns the screens; this library owns encryption, the entry
//! model and the Nerd mode text format.

use std::ffi::{c_char, CStr, CString};
use std::io::{ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::Mutex;
use zeroize::Zeroizing;

#[path = "../../../src/about.rs"]
mod about;
#[path = "../../../src/backup.rs"]
mod backup;
#[path = "../../../src/crypto.rs"]
mod crypto;
#[path = "../../../src/trash.rs"]
mod trash;
#[allow(dead_code)]
#[path = "../../../src/vault_file.rs"]
mod vault_file;
#[allow(dead_code)]
#[path = "../../../src/pairing.rs"]
mod pairing;
#[path = "../../../src/favicon.rs"]
mod favicon;
#[path = "../../../src/entry_import.rs"]
mod entry_import;
#[path = "../../../src/markdown.rs"]
mod markdown;
#[path = "../../../src/model.rs"]
mod model;
#[path = "../../../src/password_audit.rs"]
mod password_audit;
use replace_vault as password_audit_write;
#[cfg(any(test, target_os = "android"))]
mod android;
#[cfg(target_os = "android")]
#[path = "../../../src/cloud.rs"]
mod cloud;
#[cfg(target_os = "android")]
#[path = "../../../src/oauth.rs"]
mod oauth;
#[cfg(target_os = "android")]
mod android_cloud;
#[cfg(target_os = "android")]
use android_cloud::{secrets, storage};

use model::{Entry, Vault};

static PASSWORD_AUDIT: std::sync::LazyLock<Mutex<password_audit::Audit>> =
    std::sync::LazyLock::new(|| Mutex::new(password_audit::Audit::default()));

fn audit_update(path: &Path, key: &[u8; 32], json: &str) -> Result<password_audit::Report, String> {
    #[derive(serde::Deserialize)]
    struct VaultInput {
        id: String,
        enabled: bool,
        #[serde(default)]
        rescan: bool,
        entries: Vec<Entry>,
    }
    let input: Vec<VaultInput> = serde_json::from_str(json).map_err(|_| "Could not read the password audit entries.")?;
    let sources: Vec<_> = input.iter().map(|vault| password_audit::Source {
        id: &vault.id, enabled: vault.enabled, rescan: vault.rescan, entries: &vault.entries,
    }).collect();
    PASSWORD_AUDIT.lock().map_err(|_| "The password audit is unavailable.")?
        .update(&sources, path, key, model::now_secs())
}

fn audit_pause(key: Option<&[u8; 32]>) {
    if let Ok(mut audit) = PASSWORD_AUDIT.lock() {
        if let Some(key) = key { let _ = audit.pause(key, model::now_secs()); }
        *audit = password_audit::Audit::default();
    }
}

#[no_mangle]
pub extern "C" fn sifra_about_algorithms() -> *mut c_char {
    ok_json(serde_json::json!(about::ALGORITHMS))
}

#[no_mangle]
pub extern "C" fn sifra_password_audit(
    path: *const c_char, key: *const u8, key_len: usize, sources: *const c_char,
) -> *mut c_char {
    let result = (|| unsafe { audit_update(Path::new(str_arg(path)?), key_input(key, key_len)?, str_arg(sources)?) })();
    match result {
        Ok(value) => ok_json(serde_json::json!(value)),
        Err(error) => err_json(error),
    }
}

#[no_mangle]
pub extern "C" fn sifra_password_audit_pause(key: *const u8, key_len: usize) {
    audit_pause(unsafe { key_input(key, key_len) }.ok());
}

static LAST_ERROR: Mutex<String> = Mutex::new(String::new());

fn set_error(message: impl Into<String>) {
    if let Ok(mut slot) = LAST_ERROR.lock() {
        *slot = message.into();
    }
}

fn last_error_copy() -> String {
    LAST_ERROR
        .lock()
        .map(|s| s.clone())
        .unwrap_or_else(|_| "Unknown error".to_string())
}

fn c_string(value: String) -> *mut c_char {
    match CString::new(value) {
        Ok(text) => text.into_raw(),
        Err(_) => CString::new("{\"ok\":false,\"error\":\"Text contained a zero byte.\"}")
            .expect("static")
            .into_raw(),
    }
}

fn ok_json(data: serde_json::Value) -> *mut c_char {
    c_string(serde_json::json!({ "ok": true, "data": data }).to_string())
}

fn err_json(message: impl Into<String>) -> *mut c_char {
    c_string(serde_json::json!({ "ok": false, "error": message.into() }).to_string())
}

#[no_mangle]
pub extern "C" fn sifra_export_json(session: *mut SifraSession) -> *mut c_char {
    use base64::Engine;
    let Some(session) = (unsafe { session.as_mut() }) else { return err_json("Unlock the vault first."); };
    let result = session.refresh_external().and_then(|()| entry_import::export_json(&session.vault));
    match result {
        Ok(bytes) => ok_json(serde_json::json!(base64::engine::general_purpose::STANDARD.encode(bytes))),
        Err(error) => err_json(error),
    }
}

unsafe fn str_arg<'a>(value: *const c_char) -> Result<&'a str, String> {
    if value.is_null() {
        return Err("Missing text.".to_string());
    }
    unsafe { CStr::from_ptr(value) }
        .to_str()
        .map_err(|_| "Text was not valid UTF-8.".to_string())
}

#[cfg(not(test))]
static KEY_FILE: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

#[cfg(not(test))]
fn local_key_file() -> Result<std::path::PathBuf, String> {
    KEY_FILE.get().cloned().ok_or_else(|| "Local vault key storage is unavailable.".into())
}

#[no_mangle]
pub extern "C" fn sifra_create_backup(
    json: *const u8, json_len: usize, key: *const u8, key_len: usize, password: *const c_char,
) -> *mut c_char {
    if json.is_null() || json_len > backup::MAX_BYTES { return err_json("The backup exceeds 64 MiB."); }
    let result = (|| {
        let json = unsafe { std::slice::from_raw_parts(json, json_len) };
        let sources = serde_json::from_slice(json).map_err(|_| "Invalid backup sources.")?;
        let key = unsafe { key_input(key, key_len) }?;
        backup::create(sources, key, unsafe { str_arg(password) }?)
    })();
    use base64::Engine;
    match result {
        Ok(bytes) => ok_json(serde_json::json!(base64::engine::general_purpose::STANDARD.encode(bytes))),
        Err(error) => err_json(error),
    }
}

#[no_mangle]
pub extern "C" fn sifra_restore_backup(
    bytes: *const u8, len: usize, password: *const c_char, directory: *const c_char,
) -> *mut c_char {
    if bytes.is_null() || len > backup::MAX_BYTES { return err_json("Invalid or oversized Sifra backup."); }
    let result = (|| {
        let bytes = unsafe { std::slice::from_raw_parts(bytes, len) };
        let password = unsafe { str_arg(password) }?;
        let directory = Path::new(unsafe { str_arg(directory) }?);
        let restored = backup::restore(bytes, password, directory, |_| Ok(()))?;
        serde_json::to_value(restored).map_err(|error| error.to_string())
    })();
    match result {
        Ok(restored) => ok_json(restored),
        Err(error) => err_json(error),
    }
}

#[no_mangle]
pub unsafe extern "C" fn sifra_password_strength(bytes: *const u8, len: usize) -> u8 {
    if bytes.is_null() || len == 0 { return 0; }
    let bytes = unsafe { std::slice::from_raw_parts(bytes, len) };
    std::str::from_utf8(bytes).map(model::password_strength_level).unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn sifra_default_password_symbols() -> *mut c_char {
    c_string(model::DEFAULT_PASSWORD_SYMBOLS.into())
}

#[no_mangle]
pub extern "C" fn sifra_generate_password(
    length: usize,
    uppercase: bool,
    lowercase: bool,
    digits: bool,
    symbols: *const c_char,
    pronounceable: bool,
) -> *mut c_char {
    let symbols = if symbols.is_null() {
        None
    } else {
        match unsafe { str_arg(symbols) } {
            Ok(symbols) => Some(symbols),
            Err(error) => return err_json(error),
        }
    };
    match model::generate_custom_password(length, uppercase, lowercase, digits, symbols, pronounceable) {
        Ok(password) => {
            let strength_level = password.strength_level();
            ok_json(serde_json::json!({ "value": password.value, "strengthLevel": strength_level }))
        }
        Err(error) => err_json(error),
    }
}

#[no_mangle]
pub extern "C" fn sifra_generate_recovery_words() -> *mut c_char {
    match vault_file::RecoverySecret::generate() {
        Ok(secret) => ok_json(serde_json::Value::String(secret.words().to_string())),
        Err(error) => err_json(error),
    }
}

#[no_mangle]
pub extern "C" fn sifra_valid_recovery_qr(code: *const c_char) -> bool {
    unsafe { str_arg(code) }.and_then(vault_file::recovery_words_from_qr).is_ok()
}

#[no_mangle]
pub extern "C" fn sifra_check_recovery(bytes: *const u8, len: usize, words: *const c_char) -> bool {
    if bytes.is_null() { return false; }
    let bytes = unsafe { std::slice::from_raw_parts(bytes, len) };
    unsafe { str_arg(words) }.and_then(|words| vault_file::RecoverySecret::verify(bytes, words)).is_ok()
}

#[no_mangle]
pub extern "C" fn sifra_verify_recovery(bytes: *const u8, len: usize, words: *const c_char) -> *mut c_char {
    if bytes.is_null() { return err_json("Could not read the vault."); }
    let bytes = unsafe { std::slice::from_raw_parts(bytes, len) };
    match unsafe { str_arg(words) }.and_then(|words| vault_file::RecoverySecret::verify(bytes, words)) {
        Ok(()) => ok_json(serde_json::Value::Bool(true)),
        Err(error) => err_json(error),
    }
}

#[no_mangle]
pub extern "C" fn sifra_pairing_supports_xwing() -> bool {
    pairing::XWING_AVAILABLE
}

#[no_mangle]
pub extern "C" fn sifra_pairing_start(path: *const c_char, now_ms: u64, xwing: bool) -> *mut pairing::Pairing {
    let result = (|| {
        let path = unsafe { str_arg(path) }?;
        let bytes = std::fs::read(path).map_err(|error| error.to_string())?;
        pairing::Pairing::start_with_profile(&bytes, now_ms, xwing)
    })();
    match result {
        Ok(pair) => Box::into_raw(Box::new(pair)),
        Err(error) => { set_error(error); std::ptr::null_mut() }
    }
}

#[no_mangle]
pub extern "C" fn sifra_pairing_start_bytes(bytes: *const u8, len: usize, now_ms: u64, xwing: bool) -> *mut pairing::Pairing {
    if bytes.is_null() { return std::ptr::null_mut(); }
    match pairing::Pairing::start_with_profile(unsafe { std::slice::from_raw_parts(bytes, len) }, now_ms, xwing) {
        Ok(pair) => Box::into_raw(Box::new(pair)),
        Err(error) => { set_error(error); std::ptr::null_mut() }
    }
}

#[no_mangle]
pub extern "C" fn sifra_pairing_request(pair: *const pairing::Pairing) -> *mut c_char {
    unsafe { pair.as_ref() }.map_or(std::ptr::null_mut(), |pair| c_string(pair.request()))
}

#[no_mangle]
pub extern "C" fn sifra_pairing_free(pair: *mut pairing::Pairing) {
    if !pair.is_null() { drop(unsafe { Box::from_raw(pair) }); }
}

#[no_mangle]
pub extern "C" fn sifra_pairing_reply(session: *const SifraSession, request: *const c_char) -> *mut c_char {
    let result = (|| {
        let session = unsafe { session.as_ref() }.ok_or("Unlock Sifra first.")?;
        let request = unsafe { str_arg(request) }?;
        let bytes = std::fs::read(&session.path).map_err(|error| error.to_string())?;
        pairing::reply(request, &bytes, &session.key)
    })();
    match result { Ok(reply) => ok_json(serde_json::Value::String(reply)), Err(error) => err_json(error) }
}

#[no_mangle]
pub extern "C" fn sifra_pairing_accept(
    pair: *mut pairing::Pairing, path: *const c_char, reply: *const c_char,
    password: *const c_char, now_ms: u64,
) -> *mut SifraSession {
    session_result(|| {
        let pair = unsafe { pair.as_mut() }.ok_or("Start pairing again.")?;
        let path = unsafe { str_arg(path) }?;
        let reply = unsafe { str_arg(reply) }?;
        let password = unsafe { str_arg(password) }?;
        if password.chars().count() < 8 { return Err("Use at least 8 characters for the master password.".into()); }
        crypto::verify_enrollment_password(password)?;
        let bytes = std::fs::read(path).map_err(|error| error.to_string())?;
        let key = pair.accept(reply, &bytes, now_ms)?;
        let (vault, key, salt) = crypto::enroll_paired(&bytes, key, password)?;
        Ok(SifraSession { base: vault.clone(), vault, key, salt, path: path.to_owned() })
    })
}

#[no_mangle]
pub extern "C" fn sifra_pairing_accept_with_device_key(
    pair: *mut pairing::Pairing, path: *const c_char, reply: *const c_char,
    key: *const u8, len: usize, now_ms: u64,
) -> *mut SifraSession {
    session_result(|| {
        let pair = unsafe { pair.as_mut() }.ok_or("Start pairing again.")?;
        let path = unsafe { str_arg(path) }?;
        let reply = unsafe { str_arg(reply) }?;
        let archive = unsafe { key_input(key, len) }?;
        crypto::verify_archive_key(archive)?;
        let bytes = std::fs::read(path).map_err(|error| error.to_string())?;
        let key = pair.accept(reply, &bytes, now_ms)?;
        let (vault, key, salt) = crypto::enroll_paired_with_archive_key(&bytes, key, archive)?;
        Ok(SifraSession { base: vault.clone(), vault, key, salt, path: path.to_owned() })
    })
}

unsafe fn key_input<'a>(key: *const u8, len: usize) -> Result<&'a [u8; 32], String> {
    if key.is_null() || len != 32 { return Err("Invalid device unlock key.".into()); }
    Ok(unsafe { &*key.cast::<[u8; 32]>() })
}

#[no_mangle]
pub extern "C" fn sifra_change_archive_password(current: *const c_char, replacement: *const c_char) -> *mut c_char {
    use base64::Engine;
    let result = (|| {
        let key = crypto::change_password(unsafe { str_arg(current) }?, unsafe { str_arg(replacement) }?)?;
        Ok::<_, String>(base64::engine::general_purpose::STANDARD.encode(key.as_ref()))
    })();
    match result { Ok(value) => ok_json(serde_json::Value::String(value)), Err(error) => err_json(error) }
}

#[no_mangle]
pub extern "C" fn sifra_verify_device_key(key: *const u8, len: usize) -> bool {
    unsafe { key_input(key, len) }.and_then(crypto::verify_archive_key).is_ok()
}

#[no_mangle]
pub extern "C" fn sifra_rewrap_archive(
    id: *const c_char, key: *const u8, len: usize,
    current: *const u8, current_len: usize, password: *const c_char,
) -> *mut c_char {
    use base64::Engine;
    let result = (|| {
        if id.is_null() {
            let current = unsafe { key_input(current, current_len) }?;
            let password = unsafe { str_arg(password) }?;
            let replacement = crypto::replace_device_key_with_password(current, password)?;
            return Ok(base64::engine::general_purpose::STANDARD.encode(replacement.as_ref()));
        }
        let current = if current_len == 0 { None } else { Some(unsafe { key_input(current, current_len) }?) };
        crypto::install_device_archive(unsafe { str_arg(id) }?, unsafe { key_input(key, len) }?, current)?;
        Ok::<_, String>(String::new())
    })();
    match result { Ok(value) => ok_json(serde_json::Value::String(value)), Err(error) => err_json(error) }
}

#[no_mangle]
pub extern "C" fn sifra_forget_device_registration(key: *const u8, len: usize, id: *const c_char) -> *mut c_char {
    let result = (|| crypto::remove_key_with_archive_key(unsafe { str_arg(id) }?, unsafe { key_input(key, len) }?))();
    match result { Ok(()) => ok_json(serde_json::Value::Bool(true)), Err(error) => err_json(error) }
}

#[no_mangle]
pub extern "C" fn sifra_archive_state() -> *mut c_char {
    let result = (|| {
        use crypto::ArchiveStatus;
        let status = crypto::archive_status()?;
        let exists = !matches!(status, ArchiveStatus::Missing);
        let invalid_header = matches!(status, ArchiveStatus::InvalidHeader);
        let device_id = match status {
            ArchiveStatus::Device(id) => Some(id),
            _ => None,
        };
        Ok::<_, String>(serde_json::json!({ "exists": exists, "deviceID": device_id, "invalidHeader": invalid_header }))
    })();
    match result { Ok(state) => ok_json(state), Err(error) => err_json(error) }
}

#[no_mangle]
pub extern "C" fn sifra_set_aside_archive(only_invalid: bool) -> *mut c_char {
    match crypto::set_aside_archive(only_invalid) {
        Ok(moved) => ok_json(serde_json::Value::Bool(moved)),
        Err(error) => err_json(error),
    }
}

#[no_mangle]
pub extern "C" fn sifra_create_with_device_key(path: *const c_char, key: *const u8, len: usize, words: *const c_char) -> *mut c_char {
    let result = (|| {
        let path = Path::new(unsafe { str_arg(path) }?);
        if path.exists() { return Err("A file with that vault name already exists.".into()); }
        let recovery = vault_file::RecoverySecret::parse(unsafe { str_arg(words) }?)?;
        let bytes = crypto::create_protected_with_archive_key(&Vault::empty(), unsafe { key_input(key, len) }?, Some(&recovery))?;
        write_new_vault(path, &bytes)?;
        Ok::<_, String>(serde_json::Value::Bool(true))
    })();
    match result { Ok(value) => ok_json(value), Err(error) => err_json(error) }
}

#[no_mangle]
pub extern "C" fn sifra_configure_key_file(path: *const c_char) {
    #[cfg(not(test))]
    if let Ok(path) = unsafe { str_arg(path) } {
        let _ = KEY_FILE.set(std::path::PathBuf::from(path));
    }
    #[cfg(test)]
    let _ = path;
}

#[cfg_attr(target_os = "android", derive(Clone))]
pub struct SifraSession {
    vault: Vault,
    base: Vault,
    key: [u8; 32],
    salt: [u8; 16],
    path: String,
}

// The iOS app and its AutoFill extension may update the same encrypted file.
fn lock_shared_vault(path: &Path) -> Result<Option<std::fs::File>, String> {
    if !cfg!(target_os = "android") && path.parent().and_then(Path::file_name) != Some(std::ffi::OsStr::new("AutoFillVaults")) {
        return Ok(None);
    }
    let guard = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path.with_extension("vault.lock"))
        .map_err(|error| format!("Could not coordinate the vault save: {error}"))?;
    loop {
        if unsafe { libc::flock(guard.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(Some(guard));
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != ErrorKind::Interrupted {
            return Err(format!("Could not lock the vault for saving: {error}"));
        }
    }
}

fn replace_vault(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_file_name(format!(".{}.tmp", model::new_id("sifra-write")));
    let result = backup::write_new(&tmp, bytes)
        .and_then(|()| std::fs::rename(&tmp, path).map_err(|error| error.to_string()))
        .map_err(|error| format!("Could not save the vault: {error}"));
    if result.is_err() {
        let _ = std::fs::remove_file(tmp);
    }
    result
}

impl SifraSession {
    fn change_protection(&mut self, words: Option<&str>, reuse: bool,
                         archive_key: &[u8; 32]) -> Result<(), String> {
        self.refresh_external()?;
        let path = Path::new(&self.path);
        let _guard = lock_shared_vault(path)?;
        let before = backup::read_limited(path)?;
        if vault_file::open(&before, &self.key)? != self.vault {
            return Err("The vault changed. Try again.".into());
        }
        let (after, key) = vault_file::rotate(&before, &self.key, words, reuse)?;
        let next = vault_file::open(&after, &key)?;
        crypto::replace_vault_key(&before, &self.key, &after, key.clone(),
            archive_key, || replace_vault(path, &after))?;
        self.key = *key;
        self.vault = next.clone();
        self.base = next;
        Ok(())
    }

    fn adopt_rotated(&mut self, baseline: Option<&[u8]>, remote: &[u8], new_key: vault_file::VaultKey,
                     archive: &[u8; 32], read_only: bool) -> Result<(), String> {
        let path = Path::new(&self.path);
        let _guard = lock_shared_vault(path)?;
        let before = backup::read_limited(path)?;
        let after = vault_file::merge_rekeyed(baseline, &before, remote, &self.key, &new_key, read_only)?;
        let next = vault_file::open(&after, &new_key)?;
        crypto::replace_vault_key(&before, &self.key, &after, new_key.clone(), archive,
            || replace_vault(path, &after))?;
        self.key = *new_key;
        self.vault = next.clone();
        self.base = next;
        Ok(())
    }

    fn protection(&self) -> serde_json::Value {
        serde_json::json!({
            "recovery": self.vault.recovery.is_some(),
        })
    }

    fn save(&mut self, edited_entry_id: Option<&str>) -> Result<(), String> {
        let path = Path::new(&self.path);
        let _guard = lock_shared_vault(path)?;
        let bytes = std::fs::read(path).map_err(|e| format!("Could not read the vault before saving: {e}"))?;
        let disk = crypto::open_with_key(&bytes, &self.key)?;
        if disk != self.base {
            self.vault = model::merge_vault_versions(&self.base, &self.vault, &disk);
        }
        if let Some(entry) = edited_entry_id.and_then(|id| self.vault.find(id)) {
            self.vault.check_passkey_duplicates(entry)?;
        }
        self.save_to(path)?;
        self.base = self.vault.clone();
        Ok(())
    }

    fn save_to(&self, path: &Path) -> Result<(), String> {
        let bytes = crypto::seal_with_key(&self.vault, &self.key, &self.salt)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Could not create the vault folder: {e}"))?;
        }
        replace_vault(path, &bytes)
    }

    fn refresh_external(&mut self) -> Result<(), String> {
        let _guard = lock_shared_vault(Path::new(&self.path))?;
        let bytes = std::fs::read(&self.path).map_err(|e| format!("Could not read the vault: {e}"))?;
        let disk = crypto::open_with_key(&bytes, &self.key)?;
        if disk != self.base {
            let merged = model::merge_vault_versions(&self.base, &self.vault, &disk);
            self.vault = merged;
            if self.vault != disk {
                self.save_to(Path::new(&self.path))?;
            }
            self.base = self.vault.clone();
        }
        Ok(())
    }


}

#[no_mangle]
pub extern "C" fn sifra_string_free(text: *mut c_char) {
    if text.is_null() {
        return;
    }
    unsafe {
        drop(CString::from_raw(text));
    }
}

#[no_mangle]
pub extern "C" fn sifra_last_error() -> *const c_char {
    // The string lives in this thread until the next error, which is the
    // documented contract.
    thread_local! {
        static SLOT: std::cell::RefCell<CString> =
            std::cell::RefCell::new(CString::new("").unwrap());
    }
    SLOT.with(|slot| {
        let message = last_error_copy();
        *slot.borrow_mut() =
            CString::new(message).unwrap_or_else(|_| CString::new("Error").unwrap());
        slot.borrow().as_ptr()
    })
}

#[no_mangle]
pub extern "C" fn sifra_core_version() -> *const c_char {
    c"0.1.0".as_ptr()
}

#[no_mangle]
pub extern "C" fn sifra_vault_exists(path: *const c_char) -> bool {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let Ok(path) = (unsafe { str_arg(path) }) else {
            return false;
        };
        std::fs::read(path)
            .map(|bytes| crypto::looks_like_vault(&bytes))
            .unwrap_or(false)
    }));
    result.unwrap_or(false)
}

#[no_mangle]
pub extern "C" fn sifra_vault_create(
    path: *const c_char,
    password: *const c_char,
    preview: bool,
    words: *const c_char,
) -> *mut c_char {
    match catch_unwind(AssertUnwindSafe(|| {
        let path = unsafe { str_arg(path) }?;
        let password = unsafe { str_arg(password) }?;
        let vault = if preview {
            Vault::demo()
        } else {
            Vault::empty()
        };
        let recovery = if preview { None } else {
            Some(vault_file::RecoverySecret::parse(unsafe { str_arg(words) }?)?)
        };
        create_encrypted_vault(Path::new(path), password, &vault, recovery.as_ref())
    })) {
        Ok(Ok(())) => ok_json(serde_json::json!({ "created": true })),
        Ok(Err(message)) => err_json(message),
        Err(_) => err_json("The vault could not be created."),
    }
}

fn create_encrypted_vault(file: &Path, password: &str, vault: &Vault, recovery: Option<&vault_file::RecoverySecret>) -> Result<(), String> {
    if password.chars().count() < 8 {
        return Err("Use at least 8 characters for your master password.".into());
    }
    if file.exists() { return Err("A file with that vault name already exists. Choose a different name.".into()); }
    let (bytes, _, _) = crypto::create_protected(vault, password, recovery)?;
    write_new_vault(file, &bytes)
}

fn write_new_vault(file: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = file.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("Could not create the vault folder: {e}"))?;
    }
    let mut output = std::fs::OpenOptions::new().write(true).create_new(true).open(file)
        .map_err(|error| {
            if error.kind() == ErrorKind::AlreadyExists {
                "A file with that vault name already exists. Choose a different name.".to_string()
            } else {
                format!("Could not create the vault: {error}")
            }
        })?;
    if let Err(error) = output.write_all(bytes) {
        drop(output);
        let _ = std::fs::remove_file(file);
        return Err(format!("Could not write the vault: {error}"));
    }
    Ok(())
}

#[no_mangle]
pub extern "C" fn sifra_create_registered(
    key: *const u8, len: usize, path: *const c_char, import: *const c_char, words: *const c_char,
) -> *mut c_char {
    let result = (|| {
        let key = unsafe { key_input(key, len) }?;
        let path = Path::new(unsafe { str_arg(path) }?);
        if path.exists() { return Err("A file with that vault name already exists.".into()); }
        let (vault, report) = if import.is_null() {
            (Vault::empty(), Vec::new())
        } else {
            let (vault, summary) = entry_import::read(Path::new(unsafe { str_arg(import) }?))?;
            (vault, summary.report())
        };
        let recovery = vault_file::RecoverySecret::parse(unsafe { str_arg(words) }?)?;
        let bytes = crypto::create_protected_with_archive_key(&vault, key, Some(&recovery))?;
        write_new_vault(path, &bytes)?;
        Ok::<_, String>(report)
    })();
    match result { Ok(report) => ok_json(serde_json::json!(report)), Err(error) => err_json(error) }
}

#[no_mangle]
pub extern "C" fn sifra_create_from_entries(
    path: *const c_char, words: *const c_char, json: *const u8, json_len: usize,
    key: *const u8, key_len: usize, password: *const c_char,
) -> *mut c_char {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if json.is_null() || json_len > entry_import::IMPORT_LIMIT as usize {
            return Err("Invalid or oversized credential transfer.".into());
        }
        let json = unsafe { std::slice::from_raw_parts(json, json_len) };
        let entries: Vec<Entry> = serde_json::from_slice(json)
            .map_err(|_| "Could not read the transferred entries.")?;
        if entries.is_empty() {
            return Err("No supported credentials to import.".into());
        }
        let mut vault = Vault::empty();
        let mut ids = std::collections::HashSet::new();
        for mut entry in entries {
            if !ids.insert(entry.id.clone()) {
                return Err("The transfer contains duplicate entry identifiers.".into());
            }
            entry.normalize_tags();
            entry.normalize_sections();
            entry.validate_totp()?;
            for passkey in &entry.passkeys {
                markdown::validate_passkey(passkey)?;
            }
            vault.check_passkey_duplicates(&entry)?;
            vault.entries.push(entry);
        }
        let path = Path::new(unsafe { str_arg(path) }?);
        let recovery = vault_file::RecoverySecret::parse(unsafe { str_arg(words) }?)?;
        if key.is_null() {
            create_encrypted_vault(path, unsafe { str_arg(password) }?, &vault, Some(&recovery))
        } else {
            let key = unsafe { key_input(key, key_len) }?;
            let bytes = crypto::create_protected_with_archive_key(&vault, key, Some(&recovery))?;
            write_new_vault(path, &bytes)
        }
    }));
    match result {
        Ok(Ok(())) => ok_json(serde_json::Value::Bool(true)),
        Ok(Err(error)) => err_json(error),
        Err(_) => err_json("Could not import the transferred credentials."),
    }
}

#[no_mangle]
pub extern "C" fn sifra_vault_import_entries(
    path: *const c_char,
    password: *const c_char,
    source: *const c_char,
    words: *const c_char,
) -> *mut c_char {
    match catch_unwind(AssertUnwindSafe(|| {
        let path = Path::new(unsafe { str_arg(path) }?);
        let password = unsafe { str_arg(password) }?;
        let source = Path::new(unsafe { str_arg(source) }?);
        let (vault, summary) = entry_import::read(source)?;
        let recovery = vault_file::RecoverySecret::parse(unsafe { str_arg(words) }?)?;
        create_encrypted_vault(path, password, &vault, Some(&recovery))?;
        Ok::<_, String>(summary.report().join(" "))
    })) {
        Ok(Ok(summary)) => ok_json(serde_json::Value::String(summary)),
        Ok(Err(message)) => err_json(message),
        Err(_) => err_json("The export could not be imported."),
    }
}

fn open_session(path: &str, password: &str, words: Option<&str>) -> Result<SifraSession, String> {
    let bytes = std::fs::read(path).map_err(|error| format!("Could not read the vault: {error}"))?;
    let (vault, key, salt) = match words.filter(|words| !words.trim().is_empty()) {
        Some(words) => crypto::enroll_recovery(&bytes, words, password)?,
        None => crypto::open(&bytes, password)?,
    };
    Ok(SifraSession {
        base: vault.clone(),
        vault,
        key,
        salt,
        path: path.to_owned(),
    })
}

fn session_result(open: impl FnOnce() -> Result<SifraSession, String>) -> *mut SifraSession {
    match catch_unwind(AssertUnwindSafe(open)) {
        Ok(Ok(session)) => Box::into_raw(Box::new(session)),
        Ok(Err(message)) => {
            set_error(message);
            std::ptr::null_mut()
        }
        Err(_) => {
            set_error("The vault could not be opened.");
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "C" fn sifra_vault_unlock(
    path: *const c_char, password: *const c_char,
) -> *mut SifraSession {
    session_result(|| open_session(unsafe { str_arg(path) }?, unsafe { str_arg(password) }?, None))
}

#[no_mangle]
pub extern "C" fn sifra_vault_recover(
    path: *const c_char, password: *const c_char, words: *const c_char,
) -> *mut SifraSession {
    session_result(|| open_session(
        unsafe { str_arg(path) }?, unsafe { str_arg(password) }?,
        Some(unsafe { str_arg(words) }?),
    ))
}

fn open_archive_session(path: &str, archive_key: &[u8; 32], words: Option<&str>) -> Result<SifraSession, String> {
    let bytes = std::fs::read(path).map_err(|error| error.to_string())?;
    let (vault, key, salt) = crypto::open_with_archive_key(&bytes, archive_key, words)?;
    Ok(SifraSession { base: vault.clone(), vault, key, salt, path: path.to_owned() })
}

#[no_mangle]
pub extern "C" fn sifra_device_unlock_key(password: *const c_char) -> *mut c_char {
    use base64::Engine;
    let result = (|| crypto::archive_key(unsafe { str_arg(password) }?))();
    match result {
        Ok(key) => ok_json(serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode(key.as_ref()))),
        Err(error) => err_json(error),
    }
}

#[no_mangle]
pub extern "C" fn sifra_unlock_with_device_key(path: *const c_char, key: *const u8, len: usize, words: *const c_char) -> *mut SifraSession {
    session_result(|| {
        let words = if words.is_null() { None } else { Some(unsafe { str_arg(words) }?) };
        open_archive_session(unsafe { str_arg(path) }?, unsafe { key_input(key, len) }?, words)
    })
}

#[no_mangle]
pub extern "C" fn sifra_session_free(session: *mut SifraSession) {
    if session.is_null() {
        return;
    }
    unsafe {
        let mut boxed = Box::from_raw(session);
        boxed.key = [0u8; 32];
        drop(boxed);
    }
}

fn vault_entries_json(vault: &Vault) -> serde_json::Value {
    let result = serde_json::json!({ "schema": vault.schema, "entries": &vault.entries });
    #[cfg(target_os = "android")]
    let result = {
        let mut result = result;
        let subtitles: serde_json::Map<String, serde_json::Value> = vault.entries.iter()
            .map(|entry| (entry.id.clone(), entry.subtitle().into()))
            .collect();
        result["subtitles"] = subtitles.into();
        result
    };
    result
}

#[no_mangle]
pub extern "C" fn sifra_vault_json(session: *mut SifraSession) -> *mut c_char {
    if session.is_null() {
        return err_json("The vault is locked.");
    }
    let session = unsafe { &*session };
    ok_json(vault_entries_json(&session.vault))
}

#[no_mangle]
pub extern "C" fn sifra_vault_refresh(session: *mut SifraSession) -> *mut c_char {
    if session.is_null() { return err_json("The vault is locked."); }
    match catch_unwind(AssertUnwindSafe(|| {
        let session = unsafe { &mut *session };
        session.refresh_external()?;
        Ok::<_, String>(vault_entries_json(&session.vault))
    })) {
        Ok(Ok(vault)) => ok_json(vault),
        Ok(Err(message)) => err_json(message),
        Err(_) => err_json("The vault could not be refreshed."),
    }
}

#[no_mangle]
pub extern "C" fn sifra_vault_merge_remote(
    session: *mut SifraSession,
    base_ptr: *const u8,
    base_len: usize,
    remote_ptr: *const u8,
    remote_len: usize,
) -> *mut c_char {
    if session.is_null() || base_ptr.is_null() || remote_ptr.is_null() {
        return err_json("The cloud copies could not be compared.");
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let base_bytes = unsafe { std::slice::from_raw_parts(base_ptr, base_len) };
        let remote_bytes = unsafe { std::slice::from_raw_parts(remote_ptr, remote_len) };
        let session = unsafe { &mut *session };
        session.refresh_external()?;
        let base = crypto::open_with_key(base_bytes, &session.key)?;
        let remote = crypto::open_with_key(remote_bytes, &session.key)?;
        if base.vault_id != session.vault.vault_id || remote.vault_id != session.vault.vault_id {
            return Err("The cloud copy belongs to a different vault.".into());
        }
        let local = vault_file::seal(&session.vault, &session.key, session.vault.recovery.as_ref())?;
        let bytes = vault_file::merge_remote(base_bytes, &local, remote_bytes, &session.key)?;
        let merged = vault_file::open(&bytes, &session.key)?;
        let previous = std::mem::replace(&mut session.vault, merged);
        if let Err(error) = session.save(None) {
            session.vault = previous;
            return Err(error);
        }
        Ok::<_, String>(vault_entries_json(&session.vault))
    })) {
        Ok(Ok(vault)) => ok_json(vault),
        Ok(Err(message)) => err_json(message),
        Err(_) => err_json("The cloud copies could not be merged."),
    }
}

#[no_mangle]
pub extern "C" fn sifra_vault_remote_key_changed(
    session: *const SifraSession, bytes: *const u8, len: usize,
) -> *mut c_char {
    let result = (|| {
        let session = unsafe { session.as_ref() }.ok_or("Unlock Sifra first.")?;
        if bytes.is_null() { return Err("The cloud vault is empty.".into()); }
        let bytes = unsafe { std::slice::from_raw_parts(bytes, len) };
        if vault_file::header(bytes)?.0 != session.vault.vault_id {
            return Err("The cloud copy belongs to a different vault.".into());
        }
        vault_file::has_different_key(bytes, &session.key)
    })();
    match result { Ok(changed) => ok_json(serde_json::Value::Bool(changed)), Err(error) => err_json(error) }
}

#[no_mangle]
pub extern "C" fn sifra_vault_adopt_rotated(
    session: *mut SifraSession, base: *const u8, base_len: usize, remote: *const u8, remote_len: usize,
    archive: *const u8, key_len: usize, read_only: bool, words: *const c_char,
    pair: *mut pairing::Pairing, reply: *const c_char, now_ms: u64,
) -> *mut c_char {
    let result = (|| {
        let session = unsafe { session.as_mut() }.ok_or("Unlock Sifra first.")?;
        let archive = unsafe { key_input(archive, key_len) }?;
        if remote.is_null() { return Err("The cloud vault is empty.".into()); }
        let remote = unsafe { std::slice::from_raw_parts(remote, remote_len) };
        let baseline = (!base.is_null()).then(|| unsafe { std::slice::from_raw_parts(base, base_len) });
        let new_key = if let Some(pair) = unsafe { pair.as_mut() } {
            pair.accept(unsafe { str_arg(reply) }?, remote, now_ms)?
        } else {
            vault_file::RecoverySecret::parse(unsafe { str_arg(words) }?)?.recover(remote)?
        };
        session.adopt_rotated(baseline, remote, new_key, archive, read_only)?;
        Ok::<_, String>(vault_entries_json(&session.vault))
    })();
    match result { Ok(entries) => ok_json(entries), Err(error) => err_json(error) }
}

#[no_mangle]
pub extern "C" fn sifra_vault_header_status(bytes: *const u8, len: usize) -> *mut c_char {
    if bytes.is_null() { return err_json("The cloud vault is empty."); }
    match vault_file::header(unsafe { std::slice::from_raw_parts(bytes, len) }) {
        Ok(_) => ok_json(serde_json::Value::Bool(true)),
        Err(error) => err_json(error),
    }
}

#[no_mangle]
pub extern "C" fn sifra_vault_identity_prefix_size() -> usize {
    vault_file::VAULT_IDENTITY_PREFIX
}

#[no_mangle]
pub extern "C" fn sifra_vault_identity(bytes: *const u8, length: usize) -> *mut c_char {
    if bytes.is_null() { return std::ptr::null_mut(); }
    let bytes = unsafe { std::slice::from_raw_parts(bytes, length) };
    crypto::vault_id(bytes).map_or(std::ptr::null_mut(), |id| c_string(id.to_owned()))
}

#[no_mangle]
pub extern "C" fn sifra_vault_protection(session: *const SifraSession) -> *mut c_char {
    match unsafe { session.as_ref() } {
        Some(session) => ok_json(session.protection()),
        None => err_json("Unlock Sifra first."),
    }
}

#[no_mangle]
pub extern "C" fn sifra_vault_change_protection(
    session: *mut SifraSession, words: *const c_char, reuse: bool,
    archive_key: *const u8, key_len: usize,
) -> *mut c_char {
    let result = (|| {
        let session = unsafe { session.as_mut() }.ok_or("Unlock Sifra first.")?;
        let words = if words.is_null() { None } else { Some(unsafe { str_arg(words)? }) };
        let key = unsafe { key_input(archive_key, key_len)? };
        session.change_protection(words, reuse, key)
    })();
    match result { Ok(()) => ok_json(serde_json::json!(true)), Err(error) => err_json(error) }
}

#[no_mangle]
pub extern "C" fn sifra_session_identity(session: *const SifraSession) -> *mut c_char {
    if session.is_null() { return std::ptr::null_mut(); }
    c_string(unsafe { &*session }.vault.vault_id.clone())
}

#[no_mangle]
pub extern "C" fn sifra_vault_choose_copy(
    session: *mut SifraSession, bytes: *const u8, length: usize, use_remote: bool,
) -> *mut c_char {
    if session.is_null() || bytes.is_null() { return err_json("Unlock the vault first."); }
    let result = (|| {
        let session = unsafe { &mut *session };
        let bytes = unsafe { std::slice::from_raw_parts(bytes, length) };
        session.refresh_external()?;
        let remote = crypto::open_with_key(bytes, &session.key)?;
        if remote.vault_id != session.vault.vault_id {
            return Err("The cloud file belongs to a different vault.".into());
        }
        let prior = session.vault.clone();
        if use_remote {
            session.vault = remote;
            if session.vault.recovery.is_none() {
                session.vault.recovery = prior.recovery;
            }
        } else if session.vault.recovery.is_none() {
            session.vault.recovery = remote.recovery;
        }
        if let Err(error) = session.save(None) {
            session.vault = prior;
            return Err(error);
        }
        Ok::<_, String>(vault_entries_json(&session.vault))
    })();
    match result { Ok(vault) => ok_json(vault), Err(error) => err_json(error) }
}

#[no_mangle]
pub extern "C" fn sifra_vault_retarget(session: *mut SifraSession, path: *const c_char) -> *mut c_char {
    if session.is_null() {
        return err_json("The vault is locked.");
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let path = unsafe { str_arg(path) }?;
        let session = unsafe { &mut *session };
        let bytes = std::fs::read(path).map_err(|e| format!("Could not read the exported vault: {e}"))?;
        let vault = crypto::open_with_key(&bytes, &session.key)?;
        if vault != session.vault {
            return Err("The exported file does not match the open vault.".to_string());
        }
        session.path = path.to_string();
        session.base = vault;
        Ok::<(), String>(())
    })) {
        Ok(Ok(())) => ok_json(serde_json::json!({ "retargeted": true })),
        Ok(Err(message)) => err_json(message),
        Err(_) => err_json("The exported vault could not be opened at its new location."),
    }
}

#[no_mangle]
pub extern "C" fn sifra_website_origin(website: *const c_char) -> *mut c_char {
    let origin = unsafe { str_arg(website) }.ok().and_then(favicon::origin);
    origin.map_or(std::ptr::null_mut(), |origin| c_string(origin.to_string()))
}

#[no_mangle]
pub extern "C" fn sifra_website_icon(website: *const c_char) -> *mut c_char {
    use base64::Engine;
    let icon = unsafe { str_arg(website) }.ok().and_then(favicon::fetch);
    icon.map_or(std::ptr::null_mut(), |icon| c_string(base64::engine::general_purpose::STANDARD.encode(icon)))
}

#[no_mangle]
pub extern "C" fn sifra_totp(value: *const c_char, now: u64, validate_only: bool) -> *mut c_char {
    let result = unsafe { str_arg(value) }.ok()
        .and_then(model::TotpConfig::decode)
        .and_then(|config| {
            if validate_only {
                return config.is_valid().then(|| serde_json::json!({ "code": "", "remaining": 0 }));
            }
            Some(serde_json::json!({
                "code": model::totp_code(&config, now)?,
                "remaining": config.remaining(now)?,
            }))
        });
    match result {
        Some(data) => ok_json(data),
        None => err_json("Check the Base32 key and code parameters."),
    }
}

#[no_mangle]
pub extern "C" fn sifra_entry_blank() -> *mut c_char {
    match serde_json::to_value(Entry::blank()) {
        Ok(value) => ok_json(value),
        Err(e) => err_json(e.to_string()),
    }
}

#[no_mangle]
pub extern "C" fn sifra_entry_duplicate(
    entry_json: *const c_char,
    include_values: bool,
) -> *mut c_char {
    match catch_unwind(AssertUnwindSafe(|| {
        let text = unsafe { str_arg(entry_json) }?;
        let entry: Entry = serde_json::from_str(text).map_err(|e| e.to_string())?;
        serde_json::to_value(entry.duplicate(include_values)).map_err(|e| e.to_string())
    })) {
        Ok(Ok(entry)) => ok_json(entry),
        Ok(Err(message)) => err_json(message),
        Err(_) => err_json("That entry could not be duplicated."),
    }
}

#[no_mangle]
pub extern "C" fn sifra_entry_save(
    session: *mut SifraSession,
    entry_json: *const c_char,
) -> *mut c_char {
    if session.is_null() {
        return err_json("The vault is locked.");
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let text = unsafe { str_arg(entry_json) }?;
        let mut entry: Entry =
            serde_json::from_str(text).map_err(|e| format!("That entry could not be read: {e}"))?;
        entry.title = entry.title.trim().to_string();
        if entry.title.is_empty() {
            entry.title = "Untitled".to_string();
        }
        entry.updated_at = model::now_secs();
        entry.normalize_tags();
        entry.normalize_sections();
        entry.prune_empty_fields();
        entry.validate_totp()?;
        let session = unsafe { &mut *session };
        let previous = session.vault.clone();
        session.vault.upsert(entry.clone());
        if let Err(error) = session.save(Some(&entry.id)) {
            session.vault = previous;
            return Err(error);
        }
        Ok::<Entry, String>(entry)
    })) {
        Ok(Ok(entry)) => match serde_json::to_value(entry) {
            Ok(value) => ok_json(value),
            Err(e) => err_json(e.to_string()),
        },
        Ok(Err(message)) => err_json(message),
        Err(_) => err_json("That entry could not be saved."),
    }
}

#[no_mangle]
pub extern "C" fn sifra_entry_move(
    source: *mut SifraSession,
    destination: *mut SifraSession,
    id: *const c_char,
) -> *mut c_char {
    move_session_entries(source, destination, || Ok(vec![unsafe { str_arg(id) }?.to_owned()]))
}

#[no_mangle]
pub extern "C" fn sifra_entries_move(
    source: *mut SifraSession,
    destination: *mut SifraSession,
    ids: *const c_char,
) -> *mut c_char {
    move_session_entries(source, destination, || entry_ids(ids))
}

fn entry_ids(json: *const c_char) -> Result<Vec<String>, String> {
    serde_json::from_str(unsafe { str_arg(json) }?).map_err(|_| "Invalid entry selection.".into())
}

fn move_session_entries(
    source: *mut SifraSession,
    destination: *mut SifraSession,
    ids: impl FnOnce() -> Result<Vec<String>, String>,
) -> *mut c_char {
    if source.is_null() || destination.is_null() || source == destination {
        return err_json("Open two different vaults first.");
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let ids = ids()?;
        let source = unsafe { &mut *source };
        let destination = unsafe { &mut *destination };
        let source_path = Path::new(&source.path);
        let destination_path = Path::new(&destination.path);
        if source.vault.vault_id == destination.vault.vault_id || source_path == destination_path {
            return Err("Choose a different vault.".into());
        }
        let entries = ids.iter().map(|id| {
            source.vault.find(id).cloned().ok_or("A selected entry is unavailable.")
        }).collect::<Result<Vec<_>, _>>()?;
        let (first, second) = if source_path < destination_path {
            (source_path, destination_path)
        } else {
            (destination_path, source_path)
        };
        let _first_lock = lock_shared_vault(first)?;
        let _second_lock = lock_shared_vault(second)?;
        let source_bytes = std::fs::read(source_path).map_err(|error| error.to_string())?;
        let destination_bytes = std::fs::read(destination_path).map_err(|error| error.to_string())?;
        let mut source_vault = crypto::open_with_key(&source_bytes, &source.key)?;
        let mut destination_vault = crypto::open_with_key(&destination_bytes, &destination.key)?;
        if source_vault.vault_id != source.vault.vault_id || destination_vault.vault_id != destination.vault.vault_id {
            return Err("A vault file changed. Reopen it and try again.".into());
        }
        let replace = |session: &SifraSession, expected: &[u8], vault: &Vault| {
            let path = Path::new(&session.path);
            let bytes = crypto::seal_with_key(vault, &session.key, &session.salt)?;
            if std::fs::read(path).ok().as_deref() != Some(expected) {
                return Err("The vault changed during the move.".to_string());
            }
            replace_vault(path, &bytes)
        };
        let result = model::move_entries(
            &entries, &mut source_vault, &mut destination_vault,
            |vault| replace(destination, &destination_bytes, vault),
            |vault| replace(source, &source_bytes, vault),
        );
        source.base = source_vault.clone();
        source.vault = source_vault;
        destination.base = destination_vault.clone();
        destination.vault = destination_vault;
        result
    }));
    match result {
        Ok(Ok(())) => ok_json(serde_json::json!({})),
        Ok(Err(message)) => err_json(message),
        Err(_) => err_json("The entry move could not be completed."),
    }
}

#[no_mangle]
pub extern "C" fn sifra_entry_delete(session: *mut SifraSession, id: *const c_char) -> *mut c_char {
    trash_session_entries(session, || Ok(vec![unsafe { str_arg(id) }?.to_owned()]))
}

#[no_mangle]
pub extern "C" fn sifra_entries_delete(session: *mut SifraSession, ids: *const c_char) -> *mut c_char {
    trash_session_entries(session, || entry_ids(ids))
}

fn trash_session_entries(
    session: *mut SifraSession,
    ids: impl FnOnce() -> Result<Vec<String>, String>,
) -> *mut c_char {
    if session.is_null() {
        return err_json("The vault is locked.");
    }
    match catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        let ids = ids()?;
        let session = unsafe { &mut *session };
        if ids.is_empty() { return Ok(()); }
        let path = Path::new(&session.path);
        let _lock = lock_shared_vault(path)?;
        let bytes = std::fs::read(path).map_err(|error| error.to_string())?;
        let mut vault = crypto::open_with_key(&bytes, &session.key)?;
        if vault.vault_id != session.vault.vault_id {
            return Err("The vault file changed. Reopen it and try again.".into());
        }
        let entries = ids.iter().map(|id| {
            vault.find(id).ok_or("A selected entry is unavailable.")
        }).collect::<Result<Vec<_>, _>>()?;
        for entry in entries {
            trash::stage(&vault.vault_id, &session.key, entry)?;
        }
        let ids: std::collections::HashSet<_> = ids.iter().map(String::as_str).collect();
        vault.entries.retain(|entry| !ids.contains(entry.id.as_str()));
        let updated = crypto::seal_with_key(&vault, &session.key, &session.salt)?;
        if std::fs::read(path).ok().as_deref() != Some(bytes.as_slice()) {
            return Err("The vault changed during the operation. Try again.".into());
        }
        replace_vault(path, &updated)?;
        session.base = vault.clone();
        session.vault = vault;
        Ok(())
    })) {
        Ok(Ok(())) => ok_json(serde_json::json!({ "deleted": true })),
        Ok(Err(message)) => err_json(message),
        Err(_) => err_json("That entry could not be deleted."),
    }
}

#[no_mangle]
pub extern "C" fn sifra_trash_entries(session: *mut SifraSession) -> *mut c_char {
    let result = (|| {
        let session = unsafe { session.as_ref() }.ok_or("The vault is locked.")?;
        let contents = trash::list(&session.vault, &session.key)?;
        serde_json::to_value(contents).map_err(|error| error.to_string())
    })();
    match result { Ok(items) => ok_json(items), Err(error) => err_json(error) }
}

#[no_mangle]
pub extern "C" fn sifra_trash_update(session: *mut SifraSession, id: *const c_char, restore: bool) -> *mut c_char {
    let result = (|| {
        let id = unsafe { str_arg(id) }?;
        let session = unsafe { session.as_mut() }.ok_or("The vault is locked.")?;
        if !restore {
            let bytes = std::fs::read(&session.path).map_err(|error| error.to_string())?;
            let disk = crypto::open_with_key(&bytes, &session.key)?;
            if disk.vault_id != session.vault.vault_id { return Err("The vault changed.".into()); }
            if disk.find(id).is_some() { return Err("This entry is already in the vault.".into()); }
            trash::read(&disk.vault_id, &session.key, id)?;
            trash::remove(&disk.vault_id, id)?;
            return Ok(None);
        }
        session.refresh_external()?;
        if session.vault.find(id).is_some() {
            return Err("This entry is already in the vault.".into());
        }
        let entry = trash::read(&session.vault.vault_id, &session.key, id)?;
        let previous = session.vault.clone();
        session.vault.upsert(entry);
        if let Err(error) = session.save(None) {
            session.vault = previous;
            return Err(error);
        }
        Ok(trash::remove(&session.vault.vault_id, id).err())
    })();
    match result {
        Ok(warning) => ok_json(serde_json::json!({ "warning": warning })),
        Err(error) => err_json(error),
    }
}

#[no_mangle]
pub extern "C" fn sifra_trash_empty(session: *mut SifraSession, readable: usize, unreadable: usize) -> *mut c_char {
    let result = (|| {
        let session = unsafe { session.as_ref() }.ok_or("The vault is locked.")?;
        let path = Path::new(&session.path);
        let _lock = lock_shared_vault(path)?;
        let bytes = backup::read_limited(path)?;
        let vault = crypto::open_with_key(&bytes, &session.key)?;
        if vault.vault_id != session.vault.vault_id { return Err("The vault changed.".into()); }
        trash::empty(&vault, &session.key, readable, unreadable)
    })();
    match result { Ok(()) => ok_json(serde_json::json!(true)), Err(error) => err_json(error) }
}

#[no_mangle]
pub extern "C" fn sifra_trash_clear(vault_id: *const c_char) -> bool {
    unsafe { str_arg(vault_id) }.and_then(trash::clear_vault).is_ok()
}

#[no_mangle]
pub extern "C" fn sifra_nerd_format(entry_json: *const c_char) -> *mut c_char {
    match catch_unwind(AssertUnwindSafe(|| {
        let text = unsafe { str_arg(entry_json) }?;
        let entry: Entry =
            serde_json::from_str(text).map_err(|e| format!("That entry could not be read: {e}"))?;
        Ok::<String, String>(markdown::to_nerd(&entry))
    })) {
        Ok(Ok(text)) => ok_json(serde_json::Value::String(text)),
        Ok(Err(message)) => err_json(message),
        Err(_) => err_json("The text could not be prepared."),
    }
}

#[no_mangle]
pub extern "C" fn sifra_nerd_parse(
    text: *const c_char,
    previous_entry_json: *const c_char,
) -> *mut c_char {
    match catch_unwind(AssertUnwindSafe(|| {
        let text = unsafe { str_arg(text) }?;
        let previous = unsafe { str_arg(previous_entry_json) }?;
        let previous: Entry = serde_json::from_str(previous)
            .map_err(|e| format!("That entry could not be read: {e}"))?;
        markdown::from_nerd(text, &previous).map_err(|e| format!("Line {}: {}", e.line, e.message))
    })) {
        Ok(Ok(entry)) => match serde_json::to_value(entry) {
            Ok(value) => ok_json(value),
            Err(e) => err_json(e.to_string()),
        },
        Ok(Err(message)) => err_json(message),
        Err(_) => err_json("The text could not be read."),
    }
}

#[no_mangle]
pub extern "C" fn sifra_bytes_look_like_vault(bytes: *const u8, len: usize) -> bool {
    if bytes.is_null() || len == 0 {
        return false;
    }
    let slice = unsafe { std::slice::from_raw_parts(bytes, len) };
    crypto::looks_like_vault(slice)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    fn recovery_words() -> std::ffi::CString {
        cs(&vault_file::RecoverySecret::generate().unwrap().words())
    }

    fn cs(text: &str) -> CString {
        CString::new(text).unwrap()
    }

    fn read_json(ptr: *mut c_char) -> serde_json::Value {
        let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        sifra_string_free(ptr);
        serde_json::from_str(&text).unwrap()
    }

    #[test]
    fn password_generator_uses_only_the_configured_alphabet() {
        let symbols = cs("_?");
        let response = read_json(sifra_generate_password(24, false, false, false, symbols.as_ptr(), false));
        let password = response["data"]["value"].as_str().unwrap();
        assert_eq!(password.len(), 24);
        assert_eq!(response["data"]["strengthLevel"], 1);
        assert!(password.bytes().all(|symbol| b"_?".contains(&symbol)));

        let empty = cs("");
        let response = read_json(sifra_generate_password(20, true, true, false, empty.as_ptr(), false));
        assert_eq!(response["ok"], false);

        let response = read_json(sifra_generate_password(20, true, true, true, std::ptr::null(), false));
        assert!(response["data"]["value"].as_str().unwrap().bytes().all(|ch| ch.is_ascii_alphanumeric()));

        let invalid = cs(" x");
        let response = read_json(sifra_generate_password(20, true, true, false, invalid.as_ptr(), false));
        assert_eq!(response["ok"], false);
    }

    #[test]
    fn pronounceable_password_preserves_length_and_adds_suffixes_to_each_word() {
        let symbols = cs("#!");
        let response = read_json(sifra_generate_password(20, true, true, true, symbols.as_ptr(), true));
        let password = response["data"]["value"].as_str().unwrap();
        assert_eq!(password.len(), 20);
        let words: Vec<_> = password.split('-').collect();
        assert!(words.len() >= 2);
        for word in words {
            let word = word.as_bytes();
            assert!(word[0].is_ascii_uppercase());
            assert!(word[1..word.len() - 2].iter().all(u8::is_ascii_lowercase));
            assert!((b'2'..=b'9').contains(&word[word.len() - 2]));
            assert!(b"#!".contains(&word[word.len() - 1]));
        }

        let response = read_json(sifra_generate_password(20, false, false, true, symbols.as_ptr(), true));
        assert_eq!(response["ok"], false);
    }

    fn temp_path() -> String {
        std::env::temp_dir()
            .join(format!("sifra-core-{}.vault", rand::random::<u64>()))
            .to_string_lossy()
            .to_string()
    }

    #[test]
    fn native_ios_and_desktop_pairing_exchange_the_same_cloud_vault_key() {
        let path = temp_path();
        let original = Vault::empty();
        let key = [29; 32];
        let source = vault_file::seal(&original, &key, None).unwrap();
        let words = vault_file::RecoverySecret::generate().unwrap();
        let cloud = words.protect(&source, &key).unwrap();
        std::fs::write(&path, &cloud).unwrap();
        let password = cs("local iOS test password");
        let local = cs(&path);

        // These are the same Rust pairing calls the desktop UI uses.
        let mut desktop = pairing::Pairing::start(&cloud, 100).unwrap();
        let ios_sender = SifraSession {
            base: original.clone(),
            vault: original,
            key,
            salt: [0; 16],
            path: path.clone(),
        };
        let request = cs(&desktop.request());
        let reply = read_json(sifra_pairing_reply(&ios_sender, request.as_ptr()));
        let received = desktop.accept(reply["data"].as_str().unwrap(), &cloud, 101).unwrap();
        assert_eq!(*received, key);

        let ios_receiver = sifra_pairing_start(local.as_ptr(), 200, false);
        assert!(!ios_receiver.is_null());
        let request = sifra_pairing_request(ios_receiver);
        let reply_text = unsafe { CStr::from_ptr(request) }.to_str().unwrap();
        let reply = cs(&pairing::reply(reply_text, &cloud, &key).unwrap());
        sifra_string_free(request);
        let session = sifra_pairing_accept(ios_receiver, local.as_ptr(), reply.as_ptr(), password.as_ptr(), 201);
        assert!(!session.is_null());
        assert_eq!(unsafe { (*session).key }, key);
        sifra_session_free(session);
        sifra_pairing_free(ios_receiver);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn new_vaults_have_distinct_recovery_words_before_cloud_setup() {
        let first = temp_path();
        let second = temp_path();
        let password = cs("fixture vault password");
        let first_words = recovery_words();
        let second_words = recovery_words();
        for (path, words) in [(&first, &first_words), (&second, &second_words)] {
            let result = sifra_vault_create(cs(path).as_ptr(), password.as_ptr(), false, words.as_ptr());
            assert_eq!(read_json(result)["ok"], true);
        }
        let first_bytes = std::fs::read(&first).unwrap();
        let second_bytes = std::fs::read(&second).unwrap();
        assert_eq!(first_words.to_str().unwrap().split_whitespace().count(), 24);
        assert!(sifra_check_recovery(first_bytes.as_ptr(), first_bytes.len(), first_words.as_ptr()));
        assert!(sifra_check_recovery(second_bytes.as_ptr(), second_bytes.len(), second_words.as_ptr()));
        assert!(!sifra_check_recovery(second_bytes.as_ptr(), second_bytes.len(), first_words.as_ptr()));
        std::fs::remove_file(first).unwrap();
        std::fs::remove_file(second).unwrap();
    }

    #[test]
    fn entry_import_writes_an_encrypted_vault_and_preserves_the_export() {
        let json = br#"{
            "folders": [],
            "custom_icons": [],
            "items": [{"title":"Example","fields":[{"type":"password","label":"Password","value":"fixture-secret"}]}]
        }"#;
        let csv = b"Title,Password\nExample,fixture-secret\n";
        for content in [json.as_slice(), csv.as_slice()] {
            let source = temp_path();
            let destination = temp_path();
            std::fs::write(&source, content).unwrap();
            let words = recovery_words();
            let result = sifra_vault_import_entries(
                cs(&destination).as_ptr(), cs("fixture vault password").as_ptr(), cs(&source).as_ptr(), words.as_ptr(),
            );
            assert_eq!(read_json(result)["data"], "Imported 1 item.");
            let bytes = std::fs::read(&destination).unwrap();
            assert!(sifra_check_recovery(bytes.as_ptr(), bytes.len(), words.as_ptr()));
            let (vault, _, _) = crypto::open(&bytes, "fixture vault password").unwrap();
            assert_eq!(vault.entries[0].sections[0].fields[0].value, "fixture-secret");
            assert_eq!(std::fs::read(&source).unwrap(), content);
            for path in [source, destination] {
                std::fs::remove_file(path).unwrap();
            }
        }
    }

    #[test]
    fn credential_transfer_preserves_passkeys_and_rejects_duplicate_credentials() {
        let destination = temp_path();
        let path = cs(&destination);
        let password = cs("fixture vault password");
        let words = recovery_words();
        let mut entry = Entry::blank();
        entry.title = "Example".into();
        entry.passkeys.push(model::Passkey {
            credential_id: "AQID".into(),
            relying_party: "example.com".into(),
            user_name: "demo".into(),
            user_handle: "BAUG".into(),
            private_key: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [1; 32]),
        });
        let import = |entries: &[Entry]| {
            let json = serde_json::to_vec(entries).unwrap();
            read_json(sifra_create_from_entries(path.as_ptr(), words.as_ptr(), json.as_ptr(), json.len(),
                                                std::ptr::null(), 0, password.as_ptr()))
        };
        let mut other = Entry::blank();
        other.passkeys = entry.passkeys.clone();
        assert_eq!(import(&[entry.clone(), other])["ok"], false);
        assert!(!Path::new(&destination).exists());
        assert_eq!(import(std::slice::from_ref(&entry))["data"], true);
        let bytes = std::fs::read(&destination).unwrap();
        assert!(sifra_check_recovery(bytes.as_ptr(), bytes.len(), words.as_ptr()));
        let (vault, _, _) = crypto::open(&bytes, password.to_str().unwrap()).unwrap();
        assert_eq!(vault.entries, [entry]);
        std::fs::remove_file(destination).unwrap();
    }

    #[test]
    fn archive_password_change_preserves_vaults_without_a_vault_session() {
        let key = [61; 32];
        let id = cs("00112233445566778899aabbccddeeff");
        let initialized = sifra_rewrap_archive(id.as_ptr(), key.as_ptr(), key.len(), key.as_ptr(), 0, std::ptr::null());
        assert_eq!(read_json(initialized)["ok"], true);
        assert!(sifra_verify_device_key(key.as_ptr(), key.len()));
        let primary = temp_path();
        let other = temp_path();
        let primary_bytes = crypto::create_with_archive_key(&Vault::empty(), &key).unwrap();
        let other_bytes = crypto::create_with_archive_key(&Vault::empty(), &key).unwrap();
        std::fs::write(&primary, &primary_bytes).unwrap();
        std::fs::write(&other, &other_bytes).unwrap();
        let password = cs("fresh local master password");
        use base64::Engine;
        let response = read_json(sifra_rewrap_archive(std::ptr::null(), std::ptr::null(), 0, key.as_ptr(), key.len(), password.as_ptr()));
        let archive = base64::engine::general_purpose::STANDARD.decode(response["data"].as_str().unwrap()).unwrap();
        assert!(sifra_verify_device_key(archive.as_ptr(), archive.len()));
        let opened = sifra_unlock_with_device_key(cs(&other).as_ptr(), archive.as_ptr(), archive.len(), std::ptr::null());
        assert!(!opened.is_null());
        sifra_session_free(opened);
        assert!(crypto::open_with_archive_key(&other_bytes, &key, None).is_err());
        assert_eq!(std::fs::read(&primary).unwrap(), primary_bytes);
        assert_eq!(std::fs::read(&other).unwrap(), other_bytes);
        std::fs::remove_file(primary).unwrap();
        std::fs::remove_file(other).unwrap();
    }

    #[test]
    fn changing_the_local_password_keeps_all_vault_bytes_and_keys() {
        let first = temp_path();
        let second = temp_path();
        let old = cs("old local password");
        let new = cs("new local password");
        for path in [&first, &second] {
            assert_eq!(read_json(sifra_vault_create(cs(path).as_ptr(), old.as_ptr(), false, recovery_words().as_ptr()))["ok"], true);
        }
        let bytes = std::fs::read(&first).unwrap();
        let second_bytes = std::fs::read(&second).unwrap();
        let opened = sifra_vault_unlock(cs(&first).as_ptr(), old.as_ptr());
        assert!(!opened.is_null());
        let changed = sifra_change_archive_password(old.as_ptr(), new.as_ptr());
        assert_eq!(read_json(changed)["ok"], true);
        assert_eq!(std::fs::read(&first).unwrap(), bytes);
        assert_eq!(std::fs::read(&second).unwrap(), second_bytes);
        for path in [&first, &second] {
            assert!(sifra_vault_unlock(cs(path).as_ptr(), old.as_ptr()).is_null());
            let reopened = sifra_vault_unlock(cs(path).as_ptr(), new.as_ptr());
            assert!(!reopened.is_null());
            sifra_session_free(reopened);
            std::fs::remove_file(path).unwrap();
        }
        sifra_session_free(opened);
    }

    #[test]
    fn entry_save_rejects_a_passkey_already_saved_by_another_session() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let path = temp_path();
        let file = cs(&path);
        let password = cs("fixture vault password");
        assert_eq!(read_json(sifra_vault_create(file.as_ptr(), password.as_ptr(), false, recovery_words().as_ptr()))["ok"], true);
        let first = sifra_vault_unlock(file.as_ptr(), password.as_ptr());
        let second = sifra_vault_unlock(file.as_ptr(), password.as_ptr());
        assert!(!first.is_null() && !second.is_null());

        let save = |session, entry: &Entry| {
            read_json(sifra_entry_save(session, cs(&serde_json::to_string(entry).unwrap()).as_ptr()))
        };
        let mut source = Entry::blank();
        source.title = "Original".into();
        source.passkeys.push(model::Passkey {
            credential_id: STANDARD.encode([1; 32]),
            relying_party: "example.test".into(),
            user_name: "test-user".into(),
            user_handle: STANDARD.encode([2; 32]),
            private_key: STANDARD.encode([3; 32]),
        });
        assert_eq!(save(first, &source)["ok"], true);
        let saved = std::fs::read(&path).unwrap();

        let mut destination = Entry::blank();
        destination.passkeys = source.passkeys.clone();
        let duplicate = save(second, &destination);
        assert_eq!(duplicate["ok"], false);
        assert!(duplicate["error"].as_str().unwrap().contains("Original"));
        assert_eq!(std::fs::read(&path).unwrap(), saved);

        source.passkeys.clear();
        assert_eq!(save(first, &source)["ok"], true);
        assert_eq!(save(second, &destination)["ok"], true);
        let vault = read_json(sifra_vault_json(second));
        let entries = vault["data"]["entries"].as_array().unwrap();
        assert_eq!(entries.iter().map(|entry| entry["passkeys"].as_array().unwrap().len()).sum::<usize>(), 1);
        assert!(entries.iter().any(|entry| entry["id"] == destination.id && entry["passkeys"].as_array().unwrap().len() == 1));

        sifra_session_free(first);
        sifra_session_free(second);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn create_save_reopen_and_nerd_round_trip() {
        let path = temp_path();
        let password = "correct horse battery";
        let created = sifra_vault_create(cs(&path).as_ptr(), cs(password).as_ptr(), false, recovery_words().as_ptr());
        assert_eq!(read_json(created)["ok"], true);
        let before = std::fs::read(&path).unwrap();
        let duplicate = sifra_vault_create(cs(&path).as_ptr(), cs(password).as_ptr(), false, recovery_words().as_ptr());
        assert_eq!(read_json(duplicate)["ok"], false);
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(sifra_vault_exists(cs(&path).as_ptr()));

        let session = sifra_vault_unlock(cs(&path).as_ptr(), cs(password).as_ptr());
        assert!(!session.is_null());

        let vault = read_json(sifra_vault_json(session));
        let entries = vault["data"]["entries"].as_array().unwrap();
        assert!(entries.is_empty());

        let mut entry = Entry::blank();
        entry.title = "Renamed on iPhone".into();
        entry.sections.push(model::Section::new("Extra"));
        let saved = read_json(sifra_entry_save(
            session,
            cs(&serde_json::to_string(&entry).unwrap()).as_ptr(),
        ));
        assert_eq!(saved["ok"], true);

        let nerd = read_json(sifra_nerd_format(
            cs(&serde_json::to_string(&entry).unwrap()).as_ptr(),
        ));
        assert!(nerd["data"].as_str().unwrap().contains("Renamed on iPhone"));

        let parsed = read_json(sifra_nerd_parse(
            cs(nerd["data"].as_str().unwrap()).as_ptr(),
            cs(&serde_json::to_string(&entry).unwrap()).as_ptr(),
        ));
        assert_eq!(parsed["data"]["title"], "Renamed on iPhone");
        assert_eq!(parsed["data"]["sections"].as_array().unwrap().len(), 2);

        sifra_session_free(session);

        // The desktop format reopens what the phone wrote.
        let session = sifra_vault_unlock(cs(&path).as_ptr(), cs(password).as_ptr());
        let vault = read_json(sifra_vault_json(session));
        assert_eq!(vault["data"]["entries"][0]["title"], "Renamed on iPhone");
        sifra_session_free(session);

        let wrong = sifra_vault_unlock(cs(&path).as_ptr(), cs("wrong password").as_ptr());
        assert!(wrong.is_null());
        assert!(!sifra_last_error().is_null());

        std::fs::remove_file(path).ok();
    }

    #[test]
    fn move_reencrypts_selected_entries_in_the_destination_vault() {
        let source_path = temp_path();
        let destination_path = temp_path();
        let mut entry = Entry::blank();
        entry.title = "Original".into();
        entry.favorite = true;
        entry.sections[0].fields[1].value = "secret".into();
        let mut second = Entry::blank();
        second.title = "Second entry".into();
        let unselected = Entry::blank();

        let seal = |path: &str, vault: Vault| {
            let (bytes, key) = vault_file::create(&vault).unwrap();
            let salt = crypto::vault_identity_token(&bytes).unwrap();
            std::fs::write(path, bytes).unwrap();
            SifraSession { path: path.into(), key: *key, salt, base: vault.clone(), vault }
        };
        let mut source_vault = Vault::empty();
        source_vault.upsert(entry.clone());
        source_vault.upsert(second.clone());
        source_vault.upsert(unselected.clone());
        let mut source = seal(&source_path, source_vault);
        let mut destination = seal(&destination_path, Vault::empty());

        let invalid = cs(&serde_json::json!([entry.id, "missing"]).to_string());
        assert_eq!(read_json(sifra_entries_move(&mut source, &mut destination, invalid.as_ptr()))["ok"], false);
        assert!(source.vault.find(&entry.id).is_some());
        assert!(destination.vault.entries.is_empty());

        let ids = cs(&serde_json::json!([entry.id, second.id]).to_string());
        let result = read_json(sifra_entries_move(&mut source, &mut destination, ids.as_ptr()));
        assert_eq!(result["ok"], true);
        let source_disk = crypto::open_with_key(&std::fs::read(&source_path).unwrap(), &source.key).unwrap();
        let destination_disk = crypto::open_with_key(&std::fs::read(&destination_path).unwrap(), &destination.key).unwrap();
        assert_eq!(source_disk.entries, vec![unselected]);
        assert_eq!(destination_disk.entries, vec![second, entry]);
        std::fs::remove_file(source_path).unwrap();
        std::fs::remove_file(destination_path).unwrap();
    }

    #[test]
    fn trash_moves_only_the_selected_entries_after_validating_the_whole_selection() {
        let path = temp_path();
        let mut vault = Vault::empty();
        let entries = [Entry::blank(), Entry::blank(), Entry::blank()];
        for entry in &entries { vault.upsert(entry.clone()); }
        let (bytes, key) = vault_file::create(&vault).unwrap();
        let salt = crypto::vault_identity_token(&bytes).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        let mut session = SifraSession { path: path.clone(), key: *key, salt, base: vault.clone(), vault };

        let invalid = cs(&serde_json::json!([entries[0].id, "missing"]).to_string());
        assert_eq!(read_json(sifra_entries_delete(&mut session, invalid.as_ptr()))["ok"], false);
        assert_eq!(read_json(sifra_trash_entries(&mut session))["data"]["items"], serde_json::json!([]));
        assert_eq!(std::fs::read(&path).unwrap(), bytes);

        let ids = cs(&serde_json::json!([entries[0].id, entries[1].id]).to_string());
        assert_eq!(read_json(sifra_entries_delete(&mut session, ids.as_ptr()))["ok"], true);
        let disk = crypto::open_with_key(&std::fs::read(&path).unwrap(), &session.key).unwrap();
        assert_eq!(disk.entries, vec![entries[2].clone()]);
        assert_eq!(trash::list(&disk, &session.key).unwrap().items.len(), 2);
        for entry in &entries[..2] {
            assert_eq!(trash::read(&disk.vault_id, &session.key, &entry.id).unwrap(), *entry);
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn entry_delete_can_be_restored_or_permanently_deleted_from_trash() {
        let path = temp_path();
        let mut vault = Vault::empty();
        let mut entry = Entry::blank();
        entry.title = "Original".into();
        entry.sections[0].fields[1].value = "secret".into();
        vault.upsert(entry.clone());
        let (bytes, key) = vault_file::create(&vault).unwrap();
        let salt = crypto::vault_identity_token(&bytes).unwrap();
        std::fs::write(&path, bytes).unwrap();
        let mut session = SifraSession { path: path.clone(), key: *key, salt, base: vault.clone(), vault };
        let id = cs(&entry.id);

        assert_eq!(read_json(sifra_entry_delete(&mut session, id.as_ptr()))["ok"], true);
        let disk = crypto::open_with_key(&std::fs::read(&path).unwrap(), &session.key).unwrap();
        assert!(disk.entries.is_empty());
        let items = read_json(sifra_trash_entries(&mut session));
        assert_eq!(items["data"]["items"][0]["title"], entry.title);
        assert_eq!(read_json(sifra_trash_update(&mut session, id.as_ptr(), true))["ok"], true);
        assert_eq!(session.vault.find(&entry.id), Some(&entry));
        assert_eq!(read_json(sifra_entry_delete(&mut session, id.as_ptr()))["ok"], true);
        let before_permanent_delete = std::fs::read(&path).unwrap();
        assert_eq!(read_json(sifra_trash_update(&mut session, id.as_ptr(), false))["ok"], true);
        assert_eq!(std::fs::read(&path).unwrap(), before_permanent_delete);
        assert_eq!(read_json(sifra_trash_entries(&mut session))["data"]["items"], serde_json::json!([]));
        assert!(session.vault.entries.is_empty());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn identity_prefix_covers_vaults_with_cloud_recovery() {
        let vault = Vault::empty();
        let (bytes, key) = vault_file::create(&vault).unwrap();
        let words = vault_file::RecoverySecret::generate().unwrap();
        let protected = words.protect(&bytes, &key).unwrap();
        for bytes in [&bytes, &protected] {
            let prefix = &bytes[..sifra_vault_identity_prefix_size().min(bytes.len())];
            let identity = sifra_vault_identity(prefix.as_ptr(), prefix.len());
            assert!(!identity.is_null());
            assert_eq!(unsafe { CStr::from_ptr(identity) }.to_str().unwrap(), vault.vault_id);
            sifra_string_free(identity);
        }
    }
}
