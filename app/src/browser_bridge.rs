use eframe::egui;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
#[cfg(target_os = "macos")]
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux::{peer_is, trusted_browser};
#[cfg(target_os = "linux")]
pub use linux::device_locked;

pub const HOST: &str = "com.sifra.browser";
const EXTENSION_MANIFEST: &str = include_str!("../chrome/extension/manifest.json");
const FIREFOX_MANIFEST: &str = include_str!("../firefox/manifest.json");
const MAX_FRAME: usize = 768 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Request {
    Status,
    Open,
    Unlock {
        session_id: String,
        password: Option<Zeroizing<String>>,
    },
    Session {
        id: String,
        request: Box<Request>,
    },
    ChooseVault {
        vault: Option<String>,
    },
    List {
        origin: String,
    },
    #[cfg(target_os = "macos")]
    StartPasskey {
        origin: String,
        rp_id: String,
        challenge: String,
        allowed: Vec<String>,
    },
    #[cfg(target_os = "macos")]
    StartPasskeyRegistration {
        origin: String,
        rp_id: String,
        challenge: String,
        excluded: Vec<String>,
        user_name: String,
        user_handle: String,
    },
    #[cfg(target_os = "macos")]
    SearchPasskeyEntries {
        origin: String,
        id: String,
        vault: String,
        query: String,
        offset: usize,
    },
    #[cfg(target_os = "macos")]
    ApprovePasskey {
        origin: String,
        id: String,
        choice: usize,
    },
    #[cfg(target_os = "macos")]
    PasskeyStatus {
        origin: String,
        id: String,
    },
    #[cfg(target_os = "macos")]
    CancelPasskey {
        origin: String,
        id: String,
    },
    SearchEntries {
        query: String,
    },
    ManualEntry {
        vault: String,
        id: String,
    },
    ManualFill {
        origin: String,
        vault: String,
        id: String,
        section: String,
        revision: i64,
        fields: crate::browser_login::ManualFill,
    },
    SetEntryWebsite {
        origin: String,
        vault: String,
        id: String,
        section: String,
        revision: i64,
    },
    Fill {
        origin: String,
        vault: String,
        id: String,
    },
    Code {
        origin: String,
        vault: String,
        id: String,
    },
    ReviewLogin {
        origin: String,
        username: String,
        password: String,
    },
    SaveReviewedLogin {
        origin: String,
        vault: String,
        id: Option<String>,
        revision: Option<i64>,
        username: String,
        password: String,
    },
    Save {
        origin: String,
        vault: String,
        id: Option<String>,
        username: String,
        password: String,
        #[serde(default, rename = "usernameOnly")]
        username_only: bool,
    },
}

pub struct Message {
    pub request: Request,
    pub deadline: Instant,
    pub respond: SyncSender<Value>,
}

pub struct Inbox {
    _server: Server,
    pub messages: Receiver<Message>,
    pub screen_locked: Arc<AtomicBool>,
}

pub fn success(value: Value) -> Value {
    json!({"ok": true, "data": value})
}

pub fn failure(code: &str, message: impl AsRef<str>) -> Value {
    json!({"ok": false, "code": code, "error": message.as_ref()})
}

fn extension_origin() -> String {
    use base64::Engine as _;
    use sha2::{Digest, Sha256};

    let manifest: Value = serde_json::from_str(EXTENSION_MANIFEST).expect("bundled Chrome extension manifest");
    let key = manifest["key"].as_str().expect("bundled Chrome extension key");
    let public_key = base64::engine::general_purpose::STANDARD.decode(key).expect("valid Chrome extension key");
    let hash = Sha256::digest(public_key);
    let id: String = hash[..16].iter().flat_map(|byte| {
        [char::from(b'a' + (byte >> 4)), char::from(b'a' + (byte & 0x0f))]
    }).collect();
    format!("chrome-extension://{id}/")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Browser {
    Chromium,
    Firefox,
}

fn firefox_extension_id() -> &'static str {
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ID.get_or_init(|| {
        let manifest: Value = serde_json::from_str(FIREFOX_MANIFEST).expect("bundled Firefox extension manifest");
        manifest["browser_specific_settings"]["gecko"]["id"]
            .as_str()
            .expect("bundled Firefox extension ID")
            .to_owned()
    })
}

impl Browser {
    fn allowlist(self) -> (&'static str, String) {
        match self {
            Self::Chromium => ("allowed_origins", extension_origin()),
            Self::Firefox => ("allowed_extensions", firefox_extension_id().to_owned()),
        }
    }
}

fn manifest_paths() -> Vec<(PathBuf, Browser)> {
    let path = |dir: PathBuf| dir.join("NativeMessagingHosts").join(format!("{HOST}.json"));
    if let Some(profile) = std::env::var_os("SIFRA_BROWSER_PROFILE_DIR")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
    {
        return vec![(path(profile), Browser::Chromium)];
    }
    #[cfg(target_os = "macos")]
    {
        let support = crate::storage::home().join("Library/Application Support");
        vec![
            (path(support.join("Google/Chrome")), Browser::Chromium),
            (path(support.join("BraveSoftware/Brave-Browser")), Browser::Chromium),
            (path(support.join("Mozilla")), Browser::Firefox),
        ]
    }
    #[cfg(target_os = "linux")]
    {
        let config = dirs::config_dir().unwrap_or_else(|| crate::storage::home().join(".config"));
        linux::BROWSERS.iter().map(|(profile, _)| (path(config.join(profile)), Browser::Chromium)).collect()
    }
}

fn current_exe() -> io::Result<PathBuf> {
    std::env::current_exe()?.canonicalize()
}

fn host_manifest(executable: &Path, browser: Browser) -> Value {
    let (key, identity) = browser.allowlist();
    json!({
        "name": HOST,
        "description": "Sifra Desktop browser integration",
        "path": executable,
        "type": "stdio",
        (key): [identity],
    })
}

fn owns_manifest(path: &Path, executable: &Path, browser: Browser) -> bool {
    let (key, identity) = browser.allowlist();
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .is_some_and(|manifest| {
            manifest["name"] == HOST
                && manifest["path"]
                    .as_str()
                    .is_some_and(|value| Path::new(value) == executable)
                && manifest[key] == json!([identity])
        })
}

pub fn installed() -> bool {
    current_exe().is_ok_and(|exe| {
        manifest_paths()
            .iter()
            .any(|(path, browser)| owns_manifest(path, &exe, *browser))
    })
}

pub fn fully_installed() -> bool {
    current_exe().is_ok_and(|exe| {
        manifest_paths()
            .iter()
            .all(|(path, browser)| owns_manifest(path, &exe, *browser))
    })
}

pub fn configure(enable: bool) -> Result<(), String> {
    let executable = current_exe().map_err(|error| error.to_string())?;
    for (path, browser) in manifest_paths() {
        if enable {
            let manifest = host_manifest(&executable, browser);
            let bytes = serde_json::to_vec_pretty(&manifest).map_err(|error| error.to_string())?;
            crate::storage::write_bytes_atomic(&path, &bytes)?;
        } else if owns_manifest(&path, &executable, browser) {
            fs::remove_file(path).map_err(|error| error.to_string())?;
        }
    }
    Ok(())
}

fn private_dir() -> io::Result<PathBuf> {
    let parent = crate::storage::config_dir();
    fs::create_dir_all(&parent)?;
    let path = parent.join("Browser");
    match fs::DirBuilder::new().mode(0o700).create(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let meta = fs::symlink_metadata(&path)?;
    // Keep the socket and instance lock private to this user.
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Sifra Browser directory must be private",
        ));
    }
    Ok(path)
}

pub struct Server {
    listener: UnixListener,
    socket: PathBuf,
    _lock: File,
}

impl Server {
    pub fn bind() -> io::Result<Self> {
        let dir = private_dir()?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join("instance.lock"))?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = dir.join("bridge.sock");
        match fs::symlink_metadata(&socket) {
            Ok(meta) if meta.file_type().is_socket() => fs::remove_file(&socket)?,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "Sifra browser socket path is occupied",
                ))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let listener = UnixListener::bind(&socket)?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            listener,
            socket,
            _lock: lock,
        })
    }

    pub fn start(self, ctx: egui::Context) -> io::Result<Inbox> {
        let listener = self.listener.try_clone()?;
        let exe = current_exe()?;
        let (send, messages) = mpsc::sync_channel(12);
        let locked = Arc::new(AtomicBool::new(false));
        let screen_locked = locked.clone();
        let event_ctx = ctx.clone();
        std::thread::spawn(move || {
            let mut previously_locked = false;
            loop {
                let current = (!cfg!(target_os = "linux") || installed()) && device_locked();
                if current && !previously_locked {
                    locked.store(true, Ordering::Release);
                    event_ctx.request_repaint();
                }
                previously_locked = current;
                std::thread::sleep(Duration::from_millis(400));
            }
        });
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                if !peer_is(&stream, &exe) || socket_timeout(&stream).is_err() {
                    continue;
                }
                let Ok(frame) = read_frame(&mut stream) else {
                    continue;
                };
                let Ok(request) = serde_json::from_slice::<Request>(&frame) else {
                    continue;
                };
                let (respond, reply) = mpsc::sync_channel(1);
                let deadline = Instant::now() + Duration::from_secs(4);
                if send
                    .try_send(Message {
                        request,
                        deadline,
                        respond,
                    })
                    .is_err()
                {
                    let _ = write_json(&mut stream, &failure("busy", "Sifra is busy. Try again."));
                    continue;
                }
                ctx.request_repaint();
                let result = reply
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .unwrap_or_else(|_| failure("busy", "Sifra is busy. Try again."));
                let _ = write_json(&mut stream, &result);
            }
        });
        Ok(Inbox {
            _server: self,
            messages,
            screen_locked,
        })
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket);
    }
}

fn socket_timeout(stream: &UnixStream) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(6)))?;
    stream.set_write_timeout(Some(Duration::from_secs(6)))
}

#[cfg(target_os = "macos")]
fn process_path(pid: libc::pid_t) -> Option<PathBuf> {
    let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let count = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if count <= 0 {
        return None;
    }
    let nul = buf.iter().position(|byte| *byte == 0)?;
    Path::new(std::ffi::OsStr::from_bytes(&buf[..nul]))
        .canonicalize()
        .ok()
}

#[cfg(target_os = "macos")]
fn peer_is(stream: &UnixStream, exe: &Path) -> bool {
    let mut pid: libc::pid_t = 0;
    let mut length = std::mem::size_of_val(&pid) as libc::socklen_t;
    let (mut uid, mut gid) = (0, 0);
    // The kernel supplies the peer identity. A claimed extension origin is insufficient for IPC.
    unsafe {
        libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) == 0
            && uid == libc::geteuid()
            && libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&mut pid as *mut libc::pid_t).cast(),
                &mut length,
            ) == 0
            && process_path(pid).is_some_and(|peer| peer == exe)
    }
}

#[cfg(target_os = "macos")]
fn trusted_browser(browser: Browser) -> bool {
    let Some(path) = process_path(unsafe { libc::getppid() }) else {
        return false;
    };
    let requirements = [
        (Browser::Chromium, "Brave Browser", "com.brave.Browser", "KL8N8XSYF4"),
        (Browser::Chromium, "Google Chrome", "com.google.Chrome", "EQHXZ8M8AV"),
        (Browser::Firefox, "firefox", "org.mozilla.firefox", "43AQ936H96"),
    ];
    requirements.iter().any(|(kind, name, identifier, team)| {
        *kind == browser && path.file_name().is_some_and(|file| file == *name)
            && Command::new("/usr/bin/codesign")
                .args(["--verify", "--ignore-resources"])
                .arg(format!(r#"-R=anchor apple generic and identifier "{identifier}" and certificate leaf[subject.OU] = "{team}""#))
                .arg(&path).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
                .status().is_ok_and(|status| status.success())
    })
}

fn read_frame(reader: &mut impl Read) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut size = [0; 4];
    reader.read_exact(&mut size)?;
    let length = u32::from_ne_bytes(size) as usize;
    if !(1..=MAX_FRAME).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid native messaging frame",
        ));
    }
    let mut frame = Zeroizing::new(vec![0; length]);
    reader.read_exact(&mut frame)?;
    Ok(frame)
}

fn write_frame(writer: &mut impl Write, frame: &[u8]) -> io::Result<()> {
    writer.write_all(&(frame.len() as u32).to_ne_bytes())?;
    writer.write_all(frame)?;
    writer.flush()
}

fn write_json(writer: &mut impl Write, value: &Value) -> io::Result<()> {
    let frame = Zeroizing::new(serde_json::to_vec(value)?);
    if frame.len() > MAX_FRAME {
        return write_json(
            writer,
            &failure(
                "too-large",
                "Sifra could not return this login because it exceeds the response limit.",
            ),
        );
    }
    write_frame(writer, &frame)
}

fn connect() -> io::Result<UnixStream> {
    let stream = UnixStream::connect(private_dir()?.join("bridge.sock"))?;
    if !peer_is(&stream, &current_exe()?) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Sifra desktop is running from a different installation",
        ));
    }
    socket_timeout(&stream)?;
    Ok(stream)
}

fn spawn_desktop() -> io::Result<()> {
    let executable = current_exe()?;
    // Opening the bundle gives the new window a normal Launch Services activation.
    #[cfg(target_os = "macos")]
    if let Some(bundle) = executable
        .ancestors()
        .nth(3)
        .filter(|path| path.extension().is_some_and(|ext| ext == "app"))
        .filter(|_| crate::storage::config_dir_override().is_none())
    {
        Command::new("/usr/bin/open")
            .arg(bundle)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        return Ok(());
    }
    Command::new(executable)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(())
}

pub fn activate_existing() {
    if let Ok(mut stream) = connect() {
        let _ = write_frame(&mut stream, br#"{"type":"open"}"#);
        let _ = read_frame(&mut stream);
    }
}

pub fn is_native_host_argument(argument: &str) -> bool {
    let path = Path::new(argument);
    argument.starts_with("chrome-extension://")
        || (path.is_absolute() && path.file_name().is_some_and(|name| name == "com.sifra.browser.json"))
}

pub fn native_host(argument: &str, extension_id: Option<&str>) -> io::Result<()> {
    let mut output = io::stdout().lock();
    let allowed = if argument.starts_with("chrome-extension://") {
        extension_id.is_none() && argument == extension_origin() && trusted_browser(Browser::Chromium)
    } else {
        extension_id == Some(firefox_extension_id())
            && trusted_browser(Browser::Firefox)
            && current_exe().is_ok_and(|exe| {
                manifest_paths().iter().any(|(path, browser)| {
                    *browser == Browser::Firefox
                        && path.canonicalize().is_ok_and(|manifest| {
                            Path::new(argument).canonicalize().is_ok_and(|requested| manifest == requested)
                        })
                        && owns_manifest(path, &exe, *browser)
                })
            })
    };
    if !allowed {
        return write_json(
            &mut output,
            &failure(
                "denied",
                "Sifra only accepts connections from its extension in a trusted browser.",
            ),
        );
    }
    let frame = read_frame(&mut io::stdin().lock())?;
    let request: Request = serde_json::from_slice(&frame)?;
    let open = matches!(request, Request::Open);
    let mut stream = match connect() {
        Ok(stream) => stream,
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            return write_json(&mut output, &failure("installation", "Close any other Sifra version, then open the Sifra app linked to this extension."));
        }
        Err(_) if !open => {
            return write_json(&mut output, &success(json!({"state":"closed"})));
        }
        Err(_) => {
            spawn_desktop()?;
            let start = Instant::now();
            loop {
                if let Ok(stream) = connect() {
                    break stream;
                }
                if start.elapsed() >= Duration::from_secs(8) {
                    return write_json(
                        &mut output,
                        &failure("unavailable", "Open Sifra from Applications and try again."),
                    );
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    };
    write_frame(&mut stream, &frame)?;
    let reply = read_frame(&mut stream)?;
    write_frame(&mut output, &reply)
}

#[cfg(target_os = "macos")]
pub fn device_locked() -> bool {
    use core_foundation::{
        base::TCFType, boolean::CFBoolean, dictionary::CFDictionary, string::CFString,
    };
    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGSessionCopyCurrentDictionary() -> core_foundation::dictionary::CFDictionaryRef;
    }
    let session = unsafe { CGSessionCopyCurrentDictionary() };
    if session.is_null() {
        return true;
    }
    let session: CFDictionary<CFString, CFBoolean> =
        unsafe { CFDictionary::wrap_under_create_rule(session) };
    session
        .find(&CFString::new("CGSSessionScreenIsLocked"))
        .is_some_and(|value| bool::from((*value).clone()))
        || session
            .find(&CFString::new("kCGSSessionOnConsoleKey"))
            .is_some_and(|value| !bool::from((*value).clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_picker_requests_select_a_vault_or_all_vaults() {
        for vault in [Some("profile-id".to_owned()), None] {
            let request = json!({"type":"choose-vault", "vault":&vault});
            assert!(matches!(serde_json::from_value(request),
                Ok(Request::ChooseVault { vault: selected }) if selected == vault));
        }
    }

    #[test]
    fn unlock_requests_accept_a_master_password_or_system_authentication() {
        let request = json!({"type":"unlock", "session_id":"fixture", "password":"test-only"});
        assert!(matches!(serde_json::from_value(request),
            Ok(Request::Unlock { session_id, password: Some(password) }) if session_id == "fixture" && password.as_str() == "test-only"));
        let request = json!({"type":"unlock", "session_id":"fixture", "password":null});
        assert!(matches!(serde_json::from_value(request), Ok(Request::Unlock { password: None, .. })));
        let request = json!({"type":"unlock", "session_id":"fixture", "password":42});
        assert!(serde_json::from_value::<Request>(request).is_err());
    }

    #[test]
    fn native_manifests_allow_only_the_matching_extension_identity() {
        let exe = Path::new("/Applications/Sifra.app/Contents/MacOS/sifra");
        let chromium = host_manifest(exe, Browser::Chromium);
        let firefox = host_manifest(exe, Browser::Firefox);

        assert_eq!(chromium["allowed_origins"], json!([extension_origin()]));
        assert!(chromium.get("allowed_extensions").is_none());
        assert_eq!(firefox["allowed_extensions"], json!([firefox_extension_id()]));
        assert!(firefox.get("allowed_origins").is_none());
        assert!(is_native_host_argument(&extension_origin()));
        assert!(is_native_host_argument("/Mozilla/NativeMessagingHosts/com.sifra.browser.json"));
        assert!(!is_native_host_argument("--install-browser-integration"));
    }
}
