use super::Browser;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;

pub(super) const BROWSERS: [(&str, &str); 2] = [
    ("google-chrome", "/opt/google/chrome/chrome"),
    ("BraveSoftware/Brave-Browser", "/opt/brave.com/brave/brave"),
];

fn process_executable(pid: libc::pid_t) -> PathBuf {
    PathBuf::from(format!("/proc/{pid}/exe"))
}

pub(super) fn peer_is(stream: &UnixStream, executable: &Path) -> bool {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of_val(&credentials) as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    result == 0
        && length as usize == std::mem::size_of::<libc::ucred>()
        && credentials.pid > 0
        && credentials.uid == unsafe { libc::geteuid() }
        && fs::read_link(process_executable(credentials.pid)).is_ok_and(|path| path == executable)
}

pub(super) fn trusted_browser(browser: Browser) -> bool {
    if browser != Browser::Chromium {
        return false;
    }
    let parent = process_executable(unsafe { libc::getppid() });
    fs::read_link(parent).is_ok_and(|path| {
        BROWSERS
            .iter()
            .any(|(_, executable)| path == Path::new(executable))
            && path.ancestors().all(|component| {
                fs::symlink_metadata(component).is_ok_and(|metadata| {
                    !metadata.is_symlink() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0
                })
            })
    })
}

pub fn device_locked() -> bool {
    Command::new("/usr/bin/loginctl")
        .args([
            "show-session",
            "auto",
            "--property=Active",
            "--property=LockedHint",
        ])
        .output()
        .map_or(true, |result| {
            !result.status.success() || !session_unlocked(&result.stdout)
        })
}

fn session_unlocked(properties: &[u8]) -> bool {
    let lines = properties.split(|&byte| byte == b'\n');
    lines.clone().any(|line| line == b"Active=yes")
        && lines.into_iter().any(|line| line == b"LockedHint=no")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_peer_must_run_the_same_executable() {
        let (stream, _) = UnixStream::pair().unwrap();
        assert!(peer_is(&stream, &super::super::current_exe().unwrap()));
        assert!(!peer_is(&stream, Path::new("/usr/bin/false")));
    }

    #[test]
    fn only_a_known_active_and_unlocked_session_is_accepted() {
        assert!(session_unlocked(b"LockedHint=no\nActive=yes\n"));
        assert!(!session_unlocked(b"Active=yes\nLockedHint=yes\n"));
        assert!(!session_unlocked(b"Active=no\nLockedHint=no\n"));
        assert!(!session_unlocked(b"Active=yes\n"));
    }
}
