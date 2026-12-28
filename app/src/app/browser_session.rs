use super::{Screen, SettingsVault, SifraApp, TimeoutStart};
use crate::browser_bridge::{self, failure, success, Request};
use crate::storage::VaultBrowserSelection;
use crate::{crypto, secrets, vault_file::VaultKey};
use eframe::egui;
use serde_json::{json, Value};
use std::{path::Path, sync::mpsc, time::Duration};
use zeroize::Zeroize;

const SESSION_LIFETIME: Duration = Duration::from_secs(120);
const PROMPT_TIMEOUT: Duration = Duration::from_secs(60);

enum Authorization {
    Checking(mpsc::Receiver<Result<VaultKey, String>>),
    Ready(VaultKey),
}

pub(super) struct BrowserSession {
    id: String,
    started: TimeoutStart,
    authorization: Authorization,
    selection: VaultBrowserSelection,
}

impl BrowserSession {
    fn remaining(&self) -> Duration {
        let duration = match self.authorization {
            Authorization::Checking(_) => PROMPT_TIMEOUT,
            Authorization::Ready(_) => SESSION_LIFETIME,
        };
        duration.saturating_sub(self.started.elapsed())
    }

    fn finish_authentication(&mut self) -> Result<bool, String> {
        let Authorization::Checking(receiver) = &self.authorization else {
            return Ok(true);
        };
        match receiver.try_recv() {
            Ok(result) => {
                let key = result?;
                crypto::verify_archive_key(&key)?;
                self.authorization = Authorization::Ready(key);
                self.started = TimeoutStart::now();
                Ok(true)
            }
            Err(mpsc::TryRecvError::Empty) => Ok(false),
            Err(mpsc::TryRecvError::Disconnected) => {
                Err("Sifra could not authenticate this browser session.".into())
            }
        }
    }
}

impl SifraApp {
    pub(super) fn expire_browser_session(&mut self, ctx: &egui::Context) {
        if let Some(session) = &self.browser_session {
            let remaining = session.remaining();
            if remaining.is_zero() || self.screen != Screen::Locked {
                self.browser_session = None;
                #[cfg(target_os = "macos")]
                if self.screen == Screen::Locked {
                    self.browser_passkey = None;
                }
            } else {
                ctx.request_repaint_after(remaining);
            }
        }
    }

    pub(super) fn begin_browser_session(
        &mut self,
        id: String,
        password: Option<zeroize::Zeroizing<String>>,
    ) -> Value {
        if !browser_bridge::installed() || self.browser_unlock_method().is_none() {
            return failure(
                "unlock",
                "Browser unlock is unavailable. Unlock Sifra Desktop first.",
            );
        }
        if id.len() != 36
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
        {
            return failure("unlock", "Reopen the extension and try again.");
        }
        self.browser_session = None;
        #[cfg(target_os = "macos")]
        {
            self.browser_passkey = None;
        }
        let authorization = match (self.browser_unlock_method(), password) {
            (Some("password" | "touch-id"), Some(password)) if !password.is_empty() => {
                match crypto::archive_key(&password) {
                    Ok(key) => Authorization::Ready(key),
                    Err(error) => return failure("unlock", error),
                }
            }
            (Some("device" | "touch-id"), None) => {
                let (send, receive) = mpsc::channel();
                std::thread::spawn(move || {
                    let result = crypto::device_archive_id().and_then(|id| {
                        if let Some(id) = id {
                            return secrets::load_keychain_archive(&id);
                        }
                        #[cfg(target_os = "macos")]
                        {
                            secrets::load_device_unlock_key()
                        }
                        #[cfg(target_os = "linux")]
                        {
                            Err("System authentication is unavailable.".into())
                        }
                    });
                    let _ = send.send(result);
                });
                Authorization::Checking(receive)
            }
            _ => return failure("unlock", "Enter your master password."),
        };
        self.browser_session = Some(BrowserSession {
            id: id.clone(),
            started: TimeoutStart::now(),
            authorization,
            selection: self.config.vault_browser_selection.clone(),
        });
        self.authorized_browser_request(&id, Request::Status)
    }

    pub(super) fn authorized_browser_request(&mut self, id: &str, request: Request) -> Value {
        if !browser_bridge::installed() || self.browser_unlock_method().is_none() {
            self.browser_session = None;
            return success(json!({"state": "expired"}));
        }
        if !self
            .browser_session
            .as_ref()
            .is_some_and(|session| session.id == id)
        {
            return success(json!({"state": "expired"}));
        }
        let mut session = self
            .browser_session
            .take()
            .expect("browser session matched");
        if session.remaining().is_zero() {
            return success(json!({"state": "expired"}));
        }
        let result = match session.finish_authentication() {
            Ok(true) => self.use_browser_session(&mut session, request),
            Ok(false) => success(json!({
                "state": "locked", "unlockPending": true, "unlockMethod": self.browser_unlock_method(),
            })),
            Err(error) => return failure("unlock", error),
        };
        self.browser_session = Some(session);
        result
    }

    fn use_browser_session(&mut self, session: &mut BrowserSession, request: Request) -> Value {
        let Authorization::Ready(archive) = &session.authorization else {
            unreachable!()
        };
        if self.cloud_jobs_running()
            && matches!(
                request,
                Request::Save { .. } | Request::SaveReviewedLogin { .. } | Request::SetEntryWebsite { .. }
            )
        {
            return failure("busy", "Wait for the vault sync to finish and try again.");
        }
        let profiles = self.locked_vault_profiles();
        let selection = match &request {
            Request::ChooseVault { vault: Some(id) } => VaultBrowserSelection::Managed(id.clone()),
            Request::ChooseVault { vault: None } => VaultBrowserSelection::All,
            _ => session.selection.clone(),
        };
        let all_vaults = matches!(selection, VaultBrowserSelection::All);
        let previous_path = self.vault_path.clone();
        let mut candidates: Vec<_> = profiles
            .iter()
            .filter(|profile| match &selection {
                VaultBrowserSelection::Managed(id) => &profile.managed_id == id,
                _ => true,
            })
            .collect();
        candidates.sort_by_key(|profile| Path::new(&profile.vault_path) != previous_path);
        let Some((path, vault, key, identity)) = candidates.into_iter().find_map(|profile| {
            let path = Path::new(&profile.vault_path);
            self.open_managed_vault_with_key(path, &profile.managed_id, archive)
                .ok()
                .map(|(vault, key, identity)| (path.to_path_buf(), vault, key, identity))
        }) else {
            return failure(
                "vault",
                "No linked vault could be opened. Check Vaults in Sifra Desktop.",
            );
        };
        session.selection = selection;

        // Borrow the existing browser operations for this request only. The desktop screen
        // stays locked and the temporary vault is removed before the next UI frame.
        let mut worker = SettingsVault::new(path.clone(), vault, key, identity);
        let primary = self.config.vault.clone();
        let recent = self.config.recent_vaults.clone();
        let archive_before = self.local_archive_key.replace(archive.clone());
        let all_before = std::mem::replace(&mut self.all_vaults, all_vaults);
        let entries_before = std::mem::take(&mut self.other_entries);
        let activity_before = std::mem::replace(&mut self.last_activity, TimeoutStart::now());
        if all_vaults && !matches!(request, Request::Status | Request::ChooseVault { .. }) {
            for profile in &profiles {
                let other = Path::new(&profile.vault_path);
                if other != path {
                    if let Ok((vault, mut key, _)) =
                        self.open_managed_vault_with_key(other, &profile.managed_id, archive)
                    {
                        key.zeroize();
                        self.other_entries.insert(other.to_owned(), vault.entries);
                    }
                }
            }
        }
        worker.exchange(self);
        let result = match request {
            Request::Status | Request::ChooseVault { .. } => success(self.browser_ready_status()),
            request => self.handle_open_browser(request),
        };
        worker.exchange(self);
        worker.key.zeroize();
        self.config.vault = primary;
        self.config.recent_vaults = recent;
        self.local_archive_key = archive_before;
        self.all_vaults = all_before;
        self.other_entries = entries_before;
        self.last_activity = activity_before;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{browser_login, model, storage};

    #[test]
    fn browser_session_saves_a_login_without_unlocking_the_desktop() {
        let context = eframe::CreationContext::_new_kittest(egui::Context::default());
        let dir = std::env::temp_dir().join(model::new_id("browser-session-test"));
        let path = dir.join("test.vault");
        storage::TEST_CONFIG_DIR.set(Some(dir.join("settings")));
        let mut app = SifraApp::new(&context, Some(dir.join("preview.png")), false);
        app.demo = false;
        app.config = storage::Config::default();
        app.onboarding.file_text = path.to_string_lossy().into_owned();
        app.onboarding.password = "local-password".into();
        app.onboarding.confirm = "local-password".into();
        app.onboarding.require_master_password = true;
        app.create_vault();
        let vault_id = app.config.vault.vault_id.clone();
        app.lock();
        let mut session = BrowserSession {
            id: "fixture".into(),
            started: TimeoutStart::now(),
            authorization: Authorization::Ready(crypto::archive_key("local-password").unwrap()),
            selection: VaultBrowserSelection::Last,
        };
        let origin = "https://login.example.test";
        let review = app.use_browser_session(
            &mut session,
            Request::ReviewLogin {
                origin: origin.into(),
                username: "test".into(),
                password: "example-password".into(),
            },
        );
        assert_eq!(review["data"]["newLogins"][0]["vault"], vault_id);
        let saved = app.use_browser_session(
            &mut session,
            Request::SaveReviewedLogin {
                origin: origin.into(),
                vault: vault_id,
                id: None,
                revision: None,
                username: "test".into(),
                password: "example-password".into(),
            },
        );
        assert_eq!(saved["ok"], true);
        assert!(app.screen == Screen::Locked);
        assert!(app.vault.is_none() && app.key.is_none() && app.local_archive_key.is_none());
        let Authorization::Ready(key) = &session.authorization else {
            panic!("Browser session was not authorized")
        };
        let (vault, mut key, _) =
            crypto::open_with_archive_key(&storage::read_bytes(&path).unwrap(), key, None).unwrap();
        key.zeroize();
        assert!(browser_login::review(&vault, origin, "test", "example-password").0);
        session.started.monotonic -= SESSION_LIFETIME;
        app.browser_session = Some(session);
        app.expire_browser_session(&context.egui_ctx);
        assert!(app.browser_session.is_none());
        storage::TEST_CONFIG_DIR.set(None);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
