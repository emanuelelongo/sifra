use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub const VAULT_FILE: &str = "sifra.vault";

#[cfg(test)]
thread_local! {
    pub(crate) static TEST_CONFIG_DIR: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Config {
    #[serde(default = "crate::model::new_uuid")]
    pub installation_id: String,
    #[serde(default = "default_auto_lock")]
    pub auto_lock_minutes: u32,
    #[serde(default = "default_clipboard_clear")]
    pub clipboard_clear_seconds: u32,
    #[serde(default)]
    pub website_icons: bool,
    #[serde(default)]
    pub crt_appearance: CrtAppearance,
    #[serde(default)]
    pub(crate) paper_theme: bool,
    #[serde(default)]
    pub typography: Typography,
    #[serde(default = "default_crt_glitch")]
    pub crt_glitch: bool,
    #[serde(default)]
    pub biometric_key_enabled: bool,
    #[serde(default)]
    pub hybrid_pairing: bool,
    #[serde(default)]
    pub keychain_biometrics: Option<bool>,
    #[serde(default)]
    pub biometric_key_needs_refresh: bool,
    #[serde(flatten)]
    pub vault: VaultProfile,
    #[serde(default)]
    pub recent_vaults: Vec<VaultProfile>,
    #[serde(default)]
    pub unlinked_vault_paths: Vec<String>,
    #[serde(default)]
    pub(crate) pending_backup_cloud: Vec<crate::backup::CloudVault>,
    #[serde(default)]
    pub vault_browser_selection: VaultBrowserSelection,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrtAppearance {
    #[default]
    Green,
    Amber,
    #[serde(alias = "one_note")]
    Paper,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Typography {
    #[default]
    Classic,
    Mono,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub enum VaultBrowserSelection {
    All,
    Managed(String),
    #[default]
    #[serde(other)]
    Last,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct VaultProfile {
    #[serde(default)]
    pub vault_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default)]
    pub managed_id: String,
    #[serde(default)]
    pub vault_id: String,
    /// Unix time this vault was last opened.
    #[serde(default)]
    pub last_opened: i64,
    #[serde(default)]
    pub last_entry: String,
    #[serde(default)]
    pub check_compromised_passwords: bool,
    /// Fingerprint of the encrypted-local content at the last successful
    /// cloud sync. A difference means there are pending local edits.
    #[serde(default)]
    pub remote_fingerprint: String,
    /// Unix time of the last successful cloud sync.
    #[serde(default)]
    pub last_sync: i64,
    /// The vault identity when the current cloud connection was established.
    #[serde(default)]
    pub sync_identity: Option<[u8; 16]>,
    /// One active cloud provider at a time. Secrets are never stored here;
    /// they live in the OS credential store.
    #[serde(default)]
    pub cloud: crate::cloud::CloudConfig,
}

fn default_auto_lock() -> u32 {
    5
}

fn default_clipboard_clear() -> u32 {
    30
}

fn default_crt_glitch() -> bool {
    true
}

impl Default for Config {
    fn default() -> Self {
        Self {
            installation_id: crate::model::new_uuid(),
            auto_lock_minutes: default_auto_lock(),
            clipboard_clear_seconds: default_clipboard_clear(),
            website_icons: false,
            crt_appearance: CrtAppearance::default(),
            paper_theme: false,
            typography: Typography::default(),
            crt_glitch: default_crt_glitch(),
            biometric_key_enabled: false,
            hybrid_pairing: false,
            keychain_biometrics: None,
            biometric_key_needs_refresh: false,
            vault: VaultProfile::default(),
            recent_vaults: Vec::new(),
            unlinked_vault_paths: Vec::new(),
            pending_backup_cloud: Vec::new(),
            vault_browser_selection: VaultBrowserSelection::Last,
        }
    }
}

impl Config {
    pub fn appearance(&self) -> CrtAppearance {
        if self.paper_theme { CrtAppearance::Paper } else { self.crt_appearance }
    }

    pub fn set_appearance(&mut self, appearance: CrtAppearance) {
        self.paper_theme = appearance == CrtAppearance::Paper;
        if !self.paper_theme {
            self.crt_appearance = appearance;
        }
    }

    /// Makes `path` the current vault without moving entries to the front.
    /// The recent list keeps its order for the rest of the session; it is
    /// ordered by last use only when the app opens.
    pub fn select_vault(&mut self, path: &Path) {
        let path = path.to_string_lossy();
        if path == self.vault.vault_path {
            return;
        }
        let next = if let Some(index) = self
            .recent_vaults
            .iter()
            .position(|item| item.vault_path == path)
        {
            let next = std::mem::take(&mut self.recent_vaults[index]);
            if self.vault.vault_path.is_empty() {
                self.recent_vaults.remove(index);
            } else {
                self.recent_vaults[index] = std::mem::take(&mut self.vault);
            }
            next
        } else {
            let next = VaultProfile {
                vault_path: path.into_owned(),
                ..Default::default()
            };
            if !self.vault.vault_path.is_empty() {
                self.recent_vaults.push(std::mem::take(&mut self.vault));
            }
            next
        };
        self.vault = next;
    }

    pub fn remembers(&self, path: &Path) -> bool {
        let path = path.to_string_lossy();
        std::iter::once(&self.vault)
            .chain(&self.recent_vaults)
            .any(|vault| vault.vault_path == path)
    }

    /// A newly written file at a reused path must start with a fresh profile.
    pub fn forget_vault_profile(&mut self, path: &Path) {
        let path = normalize_path(path);
        let matches_path = |profile: &VaultProfile| {
            !profile.vault_path.is_empty() && normalize_path(Path::new(&profile.vault_path)) == path
        };
        if matches_path(&self.vault) {
            self.vault = VaultProfile::default();
        }
        self.recent_vaults.retain(|profile| !matches_path(profile));
    }
}

pub fn config_dir_override() -> Option<PathBuf> {
    std::env::var_os("SIFRA_CONFIG_DIR")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

pub fn config_dir() -> PathBuf {
    #[cfg(test)]
    if let Some(dir) = TEST_CONFIG_DIR.with(|dir| dir.borrow().clone()) {
        return dir;
    }
    if let Some(path) = config_dir_override() {
        return path;
    }
    dirs::config_dir().unwrap_or_else(|| PathBuf::from(".")).join("Sifra")
}

pub fn config_path() -> PathBuf {
    config_dir().join("config.json")
}

pub fn sync_baseline_path(vault_path: &Path) -> PathBuf {
    let normalized = normalize_path(vault_path);
    let digest = Sha256::digest(normalized.to_string_lossy().as_bytes());
    let name = digest.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    config_dir().join("SyncBases").join(format!("{name}.vault"))
}

pub fn save_sync_baseline(vault_path: &Path, bytes: &[u8]) -> Result<(), String> {
    let path = sync_baseline_path(vault_path);
    let parent = path.parent().ok_or("Could not find the sync baseline folder.")?;
    fs::create_dir_all(parent).map_err(|e| format!("Could not create the sync baseline folder: {e}"))?;
    write_bytes_atomic(&path, bytes).map_err(|e| format!("Could not save the sync baseline: {e}"))
}

pub fn read_sync_baseline(vault_path: &Path) -> Option<Vec<u8>> {
    fs::read(sync_baseline_path(vault_path)).ok()
}

pub fn move_sync_baseline(old_path: &Path, new_path: &Path) {
    if let Some(bytes) = read_sync_baseline(old_path) {
        let _ = save_sync_baseline(new_path, &bytes);
        let _ = fs::remove_file(sync_baseline_path(old_path));
    }
}

pub fn load_config() -> Config {
    let path = config_path();
    let mut config = fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Config>(&s).ok())
        .unwrap_or_default();
    if config.crt_appearance == CrtAppearance::Paper {
        config.crt_appearance = CrtAppearance::Green;
        config.paper_theme = true;
    }
    config
}

pub fn save_config(cfg: &Config) -> Result<(), String> {
    let dir = config_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Could not create the settings folder: {e}"))?;
    let text = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    write_bytes_atomic(&dir.join("config.json"), text.as_bytes())
        .map_err(|e| format!("Could not save your settings: {e}"))
}

pub fn home() -> PathBuf {
    dirs::home_dir().unwrap_or_else(|| PathBuf::from("."))
}

pub fn default_vault_path() -> PathBuf {
    if config_dir_override().is_some() {
        return config_dir().join(VAULT_FILE);
    }
    let docs = dirs::document_dir().unwrap_or_else(home);
    docs.join("Sifra").join(VAULT_FILE)
}

pub fn expand_tilde(input: &str) -> PathBuf {
    let trimmed = input.trim();
    if let Some(rest) = trimmed.strip_prefix("~/") {
        home().join(rest)
    } else if trimmed == "~" {
        home()
    } else {
        PathBuf::from(trimmed)
    }
}

pub fn pretty_path(path: &Path) -> String {
    let home = home();
    if let Ok(rest) = path.strip_prefix(&home) {
        format!("~/{}", rest.to_string_lossy())
    } else {
        path.to_string_lossy().to_string()
    }
}

/// Accepts either a folder or the vault file itself. Existing vault files stay
/// at whatever path they already use.
pub fn resolve_vault_path(input: &str) -> PathBuf {
    let path = expand_tilde(input);
    let looks_like_file = path
        .extension()
        .map(|ext| ext.to_string_lossy().eq_ignore_ascii_case("vault"))
        .unwrap_or(false);
    if looks_like_file {
        path
    } else if path.as_os_str().is_empty() {
        default_vault_path()
    } else {
        vault_path_in(&path)
    }
}

pub fn vault_path_in(folder: &Path) -> PathBuf {
    folder.join(VAULT_FILE)
}

pub fn normalize_path(path: &Path) -> PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    if let Ok(existing) = absolute.canonicalize() {
        return existing;
    }
    match (
        absolute
            .parent()
            .and_then(|parent| parent.canonicalize().ok()),
        absolute.file_name(),
    ) {
        (Some(parent), Some(name)) => parent.join(name),
        _ => absolute,
    }
}

pub fn read_bytes(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("Could not read the vault: {e}"))
}

pub fn create_vault_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("Could not create the folder: {e}"))?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("Could not create the vault: {e}"))?;
    if let Err(error) = file.write_all(bytes) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(format!("Could not write the vault: {error}"));
    }
    Ok(())
}

pub fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let parent = path
        .parent()
        .ok_or_else(|| "That vault location is not a folder.".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("Could not create the folder: {e}"))?;
    let tmp = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(VAULT_FILE),
        crate::model::new_id("write")
    ));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp).map_err(|e| format!("Could not save {}: {e}", path.display()))?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let result = written
        .and_then(|()| fs::rename(&tmp, path))
        .map_err(|e| format!("Could not save {}: {e}", path.display()));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

pub fn modified(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_round_trips_a_file() {
        let dir = std::env::temp_dir().join(format!(
            "sifra-storage-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("nested").join(VAULT_FILE);
        let bytes = b"hello vault";
        write_bytes_atomic(&path, bytes).unwrap();
        assert_eq!(read_bytes(&path).unwrap(), bytes);
        assert!(modified(&path).is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vault_path_accepts_a_folder_or_a_single_file() {
        let home = home();
        assert_eq!(
            resolve_vault_path("~/Documents/Sifra"),
            home.join("Documents/Sifra").join(VAULT_FILE)
        );
        assert_eq!(
            resolve_vault_path("~/Documents/Sifra/my-passwords.vault"),
            home.join("Documents/Sifra/my-passwords.vault")
        );
    }

    #[test]
    fn old_settings_open_as_local_only_and_keep_sync_state() {
        let old = r#"{"vault_path":"/tmp/sifra.vault","appearance":"light","remote_fingerprint":"abc","last_sync":42}"#;
        let cfg: Config = serde_json::from_str(old).unwrap();
        assert!(!cfg.vault.cloud.connected());
        assert_eq!(cfg.vault.remote_fingerprint, "abc");
        assert_eq!(cfg.vault.last_sync, 42);

        let saved = serde_json::to_string(&cfg).unwrap();
        assert!(!saved.contains("secret"));
        assert!(!saved.contains("refresh_token"));
    }

    #[test]
    fn security_timeouts_default_and_allow_disabling_both() {
        let defaults: Config = serde_json::from_str(r#"{"vault_path":"sifra.vault"}"#).unwrap();
        assert_eq!(defaults.auto_lock_minutes, 5);
        assert_eq!(defaults.clipboard_clear_seconds, 30);

        let disabled = Config {
            auto_lock_minutes: 0,
            clipboard_clear_seconds: 0,
            ..defaults
        };
        let saved = serde_json::to_string(&disabled).unwrap();
        let loaded: Config = serde_json::from_str(&saved).unwrap();
        assert_eq!(loaded.auto_lock_minutes, 0);
        assert_eq!(loaded.clipboard_clear_seconds, 0);
    }

    #[test]
    fn crt_glitch_defaults_to_enabled_and_persists_when_disabled() {
        let defaults: Config = serde_json::from_str("{}").unwrap();
        assert!(defaults.crt_glitch);
        let disabled = Config { crt_glitch: false, ..defaults };
        let saved = serde_json::to_string(&disabled).unwrap();
        assert!(!serde_json::from_str::<Config>(&saved).unwrap().crt_glitch);
    }

    #[test]
    fn typography_defaults_to_classic_and_remembers_mono() {
        let config = Config { typography: Typography::Mono, ..Config::default() };
        let mut saved = serde_json::to_value(&config).unwrap();
        assert_eq!(serde_json::from_value::<Config>(saved.clone()).unwrap().typography, Typography::Mono);
        saved.as_object_mut().unwrap().remove("typography");
        assert_eq!(serde_json::from_value::<Config>(saved).unwrap().typography, Typography::Classic);
    }

    #[test]
    fn crt_appearance_defaults_to_green_and_remembers_amber() {
        let defaults: Config = serde_json::from_str("{}").unwrap();
        assert_eq!(defaults.crt_appearance, CrtAppearance::Green);
        let amber = Config { crt_appearance: CrtAppearance::Amber, ..defaults.clone() };
        let saved = serde_json::to_string(&amber).unwrap();
        assert_eq!(serde_json::from_str::<Config>(&saved).unwrap().crt_appearance, CrtAppearance::Amber);
        let mut paper = amber;
        paper.vault.vault_path = "personal.vault".into();
        paper.crt_glitch = false;
        paper.set_appearance(CrtAppearance::Paper);
        let mut saved = serde_json::to_value(&paper).unwrap();
        assert_eq!(saved["crt_appearance"], "amber");
        let loaded: Config = serde_json::from_value(saved.clone()).unwrap();
        assert_eq!(loaded.appearance(), CrtAppearance::Paper);
        assert!(!loaded.crt_glitch);
        saved.as_object_mut().unwrap().remove("paper_theme");
        let previous: Config = serde_json::from_value(saved).unwrap();
        assert_eq!(previous.appearance(), CrtAppearance::Amber);
        assert_eq!(previous.vault.vault_path, "personal.vault");
    }

    #[test]
    fn recent_vaults_round_trip_without_sharing_sync_state() {
        let personal = Path::new("personal.vault");
        let work = Path::new("work.vault");
        let mut config = Config::default();
        config.select_vault(personal);
        config.vault.last_entry = "personal-entry".into();
        config.vault.remote_fingerprint = "personal-fingerprint".into();
        config.vault.last_sync = 42;
        config.vault.cloud.provider = crate::cloud::Provider::Dropbox;
        config.vault.cloud.credential_id = "personal-credential".into();
        config.vault.cloud.remote_name = "personal.vault".into();

        config.select_vault(work);
        assert!(!config.vault.cloud.connected());
        assert!(config.vault.last_entry.is_empty());
        assert!(config.vault.remote_fingerprint.is_empty());
        config.vault.cloud.provider = crate::cloud::Provider::Dropbox;
        config.vault.cloud.credential_id = "work-credential".into();
        config.vault.cloud.remote_name = "work.vault".into();
        assert!(!config
            .vault
            .cloud
            .shares_destination(&config.recent_vaults[0].cloud));
        let mut reopened: Config =
            serde_json::from_str(&serde_json::to_string(&config).unwrap()).unwrap();

        reopened.select_vault(personal);
        assert_eq!(reopened.vault.cloud.credential_id, "personal-credential");
        assert_eq!(reopened.vault.cloud.remote_name, "personal.vault");
        assert_eq!(reopened.vault.last_entry, "personal-entry");
        assert_eq!(reopened.vault.remote_fingerprint, "personal-fingerprint");
        assert_eq!(reopened.vault.last_sync, 42);
        assert_eq!(reopened.recent_vaults.len(), 1);
        assert_eq!(
            reopened.recent_vaults[0].cloud.credential_id,
            "work-credential"
        );
        reopened.select_vault(personal);
        assert_eq!(reopened.recent_vaults.len(), 1);
    }

    #[test]
    fn selecting_a_vault_keeps_the_session_order() {
        let mut config = Config::default();
        for name in ["a.vault", "b.vault", "c.vault", "d.vault"] {
            config.select_vault(Path::new(name));
        }
        assert_eq!(
            config
                .recent_vaults
                .iter()
                .map(|profile| profile.vault_path.as_str())
                .collect::<Vec<_>>(),
            ["a.vault", "b.vault", "c.vault"]
        );

        // Selecting an item swaps it with the current vault in place instead of
        // moving it to the front of the list.
        config.select_vault(Path::new("b.vault"));
        assert_eq!(config.vault.vault_path, "b.vault");
        assert_eq!(
            config
                .recent_vaults
                .iter()
                .map(|profile| profile.vault_path.as_str())
                .collect::<Vec<_>>(),
            ["a.vault", "d.vault", "c.vault"]
        );
        assert_eq!(
            config.vault.last_opened, 0,
            "selecting leaves the timestamp to the caller"
        );
    }

    #[test]
    fn creating_a_second_vault_cannot_overwrite_a_file() {
        let dir = std::env::temp_dir().join(crate::model::new_id("sifra-create-test"));
        let path = dir.join("personal.vault");
        create_vault_file(&path, b"original").unwrap();
        assert!(create_vault_file(&path, b"replacement").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"original");
        fs::remove_dir_all(dir).unwrap();
    }
}
