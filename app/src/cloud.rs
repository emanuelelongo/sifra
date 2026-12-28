//! Direct cloud storage for the encrypted vault.
//!
//! Sifra talks to Dropbox and S3-compatible storage itself. There
//! is no Sifra server and no desktop sync client in the middle. Only encrypted
//! vault bytes are ever uploaded. OAuth tokens and S3 keys live in the OS
//! credential store (`secrets`), never in the vault or settings.

use std::{sync::atomic::AtomicBool, time::Duration};

use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

use crate::oauth;
use crate::secrets;
#[path = "cloud/icloud.rs"]
pub(crate) mod icloud;

#[derive(Clone, Deserialize)]
pub struct VaultFile {
    pub id: String,
    pub name: String,
}

pub const DEFAULT_FILE: &str = "sifra.vault";
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    #[default]
    Local,
    S3,
    Dropbox,
    ICloud,
}

impl<'de> Deserialize<'de> for Provider {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let name = String::deserialize(deserializer)?;
        Ok(match name.as_str() {
            "local" => Provider::Local,
            "s3" => Provider::S3,
            "dropbox" => Provider::Dropbox,
            "icloud" => Provider::ICloud,
            _ => Provider::Local,
        })
    }
}

impl Provider {
    pub fn id(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::S3 => "s3",
            Self::Dropbox => "dropbox",
            Self::ICloud => "icloud",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Local => "This device only",
            Self::S3 => "S3-compatible",
            Self::Dropbox => "Dropbox",
            Self::ICloud => "iCloud",
        }
    }

    pub fn all() -> impl Iterator<Item = Provider> {
        [Self::Local, Self::S3, Self::Dropbox, Self::ICloud].into_iter()
            .filter(|provider| *provider != Self::ICloud || cfg!(target_os = "macos"))
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct S3Config {
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub bucket: String,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub path_style: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct CloudConfig {
    #[serde(default)]
    pub provider: Provider,
    #[serde(default = "default_remote_name")]
    pub remote_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropbox_folder: Option<String>,
    #[serde(default)]
    pub credential_id: String,
    #[serde(default)]
    pub account_id: String,
    /// Provider file id / object key discovered during connect.
    #[serde(default)]
    pub remote_file_id: String,
    /// Revision last read (ETag, Dropbox rev, S3 ETag).
    #[serde(default)]
    pub remote_revision: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_only: bool,
    #[serde(default)]
    pub account: String,
    /// False when the provider (or this S3 service) cannot enforce a
    /// conditional write. Automatic uploads stay off in that case.
    #[serde(default = "default_true")]
    pub conditional_writes: bool,
    #[serde(default)]
    pub s3: S3Config,
}

fn default_remote_name() -> String {
    DEFAULT_FILE.into()
}
fn default_true() -> bool {
    true
}

impl Default for CloudConfig {
    fn default() -> Self {
        Self {
            provider: Provider::Local,
            remote_name: default_remote_name(),
            dropbox_folder: None,
            credential_id: String::new(),
            account_id: String::new(),
            remote_file_id: String::new(),
            remote_revision: String::new(),
            read_only: false,
            account: String::new(),
            conditional_writes: true,
            s3: S3Config::default(),
        }
    }
}

impl CloudConfig {
    pub fn connected(&self) -> bool {
        self.provider != Provider::Local
    }

    pub fn host_label(&self) -> String {
        if !self.account.trim().is_empty() {
            format!("{} · {}", self.provider.label(), self.account.trim())
        } else {
            self.provider.label().to_string()
        }
    }

    pub fn remote_label(&self) -> String {
        match self.provider {
            Provider::S3 => {
                if self.s3.bucket.is_empty() {
                    "S3".into()
                } else {
                    format!("{}/{}", self.s3.bucket, s3_object_key(&self.s3))
                }
            }
            Provider::Dropbox => match self.dropbox_folder {
                Some(_) => format!("Dropbox{}", self.dropbox_path()),
                None => format!("Dropbox app folder/{}", self.remote_name),
            },
            Provider::Local => "Local file".into(),
            Provider::ICloud => self.remote_name.clone(),
        }
    }

    fn dropbox_path(&self) -> String {
        format!("{}/{}", self.dropbox_folder.as_deref().unwrap_or(""), self.remote_name)
    }

    pub fn shares_destination(&self, other: &Self) -> bool {
        if self.provider != other.provider {
            return false;
        }
        match self.provider {
            Provider::Dropbox => {
                self.dropbox_folder.is_some() == other.dropbox_folder.is_some()
                    && self.dropbox_path().to_lowercase() == other.dropbox_path().to_lowercase()
                    && (self.account_id.is_empty()
                        || other.account_id.is_empty()
                        || self.account_id == other.account_id)
            }
            Provider::S3 => {
                let endpoint = |config: &S3Config| {
                    let mut config = config.clone();
                    config.path_style = true;
                    s3_target(&config, &s3_object_key(&config))
                        .ok()
                        .map(|target| {
                            let host = if target.host == "s3.amazonaws.com"
                                || (target.host.starts_with("s3.")
                                    && target.host.ends_with(".amazonaws.com"))
                                || (target.host.starts_with("s3-")
                                    && target.host.ends_with(".amazonaws.com"))
                            {
                                "s3.amazonaws.com".into()
                            } else {
                                target.host
                            };
                            (host, target.path)
                        })
                };
                let Some(destination) = endpoint(&self.s3) else {
                    return false;
                };
                endpoint(&other.s3).is_some_and(|other| other == destination)
            }
            Provider::Local => false,
            Provider::ICloud => !self.remote_file_id.is_empty() && self.remote_file_id == other.remote_file_id
                && self.account_id == other.account_id,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct S3Keys {
    #[serde(default)]
    pub access_key: String,
    #[serde(default)]
    pub secret_key: String,
    #[serde(default)]
    pub session_token: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct StoredAuth {
    #[serde(default)]
    oauth: oauth::Tokens,
    #[serde(default)]
    s3: S3Keys,
}

impl StoredAuth {
    fn load(config: &CloudConfig) -> Self {
        if config.credential_id.is_empty() {
            return Self::default();
        }
        secrets::load(&config.credential_id)
            .and_then(|s| serde_json::from_str::<Self>(&s).ok())
            .unwrap_or_default()
    }

    fn save(&self, config: &CloudConfig) -> Result<(), String> {
        let text = serde_json::to_string(self).map_err(|e| e.to_string())?;
        secrets::save(&config.credential_id, &text)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    Missing,
    Auth,
    Network,
    Conflict,
    Unsupported,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudError {
    pub kind: ErrorKind,
    pub message: String,
}

impl CloudError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
    pub fn auth(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Auth, message)
    }
    pub fn network(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Network, message)
    }
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Conflict, message)
    }
    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Unsupported, message)
    }
    pub fn other(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Other, message)
    }
}

impl std::fmt::Display for CloudError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<String> for CloudError {
    fn from(message: String) -> Self {
        Self::other(message)
    }
}

#[derive(Clone, Debug)]
pub struct RemoteFile {
    pub bytes: Vec<u8>,
    pub revision: String,
    pub file_id: String,
    pub read_only: bool,
}

#[derive(Clone, Debug)]
pub struct UploadResult {
    pub revision: String,
    pub file_id: String,
}

#[derive(Clone, Debug)]
pub struct Connected {
    pub config: CloudConfig,
    pub remote: Option<RemoteFile>,
    pub warning: Option<String>,
}

#[derive(Clone, Debug)]
pub enum Precondition {
    /// Only create when nothing is there; fail if a vault appeared meanwhile.
    Create,
    /// Only write the revision the person last read or explicitly reviewed.
    Match(String),
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(45)))
        .build()
        .into()
}

fn status_error(status: u16, what: &str) -> CloudError {
    match status {
        401 => CloudError::auth(format!(
            "{what} rejected the sign-in. Connect the account again."
        )),
        403 => CloudError::auth(format!(
            "{what} refused access. Check the account and the folder permissions."
        )),
        404 => CloudError::new(
            ErrorKind::Missing,
            format!("{what} could not find that item."),
        ),
        409 | 412 => CloudError::conflict(format!(
            "{what} changed since Sifra last read it. It was left untouched."
        )),
        429 => CloudError::network(format!(
            "{what} is rate-limiting requests. Try again shortly."
        )),
        507 => CloudError::other("The cloud account is out of space."),
        _ => CloudError::other(format!("{what} answered with status {status}.")),
    }
}

fn read_json(resp: &mut ureq::http::Response<ureq::Body>) -> serde_json::Value {
    resp.body_mut()
        .read_to_string()
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn header(resp: &ureq::http::Response<ureq::Body>, name: &str) -> String {
    resp.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

#[allow(dead_code)]
fn q(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

// ---------------------------------------------------------------------------
// Provider app registration values
// ---------------------------------------------------------------------------

fn provider_file() -> Option<serde_json::Value> {
    let path = crate::storage::config_dir().join("providers.json");
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
}

fn configured(key: &str, env: &[&str]) -> Option<String> {
    for name in env {
        if let Ok(value) = std::env::var(name) {
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_owned());
            }
        }
    }
    provider_file()
        .and_then(|v| v.get(key).and_then(|x| x.as_str()).map(|s| s.to_string()))
        .filter(|s| !s.trim().is_empty())
}

/// Sifra's registered Dropbox app. An App Key is public, so it can live in the
/// source; an environment variable or providers.json entry still overrides it.
const DROPBOX_FULL_APP_KEY: &str = "msbx8x8oud9qxl0";
const DROPBOX_APP_KEY: &str = "pk3h5f6gl7liqhz";

fn dropbox_app(config: &CloudConfig) -> Result<oauth::App, CloudError> {
    let client_id = if config.dropbox_folder.is_some() {
        configured("dropbox_full_app_key", &["SIFRA_DROPBOX_FULL_APP_KEY"])
            .unwrap_or_else(|| DROPBOX_FULL_APP_KEY.to_string())
    } else {
        configured("dropbox_app_key", &["SIFRA_DROPBOX_APP_KEY"])
            .unwrap_or_else(|| DROPBOX_APP_KEY.to_string())
    };
    Ok(oauth::App { client_id, client_secret: None })
}

fn oauth_error(error: oauth::OAuthError) -> CloudError {
    match error {
        oauth::OAuthError::Auth(m) => CloudError::auth(m),
        oauth::OAuthError::Network(m) => CloudError::network(m),
        oauth::OAuthError::Other(m) => CloudError::other(m),
    }
}

fn token_urls(provider: Provider) -> (&'static str, &'static str, &'static str) {
    match provider {
        Provider::Dropbox => (
            "https://www.dropbox.com/oauth2/authorize",
            "https://api.dropboxapi.com/oauth2/token",
            "files.content.read files.content.write files.metadata.read",
        ),
        Provider::S3 | Provider::Local | Provider::ICloud => ("", "", ""),
    }
}

fn redirect_uri(provider: Provider) -> &'static str {
    match provider {
        Provider::Dropbox => "http://localhost:53682/oauth/dropbox/callback",
        Provider::S3 | Provider::Local | Provider::ICloud => "",
    }
}

fn tokens_for(config: &CloudConfig, interactive: bool, cancelled: Option<&AtomicBool>) -> Result<oauth::Tokens, CloudError> {
    let provider = config.provider;
    let app = match provider {
        Provider::Dropbox => dropbox_app(config)?,
        _ => return Err(CloudError::other("This provider does not use sign-in.")),
    };
    let mut stored = StoredAuth::load(config);
    if stored.oauth.fresh() {
        return Ok(stored.oauth);
    }
    if !stored.oauth.refresh_token.is_empty() {
        let (_, token_endpoint, _) = token_urls(provider);
        match oauth::refresh(&app, token_endpoint, &stored.oauth.refresh_token) {
            Ok(mut tokens) => {
                tokens.account = stored.oauth.account.clone();
                stored.oauth = tokens.clone();
                let _ = stored.save(config);
                return Ok(tokens);
            }
            Err(oauth::OAuthError::Network(message)) => return Err(CloudError::network(message)),
            Err(_) if !interactive => {
                return Err(CloudError::auth("The account needs to be connected again."))
            }
            Err(_) => {}
        }
    }
    if !interactive {
        return Err(CloudError::auth("Connect the cloud account first."));
    }
    let (auth_endpoint, token_endpoint, scope) = token_urls(provider);
    let extra: &[(&str, &str)] = match provider {
        Provider::Dropbox => &[
            ("token_access_type", "offline"),
            ("force_reapprove", "false"),
        ],
        _ => &[],
    };
    let tokens = oauth::authorize(
        &app,
        auth_endpoint,
        token_endpoint,
        scope,
        redirect_uri(provider),
        extra,
        cancelled,
    )
    .map_err(oauth_error)?;
    stored.oauth = tokens.clone();
    stored.save(config)?;
    Ok(tokens)
}

/// The account label shown in Settings.
fn account_label(provider: Provider) -> String {
    match provider {
        Provider::Dropbox => "Dropbox account".into(),
        Provider::S3 => "S3 access key".into(),
        Provider::Local => "Local".into(),
        Provider::ICloud => "iCloud".into(),
    }
}

// ---------------------------------------------------------------------------
// Dropbox
// ---------------------------------------------------------------------------

fn dropbox_request(
    method: &str,
    url: &str,
    token: &str,
    extra: &[(&str, String)],
    body: Option<Vec<u8>>,
) -> Result<ureq::http::Response<ureq::Body>, CloudError> {
    let agent = agent();
    let mut req = http::Request::builder()
        .method(method)
        .uri(url)
        .header("Authorization", format!("Bearer {token}"));
    for (k, v) in extra {
        req = req.header(*k, v);
    }
    let req = req
        .body(body.unwrap_or_default())
        .map_err(|e| CloudError::other(format!("Could not build the Dropbox request: {e}")))?;
    agent
        .run(req)
        .map_err(|e| CloudError::network(format!("Could not reach Dropbox: {e}")))
}

fn dropbox_list(token: &str, folder: Option<&str>) -> Result<(Vec<VaultFile>, Vec<VaultFile>), CloudError> {
    let mut folders = Vec::new();
    let mut files = Vec::new();
    let mut cursor = None::<String>;
    loop {
        let (route, body) = match &cursor {
            Some(cursor) => ("list_folder/continue", serde_json::json!({ "cursor": cursor })),
            None => ("list_folder", serde_json::json!({ "path": folder.unwrap_or("") })),
        };
        let mut response = dropbox_request("POST", &format!("https://api.dropboxapi.com/2/files/{route}"),
            token, &[("Content-Type", "application/json".into())], Some(body.to_string().into_bytes()))?;
        if !response.status().is_success() { return Err(status_error(response.status().as_u16(), "Dropbox")); }
        let page = read_json(&mut response);
        let entries = page["entries"].as_array().ok_or_else(|| CloudError::other("Dropbox returned an invalid folder list."))?;
        for entry in entries {
            let Some(name) = entry["name"].as_str() else { continue; };
            match entry[".tag"].as_str() {
                Some("file") if name.to_ascii_lowercase().ends_with(".vault") => {
                    if let Some(id) = entry["id"].as_str() {
                        files.push(VaultFile { id: id.into(), name: name.into() });
                    }
                }
                Some("folder") if folder.is_some() => {
                    if let Some(path) = entry["path_display"].as_str().filter(|path| crate::backup::valid_dropbox_folder(path)) {
                        folders.push(VaultFile { id: path.into(), name: name.into() });
                    }
                }
                _ => {}
            }
        }
        if page["has_more"] == false { return Ok((files, folders)); }
        let next = page["cursor"].as_str().filter(|next| Some(*next) != cursor.as_deref())
            .ok_or_else(|| CloudError::other("Dropbox did not return the next folder page."))?;
        cursor = Some(next.into());
    }
}

fn dropbox_header_arg(value: serde_json::Value) -> String {
    use std::fmt::Write;

    let mut header = String::new();
    for ch in value.to_string().chars() {
        if ch.is_ascii() {
            header.push(ch);
        } else {
            for unit in ch.encode_utf16(&mut [0u16; 2]) {
                let _ = write!(header, "\\u{unit:04x}");
            }
        }
    }
    header
}

fn dropbox_download(token: &str, path: &str, expected_id: Option<&str>) -> Result<Option<RemoteFile>, CloudError> {
    let arg = dropbox_header_arg(serde_json::json!({"path": path}));
    let mut resp = dropbox_request(
        "POST",
        "https://content.dropboxapi.com/2/files/download",
        token,
        &[("Dropbox-API-Arg", arg)],
        None,
    )?;
    let status = resp.status().as_u16();
    if status == 409
        && read_json(&mut resp)["error_summary"]
            .as_str()
            .is_some_and(|summary| summary.starts_with("path/not_found"))
    {
        return Ok(None);
    }
    if !(200..300).contains(&status) {
        return Err(status_error(status, "Dropbox"));
    }
    let meta = header(&resp, "Dropbox-API-Result");
    let meta: serde_json::Value = serde_json::from_str(&meta).unwrap_or_default();
    if expected_id.is_some_and(|id| meta["id"].as_str() != Some(id)) {
        return Err(CloudError::conflict("The Dropbox file changed. Refresh the vault list."));
    }
    let revision = meta["rev"].as_str().unwrap_or_default().to_owned();
    let bytes = resp
        .body_mut()
        .read_to_vec()
        .map_err(|e| CloudError::network(format!("Could not read the Dropbox file: {e}")))?;
    Ok(Some(RemoteFile {
        bytes,
        revision,
        file_id: path.to_owned(),
        read_only: meta["sharing_info"]["read_only"].as_bool().unwrap_or(false),
    }))
}

fn dropbox_upload(
    token: &str,
    path: &str,
    bytes: &[u8],
    precondition: &Precondition,
) -> Result<UploadResult, CloudError> {
    let mode = match precondition {
        Precondition::Create => serde_json::json!({".tag": "add"}),
        Precondition::Match(rev) => serde_json::json!({".tag": "update", "update": rev}),
    };
    let arg = dropbox_header_arg(serde_json::json!({
        "path": path,
        "mode": mode,
        "autorename": false,
        "strict_conflict": true,
        "mute": true,
    }));
    let mut resp = dropbox_request(
        "POST",
        "https://content.dropboxapi.com/2/files/upload",
        token,
        &[
            ("Dropbox-API-Arg", arg),
            ("Content-Type", "application/octet-stream".to_string()),
        ],
        Some(bytes.to_vec()),
    )?;
    let status = resp.status().as_u16();
    if status == 409 {
        let error = read_json(&mut resp);
        if error["error_summary"]
            .as_str()
            .is_some_and(|summary| summary.starts_with("path/conflict/"))
        {
            return Err(CloudError::conflict(
                "Dropbox has a newer vault revision. Nothing was overwritten.",
            ));
        }
        return Err(CloudError::other("Dropbox refused the upload. Check the destination and account storage."));
    }
    if !(200..300).contains(&status) {
        return Err(status_error(status, "Dropbox"));
    }
    let json = read_json(&mut resp);
    let revision = json
        .get("rev")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    Ok(UploadResult {
        revision,
        file_id: path.to_owned(),
    })
}

// ---------------------------------------------------------------------------
// S3-compatible storage
// ---------------------------------------------------------------------------

pub(crate) fn s3_object_key(cfg: &S3Config) -> String {
    let key = cfg.key.trim().trim_start_matches('/');
    if key.is_empty() {
        DEFAULT_FILE.to_string()
    } else if key.to_ascii_lowercase().ends_with(".vault") {
        key.to_string()
    } else {
        format!("{}/{}", key.trim_end_matches('/'), DEFAULT_FILE)
    }
}

fn s3_probe_key(cfg: &S3Config) -> String {
    let key = s3_object_key(cfg);
    let parent = key.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
    let nonce: u64 = rand::random();
    if parent.is_empty() {
        format!(".sifra-write-check-{nonce:016x}")
    } else {
        format!("{parent}/.sifra-write-check-{nonce:016x}")
    }
}

struct S3Target {
    scheme: String,
    host: String,
    path: String,
}

fn s3_target(cfg: &S3Config, object: &str) -> Result<S3Target, CloudError> {
    let mut endpoint = cfg.endpoint.trim().to_string();
    if endpoint.is_empty() {
        return Err(CloudError::other(
            "Type the S3 endpoint, for example s3.eu-central-1.amazonaws.com.",
        ));
    }
    if !endpoint.starts_with("http://") && !endpoint.starts_with("https://") {
        endpoint = format!("https://{endpoint}");
    }
    let parsed = url::Url::parse(&endpoint)
        .map_err(|e| CloudError::other(format!("That S3 endpoint is not a valid address: {e}")))?;
    let scheme = parsed.scheme().to_string();
    let mut host = parsed
        .host_str()
        .ok_or_else(|| CloudError::other("That S3 endpoint is missing a host name."))?
        .to_string();
    if let Some(port) = parsed.port() {
        host.push_str(&format!(":{}", port));
    }
    if cfg.bucket.trim().is_empty() {
        return Err(CloudError::other(
            "Type the name of a private bucket.",
        ));
    }
    if !cfg.path_style {
        host = format!("{}.{}", cfg.bucket.trim(), host);
    }
    let mut path = String::new();
    let base = parsed.path().trim_end_matches('/');
    if !base.is_empty() && base != "/" {
        path.push_str(base);
    }
    if cfg.path_style {
        path.push('/');
        path.push_str(cfg.bucket.trim());
    }
    path.push('/');
    path.push_str(object.trim_start_matches('/'));
    Ok(S3Target { scheme, host, path })
}

/// AWS-compatible percent encoding for a path: unreserved characters and `/`
/// stay as they are, everything else is encoded.
fn uri_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        k[..32].copy_from_slice(&digest);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = [0x36u8; BLOCK];
    let mut outer = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        inner[i] ^= k[i];
        outer[i] ^= k[i];
    }
    let mut h = Sha256::new();
    h.update(inner);
    h.update(data);
    let inner = h.finalize();
    let mut h = Sha256::new();
    h.update(outer);
    h.update(inner);
    let out = h.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct S3Request<'a> {
    method: &'a str,
    cfg: &'a S3Config,
    keys: &'a S3Keys,
    object: &'a str,
    query: &'a str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn s3_send(req: S3Request<'_>) -> Result<ureq::http::Response<ureq::Body>, CloudError> {
    let mut target = s3_target(req.cfg, req.object)?;
    if req.method == "PUT" && req.object.is_empty() && req.cfg.path_style {
        target.path.pop();
    }
    let canonical_uri = uri_encode(&target.path);
    let now = chrono::Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = hex(&Sha256::digest(&req.body));
    let region = if req.cfg.region.trim().is_empty() {
        "us-east-1"
    } else {
        req.cfg.region.trim()
    };

    let mut canonical_headers = format!(
        "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
        target.host, payload_hash, amz_date
    );
    let mut signed = vec!["host", "x-amz-content-sha256", "x-amz-date"];
    if !req.keys.session_token.is_empty() {
        canonical_headers.push_str(&format!(
            "x-amz-security-token:{}\n",
            req.keys.session_token
        ));
        signed.push("x-amz-security-token");
    }
    let signed_headers = signed.join(";");
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        req.method, canonical_uri, req.query, canonical_headers, signed_headers, payload_hash
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date,
        scope,
        hex(&Sha256::digest(canonical_request.as_bytes()))
    );
    let k_date = hmac_sha256(
        format!("AWS4{}", req.keys.secret_key).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        req.keys.access_key, scope, signed_headers, signature
    );

    let mut url = format!("{}://{}{}", target.scheme, target.host, canonical_uri);
    if !req.query.is_empty() {
        url.push('?');
        url.push_str(req.query);
    }
    let agent = agent();
    let mut builder = http::Request::builder()
        .method(req.method)
        .uri(&url)
        .header("x-amz-content-sha256", &payload_hash)
        .header("x-amz-date", &amz_date)
        .header("Authorization", authorization);
    if !req.keys.session_token.is_empty() {
        builder = builder.header("x-amz-security-token", &req.keys.session_token);
    }
    for (k, v) in &req.headers {
        builder = builder.header(k, v);
    }
    let request = builder
        .body(req.body)
        .map_err(|e| CloudError::other(format!("Could not build the S3 request: {e}")))?;
    let response = agent
        .run(request)
        .map_err(|e| CloudError::network(format!("Could not reach the S3 endpoint: {e}")))?;
    if matches!(response.status().as_u16(), 301 | 307) {
        let bucket_region = header(&response, "x-amz-bucket-region");
        if !bucket_region.is_empty() {
            return Err(CloudError::other(format!(
                "The S3 bucket is in {bucket_region}. Select that region and try again."
            )));
        }
    }
    Ok(response)
}

fn s3_status(status: u16, what: &str) -> CloudError {
    match status {
        401 | 403 => CloudError::auth(format!(
            "{what} refused the access key. Check the key pair and the bucket permissions."
        )),
        404 => CloudError::new(
            ErrorKind::Missing,
            "The bucket or object was not found. Check the bucket name and endpoint.",
        ),
        409 | 412 => CloudError::conflict(format!(
            "{what} changed since Sifra last read it. It was left untouched."
        )),
        501 => CloudError::unsupported("This S3 service does not implement conditional writes."),
        _ => status_error(status, what),
    }
}

fn s3_get(cfg: &CloudConfig, keys: &S3Keys) -> Result<Option<RemoteFile>, CloudError> {
    s3_get_with_setup(cfg, keys, false)
}

fn s3_get_with_setup(cfg: &CloudConfig, keys: &S3Keys, create_bucket: bool) -> Result<Option<RemoteFile>, CloudError> {
    let object = s3_object_key(&cfg.s3);
    let mut resp = s3_send(S3Request {
        method: "GET",
        cfg: &cfg.s3,
        keys,
        object: &object,
        query: "",
        headers: vec![],
        body: Vec::new(),
    })?;
    let status = resp.status().as_u16();
    if status == 404 {
        let body = resp.body_mut().read_to_string()
            .map_err(|e| CloudError::network(format!("Could not read the S3 error: {e}")))?;
        if body.contains("<Code>NoSuchBucket</Code>") {
            if create_bucket {
                s3_create_bucket(&cfg.s3, keys)?;
                // Allow the new bucket to become visible to object requests.
                for delay in [0, 250, 500, 1_000, 2_000, 4_000, 8_000, 15_000, 15_000, 15_000] {
                    std::thread::sleep(Duration::from_millis(delay));
                    match s3_get(cfg, keys) {
                        Err(error) if error.kind == ErrorKind::Missing => continue,
                        result => return result,
                    }
                }
                return Err(CloudError::new(ErrorKind::Missing, format!(
                    "S3 created {}, but object requests still cannot reach it. Retry to finish connecting.",
                    cfg.s3.bucket,
                )));
            }
            return Err(CloudError::new(ErrorKind::Missing, "The S3 bucket does not exist."));
        }
        return Ok(None);
    }
    if !(200..300).contains(&status) {
        return Err(s3_status(status, "The S3 service"));
    }
    let revision = header(&resp, "ETag");
    let bytes = resp
        .body_mut()
        .read_to_vec()
        .map_err(|e| CloudError::network(format!("Could not read the S3 object: {e}")))?;
    Ok(Some(RemoteFile {
        bytes,
        revision,
        file_id: object,
        read_only: false,
    }))
}

fn s3_create_bucket(cfg: &S3Config, keys: &S3Keys) -> Result<(), CloudError> {
    let region = cfg.region.trim();
    if region.is_empty() || !region.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
        return Err(CloudError::other("Enter a valid S3 region."));
    }
    let body = if region == "us-east-1" {
        Vec::new()
    } else {
        format!("<CreateBucketConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><LocationConstraint>{region}</LocationConstraint></CreateBucketConfiguration>").into_bytes()
    };
    let mut resp = s3_send(S3Request {
        method: "PUT", cfg, keys, object: "", query: "",
        headers: vec![("Content-Type".into(), "application/xml".into())], body,
    })?;
    match resp.status().as_u16() {
        200..=299 => Ok(()),
        409 => {
            let body = resp.body_mut().read_to_string().unwrap_or_default();
            if body.contains("<Code>BucketAlreadyOwnedByYou</Code>") { return Ok(()); }
            let message = if body.contains("<Code>BucketAlreadyExists</Code>") {
                format!("The S3 bucket name {} is already in use. Choose another name.", cfg.bucket)
            } else if body.contains("<Code>OperationAborted</Code>") {
                format!("S3 is still processing an operation on {}. Try again later or choose another name.", cfg.bucket)
            } else {
                format!("S3 could not create {} because of a conflict (HTTP 409).", cfg.bucket)
            };
            Err(CloudError::conflict(message))
        }
        status => Err(s3_status(status, "S3 bucket creation")),
    }
}

fn s3_put(
    cfg: &CloudConfig,
    keys: &S3Keys,
    object: &str,
    bytes: &[u8],
    precondition: &Precondition,
) -> Result<UploadResult, CloudError> {
    let mut headers = vec![(
        "Content-Type".to_string(),
        "application/octet-stream".to_string(),
    )];
    match precondition {
        Precondition::Create => headers.push(("If-None-Match".into(), "*".into())),
        Precondition::Match(rev) if !rev.is_empty() => {
            headers.push(("If-Match".into(), rev.clone()))
        }
        _ => {}
    }
    let resp = s3_send(S3Request {
        method: "PUT",
        cfg: &cfg.s3,
        keys,
        object,
        query: "",
        headers,
        body: bytes.to_vec(),
    })?;
    let status = resp.status().as_u16();
    if status == 412 || status == 409 {
        return Err(CloudError::conflict(
            "The S3 object has a newer revision. Nothing was overwritten.",
        ));
    }
    if !(200..300).contains(&status) {
        return Err(s3_status(status, "The S3 service"));
    }
    let revision = header(&resp, "ETag");
    Ok(UploadResult {
        revision,
        file_id: object.to_string(),
    })
}

fn s3_delete(cfg: &CloudConfig, keys: &S3Keys, object: &str) {
    let _ = s3_send(S3Request {
        method: "DELETE",
        cfg: &cfg.s3,
        keys,
        object,
        query: "",
        headers: vec![],
        body: Vec::new(),
    });
}

/// Checks the exact conditional-write behaviour of this S3-compatible service
/// on a throwaway object, so Sifra never claims protection a server lacks.
fn s3_verify_conditional(cfg: &CloudConfig, keys: &S3Keys) -> Result<bool, CloudError> {
    let key = s3_probe_key(&cfg.s3);
    let first = s3_put(
        cfg,
        keys,
        &key,
        b"sifra conditional write check",
        &Precondition::Create,
    );
    let first = match first {
        Ok(result) => result,
        Err(e)
            if matches!(
                e.kind,
                ErrorKind::Conflict | ErrorKind::Unsupported | ErrorKind::Other
            ) =>
        {
            return Ok(false)
        }
        Err(e) => return Err(e),
    };
    if first.revision.is_empty() {
        s3_delete(cfg, keys, &key);
        return Ok(false);
    }
    let second = s3_put(
        cfg,
        keys,
        &key,
        b"sifra conditional write check 2",
        &Precondition::Create,
    );
    if second.is_ok() {
        s3_delete(cfg, keys, &key);
        return Ok(false);
    }
    if !matches!(
        second.as_ref().err().map(|e| e.kind),
        Some(ErrorKind::Conflict) | Some(ErrorKind::Unsupported) | Some(ErrorKind::Other)
    ) {
        s3_delete(cfg, keys, &key);
        return Err(second.unwrap_err());
    }
    let stale = s3_put(
        cfg,
        keys,
        &key,
        b"sifra conditional write check 3",
        &Precondition::Match("\"definitely-not-the-current-etag\"".into()),
    );
    if stale.is_ok() {
        s3_delete(cfg, keys, &key);
        return Ok(false);
    }
    match stale.as_ref().err().map(|e| e.kind) {
        Some(ErrorKind::Conflict) => {}
        Some(ErrorKind::Unsupported) | Some(ErrorKind::Other) => {
            s3_delete(cfg, keys, &key);
            return Ok(false);
        }
        _ => {
            s3_delete(cfg, keys, &key);
            return Err(stale.unwrap_err());
        }
    }
    s3_delete(cfg, keys, &key);
    Ok(true)
}

// ---------------------------------------------------------------------------
// Public operations
// ---------------------------------------------------------------------------

/// Connects a provider and discovers any existing remote vault.
pub struct VaultCatalog {
    pub connection: CloudConfig,
    pub files: Vec<VaultFile>,
    pub folders: Vec<VaultFile>,
}

impl Drop for VaultCatalog {
    fn drop(&mut self) {
        disconnect(&self.connection);
    }
}

pub fn list_vaults(config: CloudConfig, keys: &S3Keys) -> Result<VaultCatalog, CloudError> {
    list_vaults_cancellable(config, keys, None)
}

pub(crate) fn list_vaults_cancellable(config: CloudConfig, keys: &S3Keys, cancelled: Option<&AtomicBool>) -> Result<VaultCatalog, CloudError> {
    list_vaults_for(config, keys, false, cancelled)
}

fn list_vaults_for(config: CloudConfig, keys: &S3Keys, allow_missing_bucket: bool, cancelled: Option<&AtomicBool>) -> Result<VaultCatalog, CloudError> {
    let mut catalog = VaultCatalog { connection: config, files: Vec::new(), folders: Vec::new() };
    let config = &mut catalog.connection;
    catalog.files = match config.provider {
        Provider::Dropbox => {
            if config.dropbox_folder.as_deref().is_some_and(|folder| !crate::backup::valid_dropbox_folder(folder)) {
                return Err(CloudError::other("Choose a valid Dropbox folder."));
            }
            let (files, mut folders) = dropbox_list(&tokens_for(config, true, cancelled)?.access_token, config.dropbox_folder.as_deref())?;
            folders.sort_by_key(|folder| folder.name.to_lowercase());
            catalog.folders = folders;
            files
        }
        Provider::S3 => {
            let files = s3_list_vaults(&config.s3, keys, allow_missing_bucket)?;
            StoredAuth { s3: keys.clone(), ..Default::default() }.save(config)?;
            files
        }
        Provider::ICloud => icloud::list(config)?,
        Provider::Local => return Err(CloudError::other("Choose a cloud provider.")),
    };
    catalog.files.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then_with(|| a.id.cmp(&b.id)));
    Ok(catalog)
}

pub(crate) fn browse_dropbox(config: &CloudConfig, folder: String, cancelled: Option<&AtomicBool>) -> Result<VaultCatalog, CloudError> {
    let mut next = config.clone();
    next.dropbox_folder = Some(folder);
    next.credential_id = crate::model::new_id(config.provider.id());
    StoredAuth::load(config).save(&next)?;
    list_vaults_cancellable(next, &S3Keys::default(), cancelled)
}

pub(crate) fn list_sync_location(config: &CloudConfig, keys: &S3Keys, cancelled: Option<&AtomicBool>) -> Result<VaultCatalog, CloudError> {
    let mut location = config.clone();
    if location.provider == Provider::ICloud {
        location.account_id = icloud::account(&location)?;
        let files = if icloud::download(&location)?.is_some() {
            vec![VaultFile { id: location.remote_file_id.clone(), name: location.remote_name.clone() }]
        } else {
            Vec::new()
        };
        return Ok(VaultCatalog { connection: location, files, folders: Vec::new() });
    }
    if location.provider == Provider::S3 {
        let object = s3_object_key(&location.s3);
        location.s3.key = object.rsplit_once('/').map_or("", |(parent, _)| parent).into();
    }
    list_vaults_for(location, keys, true, cancelled)
}

pub(crate) fn connect_from_catalog(
    mut config: CloudConfig, catalog: &CloudConfig,
) -> Result<Connected, CloudError> {
    if config.provider == Provider::ICloud {
        config.account_id.clone_from(&catalog.account_id);
        return connect(&config, None);
    }
    let auth = StoredAuth::load(catalog);
    auth.save(&config).map_err(CloudError::from)?;
    let result = connect(&config, Some(&auth.s3));
    if result.is_err() { disconnect(&config); }
    result
}

pub fn open_listed_vault(catalog: &CloudConfig, file: &VaultFile, require_safe_sync: bool) -> Result<Connected, CloudError> {
    let mut config = catalog.clone();
    config.credential_id = crate::model::new_id(config.provider.id());
    config.remote_name = file.name.clone();
    if config.provider == Provider::ICloud {
        config.credential_id.clear();
        config.remote_file_id.clone_from(&file.id);
        let connected = connect(&config, None)?;
        if connected.remote.is_none() {
            return Err(CloudError::other("The iCloud vault is unavailable. Reload the vault list."));
        }
        return Ok(connected);
    }
    if config.provider == Provider::Dropbox {
        config.remote_file_id = file.id.clone();
    }
    if config.provider == Provider::S3 {
        config.s3.key = file.id.clone();
        if s3_object_key(&config.s3) != file.id {
            return Err(CloudError::other("This S3 object key cannot be linked."));
        }
    }
    let auth = StoredAuth::load(catalog);
    let result = auth.save(&config).map_err(CloudError::from)
        .and_then(|()| connect(&config, Some(&auth.s3)))
        .and_then(|connected| {
            if !require_safe_sync || connected.config.conditional_writes { Ok(connected) }
            else { Err(CloudError::unsupported("This destination could not be configured for safe sync.")) }
        });
    if result.is_err() { disconnect(&config); }
    result
}

fn s3_list_vaults(config: &S3Config, keys: &S3Keys, allow_missing_bucket: bool) -> Result<Vec<VaultFile>, CloudError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Object { key: String }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Page {
        #[serde(default)]
        contents: Vec<Object>,
        is_truncated: bool,
        next_continuation_token: Option<String>,
        encoding_type: Option<String>,
    }
    if keys.access_key.is_empty() || keys.secret_key.is_empty() {
        return Err(CloudError::auth("Enter the S3 access key ID and secret access key."));
    }
    let folder = config.key.trim().trim_matches('/');
    let prefix = if folder.is_empty() { String::new() } else { format!("{folder}/") };
    let mut cursor: Option<String> = None;
    let mut files = Vec::new();
    loop {
        let mut query = format!("delimiter=%2F&encoding-type=url&list-type=2&prefix={}", uri_encode(&prefix).replace('/', "%2F"));
        if let Some(token) = &cursor {
            query = format!("continuation-token={}&{query}", uri_encode(token).replace('/', "%2F"));
        }
        let mut response = s3_send(S3Request {
            method: "GET", cfg: config, keys, object: "", query: &query, headers: Vec::new(), body: Vec::new(),
        })?;
        let status = response.status();
        let body = response.body_mut().read_to_string().map_err(|_| CloudError::network("Could not read the S3 folder list."))?;
        if allow_missing_bucket && cursor.is_none() && status.as_u16() == 404 && body.contains("<Code>NoSuchBucket</Code>") {
            return Ok(Vec::new());
        }
        if !status.is_success() { return Err(s3_status(status.as_u16(), "The S3 service")); }
        let page: Page = quick_xml::de::from_str(&body).map_err(|_| CloudError::other("The S3 service returned an invalid folder list."))?;
        for object in page.contents {
            let key = if page.encoding_type.as_deref() == Some("url") {
                url::form_urlencoded::parse(object.key.as_bytes()).next().map(|(key, _)| key.into_owned()).unwrap_or_default()
            } else { object.key };
            if let Some(name) = key.strip_prefix(&prefix).filter(|name| !name.contains('/') && name.to_ascii_lowercase().ends_with(".vault")) {
                files.push(VaultFile { name: name.into(), id: key });
            }
        }
        if !page.is_truncated { return Ok(files); }
        cursor = Some(page.next_continuation_token.filter(|next| !next.is_empty() && Some(next) != cursor.as_ref())
            .ok_or_else(|| CloudError::other("The S3 service did not return the next folder page."))?);
    }
}

pub fn connect(config: &CloudConfig, keys: Option<&S3Keys>) -> Result<Connected, CloudError> {
    let mut config = config.clone();
    match config.provider {
        Provider::Local => Err(CloudError::other("Choose a cloud provider first.")),
        Provider::ICloud => {
            config.credential_id.clear();
            config.account_id = icloud::account(&config)?;
            let remote = icloud::download(&config)?;
            if let Some(remote) = &remote {
                config.remote_revision.clone_from(&remote.revision);
                config.read_only = remote.read_only;
            }
            Ok(Connected { config, remote, warning: None })
        }
        Provider::Dropbox => {
            let tokens = tokens_for(&config, true, None)?;
            config.account = account_label(config.provider);
            config.account_id = tokens.account;
            let expected = config.remote_file_id.starts_with("id:").then_some(config.remote_file_id.as_str());
            let remote = match dropbox_download(&tokens.access_token, &config.dropbox_path(), expected)? {
                Some(file) => {
                    config.remote_file_id = file.file_id.clone();
                    config.remote_revision = file.revision.clone();
                    config.read_only = file.read_only;
                    Some(file)
                }
                None => {
                    config.remote_file_id.clear();
                    config.remote_revision.clear();
                    None
                }
            };
            config.conditional_writes = remote.is_none() || !config.remote_revision.is_empty();
            Ok(Connected {
                config: config.clone(),
                remote,
                warning: if !config.conditional_writes {
                    Some(
                        "This provider did not return a revision for the remote vault, so automatic upload is off."
                            .into(),
                    )
                } else {
                    None
                },
            })
        }
        Provider::S3 => {
            let keys = keys.ok_or_else(|| {
                CloudError::auth("Type the access key ID and secret access key for the bucket.")
            })?;
            if keys.access_key.trim().is_empty() || keys.secret_key.is_empty() {
                return Err(CloudError::auth(
                    "Type the access key ID and secret access key for the bucket.",
                ));
            }
            let keys = S3Keys {
                access_key: keys.access_key.trim().to_string(),
                secret_key: keys.secret_key.trim().to_string(),
                session_token: keys.session_token.trim().to_string(),
            };
            // A missing object is expected when setting up a new vault.
            let remote = s3_get_with_setup(&config, &keys, config.remote_file_id.is_empty())?;
            if let Some(file) = &remote {
                config.remote_file_id = file.file_id.clone();
                config.remote_revision = file.revision.clone();
            } else {
                config.remote_file_id = s3_object_key(&config.s3);
                config.remote_revision.clear();
            }
            config.account = format!("{} / {}", config.s3.bucket, config.s3.region);
            let conditional = s3_verify_conditional(&config, &keys)?;
            config.conditional_writes = conditional;
            let stored = StoredAuth {
                s3: keys,
                ..StoredAuth::default()
            };
            stored.save(&config)?;
            Ok(Connected {
                config,
                remote,
                warning: if conditional {
                    None
                } else {
                    Some("This S3 service did not honour conditional writes in a live check. Uploads are off.".into())
                },
            })
        }
    }
}

/// Reads the latest remote vault. `Ok(None)` means there is no vault yet,
/// which is different from an authentication or network failure.
pub fn download(config: &CloudConfig) -> Result<Option<RemoteFile>, CloudError> {
    match config.provider {
        Provider::Local => Ok(None),
        Provider::ICloud => icloud::download(config),
        Provider::Dropbox => {
            let tokens = tokens_for(config, false, None)?;
            dropbox_download(&tokens.access_token, &config.dropbox_path(), None)
        }
        Provider::S3 => {
            let stored = StoredAuth::load(config);
            if stored.s3.access_key.is_empty() {
                return Err(CloudError::auth(
                    "The S3 access key is missing. Connect the bucket again.",
                ));
            }
            s3_get(config, &stored.s3)
        }
    }
}

/// Uploads encrypted vault bytes with the provider's own precondition.
pub fn upload(
    config: &CloudConfig,
    bytes: &[u8],
    precondition: &Precondition,
) -> Result<UploadResult, CloudError> {
    if !config.conditional_writes
        || matches!(precondition, Precondition::Match(revision) if revision.is_empty())
    {
        return Err(CloudError::unsupported(
            "This provider cannot enforce a safe conditional write, so Sifra blocked the upload.",
        ));
    }
    if config.read_only {
        return Err(CloudError::other("This cloud vault is read-only."));
    }
    match config.provider {
        Provider::Local => Err(CloudError::other("No cloud provider is connected.")),
        Provider::ICloud => icloud::upload(config, bytes, precondition),
        Provider::Dropbox => {
            let tokens = tokens_for(config, false, None)?;
            dropbox_upload(
                &tokens.access_token,
                &config.dropbox_path(),
                bytes,
                precondition,
            )
        }
        Provider::S3 => {
            let stored = StoredAuth::load(config);
            if stored.s3.access_key.is_empty() {
                return Err(CloudError::auth(
                    "The S3 access key is missing. Connect the bucket again.",
                ));
            }
            let object = s3_object_key(&config.s3);
            s3_put(config, &stored.s3, &object, bytes, precondition)
        }
    }
}

pub fn disconnect(config: &CloudConfig) {
    if !config.credential_id.is_empty() {
        secrets::delete(&config.credential_id);
    }
}

/// True when an automatic background upload is safe for this connection.
pub fn automatic_uploads(config: &CloudConfig) -> bool {
    config.connected() && config.conditional_writes && !config.read_only
}

pub fn needs_manual_warning(config: &CloudConfig) -> Option<String> {
    if config.connected() && !config.conditional_writes {
        Some("This provider cannot prove conditional writes. Uploads are off.".into())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropbox_folder_survives_serialization_and_scopes_the_destination() {
        let limited: CloudConfig = serde_json::from_value(serde_json::json!({
            "provider": "dropbox",
            "remote_name": "Family.vault"
        })).unwrap();
        let mut full = limited.clone();
        full.dropbox_folder = Some(String::new());
        assert_eq!(limited.dropbox_path(), "/Family.vault");
        assert!(!limited.shares_destination(&full));

        full.dropbox_folder = Some("/Shared/Vaults".into());
        let encoded = serde_json::to_value(&full).unwrap();
        let decoded: CloudConfig = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded.dropbox_path(), "/Shared/Vaults/Family.vault");
        let mut other = decoded.clone();
        other.dropbox_folder = Some("/shared/vaults".into());
        assert!(decoded.shares_destination(&other));
        other.dropbox_folder = Some("/Other/Vaults".into());
        assert!(!decoded.shares_destination(&other));
    }

    #[test]
    fn remote_collisions_follow_each_providers_namespace() {
        let mut left = CloudConfig {
            provider: Provider::Dropbox,
            remote_name: "Personal.vault".into(),
            account_id: "account-a".into(),
            ..Default::default()
        };
        let mut right = CloudConfig {
            remote_name: "personal.vault".into(),
            ..left.clone()
        };
        assert!(left.shares_destination(&right));
        right.account_id = "account-b".into();
        assert!(!left.shares_destination(&right));
        right.account_id = left.account_id.clone();
        right.remote_name = "work.vault".into();
        assert!(!left.shares_destination(&right));

        left.provider = Provider::S3;
        right.provider = Provider::S3;
        left.s3 = S3Config {
            endpoint: "s3.eu-west-1.amazonaws.com".into(),
            bucket: "vaults".into(),
            key: "backup".into(),
            ..Default::default()
        };
        right.s3 = S3Config {
            endpoint: "https://s3.amazonaws.com/".into(),
            key: "/backup/sifra.vault".into(),
            path_style: true,
            ..left.s3.clone()
        };
        assert!(left.shares_destination(&right));
        right.s3.key = "backup/work.vault".into();
        assert!(!left.shares_destination(&right));
    }

    #[test]
    fn s3_keys_are_completed_and_parented() {
        let mut cfg = S3Config::default();
        assert_eq!(s3_object_key(&cfg), "sifra.vault");
        cfg.key = "Sifra".into();
        assert_eq!(s3_object_key(&cfg), "Sifra/sifra.vault");
        cfg.key = "Sifra/sifra.vault".into();
        assert_eq!(s3_object_key(&cfg), "Sifra/sifra.vault");
        cfg.key = "backup/passwords.vault".into();
        assert_eq!(s3_object_key(&cfg), "backup/passwords.vault");
    }

    #[test]
    fn s3_probe_is_a_sibling_and_never_the_vault() {
        let mut cfg = S3Config::default();
        cfg.key = "Sifra/sifra.vault".into();
        let probe = s3_probe_key(&cfg);
        assert!(probe.starts_with("Sifra/.sifra-write-check-"));
        assert_ne!(probe, s3_object_key(&cfg));
    }

    #[test]
    fn s3_target_supports_path_and_virtual_hosts() {
        let mut cfg = S3Config {
            endpoint: "s3.eu-central-1.amazonaws.com".into(),
            region: "eu-central-1".into(),
            bucket: "my-bucket".into(),
            key: "Sifra".into(),
            path_style: false,
        };
        let target = s3_target(&cfg, "Sifra/sifra.vault").unwrap();
        assert_eq!(target.scheme, "https");
        assert_eq!(target.host, "my-bucket.s3.eu-central-1.amazonaws.com");
        assert_eq!(target.path, "/Sifra/sifra.vault");

        cfg.path_style = true;
        cfg.endpoint = "http://127.0.0.1:9000".into();
        let target = s3_target(&cfg, "Sifra/sifra.vault").unwrap();
        assert_eq!(target.host, "127.0.0.1:9000");
        assert_eq!(target.path, "/my-bucket/Sifra/sifra.vault");
    }

    #[test]
    fn s3_catalog_lists_vaults_in_the_prefix_across_pages() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let mock = std::thread::spawn(move || {
            let pages = [
                ("/test-bucket/?delimiter=%2F&encoding-type=url&list-type=2&prefix=Sifra%2F",
                 "<ListBucketResult><EncodingType>url</EncodingType><IsTruncated>true</IsTruncated><NextContinuationToken>a+b&amp;c</NextContinuationToken><Contents><Key>Sifra%2Fmy%20vault.vault</Key></Contents><Contents><Key>Sifra%2Fnotes.txt</Key></Contents></ListBucketResult>"),
                ("/test-bucket/?continuation-token=a%2Bb%26c&delimiter=%2F&encoding-type=url&list-type=2&prefix=Sifra%2F",
                 "<ListBucketResult><EncodingType>url</EncodingType><IsTruncated>false</IsTruncated><Contents><Key>Sifra%2Fsecond.vault</Key></Contents><Contents><Key>Outside%2Fignore.vault</Key></Contents></ListBucketResult>"),
            ];
            for (expected, body) in pages {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert_eq!(line.trim_end(), format!("GET {expected} HTTP/1.1"));
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" { break; }
                }
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        let config = S3Config { endpoint, bucket: "test-bucket".into(), key: "Sifra".into(), path_style: true, ..Default::default() };
        let keys = S3Keys { access_key: "fixture-key".into(), secret_key: "fixture-secret".into(), ..Default::default() };
        let files = s3_list_vaults(&config, &keys, false).unwrap();
        mock.join().unwrap();
        assert_eq!(files.iter().map(|file| file.id.as_str()).collect::<Vec<_>>(), ["Sifra/my vault.vault", "Sifra/second.vault"]);
    }

    #[test]
    fn path_encoding_keeps_slashes_and_encodes_spaces() {
        assert_eq!(uri_encode("/Sifra/a b.vault"), "/Sifra/a%20b.vault");
        assert_eq!(uri_encode("/Sifra/ü"), "/Sifra/%C3%BC");
    }

    #[test]
    fn hmac_matches_the_known_aws_example() {
        // RFC 4231 test case 2.
        let key = b"Jefe";
        let data = b"what do ya want for nothing?";
        let digest = hmac_sha256(key, data);
        assert_eq!(
            hex(&digest),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn provider_wire_names_are_stable() {
        assert_eq!(Provider::Dropbox.id(), "dropbox");
        assert_eq!(Provider::S3.id(), "s3");
        assert_eq!(Provider::ICloud.id(), "icloud");
        assert_eq!(Provider::all().count(), if cfg!(target_os = "macos") { 4 } else { 3 });
        let cfg = CloudConfig::default();
        assert!(!cfg.connected());
        assert!(!automatic_uploads(&cfg));
    }

    #[test]
    fn an_old_onedrive_setting_opens_local_instead_of_failing() {
        let cfg: CloudConfig = serde_json::from_str(r#"{"provider":"one_drive"}"#).unwrap();
        assert_eq!(cfg.provider, Provider::Local);
        assert!(!cfg.connected());
    }

    #[test]
    fn the_dropbox_callback_is_the_registered_one() {
        assert_eq!(
            redirect_uri(Provider::Dropbox),
            "http://localhost:53682/oauth/dropbox/callback"
        );
    }

    #[test]
    fn older_cloud_settings_with_only_a_provider_still_load() {
        let cfg: CloudConfig = serde_json::from_str(r#"{"provider":"dropbox"}"#).unwrap();
        assert_eq!(cfg.provider, Provider::Dropbox);
        assert!(cfg.conditional_writes);
        let previously_disabled: CloudConfig =
            serde_json::from_str(r#"{"provider":"dropbox","auto_sync":false}"#).unwrap();
        assert!(automatic_uploads(&previously_disabled));
    }

    #[test]
    fn accepted_config_never_contains_secret_material() {
        let mut cfg = CloudConfig {
            provider: Provider::S3,
            ..CloudConfig::default()
        };
        cfg.s3 = S3Config {
            endpoint: "s3.example.com".into(),
            region: "eu-west-1".into(),
            bucket: "bucket".into(),
            key: "Sifra".into(),
            path_style: true,
        };
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(!json.contains("secret"));
        assert!(!json.contains("token"));
        assert!(!json.contains("access_key"));
        assert!(json.contains("s3"));
    }

    struct MockS3 {
        addr: std::net::SocketAddr,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl Drop for MockS3 {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl MockS3 {
        fn start(enforce: bool, missing_bucket_region: Option<&'static str>) -> Self {
            use std::io::{Read, Write};
            use std::sync::atomic::Ordering;
            use std::sync::{Arc, Mutex};
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stop_thread = stop.clone();
            let objects: Arc<Mutex<std::collections::HashMap<String, (Vec<u8>, String)>>> =
                Arc::new(Mutex::new(Default::default()));
            let counter = Arc::new(Mutex::new(0u64));
            std::thread::spawn(move || {
                let mut missing_bucket_region = missing_bucket_region;
                let mut pending_object_reads = 0;
                while !stop_thread.load(Ordering::SeqCst) {
                    let Ok((mut stream, _)) = listener.accept() else {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                        continue;
                    };
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let n = stream.read(&mut chunk).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                            let len = head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.eq_ignore_ascii_case("content-length") {
                                        v.trim().parse::<usize>().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            if buf.len() >= pos + 4 + len {
                                break;
                            }
                        }
                    }
                    let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                    let body = buf[pos + 4..].to_vec();
                    let mut lines = head.lines();
                    let first = lines.next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("/");
                    let key = path
                        .trim_start_matches('/')
                        .split_once('/')
                        .map(|(_, k)| k.to_string())
                        .unwrap_or_default();
                    let mut if_match = None;
                    let mut if_none = None;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("if-match") {
                                if_match = Some(v.trim().to_string());
                            } else if k.eq_ignore_ascii_case("if-none-match") {
                                if_none = Some(v.trim().to_string());
                            }
                        }
                    }
                    let mut map = objects.lock().unwrap();
                    let (status, out, etag) = match method {
                        "PUT" if path == "/bucket" && missing_bucket_region.is_some_and(|region| {
                            String::from_utf8_lossy(&body).contains(&format!("<LocationConstraint>{region}</LocationConstraint>"))
                        }) => {
                            missing_bucket_region = None;
                            // Keep returning 404 beyond the original short retry window.
                            pending_object_reads = 6;
                            (200, Vec::new(), None)
                        }
                        "PUT" if path == "/bucket" => (409, Vec::new(), None),
                        _ if missing_bucket_region.is_some() => {
                            (404, b"<Error><Code>NoSuchBucket</Code></Error>".to_vec(), None)
                        }
                        "GET" if pending_object_reads > 0 => {
                            pending_object_reads -= 1;
                            (404, b"<Error><Code>NoSuchBucket</Code></Error>".to_vec(), None)
                        }
                        "GET" if path.starts_with("/bucket?") || path.starts_with("/bucket/?") => {
                            (200, b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>".to_vec(), None)
                        }
                        "PUT" => {
                            let current = map.get(&key).map(|(_, e)| e.clone());
                            let blocked = if enforce {
                                (if_none.as_deref() == Some("*") && current.is_some())
                                    || if_match
                                        .as_ref()
                                        .map(|v| Some(v) != current.as_ref())
                                        .unwrap_or(false)
                            } else {
                                false
                            };
                            if blocked {
                                (412, Vec::new(), None)
                            } else {
                                let mut n = counter.lock().unwrap();
                                *n += 1;
                                let etag = format!("\"etag-{n}\"");
                                map.insert(key.clone(), (body, etag.clone()));
                                (200, Vec::new(), Some(etag))
                            }
                        }
                        "GET" => match map.get(&key) {
                            Some((bytes, etag)) => (200, bytes.clone(), Some(etag.clone())),
                            None => (404, Vec::new(), None),
                        },
                        "DELETE" => {
                            map.remove(&key);
                            (204, Vec::new(), None)
                        }
                        _ => (405, Vec::new(), None),
                    };
                    drop(map);
                    let mut response = format!(
                        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n",
                        out.len()
                    );
                    if let Some(etag) = etag {
                        response.push_str(&format!("ETag: {etag}\r\n"));
                    }
                    response.push_str("\r\n");
                    let mut bytes = response.into_bytes();
                    bytes.extend_from_slice(&out);
                    let _ = stream.write_all(&bytes);
                    let _ = stream.flush();
                }
            });
            Self { addr, stop }
        }
    }

    #[test]
    fn s3_setup_creates_a_missing_bucket_in_the_selected_region() {
        let server = MockS3::start(true, Some("eu-west-1"));
        let cfg = CloudConfig {
            provider: Provider::S3,
            s3: S3Config {
                endpoint: format!("http://{}", server.addr),
                region: "eu-west-1".into(),
                bucket: "bucket".into(),
                key: "Sifra".into(),
                path_style: true,
            },
            ..CloudConfig::default()
        };
        let keys = S3Keys {
            access_key: "test".into(),
            secret_key: "test".into(),
            session_token: String::new(),
        };
        assert_eq!(s3_get(&cfg, &keys).unwrap_err().kind, ErrorKind::Missing);
        assert!(s3_list_vaults(&cfg.s3, &keys, false).is_err());
        assert!(s3_list_vaults(&cfg.s3, &keys, true).unwrap().is_empty());
        assert_eq!(s3_get(&cfg, &keys).unwrap_err().kind, ErrorKind::Missing);
        assert!(s3_get_with_setup(&cfg, &keys, true).unwrap().is_none());
        assert!(s3_list_vaults(&cfg.s3, &keys, false).unwrap().is_empty());
        assert!(s3_get_with_setup(&cfg, &keys, true).unwrap().is_none());
    }

    #[test]
    fn s3_conditional_writes_are_verified_and_enforced() {
        let server = MockS3::start(true, None);
        let cfg = CloudConfig {
            provider: Provider::S3,
            s3: S3Config {
                endpoint: format!("http://{}", server.addr),
                region: "us-east-1".into(),
                bucket: "bucket".into(),
                key: "Sifra".into(),
                path_style: true,
            },
            ..CloudConfig::default()
        };
        let keys = S3Keys {
            access_key: "test".into(),
            secret_key: "test".into(),
            session_token: String::new(),
        };
        assert!(s3_verify_conditional(&cfg, &keys).unwrap());

        let created = s3_put(
            &cfg,
            &keys,
            "Sifra/sifra.vault",
            b"first",
            &Precondition::Create,
        )
        .unwrap();
        assert!(!created.revision.is_empty());
        let again = s3_put(
            &cfg,
            &keys,
            "Sifra/sifra.vault",
            b"second",
            &Precondition::Create,
        );
        assert_eq!(again.unwrap_err().kind, ErrorKind::Conflict);
        let stale = s3_put(
            &cfg,
            &keys,
            "Sifra/sifra.vault",
            b"third",
            &Precondition::Match("\"wrong\"".into()),
        );
        assert_eq!(stale.unwrap_err().kind, ErrorKind::Conflict);
        s3_put(
            &cfg,
            &keys,
            "Sifra/sifra.vault",
            b"fourth",
            &Precondition::Match(created.revision),
        )
        .unwrap();
        let read = s3_get(&cfg, &keys).unwrap().unwrap();
        assert_eq!(read.bytes, b"fourth");
    }

    #[test]
    fn a_service_without_conditional_writes_is_not_trusted() {
        let server = MockS3::start(false, None);
        let cfg = CloudConfig {
            provider: Provider::S3,
            s3: S3Config {
                endpoint: format!("http://{}", server.addr),
                region: "us-east-1".into(),
                bucket: "bucket".into(),
                key: "Sifra".into(),
                path_style: true,
            },
            ..CloudConfig::default()
        };
        let keys = S3Keys {
            access_key: "test".into(),
            secret_key: "test".into(),
            session_token: String::new(),
        };
        assert!(!s3_verify_conditional(&cfg, &keys).unwrap());
    }
}
