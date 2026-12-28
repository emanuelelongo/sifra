use super::*;
use sha2::{Digest, Sha256};
use crate::{
    cloud::{self, CloudConfig, ErrorKind, Precondition, S3Keys, VaultFile},
    vault_file::RecoverySecret,
};
use serde_json::{json, Value};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ffi::c_void;

type Browser = extern "C" fn(*mut c_void, *const c_char) -> bool;

thread_local! {
    static BROWSER: Cell<Option<(Browser, *mut c_void)>> = const { Cell::new(None) };
    static CREDENTIALS: RefCell<HashMap<String, Zeroizing<String>>> = RefCell::new(HashMap::new());
}

pub(super) mod secrets {
    use super::*;
    pub(crate) fn load(id: &str) -> Option<String> {
        CREDENTIALS.with(|values| values.borrow().get(id).map(|value| value.to_string()))
    }
    pub(crate) fn save(id: &str, value: &str) -> Result<(), String> {
        if id.is_empty() {
            return Err("Missing cloud credential identifier.".into());
        }
        CREDENTIALS.with(|values| {
            values
                .borrow_mut()
                .insert(id.into(), Zeroizing::new(value.into()))
        });
        Ok(())
    }
    pub(crate) fn delete(id: &str) {
        CREDENTIALS.with(|values| values.borrow_mut().remove(id));
    }
}

pub(super) mod storage {
    pub(crate) fn config_dir() -> std::path::PathBuf {
        super::crypto::key_file()
            .ok()
            .and_then(|path| path.parent().map(std::path::Path::to_path_buf))
            .unwrap_or_else(std::env::temp_dir)
    }
}

pub(crate) fn open_browser(url: &str) -> bool {
    BROWSER.with(|browser| {
        let Some((callback, context)) = browser.get() else {
            return false;
        };
        CString::new(url).is_ok_and(|url| callback(context, url.as_ptr()))
    })
}

struct RequestScope;
impl Drop for RequestScope {
    fn drop(&mut self) {
        BROWSER.with(|browser| browser.set(None));
        CREDENTIALS.with(|values| values.borrow_mut().clear());
    }
}

fn stored(config: &CloudConfig) -> Value {
    json!({"config":config, "credentials":secrets::load(&config.credential_id)})
}

fn replace_session(session: &mut SifraSession, bytes: &[u8]) -> Result<(), String> {
    let next = vault_file::open(bytes, &session.key)?;
    if next.vault_id != session.vault.vault_id {
        return Err("The cloud file belongs to a different vault.".into());
    }
    replace_vault(Path::new(&session.path), bytes)?;
    session.base = next.clone();
    session.vault = next;
    Ok(())
}

fn cloud_sync(
    mut config: CloudConfig,
    session: &mut SifraSession,
    baseline: &Path,
) -> Result<Value, String> {
    let base = backup::read_limited(baseline)?;
    let path = Path::new(&session.path);
    let local = backup::read_limited(path)?;
    vault_file::open(&local, &session.key).map_err(|_| "The local vault changed. Reopen it before syncing.")?;
    for _ in 0..3 {
        let remote = cloud::download(&config)
            .map_err(|error| error.to_string())?
            .ok_or("The cloud vault is missing. Disconnect and connect again.")?;
        if remote.file_id != config.remote_file_id {
            return Err("The cloud vault was replaced.".into());
        }
        if vault_file::header(&remote.bytes)?.0 != session.vault.vault_id {
            return Err("The cloud file belongs to a different vault.".into());
        }
        if remote.bytes != base && vault_file::has_different_key(&remote.bytes, &session.key)? {
            return Err(vault_file::KEY_CHANGED.into());
        }
        config.read_only = remote.read_only;
        if config.read_only && local != base && local != remote.bytes {
            let mut state = stored(&config);
            state["syncConflict"] = json!("The cloud vault is read-only and this device has local changes.");
            return Ok(state);
        }
        let candidate = if remote.bytes == base || remote.bytes == local {
            local.clone()
        } else if local == base {
            remote.bytes.clone()
        } else {
            vault_file::merge_remote(&base, &local, &remote.bytes, &session.key)?
        };
        let revision = if candidate == remote.bytes {
            remote.revision
        } else {
            match cloud::upload(&config, &candidate, &Precondition::Match(remote.revision)) {
                Ok(uploaded) => uploaded.revision,
                Err(error) if error.kind == ErrorKind::Conflict => continue,
                Err(error) => return Err(error.to_string()),
            }
        };
        {
            let _guard = lock_shared_vault(Path::new(&session.path))?;
            let current = backup::read_limited(Path::new(&session.path))?;
            let updated = if current == local {
                candidate.clone()
            } else {
                vault_file::merge_remote(&local, &current, &candidate, &session.key)?
            };
            if updated != current {
                replace_session(session, &updated)?;
            }
        }
        config.remote_revision = revision;
        replace_vault(baseline, &candidate)?;
        return Ok(stored(&config));
    }
    Err("The cloud vault changed again. Try syncing in a moment.".into())
}

fn action(op: &str, raw: &str, live: Option<&mut SifraSession>, pair: Option<&mut pairing::Pairing>) -> Result<Value, String> {
    let request: Value = serde_json::from_str(raw).map_err(|error| error.to_string())?;
    let text = |key: &str| {
        request[key]
            .as_str()
            .ok_or_else(|| format!("Missing {key}."))
    };
    let mut config: CloudConfig =
        serde_json::from_value(request["config"].clone()).map_err(|error| error.to_string())?;
    if config.credential_id.is_empty() {
        config.credential_id = model::new_id(config.provider.id());
    }
    if config.provider == cloud::Provider::S3 && !config.s3.endpoint.is_empty() {
        let endpoint =
            url::Url::parse(&config.s3.endpoint).map_err(|_| "Enter a valid HTTPS S3 endpoint.")?;
        if endpoint.scheme() != "https"
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
        {
            return Err("Enter a valid HTTPS S3 endpoint.".into());
        }
    }
    if let Some(auth) = request["credentials"].as_str() {
        secrets::save(&config.credential_id, auth)?;
    }
    let open = || {
        let path = text("path")?;
        if let Some(key) = request["deviceKey"].as_str() {
            open_archive_session(path, &*super::android::decode_key(key)?, None)
        } else {
            open_session(path, text("password")?, None)
        }
    };
    match op {
        "catalog" => {
            let keys: S3Keys = serde_json::from_value(request["keys"].clone()).unwrap_or_default();
            let catalog = if request["restore"] == true {
                cloud::list_vaults(config, &keys)
            } else {
                cloud::list_sync_location(&config, &keys, None)
            }
            .map_err(|error| error.to_string())?;
            let auth = secrets::load(&catalog.connection.credential_id);
            Ok(
                json!({"config":config_for_catalog(&request, &catalog.connection)?,
                "catalog":catalog.connection, "credentials":auth,
                "files":catalog.files.iter().map(|file| json!({"id":file.id, "name":file.name})).collect::<Vec<_>>(),
                "folders":catalog.folders.iter().map(|folder| json!({"id":folder.id, "name":folder.name})).collect::<Vec<_>>()}),
            )
        }
        "connect" => {
            let catalog: CloudConfig = serde_json::from_value(request["catalog"].clone())
                .map_err(|error| error.to_string())?;
            if let Some(auth) = request["credentials"].as_str() {
                secrets::save(&catalog.credential_id, auth)?;
            }
            let session = open()?;
            let baseline = Path::new(text("baseline")?);
            if session.vault.recovery.is_none() {
                return Err("This vault needs Recovery Words before it can sync.".into());
            }
            let connection = cloud::connect_from_catalog(config, &catalog)
                .map_err(|error| error.to_string())?;
            let mut config = connection.config;
            if !config.conditional_writes {
                return Err(connection
                    .warning
                    .unwrap_or("Safe cloud sync is not available.".into()));
            }
            let local = backup::read_limited(Path::new(&session.path))?;
            let opened = vault_file::open(&local, &session.key)?;
            let bytes = if let Some(remote) = connection.remote {
                let cloud_vault = vault_file::open(&remote.bytes, &session.key)?;
                if opened != cloud_vault {
                    return Err("The cloud already has a different copy. Choose another destination.".into());
                }
                remote.bytes
            } else {
                let upload = cloud::upload(&config, &local, &Precondition::Create)
                    .map_err(|error| error.to_string())?;
                config.remote_file_id = upload.file_id;
                config.remote_revision = upload.revision;
                local
            };
            replace_vault(baseline, &bytes)?;
            Ok(stored(&config))
        }
        "download" => {
            let file = VaultFile {
                id: text("id")?.into(),
                name: text("name")?.into(),
            };
            let connected = cloud::open_listed_vault(&config, &file, true)
                .map_err(|error| error.to_string())?;
            let remote = connected.remote.ok_or("The cloud vault is missing.")?;
            backup::write_new(Path::new(text("destination")?), &remote.bytes)?;
            Ok(stored(&connected.config))
        }
        "downloadRotated" => {
            let session = live.ok_or("Unlock Sifra first.")?;
            let remote = cloud::download(&config).map_err(|error| error.to_string())?
                .ok_or("The cloud vault is missing.")?;
            if remote.file_id != config.remote_file_id || vault_file::header(&remote.bytes)?.0 != session.vault.vault_id
                || !vault_file::has_different_key(&remote.bytes, &session.key)? {
                return Err("The cloud vault changed again. Check for changes before pairing.".into());
            }
            backup::write_new(Path::new(text("destination")?), &remote.bytes)?;
            Ok(stored(&config))
        }
        "recoverRotated" => {
            let baseline = Path::new(text("baseline")?);
            let archive = super::android::decode_key(text("deviceKey")?)?;
            let mut opened;
            let session = if let Some(session) = live { session } else {
                opened = open()?;
                &mut opened
            };
            let remote = cloud::download(&config).map_err(|error| error.to_string())?
                .ok_or("The cloud vault is missing.")?;
            if remote.file_id != config.remote_file_id || remote.revision.is_empty()
                || vault_file::header(&remote.bytes)?.0 != session.vault.vault_id
                || !vault_file::has_different_key(&remote.bytes, &session.key)? {
                return Err("The cloud vault changed again. Check for changes before recovering.".into());
            }
            let key = if let Some(pair) = pair {
                pair.accept(text("reply")?, &remote.bytes, request["now"].as_u64().ok_or("Start pairing again.")?)?
            } else {
                RecoverySecret::parse(text("words")?)?.recover(&remote.bytes)?
            };
            let previous = backup::read_limited(baseline).ok();
            session.adopt_rotated(previous.as_deref(), &remote.bytes, key, &archive, remote.read_only)?;
            replace_vault(baseline, &remote.bytes)?;
            config.remote_revision = remote.revision;
            config.read_only = remote.read_only;
            Ok(stored(&config))
        }
        "sync" => {
            let baseline = Path::new(text("baseline")?);
            if let Some(session) = live {
                cloud_sync(config, session, baseline)
            } else {
                cloud_sync(config, &mut open()?, baseline)
            }
        }
        "reviewCopies" | "chooseCopy" => {
            let session = live.ok_or("Unlock Sifra first.")?;
            let path = Path::new(&session.path);
            let _guard = if op == "chooseCopy" { lock_shared_vault(path)? } else { None };
            let local = backup::read_limited(path)?;
            let local_vault = vault_file::open(&local, &session.key)?;
            let remote = cloud::download(&config).map_err(|error| error.to_string())?
                .ok_or("The cloud vault is missing. Reconnect it to choose another file.")?;
            if vault_file::header(&remote.bytes)?.0 != local_vault.vault_id || local_vault.vault_id != session.vault.vault_id {
                return Err("The cloud file belongs to a different vault. Open it separately or choose another sync location.".into());
            }
            let rotated = vault_file::has_different_key(&remote.bytes, &session.key)?;
            let overwrite_rotated = request["overwriteRotated"] == true;
            let use_remote = request["useRemote"] == true;
            super::android::check_cloud_copy_key(rotated, overwrite_rotated, remote.file_id == config.remote_file_id, use_remote)?;
            let remote_vault = if rotated { None } else { Some(vault_file::open(&remote.bytes, &session.key)?) };
            let local_digest = format!("{:x}", Sha256::digest(&local));
            let remote_digest = format!("{:x}", Sha256::digest(&remote.bytes));
            if op == "reviewCopies" {
                return Ok(json!({"localCount": local_vault.entries.len(), "remoteCount": remote_vault.as_ref().map(|vault| vault.entries.len()),
                    "localDigest": local_digest, "remoteDigest": remote_digest, "revision": remote.revision,
                    "fileID": remote.file_id, "same": remote_vault.as_ref() == Some(&local_vault),
                    "readOnly": remote.read_only || config.read_only,
                    "canUpload": config.conditional_writes && !remote.revision.is_empty() && !remote.read_only && !config.read_only,
                    "overwriteRotated": rotated}));
            }
            if text("localDigest")? != local_digest || text("remoteDigest")? != remote_digest
                || text("revision")? != remote.revision || text("fileID")? != remote.file_id {
                return Err("One of the copies changed. Review them again before choosing.".into());
            }
            config.read_only = remote.read_only;
            if use_remote {
                backup::write_new(Path::new(text("savedCopy")?), &local)?;
                replace_session(session, &remote.bytes)?;
                config.remote_revision = remote.revision;
                config.remote_file_id = remote.file_id;
                replace_vault(Path::new(text("baseline")?), &remote.bytes)?;
            } else {
                if remote.read_only { return Err("The cloud vault is read-only.".into()); }
                backup::write_new(Path::new(text("savedCopy")?), &remote.bytes)?;
                let uploaded = cloud::upload(&config, &local, &Precondition::Match(remote.revision)).map_err(|e| e.to_string())?;
                config.remote_revision = uploaded.revision;
                config.remote_file_id = uploaded.file_id;
                replace_vault(Path::new(text("baseline")?), &local)?;
            }
            Ok(stored(&config))
        }
        _ => Err("Invalid cloud request.".into()),
    }
}

fn config_for_catalog(request: &Value, catalog: &CloudConfig) -> Result<CloudConfig, String> {
    let mut config: CloudConfig =
        serde_json::from_value(request["config"].clone()).map_err(|error| error.to_string())?;
    config.credential_id = format!("{}-vault", catalog.credential_id);
    Ok(config)
}

#[no_mangle]
pub extern "C" fn sifra_android_cloud(
    operation: *const c_char,
    request: *const c_char,
    session: *mut SifraSession,
    pair: *mut pairing::Pairing,
    launch: Option<Browser>,
    context: *mut c_void,
) -> *mut c_char {
    let _scope = RequestScope;
    BROWSER.with(|browser| browser.set(launch.map(|callback| (callback, context))));
    let result = catch_unwind(AssertUnwindSafe(|| {
        action(
            unsafe { str_arg(operation) }?,
            unsafe { str_arg(request) }?,
            unsafe { session.as_mut() },
            unsafe { pair.as_mut() },
        )
    }));
    match result {
        Ok(Ok(value)) => ok_json(value),
        Ok(Err(message)) => err_json(message),
        Err(_) => err_json("The cloud operation could not be completed."),
    }
}

#[no_mangle]
pub extern "C" fn sifra_android_clone_session(session: *const SifraSession) -> *mut SifraSession {
    unsafe { session.as_ref() }.map_or(std::ptr::null_mut(), |session| {
        Box::into_raw(Box::new(session.clone()))
    })
}
