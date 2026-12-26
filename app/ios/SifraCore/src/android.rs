use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::io::Read;
use std::os::fd::FromRawFd;

pub(super) fn decode_key(text: &str) -> Result<vault_file::VaultKey, String> {
    let bytes = Zeroizing::new(
        STANDARD
            .decode(text)
            .map_err(|_| "Invalid Android unlock key.")?,
    );
    Ok(Zeroizing::new(
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| "Invalid Android unlock key.")?,
    ))
}

pub(super) fn check_cloud_copy_key(
    rotated: bool,
    overwrite_rotated: bool,
    same_remote_file: bool,
    use_remote: bool,
) -> Result<(), &'static str> {
    if overwrite_rotated && (!rotated || !same_remote_file || use_remote) {
        return Err("The cloud vault changed again. Review it before overwriting.");
    }
    if rotated && !overwrite_rotated {
        return Err(vault_file::KEY_CHANGED);
    }
    Ok(())
}

fn backup_sources(
    directory: &Path,
    cloud: Vec<backup::CloudVault>,
) -> Result<backup::Sources, String> {
    let mut local = Vec::new();
    let mut total = 0;
    for path in managed_vaults(directory)? {
        if path.extension().and_then(|ext| ext.to_str()) != Some("vault") {
            continue;
        }
        let bytes = backup::read_limited(&path)?;
        let (id, _) = vault_file::header(&bytes)?;
        if cloud.iter().any(|entry| entry.vault.id == id) {
            continue;
        }
        total += bytes.len();
        if total > (backup::MAX_BYTES - 64) * 3 / 4 {
            return Err("The backup exceeds 64 MiB.".into());
        }
        let name = path
            .file_stem()
            .and_then(|name| name.to_str())
            .ok_or("Invalid vault name.")?;
        local.push(backup::LocalSource {
            vault: backup::VaultInfo {
                id: id.into(),
                name: name.into(),
                filename: format!("{name}.vault"),
            },
            bytes: STANDARD.encode(bytes),
        });
    }
    Ok(backup::Sources { local, cloud })
}

fn managed_vaults(directory: &Path) -> Result<Vec<std::path::PathBuf>, String> {
    let mut paths = Vec::new();
    for folder in [directory.to_path_buf(), directory.join("unlinked")] {
        let entries = match std::fs::read_dir(folder) {
            Ok(entries) => entries,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(error.to_string()),
        };
        for entry in entries {
            let path = entry.map_err(|error| error.to_string())?.path();
            if path.extension().and_then(|ext| ext.to_str()) == Some("vault") {
                paths.push(path);
            }
        }
    }
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotated_cloud_copy_requires_explicit_overwrite_of_the_linked_file() {
        assert!(check_cloud_copy_key(false, false, true, true).is_ok());
        assert!(check_cloud_copy_key(true, true, true, false).is_ok());
        assert_eq!(check_cloud_copy_key(true, false, true, false), Err(vault_file::KEY_CHANGED));
        for (rotated, same_remote, use_remote) in [(false, true, false), (true, false, false), (true, true, true)] {
            assert!(check_cloud_copy_key(rotated, true, same_remote, use_remote).is_err());
        }
    }

    fn run(op: &str, a: &str, b: &str, c: &str, d: &str) -> serde_json::Value {
        let args = [op, a, b, c, d].map(|s| CString::new(s).unwrap());
        let response = sifra_android_action(
            args[0].as_ptr(),
            args[1].as_ptr(),
            args[2].as_ptr(),
            args[3].as_ptr(),
            args[4].as_ptr(),
        );
        let response = unsafe { CString::from_raw(response) };
        serde_json::from_slice::<serde_json::Value>(response.as_bytes()).unwrap()
    }

    #[test]
    fn android_password_generator_exposes_the_shared_strength_level() {
        let options = serde_json::json!({
            "length": 15, "uppercase": true, "lowercase": true, "digits": true,
            "symbols": model::DEFAULT_PASSWORD_SYMBOLS, "pronounceable": true,
        });
        let result = run("generatePassword", &options.to_string(), "", "", "");
        let password = result["data"]["value"].as_str().unwrap();
        assert_eq!(password.len(), 15);
        assert!(password.contains('-'));
        assert_eq!(result["data"]["strengthLevel"], 2);
        assert_eq!(run("passwordStrength", r#""abc""#, "", "", "")["data"], 1);
    }

    #[test]
    fn android_totp_import_checks_parameters_and_rejects_duplicate_secrets() {
        let valid = "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=45&t0=3";
        let result = run("totpFromQR", valid, "", "", "");
        assert_eq!(result["data"]["algorithm"], "SHA256");
        assert_eq!(result["data"]["period"], 45);
        assert_eq!(result["data"]["epoch"], 3);
        assert_eq!(run("totpFromQR", &format!("{valid}&SECRET=X"), "", "", "")["ok"], false);
        assert_eq!(run("totpFromQR", &valid.replace("totp/Test", "hotp/Test"), "", "", "")["ok"], false);
        assert_eq!(run("totpFromQR", &valid.replace("period=45", "period=0"), "", "", "")["ok"], false);
    }

    #[test]
    fn android_local_backup_can_be_restored_and_opened() {
        let root = std::env::temp_dir().join(model::new_id("sifra-android"));
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        let source = root.join("source");
        let restored = root.join("restored");
        let archive = root.join("backup.sifrabackup");
        let vault = Vault::demo();
        let path = source.join("Original.vault");
        let master = "original master password";
        let backup_password = "separate backup password";
        create_encrypted_vault(&path, master, &vault, None).unwrap();
        let ios_source = root.join("ios.sifrabackup");
        let cloud: Vec<backup::CloudVault> = serde_json::from_value(serde_json::json!([
            { "vault": {"id":Vault::empty().vault_id, "name":"Shared", "filename":"Shared.vault"},
              "location": {"provider":"dropbox", "filename":"Shared.vault", "dropbox_folder":"/Team"} }
        ])).unwrap();
        let sources = backup_sources(&source, cloud).unwrap();
        let local: Vec<_> = sources.local.iter().map(|file| serde_json::json!({"vault":file.vault,"bytes":file.bytes})).collect();
        let sources = serde_json::json!({"local":local,"cloud":sources.cloud}).to_string();
        let key = crypto::archive_key(master).unwrap();
        let passphrase = CString::new(backup_password).unwrap();
        let output = sifra_create_backup(sources.as_ptr(), sources.len(), key.as_ptr(), key.len(), passphrase.as_ptr());
        let output = unsafe { CString::from_raw(output) };
        let output: serde_json::Value = serde_json::from_slice(output.as_bytes()).unwrap();
        assert_eq!(output["ok"], true, "{output}");
        std::fs::write(&ios_source, STANDARD.decode(output["data"].as_str().unwrap()).unwrap()).unwrap();
        let result = run(
            "backup",
            source.to_str().unwrap(),
            archive.to_str().unwrap(),
            master,
            backup_password,
        );
        assert_eq!(result["ok"], true, "{result}");
        let result = run(
            "restoreBackup",
            archive.to_str().unwrap(),
            source.to_str().unwrap(),
            backup_password,
            "",
        );
        assert_eq!(result["ok"], false, "{result}");
        assert!(open_session(path.to_str().unwrap(), master, None).is_ok());
        let ios_target = CString::new(root.join("restored-on-ios").to_str().unwrap()).unwrap();
        let android_archive = std::fs::read(&archive).unwrap();
        let status = sifra_restore_backup(android_archive.as_ptr(), android_archive.len(), passphrase.as_ptr(), ios_target.as_ptr());
        let status = unsafe { CString::from_raw(status) };
        let status: serde_json::Value = serde_json::from_slice(status.as_bytes()).unwrap();
        assert_eq!(status["ok"], true, "{status}");
        assert!(root.join("restored-on-ios/Original.vault").is_file());
        let result = run(
            "restoreBackup",
            ios_source.to_str().unwrap(),
            restored.to_str().unwrap(),
            backup_password,
            root.join("pending.json").to_str().unwrap(),
        );
        assert_eq!(result["ok"], true, "{result}");
        let pending: serde_json::Value = serde_json::from_slice(&std::fs::read(root.join("pending.json")).unwrap()).unwrap();
        assert_eq!(pending[0]["location"]["dropbox_folder"], "/Team");
        let path = restored.join("Original.vault");
        let opened = open_session(path.to_str().unwrap(), backup_password, None).unwrap();
        assert_eq!(opened.vault.entries, vault.entries);
        let device = Zeroizing::new(vault_file::random::<32>().unwrap());
        let encoded = STANDARD.encode(device.as_ref());
        let result = run(
            "deviceSetup",
            "0123456789abcdef0123456789abcdef",
            &encoded,
            backup_password,
            "",
        );
        assert_eq!(result["ok"], true, "{result}");
        assert!(open_session(path.to_str().unwrap(), backup_password, None).is_err());
        assert!(open_archive_session(path.to_str().unwrap(), &device, None).is_ok());
        let result = run("deviceDefinePassword", &encoded, master, "", "");
        assert_eq!(result["ok"], true, "{result}");
        assert_eq!(
            open_session(path.to_str().unwrap(), master, None)
                .unwrap()
                .vault
                .entries,
            vault.entries
        );
        assert_eq!(run("resetEmptyArchive", restored.to_str().unwrap(), "", "", "")["data"], false);
        let detached = restored.join("unlinked");
        std::fs::create_dir(&detached).unwrap();
        let detached_vault = detached.join("Original.vault");
        std::fs::rename(path, &detached_vault).unwrap();
        assert_eq!(run("resetEmptyArchive", restored.to_str().unwrap(), "", "", "")["data"], false);
        std::fs::remove_file(detached_vault).unwrap();
        assert_eq!(run("resetEmptyArchive", restored.to_str().unwrap(), "", "", "")["data"], true);
        assert!(!crypto::archive_exists().unwrap());
    }
}

#[no_mangle]
pub extern "C" fn sifra_android_change_vault_protection(
    session: *mut SifraSession, archive_key: *const c_char, input: *const c_char,
) -> *mut c_char {
    let result = (|| {
        let session = unsafe { session.as_mut() }.ok_or("Unlock Sifra first.")?;
        let key = decode_key(unsafe { str_arg(archive_key)? })?;
        let options: serde_json::Value = serde_json::from_str(unsafe { str_arg(input)? })
            .map_err(|error| error.to_string())?;
        session.change_protection(options["words"].as_str(), options["reuse"] == true, &key)?;
        Ok::<_, String>(session.protection())
    })();
    match result { Ok(info) => ok_json(info), Err(error) => err_json(error) }
}

#[no_mangle]
pub extern "C" fn sifra_android_action(
    operation: *const c_char,
    a: *const c_char,
    b: *const c_char,
    c: *const c_char,
    d: *const c_char,
) -> *mut c_char {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let (operation, a, b, c, d) = unsafe {
            (
                str_arg(operation)?,
                str_arg(a)?,
                str_arg(b)?,
                str_arg(c)?,
                str_arg(d)?,
            )
        };
        match operation {
            "passwordAudit" => {
                let key = decode_key(b)?;
                return Ok(serde_json::json!(audit_update(Path::new(a), &key, c)?));
            }
            "pausePasswordAudit" => {
                let key = decode_key(a).ok();
                audit_pause(key.as_deref());
            }
            "resetEmptyArchive" => {
                let reset = managed_vaults(Path::new(a))?.is_empty() && crypto::archive_exists()?
                    && crypto::set_aside_archive(false)?;
                return Ok(serde_json::json!(reset));
            }
            "backup" => {
                let key = crypto::archive_key(c)?;
                let sources = backup_sources(Path::new(a), Vec::new())?;
                let bytes = backup::create(sources, &key, d)?;
                backup::write_new(Path::new(b), &bytes)?;
            }
            "backupDevice" => {
                let key = decode_key(c)?;
                let bytes = backup::create(backup_sources(Path::new(a), Vec::new())?, &key, d)?;
                backup::write_new(Path::new(b), &bytes)?;
            }
            "backupBundle" => {
                let bundle: serde_json::Value =
                    serde_json::from_str(a).map_err(|error| error.to_string())?;
                let directory = Path::new(
                    bundle["directory"]
                        .as_str()
                        .ok_or("Missing vault folder.")?,
                );
                let cloud = serde_json::from_value(bundle["cloud"].clone())
                    .map_err(|error| error.to_string())?;
                let key = if bundle["device"] == true {
                    decode_key(c)?
                } else {
                    crypto::archive_key(c)?
                };
                let bytes = backup::create(backup_sources(directory, cloud)?, &key, d)?;
                backup::write_new(Path::new(b), &bytes)?;
            }
            "deviceSetup" => {
                let key = decode_key(b)?;
                let previous = if c.is_empty() {
                    None
                } else {
                    Some(crypto::archive_key(c)?)
                };
                crypto::install_device_archive(a, &key, previous.as_ref().map(|key| &**key))?;
            }
            "deviceDefinePassword" => {
                let key = decode_key(a)?;
                crypto::replace_device_key_with_password(&key, b)?;
            }
            "deviceCreate" => {
                let key = decode_key(b)?;
                if Path::new(a).exists() {
                    return Err("A vault already uses that name.".into());
                }
                let recovery = vault_file::RecoverySecret::parse(c)?;
                let bytes = crypto::create_protected_with_archive_key(&Vault::empty(), &key, Some(&recovery))?;
                write_new_vault(Path::new(a), &bytes)?;
            }
            "restoreBackup" => {
                let bytes = backup::read_limited(Path::new(a))?;
                backup::restore(&bytes, c, Path::new(b), |restored| {
                    if !restored.cloud.is_empty() {
                        if d.is_empty() {
                            return Err(
                                "Missing backup destination for cloud vault settings.".into()
                            );
                        }
                        let output = serde_json::to_vec(&restored.cloud)
                            .map_err(|error| error.to_string())?;
                        replace_vault(Path::new(d), &output)?;
                    }
                    Ok(())
                })?;
            }
            "vaultInfo" => {
                let mut bytes = Vec::new();
                std::fs::File::open(a).and_then(|file| file.take(sifra_vault_identity_prefix_size() as u64)
                    .read_to_end(&mut bytes)).map_err(|error| error.to_string())?;
                let (id, _) = vault_file::header(&bytes)?;
                return Ok(serde_json::json!(id));
            }
            "changePassword" => {
                if b.chars().count() < 8 {
                    return Err("Use at least 8 characters for the master password.".into());
                }
                crypto::change_password(a, b)?;
            }
            "verifyWords" => {
                let bytes = backup::read_limited(Path::new(a))?;
                vault_file::RecoverySecret::verify(&bytes, b)?;
            }
            "deleteVault" => {
                let key = if c == "device" {
                    decode_key(b)?
                } else {
                    crypto::archive_key(b)?
                };
                let session = open_archive_session(a, &key, None)?;
                let path = Path::new(a);
                let _guard = lock_shared_vault(path)?;
                let disk = backup::read_limited(path)?;
                if vault_file::header(&disk)?.0 != session.vault.vault_id {
                    return Err("The vault file changed.".into());
                }
                std::fs::remove_file(path).map_err(|error| error.to_string())?;
                crypto::remove_key_with_archive_key(&session.vault.vault_id, &key)?;
                trash::clear_vault(&session.vault.vault_id)?;
            }
            "checkImport" => {
                let prefix_size = sifra_vault_identity_prefix_size() as u64;
                let identity = |path: &Path| -> Result<Option<String>, String> {
                    let mut prefix = Vec::new();
                    std::fs::File::open(path)
                        .and_then(|file| file.take(prefix_size).read_to_end(&mut prefix))
                        .map_err(|error| error.to_string())?;
                    Ok(crypto::vault_id(&prefix).map(str::to_owned))
                };
                let id = identity(Path::new(a))?.ok_or("Invalid Sifra vault.")?;
                for path in managed_vaults(Path::new(b))? {
                    if path != Path::new(a) && identity(&path)?.as_deref() == Some(id.as_str()) {
                        return Err("This vault is already on this device.".into());
                    }
                }
            }
            "importEntries" | "deviceImportEntries" => {
                let fd = c.parse().map_err(|_| "Could not open the export file.")?;
                let copy = unsafe { libc::dup(fd) };
                if copy < 0 {
                    return Err("Could not open the export file.".into());
                }
                let file = unsafe { std::fs::File::from_raw_fd(copy) };
                let (vault, summary) = entry_import::parse(file)?;
                let recovery = vault_file::RecoverySecret::parse(d)?;
                if operation == "deviceImportEntries" {
                    if Path::new(a).exists() {
                        return Err("A vault already uses that name.".into());
                    }
                    let key = decode_key(b)?;
                    let bytes = crypto::create_protected_with_archive_key(&vault, &key, Some(&recovery))?;
                    write_new_vault(Path::new(a), &bytes)?;
                } else {
                    create_encrypted_vault(Path::new(a), b, &vault, Some(&recovery))?;
                }
                return Ok(serde_json::json!(summary.report().join("\n")));
            }
            "exportVault" | "exportJson" => {
                let session = if d == "device" {
                    open_archive_session(a, &*decode_key(b)?, None)?
                } else {
                    open_session(a, b, None)?
                };
                let fd = c
                    .parse()
                    .map_err(|_| "Could not open the export destination.")?;
                let copy = unsafe { libc::dup(fd) };
                if copy < 0 {
                    return Err("Could not open the export destination.".into());
                }
                let mut file = unsafe { std::fs::File::from_raw_fd(copy) };
                let bytes = if operation == "exportJson" {
                    Zeroizing::new(entry_import::export_json(&session.vault)?)
                } else {
                    Zeroizing::new(backup::read_limited(Path::new(a))?)
                };
                file.write_all(&bytes).map_err(|error| error.to_string())?;
            }
            "passwordSymbols" => return Ok(serde_json::json!(model::DEFAULT_PASSWORD_SYMBOLS)),
            "totpFromQR" => {
                let invalid = "Choose a valid one-time code QR.";
                let uri = url::Url::parse(a).map_err(|_| invalid)?;
                if a.len() > 4096 || uri.scheme() != "otpauth" || !uri.host_str().is_some_and(|host| host.eq_ignore_ascii_case("totp")) {
                    return Err(invalid.into());
                }
                let mut config = model::TotpConfig::default();
                let mut seen = std::collections::BTreeSet::new();
                for (name, value) in uri.query_pairs() {
                    let name = name.to_ascii_lowercase();
                    if !matches!(name.as_str(), "secret" | "algorithm" | "digits" | "period" | "t0") { continue; }
                    if !seen.insert(name.clone()) { return Err(invalid.into()); }
                    match name.as_str() {
                        "secret" => config.secret = value.into_owned(),
                        "algorithm" => config.algorithm = match value.to_ascii_uppercase().as_str() {
                            "SHA1" => model::TotpAlgorithm::SHA1,
                            "SHA256" => model::TotpAlgorithm::SHA256,
                            "SHA512" => model::TotpAlgorithm::SHA512,
                            _ => return Err(invalid.into()),
                        },
                        "digits" => config.digits = value.parse().map_err(|_| invalid)?,
                        "period" => config.period = value.parse().map_err(|_| invalid)?,
                        "t0" => config.epoch = value.parse().map_err(|_| invalid)?,
                        _ => unreachable!(),
                    }
                }
                if !config.is_valid() { return Err(invalid.into()); }
                return Ok(serde_json::json!(config));
            }
            "passwordStrength" => {
                let password: String = serde_json::from_str(a).map_err(|_| "Invalid password.")?;
                return Ok(serde_json::json!(model::password_strength_level(&password)));
            }
            "generatePassword" => {
                #[derive(serde::Deserialize)]
                struct Options {
                    length: usize,
                    uppercase: bool,
                    lowercase: bool,
                    digits: bool,
                    symbols: Option<String>,
                    pronounceable: bool,
                }
                let options: Options = serde_json::from_str(a).map_err(|_| "Invalid password generator options.")?;
                let password = model::generate_custom_password(
                    options.length, options.uppercase, options.lowercase, options.digits,
                    options.symbols.as_deref(), options.pronounceable,
                )?;
                let level = password.strength_level();
                return Ok(serde_json::json!({ "value": password.value, "strengthLevel": level }));
            }
            "faviconPath" | "faviconDownload" => {
                use sha2::{Digest, Sha256};
                let Some(origin) = favicon::origin(a) else {
                    return Ok(serde_json::Value::Null);
                };
                let cache = Path::new(b).join(format!("{:x}.png", Sha256::digest(origin.as_str())));
                if operation == "faviconDownload" && !cache.exists() {
                    if let Some(bytes) = favicon::fetch(origin.as_str()) {
                        std::fs::create_dir_all(b).map_err(|error| error.to_string())?;
                        replace_vault(&cache, &bytes)?;
                    }
                }
                let path = cache.to_str().filter(|_| cache.is_file());
                return Ok(serde_json::json!(path));
            }
            "passkeyCheckApp" => {
                let origin = favicon::origin(a).ok_or("Invalid passkey site.")?;
                if origin.host_str() != Some(a) || origin.port().is_some() {
                    return Err("Invalid passkey site.".into());
                }
                let url = origin
                    .join("/.well-known/assetlinks.json")
                    .map_err(|error| error.to_string())?;
                let verified: Vec<String> =
                    serde_json::from_str(c).map_err(|error| error.to_string())?;
                let response = ureq::Agent::config_builder()
                    .max_redirects(0)
                    .timeout_global(Some(std::time::Duration::from_secs(8)))
                    .build()
                    .new_agent()
                    .get(url.as_str())
                    .call()
                    .map_err(|_| "Could not verify the app’s link to this site.")?;
                if !response.status().is_success() {
                    return Err("Could not verify the app’s link to this site.".into());
                }
                let mut bytes = Vec::new();
                response
                    .into_body()
                    .into_reader()
                    .take(262_145)
                    .read_to_end(&mut bytes)
                    .map_err(|_| "Could not read the app’s link to this site.")?;
                if bytes.len() > 262_144 {
                    return Err("The app’s site association is too large.".into());
                }
                let statements: Vec<serde_json::Value> = serde_json::from_slice(&bytes)
                    .map_err(|_| "The site returned an invalid app association.")?;
                let allowed = statements.iter().any(|statement| {
                    statement["target"]["namespace"] == "android_app"
                        && statement["target"]["package_name"] == b
                        && statement["relation"].as_array().is_some_and(|relations| {
                            relations
                                .iter()
                                .any(|item| item == "delegate_permission/common.get_login_creds")
                        })
                        && statement["target"]["sha256_cert_fingerprints"]
                            .as_array()
                            .is_some_and(|fingerprints| {
                                fingerprints.iter().filter_map(|value| value.as_str()).any(
                                    |digest| {
                                        verified
                                            .iter()
                                            .any(|actual| actual.eq_ignore_ascii_case(digest))
                                    },
                                )
                            })
                });
                if !allowed {
                    return Err("This app is not authorized to use passkeys for this site.".into());
                }
            }
            _ => return Err("Invalid Android vault request.".into()),
        }
        Ok::<_, String>(serde_json::Value::Null)
    }));
    match result {
        Ok(Ok(value)) => ok_json(value),
        Ok(Err(message)) => err_json(message),
        Err(_) => err_json("The vault operation could not be completed."),
    }
}
