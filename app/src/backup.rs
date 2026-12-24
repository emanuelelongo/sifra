use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    crypto, model,
    vault_file::{self, LocalKeys},
};

const MAGIC: &[u8] = b"SIFRBKP1";
pub(crate) const MAX_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VaultInfo {
    pub id: String,
    pub name: String,
    pub filename: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "provider", deny_unknown_fields)]
pub(crate) enum CloudLocation {
    Dropbox {
        filename: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dropbox_folder: Option<String>,
    },
    #[serde(rename = "icloud")]
    ICloud {
        filename: String,
        location_id: String,
    },
    S3 {
        endpoint: String,
        region: String,
        bucket: String,
        key: String,
        path_style: bool,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CloudVault {
    pub vault: VaultInfo,
    pub location: CloudLocation,
}

#[derive(Deserialize)]
pub(crate) struct LocalSource {
    pub vault: VaultInfo,
    pub bytes: String,
}

#[derive(Deserialize)]
pub(crate) struct Sources {
    pub local: Vec<LocalSource>,
    pub cloud: Vec<CloudVault>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalVault {
    vault: VaultInfo,
    bytes: String,
    key: vault_file::VaultKey,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Backup {
    local: Vec<LocalVault>,
    cloud: Vec<CloudVault>,
}

#[derive(Serialize)]
pub(crate) struct Restored {
    pub local: Vec<VaultInfo>,
    pub cloud: Vec<CloudVault>,
}

pub(crate) fn valid_dropbox_folder(path: &str) -> bool {
    path.is_empty() || path.strip_prefix('/').is_some_and(|relative| {
        relative.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && !part.chars().any(|ch| ch.is_control())
        })
    })
}

pub(crate) fn read_limited(path: &Path) -> Result<Vec<u8>, String> {
    let source = fs::File::open(path).map_err(|error| error.to_string())?;
    let mut bytes = Vec::new();
    source
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() > MAX_BYTES {
        return Err("The backup exceeds 64 MiB.".into());
    }
    Ok(bytes)
}

fn valid_filename(filename: &str) -> bool {
    filename.len() <= 240
        && !filename.starts_with('.')
        && !filename
            .chars()
            .any(|c| c.is_control() || "/\\:<>|\"?*".contains(c))
        && Path::new(filename)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("vault"))
}

impl Backup {
    fn validate(&self) -> Result<(), String> {
        if self.local.is_empty() && self.cloud.is_empty() {
            return Err("There are no vaults to back up.".into());
        }
        let mut ids = HashSet::new();
        for info in self
            .local
            .iter()
            .map(|entry| &entry.vault)
            .chain(self.cloud.iter().map(|entry| &entry.vault))
        {
            if !model::is_uuid(&info.id) || !ids.insert(&info.id) {
                return Err("The backup contains an invalid or duplicate vault.".into());
            }
        }
        let mut filenames = HashSet::new();
        for entry in &self.local {
            let name = &entry.vault.filename;
            if !valid_filename(name) || !filenames.insert(name.to_lowercase()) {
                return Err("The backup contains an invalid or duplicate filename.".into());
            }
        }
        for entry in &self.cloud {
            let valid = match &entry.location {
                CloudLocation::Dropbox { filename, dropbox_folder } => valid_filename(filename)
                    && dropbox_folder.as_deref().is_none_or(valid_dropbox_folder),
                CloudLocation::ICloud { filename, location_id } => valid_filename(filename)
                    && location_id.split_once(':').is_some_and(|(zone, owner)| {
                        zone == format!("vault-{}", entry.vault.id)
                            && owner.len() <= 255 && owner.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
                    }),
                CloudLocation::S3 {
                    endpoint,
                    region,
                    bucket,
                    key,
                    ..
                } => {
                    let parsed = if endpoint.contains("://") {
                        url::Url::parse(endpoint)
                    } else {
                        url::Url::parse(&format!("https://{endpoint}"))
                    };
                    let valid_url = parsed.is_ok_and(|url| {
                        matches!(url.scheme(), "http" | "https")
                            && url.host_str().is_some()
                            && url.username().is_empty()
                            && url.password().is_none()
                            && url.query().is_none()
                            && url.fragment().is_none()
                    });
                    valid_url
                        && !region.is_empty()
                        && !bucket.is_empty()
                        && valid_filename(key.rsplit('/').next().unwrap_or_default())
                }
            };
            if !valid {
                return Err("The backup contains an invalid cloud destination.".into());
            }
        }
        Ok(())
    }
}

pub(crate) fn create(
    sources: Sources,
    archive_key: &[u8; 32],
    password: &str,
) -> Result<Vec<u8>, String> {
    if password.chars().count() < 12 {
        return Err("Use at least 12 characters for the backup passphrase.".into());
    }
    let mut local = Vec::with_capacity(sources.local.len());
    let keys = if sources.local.is_empty() {
        LocalKeys::default()
    } else {
        crypto::read_local_keys(archive_key)?
    };
    let mut filenames = HashSet::new();
    for mut info in sources.local {
        let bytes = STANDARD
            .decode(&info.bytes)
            .map_err(|_| "Invalid vault data.")?;
        let (vault, key) = keys
            .unlock(&bytes)
            .map_err(|error| format!("{}: {error}", info.vault.name))?;
        if vault.vault_id != info.vault.id {
            return Err("A local vault has changed.".into());
        }
        if !valid_filename(&info.vault.filename)
            || !filenames.insert(info.vault.filename.to_lowercase())
        {
            info.vault.filename = format!("{}.vault", info.vault.id);
            filenames.insert(info.vault.filename.clone());
        }
        local.push(LocalVault {
            vault: info.vault,
            bytes: info.bytes,
            key: key.clone(),
        });
    }
    let backup = Backup {
        local,
        cloud: sources.cloud,
    };
    backup.validate()?;
    let mut plain = Zeroizing::new(Vec::new());
    serde_json::to_writer(&mut *plain, &backup).map_err(|_| "Could not encode the backup.")?;
    if plain.len() > MAX_BYTES - 64 {
        return Err("The backup exceeds 64 MiB.".into());
    }
    let salt = vault_file::random::<16>()?;
    let key = Zeroizing::new(vault_file::derive_key(password, &salt)?);
    let mut header = MAGIC.to_vec();
    header.extend(salt);
    vault_file::encrypt(header, &key, &plain)
}

pub(crate) fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|error| error.to_string())?;
    if let Err(error) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error.to_string());
    }
    Ok(())
}

pub(crate) fn restore(
    bytes: &[u8],
    password: &str,
    directory: &Path,
    finish: impl FnOnce(&Restored) -> Result<(), String>,
) -> Result<Restored, String> {
    let header_len = MAGIC.len() + 16;
    if !bytes.starts_with(MAGIC) || bytes.len() < header_len || bytes.len() > MAX_BYTES {
        return Err("Choose a valid Sifra backup of at most 64 MiB.".into());
    }
    let key = Zeroizing::new(vault_file::derive_key(
        password,
        &bytes[MAGIC.len()..header_len],
    )?);
    let plain = vault_file::decrypt(bytes, header_len, &key)
        .map_err(|_| "Wrong backup passphrase or damaged backup.")?;
    let backup: Backup = serde_json::from_slice(&plain).map_err(|_| "Invalid backup contents.")?;
    backup.validate()?;

    let mut keys = LocalKeys::default();
    let mut files = Vec::with_capacity(backup.local.len());
    for entry in backup.local {
        let bytes = STANDARD
            .decode(entry.bytes)
            .map_err(|_| "Invalid vault data.")?;
        if vault_file::header(&bytes)?.0 != entry.vault.id {
            return Err("The backup vault identity does not match.".into());
        }
        keys.add(&bytes, entry.key)?;
        files.push((entry.vault, bytes));
    }
    let restored = Restored {
        local: files.iter().map(|(vault, _)| vault.clone()).collect(),
        cloud: backup.cloud,
    };
    fs::create_dir_all(directory).map_err(|error| error.to_string())?;
    let mut written: Vec<PathBuf> = Vec::new();
    let result = crypto::with_backup_restore_keys(&keys, password, !files.is_empty(), || {
        // Check the managed directory again while holding the archive lock.
        for entry in fs::read_dir(directory).map_err(|error| error.to_string())? {
            let path = entry.map_err(|error| error.to_string())?.path();
            if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("vault"))
            {
                return Err("Restore requires an empty Sifra installation.".into());
            }
        }
        let result = (|| {
            for (vault, bytes) in files {
                let path = directory.join(vault.filename);
                write_new(&path, &bytes)?;
                written.push(path);
            }
            finish(&restored)
        })();
        if result.is_err() {
            for file in written {
                let _ = fs::remove_file(file);
            }
        }
        result
    });
    result?;
    Ok(restored)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Vault;

    #[test]
    fn backup_authenticates_and_restores_local_vaults_and_cloud_locations() {
        let local = Vault::empty();
        let cloud = Vault::empty();
        let dropbox = Vault::empty();
        let icloud = Vault::empty();
        let (vault_bytes, vault_key) = vault_file::create(&local).unwrap();
        let mut keys = LocalKeys::default();
        keys.add(&vault_bytes, vault_key).unwrap();
        let original_password = "original local password";
        crypto::with_backup_restore_keys(&keys, original_password, true, || Ok(())).unwrap();
        let original_key = crypto::archive_key(original_password).unwrap();

        let backup_password = "distinct backup passphrase";
        let info = |vault: &Vault, name: &str| VaultInfo {
            id: vault.vault_id.clone(),
            name: name.into(),
            filename: "example.vault".into(),
        };
        let bytes = create(
            Sources {
                local: vec![LocalSource {
                    vault: info(&local, "Local"),
                    bytes: STANDARD.encode(&vault_bytes),
                }],
                cloud: vec![
                    CloudVault {
                        vault: info(&cloud, "Cloud"),
                        location: CloudLocation::S3 {
                            endpoint: "https://s3.eu-west-1.amazonaws.com".into(),
                            region: "eu-west-1".into(),
                            bucket: "example".into(),
                            key: "shared/example.vault".into(),
                            path_style: false,
                        },
                    },
                    CloudVault {
                        vault: info(&icloud, "iCloud"),
                        location: CloudLocation::ICloud {
                            filename: "family.vault".into(),
                            location_id: format!("vault-{}:_owner", icloud.vault_id),
                        },
                    },
                    CloudVault {
                        vault: info(&dropbox, "Dropbox"),
                        location: CloudLocation::Dropbox {
                            filename: "family.vault".into(),
                            dropbox_folder: Some("/Shared/Vaults".into()),
                        },
                    },
                ],
            },
            &original_key,
            backup_password,
        )
        .unwrap();

        let directory = std::env::temp_dir().join(model::new_id("sifra-backup-test"));
        let path = directory.join("example.vault");
        let attempt = |bytes, password| restore(bytes, password, &directory, |_| Ok(()));

        assert!(attempt(&bytes, "wrong passphrase").is_err());
        let mut damaged = bytes.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert!(attempt(&damaged, backup_password).is_err());
        assert!(!directory.exists());

        assert!(restore(&bytes, backup_password, &directory, |_| Err(
            "Config write failed.".into()
        ))
        .is_err());
        assert!(!path.exists());
        assert_eq!(
            crypto::archive_key(original_password).unwrap(),
            original_key
        );

        let restored = attempt(&bytes, backup_password).unwrap();
        assert_eq!(restored.local.len(), 1);
        assert_eq!(restored.cloud.len(), 3);
        assert!(
            matches!(&restored.cloud[0].location, CloudLocation::S3 { key, .. } if key == "shared/example.vault")
        );
        assert!(matches!(
            &restored.cloud[1].location,
            CloudLocation::ICloud { filename, location_id }
                if filename == "family.vault" && location_id == &format!("vault-{}:_owner", icloud.vault_id)
        ));
        assert!(matches!(
            &restored.cloud[2].location,
            CloudLocation::Dropbox { filename, dropbox_folder: Some(folder) }
                if filename == "family.vault" && folder == "/Shared/Vaults"
        ));
        assert_eq!(fs::read(&path).unwrap(), vault_bytes);
        let restored_key = crypto::archive_key(backup_password).unwrap();
        assert_eq!(
            crypto::open_with_archive_key(&vault_bytes, &restored_key, None)
                .unwrap()
                .0
                .vault_id,
            local.vault_id
        );

        assert!(attempt(&bytes, backup_password).is_err());
        assert_eq!(fs::read(&path).unwrap(), vault_bytes);
        fs::remove_dir_all(directory).unwrap();
    }
}
