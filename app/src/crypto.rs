use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use crate::{
    model::Vault,
    trash,
    vault_file::{self, LocalKeys, RecoverySecret, VaultKey},
};

type Opened = (Vault, [u8; 32], [u8; 16]);

#[cfg(test)]
pub(crate) fn key_file() -> Result<PathBuf, String> {
    struct TestStore(PathBuf);
    impl Drop for TestStore {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    thread_local! {
        static STORE: TestStore = TestStore(std::env::temp_dir().join(crate::model::new_id("sifra-keys")));
    }
    Ok(STORE.with(|store| store.0.join("vault-keys")))
}

#[cfg(not(test))]
pub(crate) fn key_file() -> Result<PathBuf, String> {
    crate::local_key_file()
}

fn lock_archive(path: &Path) -> Result<File, String> {
    let dir = path.parent().ok_or("Missing vault key directory.")?;
    std::fs::create_dir_all(dir).map_err(|error| error.to_string())?;
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path.with_extension("lock"))
        .map_err(|error| error.to_string())?;
    lock.lock().map_err(|error| error.to_string())?;
    Ok(lock)
}

fn load(path: &Path, password: &str, allow_create: bool) -> Result<LocalKeys, String> {
    match std::fs::read(path) {
        Ok(bytes) => LocalKeys::decode(&bytes, password),
        Err(error) if allow_create && error.kind() == ErrorKind::NotFound => {
            Ok(LocalKeys::default())
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            Err("Add this vault to this device first.".into())
        }
        Err(error) => Err(format!("Could not read the local vault keys: {error}")),
    }
}

fn save(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let temp = path.with_extension(crate::model::new_id("tmp"));
    let result = (|| {
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&temp, path)?;
        Ok::<(), std::io::Error>(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result.map_err(|error| format!("Could not save the local vault keys: {error}"))
}

fn update_archive(
    password: Option<&str>,
    local_key: Option<&[u8; 32]>,
    update: impl FnOnce(&mut LocalKeys) -> Result<(), String>,
) -> Result<(), String> {
    let path = key_file()?;
    let _lock = lock_archive(&path)?;
    match std::fs::read(&path) {
        Ok(previous) => {
            let salt = LocalKeys::archive_salt(&previous)?;
            let device = LocalKeys::device_id(&previous)?.is_some();
            let key = match local_key {
                Some(key) => zeroize::Zeroizing::new(*key),
                None => zeroize::Zeroizing::new(vault_file::derive_key(
                    password.ok_or("Unlock Sifra first.")?,
                    LocalKeys::password_salt(&previous)?,
                )?),
            };
            let mut keys = LocalKeys::decode_with_key(&previous, &key)?;
            update(&mut keys)?;
            let encoded = if device {
                keys.encode_device(salt, &key)?
            } else {
                keys.encode_with_key(salt, &key)?
            };
            save(&path, &encoded)
        }
        Err(error) if error.kind() == ErrorKind::NotFound && password.is_some() => {
            let mut keys = LocalKeys::default();
            update(&mut keys)?;
            save(&path, &keys.encode(password.unwrap())?)
        }
        Err(error) => Err(format!("Could not read the local vault keys: {error}")),
    }
}

fn register(bytes: &[u8], key: VaultKey, password: &str) -> Result<Opened, String> {
    let opened = opened(bytes, &key)?;
    update_archive(Some(password), None, |keys| keys.add(bytes, key))?;
    Ok(opened)
}

pub(crate) fn read_local_keys(key: &[u8; 32]) -> Result<LocalKeys, String> {
    let path = key_file()?;
    let bytes = std::fs::read(path).map_err(|error| error.to_string())?;
    LocalKeys::decode_with_key(&bytes, key)
}

pub(crate) fn with_backup_restore_keys(
    keys: &LocalKeys,
    password: &str,
    install: bool,
    restore: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let path = key_file()?;
    let _lock = lock_archive(&path)?;
    if !install { return restore(); }
    let previous = match std::fs::read(&path) {
        Ok(previous) => Some(previous),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(error.to_string()),
    };
    save_password_archive(&path, keys, password)?;
    if let Err(error) = restore() {
        let rollback = match previous {
            Some(bytes) => save(&path, &bytes),
            None => std::fs::remove_file(&path).map_err(|error| error.to_string()),
        };
        return match rollback {
            Ok(()) => Err(error),
            Err(rollback) => Err(format!("{error} Could not restore the previous local key archive: {rollback}")),
        };
    }
    Ok(())
}

pub(crate) fn archive_exists() -> Result<bool, String> {
    key_file()?.try_exists().map_err(|error| error.to_string())
}

pub(crate) enum ArchiveStatus {
    Missing,
    InvalidHeader,
    Password,
    Device(String),
}

pub(crate) fn archive_status() -> Result<ArchiveStatus, String> {
    let file = match File::open(key_file()?) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(ArchiveStatus::Missing),
        Err(error) => return Err(error.to_string()),
    };
    let mut header = Vec::with_capacity(24);
    file.take(24).read_to_end(&mut header)
        .map_err(|error| error.to_string())?;
    Ok(match LocalKeys::device_id(&header) {
        Ok(Some(id)) => ArchiveStatus::Device(data_encoding::HEXLOWER.encode(id)),
        Ok(None) => ArchiveStatus::Password,
        Err(_) => ArchiveStatus::InvalidHeader,
    })
}

pub(crate) fn device_archive_id() -> Result<Option<String>, String> {
    match archive_status()? {
        ArchiveStatus::Device(id) => Ok(Some(id)),
        ArchiveStatus::Missing | ArchiveStatus::Password => Ok(None),
        ArchiveStatus::InvalidHeader => Err("Invalid local vault key archive.".into()),
    }
}

pub(crate) fn set_aside_archive(only_invalid: bool) -> Result<bool, String> {
    let path = key_file()?;
    let _lock = lock_archive(&path)?;
    match archive_status()? {
        ArchiveStatus::Missing => return Ok(false),
        ArchiveStatus::Password | ArchiveStatus::Device(_) if only_invalid => {
            return Err("The local key archive no longer needs to be reset.".into());
        }
        _ => {}
    }
    let saved = path.with_extension(crate::model::new_id("archived"));
    std::fs::rename(path, saved).map_err(|error| format!("Could not preserve the old local vault keys: {error}"))?;
    Ok(true)
}

#[allow(dead_code)]
pub(crate) fn install_device_archive(
    id: &str,
    key: &[u8; 32],
    current_key: Option<&[u8; 32]>,
) -> Result<(), String> {
    let id = data_encoding::HEXLOWER
        .decode(id.as_bytes())
        .ok()
        .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
        .ok_or("Invalid device key identifier.")?;
    let path = key_file()?;
    let _lock = lock_archive(&path)?;
    let keys = match std::fs::read(&path) {
        Ok(bytes) => {
            if LocalKeys::device_id(&bytes)? == Some(&id) {
                return Err("Choose a new Keychain item when changing protection.".into());
            }
            LocalKeys::decode_with_key(
                &bytes,
                current_key.ok_or("Unlock Sifra before changing protection.")?,
            )?
        }
        Err(error) if error.kind() == ErrorKind::NotFound && current_key.is_none() => {
            LocalKeys::default()
        }
        Err(error) => return Err(error.to_string()),
    };
    save(&path, &keys.encode_device(&id, key)?)
}

pub(crate) fn enroll_paired_with_archive_key(
    bytes: &[u8],
    vault_key: VaultKey,
    archive_key: &[u8; 32],
) -> Result<Opened, String> {
    let opened = opened(bytes, &vault_key)?;
    update_archive(None, Some(archive_key), |keys| keys.add(bytes, vault_key))?;
    Ok(opened)
}

pub(crate) fn replace_vault_key(
    before: &[u8], old_key: &[u8; 32], after: &[u8], new_key: VaultKey, archive_key: &[u8; 32],
    replace: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let old = vault_file::open(before, old_key)?;
    let new = vault_file::open(after, &new_key)?;
    if old.vault_id != new.vault_id {
        return Err("The replacement belongs to a different vault.".into());
    }
    let path = key_file()?;
    let _lock = lock_archive(&path)?;
    let previous = std::fs::read(&path).map_err(|error| error.to_string())?;
    let marker = LocalKeys::archive_salt(&previous)?;
    let device = LocalKeys::device_id(&previous)?.is_some();
    let mut keys = LocalKeys::decode_with_key(&previous, archive_key)?;
    let write = |keys: &LocalKeys| {
        let bytes = if device { keys.encode_device(marker, archive_key)? }
            else { keys.encode_with_key(marker, archive_key)? };
        save(&path, &bytes)
    };
    // Keep the old Trash ciphertexts until replacing the vault succeeds.
    let trash_rekey = trash::stage_rekey(&old.vault_id, old_key, &new_key)?;
    keys.stage(&old.vault_id, zeroize::Zeroizing::new(*old_key), new_key.clone())?;
    write(&keys)?;
    if let Err(error) = replace() {
        for path in trash_rekey {
            let _ = std::fs::remove_file(path.with_extension("rekey"));
        }
        let _ = save(&path, &previous);
        return Err(error);
    }
    for path in trash_rekey {
        let _ = std::fs::rename(path.with_extension("rekey"), path);
    }
    // Both keys are durable immediately before replacing the vault.
    // If the final archive write fails, unlock can still use the staged key.
    keys.add(after, new_key)?;
    let _ = write(&keys);
    Ok(())
}

pub(crate) fn archive_key(password: &str) -> Result<VaultKey, String> {
    let archive = std::fs::read(key_file()?).map_err(|error| error.to_string())?;
    let salt = LocalKeys::password_salt(&archive)?;
    let key = zeroize::Zeroizing::new(vault_file::derive_key(password, salt)?);
    LocalKeys::decode_with_key(&archive, &key)?;
    Ok(key)
}

pub(crate) fn verify_archive_key(key: &[u8; 32]) -> Result<(), String> {
    let bytes = std::fs::read(key_file()?).map_err(|error| error.to_string())?;
    LocalKeys::decode_with_key(&bytes, key).map(|_| ())
}

pub(crate) fn open_with_archive_key(
    bytes: &[u8],
    key: &[u8; 32],
    words: Option<&str>,
) -> Result<Opened, String> {
    if let Some(words) = words.filter(|words| !words.trim().is_empty()) {
        let recovered = RecoverySecret::parse(words)?.recover(bytes)?;
        let opened = opened(bytes, &recovered)?;
        update_archive(None, Some(key), |keys| keys.add(bytes, recovered))?;
        return Ok(opened);
    }
    let archive = std::fs::read(key_file()?).map_err(|error| error.to_string())?;
    let keys = LocalKeys::decode_with_key(&archive, key)?;
    let (vault, key) = keys.unlock(bytes)?;
    let identity = vault_identity_token(bytes).ok_or("Invalid vault identity.")?;
    Ok((vault, **key, identity))
}

pub(crate) fn remove_key_with_archive_key(id: &str, key: &[u8; 32]) -> Result<(), String> {
    update_archive(None, Some(key), |keys| {
        keys.remove(id);
        Ok(())
    })
}

#[allow(dead_code)]
pub(crate) fn create(
    vault: &Vault,
    password: &str,
) -> Result<(Vec<u8>, [u8; 32], [u8; 16]), String> {
    create_protected(vault, password, None)
}

pub(crate) fn create_protected(
    vault: &Vault, password: &str, recovery: Option<&RecoverySecret>,
) -> Result<(Vec<u8>, [u8; 32], [u8; 16]), String> {
    let (bytes, key) = new_vault_bytes(vault, recovery)?;
    let (_, key, identity) = register(&bytes, key, password)?;
    Ok((bytes, key, identity))
}

#[allow(dead_code)]
pub(crate) fn create_with_archive_key(
    vault: &Vault,
    archive_key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    create_protected_with_archive_key(vault, archive_key, None)
}

pub(crate) fn create_protected_with_archive_key(
    vault: &Vault, archive_key: &[u8; 32], recovery: Option<&RecoverySecret>,
) -> Result<Vec<u8>, String> {
    let (bytes, key) = new_vault_bytes(vault, recovery)?;
    update_archive(None, Some(archive_key), |keys| keys.add(&bytes, key))?;
    Ok(bytes)
}

fn new_vault_bytes(vault: &Vault, recovery: Option<&RecoverySecret>) -> Result<(Vec<u8>, VaultKey), String> {
    let (bytes, key) = vault_file::create(vault)?;
    let bytes = match recovery {
        Some(recovery) => recovery.protect(&bytes, &key)?,
        None => bytes,
    };
    Ok((bytes, key))
}

pub(crate) fn enroll_recovery(bytes: &[u8], words: &str, password: &str) -> Result<Opened, String> {
    let key = RecoverySecret::parse(words)?.recover(bytes)?;
    register(bytes, key, password)
}

pub(crate) fn enroll_paired(bytes: &[u8], key: VaultKey, password: &str) -> Result<Opened, String> {
    register(bytes, key, password)
}

pub(crate) fn change_password(current: &str, replacement: &str) -> Result<VaultKey, String> {
    let path = key_file()?;
    let _lock = lock_archive(&path)?;
    let keys = load(&path, current, false)?;
    save_password_archive(&path, &keys, replacement)
}

#[allow(dead_code)]
pub(crate) fn replace_device_key_with_password(current: &[u8; 32], replacement: &str) -> Result<VaultKey, String> {
    let path = key_file()?;
    let _lock = lock_archive(&path)?;
    let bytes = std::fs::read(&path).map_err(|error| error.to_string())?;
    if LocalKeys::device_id(&bytes)?.is_none() {
        return Err("This device already uses a master password.".into());
    }
    let keys = LocalKeys::decode_with_key(&bytes, current)?;
    save_password_archive(&path, &keys, replacement)
}

fn save_password_archive(path: &Path, keys: &LocalKeys, password: &str) -> Result<VaultKey, String> {
    if password.chars().count() < 8 {
        return Err("Use at least 8 characters for the master password.".into());
    }
    let salt = vault_file::random::<16>()?;
    let key = zeroize::Zeroizing::new(vault_file::derive_key(password, &salt)?);
    save(path, &keys.encode_with_key(&salt, &key)?)?;
    Ok(key)
}

pub(crate) fn verify_password(password: &str) -> Result<(), String> {
    load(&key_file()?, password, false).map(|_| ())
}

pub(crate) fn verify_enrollment_password(password: &str) -> Result<(), String> {
    load(&key_file()?, password, true).map(|_| ())
}

fn opened(bytes: &[u8], key: &[u8; 32]) -> Result<Opened, String> {
    let vault = open_with_key(bytes, key)?;
    let identity = vault_identity_token(bytes).ok_or("Invalid vault identity.")?;
    Ok((vault, *key, identity))
}

#[allow(dead_code)]
pub(crate) fn open(bytes: &[u8], password: &str) -> Result<Opened, String> {
    let keys = load(&key_file()?, password, false)?;
    let (vault, key) = keys.unlock(bytes)?;
    let identity = vault_identity_token(bytes).ok_or("Invalid vault identity.")?;
    Ok((vault, **key, identity))
}

pub(crate) fn seal_with_key(
    vault: &Vault,
    key: &[u8; 32],
    _identity: &[u8; 16],
) -> Result<Vec<u8>, String> {
    vault_file::seal(vault, key, vault.recovery.as_ref())
}

pub(crate) fn vault_identity_token(bytes: &[u8]) -> Option<[u8; 16]> {
    let id = vault_id(bytes)?;
    let mut hex = id.as_bytes().iter().copied().filter(|byte| *byte != b'-');
    let mut raw = [0; 32];
    for byte in &mut raw {
        *byte = hex.next()?;
    }
    data_encoding::HEXLOWER.decode(&raw).ok()?.try_into().ok()
}

pub(crate) fn vault_id(bytes: &[u8]) -> Option<&str> {
    vault_file::header(bytes).ok().map(|(id, _)| id)
}

pub(crate) fn open_with_key(bytes: &[u8], key: &[u8; 32]) -> Result<Vault, String> {
    vault_file::open(bytes, key)
}

pub(crate) fn looks_like_vault(bytes: &[u8]) -> bool {
    vault_id(bytes).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resetting_local_protection_preserves_the_archive_file() {
        let archive = key_file().unwrap();
        let directory = archive.parent().unwrap();
        std::fs::create_dir_all(directory).unwrap();
        let valid = LocalKeys::default().encode_with_key(&[1; 16], &[2; 32]).unwrap();
        std::fs::write(&archive, &valid).unwrap();
        assert!(set_aside_archive(true).is_err());
        assert_eq!(std::fs::read(&archive).unwrap(), valid);
        assert!(set_aside_archive(false).unwrap());

        let invalid = vec![0_u8; 52];
        std::fs::write(&archive, &invalid).unwrap();
        assert!(matches!(archive_status().unwrap(), ArchiveStatus::InvalidHeader));
        assert!(set_aside_archive(true).unwrap());
        assert!(matches!(archive_status().unwrap(), ArchiveStatus::Missing));
        assert!(!set_aside_archive(false).unwrap());
        let preserved: Vec<_> = std::fs::read_dir(directory).unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext.to_string_lossy().starts_with("archived-")))
            .map(|path| std::fs::read(path).unwrap())
            .collect();
        assert_eq!(preserved.len(), 2);
        assert!(preserved.contains(&valid));
        assert!(preserved.contains(&invalid));
    }

    #[test]
    fn new_keychain_archive_enrolls_vaults_without_a_password() {
        let local = [96; 32];
        let id = "ffeeddccbbaa99887766554433221100";
        install_device_archive(id, &local, None).unwrap();
        let other_vault = Vault::empty();
        let (shared, remote_key) = vault_file::create(&other_vault).unwrap();
        let secret = RecoverySecret::generate().unwrap();
        let protected = secret.protect(&shared, &remote_key).unwrap();
        let recovered = open_with_archive_key(&protected, &local, Some(&secret.words())).unwrap();
        assert_eq!(recovered.0.vault_id, other_vault.vault_id);
        assert!(open_with_archive_key(&protected, &local, None).is_ok());
        assert!(install_device_archive(id, &[3; 32], None).is_err());
        assert!(open_with_archive_key(&protected, &[3; 32], None).is_err());
        assert!(open_with_archive_key(&protected, &local, None).is_ok());
    }

    #[test]
    fn interrupted_rotation_keeps_the_key_for_either_file_generation() {
        let archive = [61; 32];
        install_device_archive("ffeeddccbbaa99887766554433221100", &archive, None).unwrap();
        let before = create_with_archive_key(&Vault::empty(), &archive).unwrap();
        let (vault, old_key, _) = open_with_archive_key(&before, &archive, None).unwrap();
        let entry = crate::model::Entry::blank();
        trash::stage(&vault.vault_id, &old_key, &entry).unwrap();
        let (after, new_key) = vault_file::rotate(&before, &old_key, None, false).unwrap();
        let result = replace_vault_key(&before, &old_key, &after, new_key.clone(), &archive, || {
            assert!(open_with_archive_key(&before, &archive, None).is_ok());
            assert!(open_with_archive_key(&after, &archive, None).is_ok());
            Err("Could not replace the vault".into())
        });
        assert!(result.is_err());
        assert!(open_with_archive_key(&before, &archive, None).is_ok());
        assert!(open_with_archive_key(&after, &archive, None).is_err());
        assert_eq!(trash::read(&vault.vault_id, &old_key, &entry.id).unwrap(), entry);
        assert!(trash::read(&vault.vault_id, &new_key, &entry.id).is_err());

        replace_vault_key(&before, &old_key, &after, new_key.clone(), &archive, || Ok(())).unwrap();
        assert!(open_with_archive_key(&after, &archive, None).is_ok());
        assert!(open_with_archive_key(&before, &archive, None).is_err());
        assert_eq!(trash::read(&vault.vault_id, &new_key, &entry.id).unwrap(), entry);
        assert!(trash::read(&vault.vault_id, &old_key, &entry.id).is_err());
    }

    #[test]
    fn keychain_mode_creates_and_rewraps_local_archives_without_a_master_password() {
        let first = Vault::empty();
        let password = "original local password";
        let (shared, _, _) = create(&first, password).unwrap();
        let previous = archive_key(password).unwrap();
        let key = [73; 32];
        let id = "00112233445566778899aabbccddeeff";
        assert!(install_device_archive(id, &key, Some(&[1; 32])).is_err());
        assert!(open(&shared, password).is_ok());
        install_device_archive(id, &key, Some(&previous)).unwrap();
        assert_eq!(device_archive_id().unwrap().as_deref(), Some(id));
        assert!(open(&shared, password).is_err());
        assert!(open_with_archive_key(&shared, &previous, None).is_err());
        assert_eq!(open_with_archive_key(&shared, &key, None).unwrap().0, first);
        let other = create_with_archive_key(&Vault::empty(), &key).unwrap();
        assert!(open_with_archive_key(&other, &key, None).is_ok());
        assert_eq!(device_archive_id().unwrap().as_deref(), Some(id));
        let rotated_key = [82; 32];
        let rotated_id = "ffeeddccbbaa99887766554433221100";
        assert!(install_device_archive(rotated_id, &rotated_key, Some(&[1; 32])).is_err());
        assert_eq!(device_archive_id().unwrap().as_deref(), Some(id));
        install_device_archive(rotated_id, &rotated_key, Some(&key)).unwrap();
        assert_eq!(device_archive_id().unwrap().as_deref(), Some(rotated_id));
        assert!(open_with_archive_key(&other, &key, None).is_err());
        assert!(open_with_archive_key(&other, &rotated_key, None).is_ok());
        let replacement = "new local password";
        assert!(replace_device_key_with_password(&[1; 32], replacement).is_err());
        assert_eq!(device_archive_id().unwrap().as_deref(), Some(rotated_id));
        let password_key = replace_device_key_with_password(&rotated_key, replacement).unwrap();
        assert_eq!(device_archive_id().unwrap(), None);
        assert!(open_with_archive_key(&other, &rotated_key, None).is_err());
        assert_eq!(open(&shared, replacement).unwrap().0, first);
        assert!(open(&other, replacement).is_ok());
        assert!(open_with_archive_key(&other, &password_key, None).is_ok());
    }

    #[test]
    fn device_unlock_key_survives_registration_but_expires_on_master_password_change() {
        let password = "local device password";
        let (first, _, _) = create(&Vault::empty(), password).unwrap();
        let device_key = archive_key(password).unwrap();
        let (second, _, _) = create(&Vault::empty(), password).unwrap();
        assert!(open_with_archive_key(&first, &device_key, None).is_ok());
        assert!(open_with_archive_key(&second, &device_key, None).is_ok());
        change_password(password, "different local password").unwrap();
        assert!(open_with_archive_key(&first, &device_key, None).is_err());
        assert!(open(&first, "different local password").is_ok());
        assert!(open(&second, "different local password").is_ok());
    }
}
