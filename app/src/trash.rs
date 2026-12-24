use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    backup, crypto,
    model::{self, Entry, Vault},
    vault_file,
};

const MAGIC: &[u8] = b"SIFRTR1";

#[derive(Serialize)]
pub(crate) struct Item {
    pub id: String,
    pub title: String,
}

#[derive(Default, Serialize)]
pub(crate) struct Contents {
    pub items: Vec<Item>,
    pub unreadable: usize,
}

fn directory(vault_id: &str) -> Result<PathBuf, String> {
    if !model::is_uuid(vault_id) {
        return Err("Invalid vault identity.".into());
    }
    let archive = crypto::key_file()?;
    Ok(archive.with_file_name("trash").join(vault_id))
}

fn entry_path(vault_id: &str, id: &str) -> Result<PathBuf, String> {
    let name = format!("{:x}.entry", Sha256::digest(id.as_bytes()));
    Ok(directory(vault_id)?.join(name))
}

fn header(vault_id: &str) -> Vec<u8> {
    [MAGIC, vault_id.as_bytes()].concat()
}

fn decode(bytes: &[u8], vault_id: &str, key: &[u8; 32]) -> Result<Entry, String> {
    let header = header(vault_id);
    if !bytes.starts_with(&header) {
        return Err("This Trash item belongs to a different vault.".into());
    }
    let plain = vault_file::decrypt(bytes, header.len(), key)?;
    serde_json::from_slice(&plain).map_err(|_| "Could not read the Trash item.".into())
}

fn write_record(path: &Path, vault_id: &str, key: &[u8; 32], entry: &Entry) -> Result<(), String> {
    let dir = path.parent().ok_or("Invalid Trash location.")?;
    fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
    let plain =
        Zeroizing::new(serde_json::to_vec(entry).map_err(|_| "Could not prepare the Trash item.")?);
    let bytes = vault_file::encrypt(header(vault_id), key, &plain)?;
    let temporary = dir.join(model::new_id("trash-write"));
    backup::write_new(&temporary, &bytes)?;
    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(temporary);
        return Err(format!("Could not save the Trash item: {error}"));
    }
    Ok(())
}

pub(crate) fn stage(vault_id: &str, key: &[u8; 32], entry: &Entry) -> Result<(), String> {
    let path = entry_path(vault_id, &entry.id)?;
    write_record(&path, vault_id, key, entry)?;
    remove_file(&path.with_extension("rekey"))
}

fn entry_paths(vault_id: &str) -> Result<Vec<PathBuf>, String> {
    let dir = match fs::read_dir(directory(vault_id)?) {
        Ok(dir) => dir,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.to_string()),
    };
    let mut paths = Vec::new();
    for file in dir {
        let path = file.map_err(|error| error.to_string())?.path();
        if path.extension().is_some_and(|ext| ext == "entry") {
            paths.push(path);
        }
    }
    Ok(paths)
}

fn read_record(path: &Path, vault_id: &str, key: &[u8; 32]) -> Result<(Entry, bool), String> {
    let bytes = fs::read(path).map_err(|error| error.to_string())?;
    let (entry, pending) = match decode(&bytes, vault_id, key) {
        Ok(entry) => (entry, false),
        Err(error) => {
            let bytes = fs::read(path.with_extension("rekey")).map_err(|_| error)?;
            (decode(&bytes, vault_id, key)?, true)
        }
    };
    if entry_path(vault_id, &entry.id)? != path {
        return Err("The Trash item changed.".into());
    }
    Ok((entry, pending))
}

pub(crate) fn list(vault: &Vault, key: &[u8; 32]) -> Result<Contents, String> {
    Ok(scan(vault, key)?.0)
}

fn scan(vault: &Vault, key: &[u8; 32]) -> Result<(Contents, Vec<PathBuf>), String> {
    let mut contents = Contents::default();
    let mut unreadable = Vec::new();
    for path in entry_paths(&vault.vault_id)? {
        let Ok((entry, _)) = read_record(&path, &vault.vault_id, key) else {
            unreadable.push(path);
            continue;
        };
        // A staged deletion or completed restore can leave both copies after an interruption.
        if vault.find(&entry.id).is_none() {
            contents.items.push(Item {
                id: entry.id,
                title: entry.title,
            });
        }
    }
    contents.items.sort_by_cached_key(|item| item.title.to_lowercase());
    contents.unreadable = unreadable.len();
    Ok((contents, unreadable))
}

pub(crate) fn empty(vault: &Vault, key: &[u8; 32], readable: usize, unreadable: usize) -> Result<(), String> {
    let (contents, paths) = scan(vault, key)?;
    if contents.items.len() != readable || paths.len() != unreadable {
        return Err("Trash changed. Review it before trying again.".into());
    }
    for path in paths {
        remove_file(&path.with_extension("rekey"))?;
        remove_file(&path)?;
    }
    for item in contents.items {
        remove(&vault.vault_id, &item.id)?;
    }
    Ok(())
}

pub(crate) fn stage_rekey(vault_id: &str, old: &[u8; 32], new: &[u8; 32]) -> Result<Vec<PathBuf>, String> {
    let mut staged = Vec::new();
    for path in entry_paths(vault_id)? {
        let Ok((entry, pending)) = read_record(&path, vault_id, old) else { continue; };
        let next = path.with_extension("rekey");
        if pending {
            fs::rename(&next, &path).map_err(|error| error.to_string())?;
        }
        write_record(&next, vault_id, new, &entry)?;
        staged.push(path);
    }
    Ok(staged)
}

pub(crate) fn read(vault_id: &str, key: &[u8; 32], id: &str) -> Result<Entry, String> {
    let (entry, _) = read_record(&entry_path(vault_id, id)?, vault_id, key)?;
    if entry.id != id {
        return Err("The Trash item changed.".into());
    }
    Ok(entry)
}

pub(crate) fn remove(vault_id: &str, id: &str) -> Result<(), String> {
    let path = entry_path(vault_id, id)?;
    remove_file(&path.with_extension("rekey"))?;
    remove_file(&path)
}

fn remove_file(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Could not remove the Trash item: {error}")),
    }
}

pub(crate) fn clear_vault(vault_id: &str) -> Result<(), String> {
    match fs::remove_dir_all(directory(vault_id)?) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Could not remove this vault’s Trash: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_trash_hides_staged_deletions_and_restored_entries() {
        let mut vault = Vault::empty();
        let other = Vault::empty();
        let key = [29; 32];
        let mut entry = Entry::blank();
        entry.title = "An original title".into();
        vault.upsert(entry.clone());
        stage(&vault.vault_id, &key, &entry).unwrap();
        assert!(list(&vault, &key).unwrap().items.is_empty());
        vault.remove(&entry.id);
        assert!(list(&other, &key).unwrap().items.is_empty());
        assert_eq!(list(&vault, &[30; 32]).unwrap().unreadable, 1);
        assert_eq!(list(&vault, &key).unwrap().items[0].title, entry.title);
        assert_eq!(read(&vault.vault_id, &key, &entry.id).unwrap(), entry);
        vault.upsert(entry.clone());
        assert!(list(&vault, &key).unwrap().items.is_empty());
        remove(&vault.vault_id, &entry.id).unwrap();
        vault.remove(&entry.id);
        assert!(list(&vault, &key).unwrap().items.is_empty());
    }

    #[test]
    fn interrupted_trash_rekey_preserves_readable_items_and_leaves_orphans_in_place() {
        let vault = Vault::empty();
        let entry = Entry::blank();
        let orphan = Entry::blank();
        let (old, new, later) = ([1; 32], [2; 32], [3; 32]);
        stage(&vault.vault_id, &old, &entry).unwrap();
        stage(&vault.vault_id, &[4; 32], &orphan).unwrap();
        let orphan_path = entry_path(&vault.vault_id, &orphan.id).unwrap();
        let original = fs::read(&orphan_path).unwrap();

        assert_eq!(stage_rekey(&vault.vault_id, &old, &new).unwrap().len(), 1);
        let contents = list(&vault, &new).unwrap();
        assert_eq!(contents.unreadable, 1);
        assert_eq!(contents.items[0].id, entry.id);
        assert_eq!(read(&vault.vault_id, &old, &entry.id).unwrap(), entry);

        assert_eq!(stage_rekey(&vault.vault_id, &new, &later).unwrap().len(), 1);
        assert_eq!(read(&vault.vault_id, &new, &entry.id).unwrap(), entry);
        assert_eq!(read(&vault.vault_id, &later, &entry.id).unwrap(), entry);
        assert_eq!(fs::read(orphan_path).unwrap(), original);
        remove(&vault.vault_id, &entry.id).unwrap();
        let contents = list(&vault, &later).unwrap();
        assert!(contents.items.is_empty());
        assert_eq!(contents.unreadable, 1);
        assert!(empty(&vault, &later, 0, 0).is_err());
        assert_eq!(list(&vault, &later).unwrap().unreadable, 1);
        empty(&vault, &later, 0, 1).unwrap();
        assert_eq!(list(&vault, &later).unwrap().unreadable, 0);
    }
}
