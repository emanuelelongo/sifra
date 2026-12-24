use std::collections::BTreeMap;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use bip39::{Language, Mnemonic};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::model::{is_uuid, merge_vault_versions, Vault};

pub(crate) type VaultKey = Zeroizing<[u8; 32]>;
pub(crate) type RecoveryEnvelope = [u8; RECOVERY_LEN];
const VAULT_MAGIC: &[u8] = b"SIFR2BOX";
const V2_AES_256_GCM: u8 = 1;
const RECOVERY_WORDS_24: u8 = 2;
const LOCAL_MAGIC: &[u8] = b"SIFR1KEY";
const DEVICE_MAGIC: &[u8] = b"SIFR1DEV";
const UUID_LEN: usize = 36;
const TAG_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const RECOVERY_LEN: usize = NONCE_LEN + 32 + TAG_LEN;
const VAULT_HEADER: usize = VAULT_MAGIC.len() + UUID_LEN + 1;
const KEY_ID_LEN: usize = 16;
const RECOVERY_OFFSET: usize = VAULT_HEADER + KEY_ID_LEN;
pub(crate) const KEY_CHANGED: &str =
    "The vault key changed. Use its Recovery Words or pair with a device that can open it.";
pub(crate) const VAULT_IDENTITY_PREFIX: usize = RECOVERY_OFFSET + 1 + RECOVERY_LEN + NONCE_LEN + TAG_LEN;
const LOCAL_HEADER: usize = LOCAL_MAGIC.len() + 16;
const LOCAL_RECORD: usize = UUID_LEN + 32;
const MAX_LOCAL_KEYS: usize = 4096;

pub(crate) fn derive_key(password: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    let params = Params::new(64 * 1024, 3, 1, Some(32)).expect("valid Argon2id parameters");
    let mut key = [0; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|_| "Could not derive the vault key.")?;
    Ok(key)
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut bytes = [0; N];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| "Could not obtain secure randomness.")?;
    Ok(bytes)
}

pub(crate) fn encrypt(mut header: Vec<u8>, key: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>, String> {
    let nonce = random::<NONCE_LEN>()?;
    let encrypted = Aes256Gcm::new(key.into())
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plain,
                aad: &header,
            },
        )
        .map_err(|_| "Could not encrypt Sifra data.")?;
    header.extend_from_slice(&nonce);
    header.extend_from_slice(&encrypted);
    Ok(header)
}

pub(crate) fn decrypt(bytes: &[u8], header_len: usize, key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, String> {
    if bytes.len() < header_len + NONCE_LEN + TAG_LEN {
        return Err("Incomplete Sifra data.".into());
    }
    let (header, sealed) = bytes.split_at(header_len);
    let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
    Aes256Gcm::new(key.into())
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: header,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| "Sifra data could not be authenticated.".into())
}

pub(crate) fn create(vault: &Vault) -> Result<(Vec<u8>, VaultKey), String> {
    let key = Zeroizing::new(random()?);
    Ok((seal(vault, &key, None)?, key))
}

pub(crate) fn seal(
    vault: &Vault,
    key: &[u8; 32],
    recovery: Option<&RecoveryEnvelope>,
) -> Result<Vec<u8>, String> {
    if vault.schema != 1 || !is_uuid(&vault.vault_id) {
        return Err("Invalid vault identity or format.".into());
    }
    let mut header = VAULT_MAGIC.to_vec();
    header.extend_from_slice(vault.vault_id.as_bytes());
    header.push(V2_AES_256_GCM);
    header.extend_from_slice(&key_id(&vault.vault_id, key));
    header.push(if recovery.is_some() { RECOVERY_WORDS_24 } else { 0 });
    if let Some(recovery) = recovery {
        header.extend_from_slice(recovery);
    }
    let plain =
        Zeroizing::new(serde_json::to_vec(vault).map_err(|_| "Could not encode the vault.")?);
    encrypt(header, key, &plain)
}

struct VaultHeader<'a> {
    id: &'a str,
    recovery: Option<&'a RecoveryEnvelope>,
    authenticated_len: usize,
    key_id: &'a [u8],
}

fn parse_header(bytes: &[u8]) -> Result<VaultHeader<'_>, String> {
    if !bytes.starts_with(VAULT_MAGIC) {
        return Err("Unsupported Sifra vault format.".into());
    }
    let envelope_offset = RECOVERY_OFFSET + 1;
    if bytes.len() < envelope_offset + NONCE_LEN + TAG_LEN {
        return Err("Incomplete Sifra vault.".into());
    }
    if bytes[VAULT_HEADER - 1] != V2_AES_256_GCM {
        return Err("Unsupported vault encryption profile. Update Sifra to open this vault.".into());
    }
    let key_id = &bytes[VAULT_HEADER..RECOVERY_OFFSET];
    let id = std::str::from_utf8(&bytes[VAULT_MAGIC.len()..VAULT_HEADER - 1])
        .ok()
        .filter(|id| is_uuid(id))
        .ok_or("Invalid vault identity.")?;
    let authenticated_len = match bytes[RECOVERY_OFFSET] {
        0 => envelope_offset,
        RECOVERY_WORDS_24 => envelope_offset + RECOVERY_LEN,
        _ => return Err("Unsupported vault recovery profile.".into()),
    };
    if bytes.len() < authenticated_len + NONCE_LEN + TAG_LEN {
        return Err("Invalid vault recovery envelope.".into());
    }
    let recovery = if authenticated_len == envelope_offset {
        None
    } else {
        Some(bytes[envelope_offset..authenticated_len].try_into().unwrap())
    };
    Ok(VaultHeader { id, recovery, authenticated_len, key_id })
}

pub(crate) fn header(bytes: &[u8]) -> Result<(&str, Option<&RecoveryEnvelope>), String> {
    let header = parse_header(bytes)?;
    Ok((header.id, header.recovery))
}

pub(crate) fn has_different_key(bytes: &[u8], key: &[u8; 32]) -> Result<bool, String> {
    let header = parse_header(bytes)?;
    Ok(header.key_id != key_id(header.id, key))
}

pub(crate) fn open(bytes: &[u8], key: &[u8; 32]) -> Result<Vault, String> {
    let header = parse_header(bytes)?;
    if header.key_id != key_id(header.id, key) {
        return Err(KEY_CHANGED.into());
    }
    let plain = decrypt(bytes, header.authenticated_len, key)?;
    let mut vault: Vault =
        serde_json::from_slice(&plain).map_err(|_| "Could not read the vault.")?;
    if vault.schema != 1 || vault.vault_id != header.id {
        return Err("Invalid vault identity or format.".into());
    }
    vault.recovery = header.recovery.copied();
    Ok(vault)
}

fn key_id(id: &str, key: &[u8; 32]) -> [u8; KEY_ID_LEN] {
    let mut digest = Sha256::new();
    digest.update(b"Sifra V2 vault key identity");
    digest.update(id.as_bytes());
    digest.update(key);
    digest.finalize()[..KEY_ID_LEN].try_into().unwrap()
}

pub(crate) fn rotate(
    bytes: &[u8], old_key: &[u8; 32], words: Option<&str>, reuse: bool,
) -> Result<(Vec<u8>, VaultKey), String> {
    let vault = open(bytes, old_key)?;
    if reuse {
        RecoverySecret::verify(bytes, words.ok_or("Enter this vault's current Recovery Words.")?)?;
    }
    let key = Zeroizing::new(random()?);
    let sealed = match words {
        Some(words) => RecoverySecret::parse(words)?.wrap(&vault, &key)?,
        None if vault.recovery.is_none() => seal(&vault, &key, None)?,
        None => return Err("Keep or replace this vault's Recovery Words before rotating its key.".into()),
    };
    Ok((sealed, key))
}

pub(crate) fn merge_remote(
    base: &[u8],
    local: &[u8],
    remote: &[u8],
    key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let base_vault = open(base, key)?;
    let local_vault = open(local, key)?;
    let remote_vault = open(remote, key)?;
    if base_vault.vault_id != local_vault.vault_id || base_vault.vault_id != remote_vault.vault_id {
        return Err("The synchronized file belongs to a different vault.".into());
    }

    let local_recovery = local_vault.recovery;
    let remote_recovery = remote_vault.recovery;
    let base_recovery = base_vault.recovery;
    if local_recovery != remote_recovery && local_recovery != base_recovery && remote_recovery != base_recovery {
        return Err("Vault recovery changed on both devices. Resolve the recovery conflict before syncing.".into());
    }
    let merged = merge_vault_versions(&base_vault, &local_vault, &remote_vault);
    let recovery = merged.recovery.as_ref();

    if merged == remote_vault {
        return Ok(remote.to_vec());
    }
    if merged == local_vault {
        return Ok(local.to_vec());
    }
    seal(&merged, key, recovery)
}

pub(crate) fn merge_rekeyed(
    baseline: Option<&[u8]>, local: &[u8], remote: &[u8], old_key: &[u8; 32],
    new_key: &[u8; 32], read_only: bool,
) -> Result<Vec<u8>, String> {
    let local = open(local, old_key)?;
    let remote_vault = open(remote, new_key)?;
    if local.vault_id != remote_vault.vault_id {
        return Err("The synchronized file belongs to a different vault.".into());
    }
    if local.entries == remote_vault.entries {
        return Ok(remote.to_vec());
    }
    let base = baseline.and_then(|bytes| open(bytes, old_key).ok())
        .filter(|base| base.vault_id == local.vault_id)
        .ok_or("The last synchronized copy is unavailable. The local and cloud copies were kept.")?;
    if base.entries == local.entries {
        return Ok(remote.to_vec());
    }
    let merged = merge_vault_versions(&base, &local, &remote_vault);
    if merged.entries == remote_vault.entries {
        return Ok(remote.to_vec());
    }
    if read_only {
        return Err("This vault is read-only. The local edits and cloud copy were kept.".into());
    }
    let mut updated = remote_vault;
    updated.entries = merged.entries;
    seal(&updated, new_key, updated.recovery.as_ref())
}

pub(crate) const RECOVERY_QR_PREFIX: &str = "sifra:recovery:1:";

pub(crate) fn recovery_words_from_qr(code: &str) -> Result<&str, String> {
    let words = code.strip_prefix(RECOVERY_QR_PREFIX).ok_or("Choose a Sifra Recovery Words QR code.")?;
    RecoverySecret::parse(words)?;
    Ok(words)
}

pub(crate) struct RecoverySecret(Zeroizing<[u8; 32]>);

impl RecoverySecret {
    pub(crate) fn verify(bytes: &[u8], words: &str) -> Result<(), String> {
        if header(bytes)?.1.is_none() {
            return Err("This vault has no Recovery Words set up.".into());
        }
        Self::parse(words)?.recover(bytes).map(|_| ())
    }

    pub(crate) fn generate() -> Result<Self, String> {
        Ok(Self(Zeroizing::new(random()?)))
    }

    pub(crate) fn parse(words: &str) -> Result<Self, String> {
        if words.len() > 512 || words.split_whitespace().count() != 24 {
            return Err("Enter 24 Recovery Words.".into());
        }
        let phrase = Zeroizing::new(
            Mnemonic::parse_in_normalized(Language::English, words)
                .map_err(|_| "Invalid Recovery Words.")?,
        );
        let (entropy, _) = phrase.to_entropy_array();
        let entropy = Zeroizing::new(entropy);
        let mut secret = Zeroizing::new([0; 32]);
        secret.copy_from_slice(&entropy[..32]);
        Ok(Self(secret))
    }

    pub(crate) fn words(&self) -> Zeroizing<String> {
        let phrase = Zeroizing::new(Mnemonic::from_entropy(self.0.as_ref()).unwrap());
        Zeroizing::new(phrase.to_string())
    }

    fn key(&self, id: &str) -> VaultKey {
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(b"Sifra V2 recovery"), self.0.as_ref())
            .expand(id.as_bytes(), key.as_mut())
            .expect("32-byte HKDF output");
        key
    }

    pub(crate) fn protect(&self, bytes: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, String> {
        let vault = open(bytes, key)?;
        if header(bytes)?.1.is_some() {
            self.recover(bytes)?;
            return Ok(bytes.to_vec());
        }
        self.wrap(&vault, key)
    }

    fn wrap(&self, vault: &Vault, key: &[u8; 32]) -> Result<Vec<u8>, String> {
        let wrapping_key = self.key(&vault.vault_id);
        let id = vault.vault_id.as_bytes();
        let envelope = encrypt(id.to_vec(), &wrapping_key, key)?;
        let envelope = envelope[id.len()..].try_into().unwrap();
        seal(vault, key, Some(envelope))
    }

    pub(crate) fn recover(&self, bytes: &[u8]) -> Result<VaultKey, String> {
        let header = parse_header(bytes)?;
        let id = header.id;
        let envelope = header.recovery.ok_or("Recovery is unavailable for this vault.")?;
        let mut wrapped = id.as_bytes().to_vec();
        wrapped.extend_from_slice(envelope);
        let plain = decrypt(&wrapped, id.len(), &self.key(id))
            .map_err(|_| "Recovery Words do not open this vault.")?;
        let key = Zeroizing::new(
            plain
                .as_slice()
                .try_into()
                .map_err(|_| "Invalid vault key.")?,
        );
        open(bytes, &key)?;
        Ok(key)
    }
}

fn staged_vault_key_id(id: &str) -> String {
    // Vault files only accept UUIDs. The archive uses a reserved separator for the staged key.
    let mut staged = id.to_owned();
    staged.replace_range(8..9, "!");
    staged
}

#[derive(Default)]
pub(crate) struct LocalKeys(BTreeMap<String, VaultKey>);

impl LocalKeys {
    pub(crate) fn add(&mut self, bytes: &[u8], key: VaultKey) -> Result<(), String> {
        let vault = open(bytes, &key)?;
        if self.0.len() >= MAX_LOCAL_KEYS && !self.0.contains_key(&vault.vault_id) {
            return Err("Too many registered vaults.".into());
        }
        self.0.remove(&staged_vault_key_id(&vault.vault_id));
        self.0.insert(vault.vault_id, key);
        Ok(())
    }

    pub(crate) fn unlock<'a>(&'a self, bytes: &[u8]) -> Result<(Vault, &'a VaultKey), String> {
        let (id, _) = header(bytes)?;
        let staged = staged_vault_key_id(id);
        let mut failure = "Add this vault to this device first.".to_owned();
        for candidate in [id, staged.as_str()] {
            if let Some(key) = self.0.get(candidate) {
                match open(bytes, key) {
                    Ok(vault) => return Ok((vault, key)),
                    Err(error) => failure = error,
                }
            }
        }
        Err(failure)
    }

    pub(crate) fn stage(&mut self, id: &str, old: VaultKey, new: VaultKey) -> Result<(), String> {
        let staged = staged_vault_key_id(id);
        let slots = usize::from(!self.0.contains_key(id)) + usize::from(!self.0.contains_key(&staged));
        if self.0.len() + slots > MAX_LOCAL_KEYS {
            return Err("Too many registered vaults.".into());
        }
        self.0.insert(id.into(), old);
        self.0.insert(staged, new);
        Ok(())
    }

    pub(crate) fn remove(&mut self, id: &str) {
        self.0.remove(id);
        self.0.remove(&staged_vault_key_id(id));
    }

    pub(crate) fn encode(&self, password: &str) -> Result<Vec<u8>, String> {
        if password.chars().count() < 8 {
            return Err("Use at least 8 characters for the master password.".into());
        }
        let salt = random::<16>()?;
        let key = Zeroizing::new(derive_key(password, &salt)?);
        self.encode_with_key(&salt, &key)
    }

    pub(crate) fn encode_with_key(
        &self,
        salt: &[u8; 16],
        key: &[u8; 32],
    ) -> Result<Vec<u8>, String> {
        self.encode_archive(LOCAL_MAGIC, salt, key)
    }

    pub(crate) fn encode_device(&self, id: &[u8; 16], key: &[u8; 32]) -> Result<Vec<u8>, String> {
        self.encode_archive(DEVICE_MAGIC, id, key)
    }

    fn encode_archive(
        &self,
        magic: &[u8],
        id: &[u8; 16],
        key: &[u8; 32],
    ) -> Result<Vec<u8>, String> {
        let mut header = magic.to_vec();
        header.extend_from_slice(id);
        let mut plain = Zeroizing::new(Vec::with_capacity(self.0.len() * LOCAL_RECORD));
        for (id, key) in &self.0 {
            plain.extend_from_slice(id.as_bytes());
            plain.extend_from_slice(key.as_ref());
        }
        encrypt(header, key, &plain)
    }

    pub(crate) fn archive_salt(bytes: &[u8]) -> Result<&[u8; 16], String> {
        if !bytes.starts_with(LOCAL_MAGIC) && !bytes.starts_with(DEVICE_MAGIC)
            || !(LOCAL_HEADER + NONCE_LEN + TAG_LEN
                ..=LOCAL_HEADER + NONCE_LEN + TAG_LEN + MAX_LOCAL_KEYS * LOCAL_RECORD)
                .contains(&bytes.len())
        {
            return Err("Invalid local vault key archive.".into());
        }
        Ok(bytes[LOCAL_MAGIC.len()..LOCAL_HEADER].try_into().unwrap())
    }

    pub(crate) fn device_id(header: &[u8]) -> Result<Option<&[u8; 16]>, String> {
        if header.len() < LOCAL_HEADER {
            return Err("Invalid local vault key archive.".into());
        }
        if header.starts_with(DEVICE_MAGIC) {
            return Ok(Some(
                header[DEVICE_MAGIC.len()..LOCAL_HEADER].try_into().unwrap(),
            ));
        }
        if header.starts_with(LOCAL_MAGIC) {
            return Ok(None);
        }
        Err("Invalid local vault key archive.".into())
    }

    pub(crate) fn password_salt(bytes: &[u8]) -> Result<&[u8; 16], String> {
        if Self::device_id(bytes)?.is_some() {
            return Err("Use device authentication to unlock Sifra.".into());
        }
        Self::archive_salt(bytes)
    }

    pub(crate) fn decode(bytes: &[u8], password: &str) -> Result<Self, String> {
        let key = Zeroizing::new(derive_key(password, Self::password_salt(bytes)?)?);
        Self::decode_with_key(bytes, &key)
    }

    pub(crate) fn decode_with_key(bytes: &[u8], key: &[u8; 32]) -> Result<Self, String> {
        Self::archive_salt(bytes)?;
        let plain = decrypt(bytes, LOCAL_HEADER, key)
            .map_err(|_| "Wrong master password or damaged local vault key archive.")?;
        let records = plain.chunks_exact(LOCAL_RECORD);
        if !records.remainder().is_empty() {
            return Err("Invalid local vault key archive.".into());
        }
        let mut keys = BTreeMap::new();
        for record in records {
            let (id, key) = record.split_at(UUID_LEN);
            let id = std::str::from_utf8(id)
                .ok()
                .filter(|id| is_uuid(id) || (id.as_bytes().get(8) == Some(&b'!')
                    && is_uuid(&id.replacen('!', "-", 1))))
                .ok_or("Invalid vault identity.")?;
            if keys
                .insert(id.to_owned(), Zeroizing::new(key.try_into().unwrap()))
                .is_some()
            {
                return Err("Duplicate vault identity.".into());
            }
        }
        Ok(Self(keys))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_pre_release_vault_magic() {
        let (mut bytes, key) = create(&Vault::empty()).unwrap();
        bytes[..8].copy_from_slice(b"SIFRVLT1");
        assert!(header(&bytes).is_err());
        assert!(open(&bytes, &key).is_err());
    }

    #[test]
    fn password_change_rewraps_local_keys_without_touching_independent_vaults() {
        let first = Vault::empty();
        let second = Vault::empty();
        let (first_bytes, first_key) = create(&first).unwrap();
        let (second_bytes, second_key) = create(&second).unwrap();
        assert_ne!(*first_key, *second_key);
        assert!(open(&first_bytes, &second_key).is_err());
        let mut keys = LocalKeys::default();
        keys.add(&first_bytes, first_key).unwrap();
        keys.add(&second_bytes, second_key).unwrap();
        let original = keys.encode("old local password").unwrap();
        let keys = LocalKeys::decode(&original, "old local password").unwrap();
        let updated = keys.encode("new local password").unwrap();
        assert!(LocalKeys::decode(&updated, "old local password").is_err());
        let mut keys = LocalKeys::decode(&updated, "new local password").unwrap();
        assert_eq!(keys.unlock(&first_bytes).unwrap().0, first);
        assert_eq!(keys.unlock(&second_bytes).unwrap().0, second);
        keys.remove(&first.vault_id);
        assert!(keys.unlock(&first_bytes).is_err());
    }

    #[test]
    fn recovery_words_recover_only_the_matching_authenticated_vault() {
        let (bytes, key) = create(&Vault::empty()).unwrap();
        let secret = RecoverySecret::generate().unwrap();
        let words = secret.words();
        let restored = RecoverySecret::parse(&words).unwrap();
        assert!(restored.recover(&bytes).is_err());
        assert_eq!(
            RecoverySecret::verify(&bytes, &words).unwrap_err(),
            "This vault has no Recovery Words set up."
        );
        let mut protected = restored.protect(&bytes, &key).unwrap();
        assert_eq!(*restored.recover(&protected).unwrap(), *key);
        assert!(RecoverySecret::verify(&protected, &words).is_ok());
        let wrong_words = RecoverySecret::generate().unwrap().words();
        assert_eq!(
            RecoverySecret::verify(&protected, &wrong_words).unwrap_err(),
            "Recovery Words do not open this vault."
        );
        assert_eq!(restored.protect(&protected, &key).unwrap(), protected);
        protected[VAULT_HEADER] ^= 1;
        assert!(open(&protected, &key).is_err());
        assert!(RecoverySecret::verify(&protected, &words).is_err());
    }

    #[test]
    fn rejects_retired_vault_and_recovery_formats() {
        let (bytes, key) = create(&Vault::empty()).unwrap();
        let secret = RecoverySecret::generate().unwrap();
        let mut protected = secret.protect(&bytes, &key).unwrap();
        assert_eq!(protected[RECOVERY_OFFSET], RECOVERY_WORDS_24);
        let words = secret.words();
        assert!(recovery_words_from_qr(&format!("{RECOVERY_QR_PREFIX}{}", words.as_str())).is_ok());
        assert!(recovery_words_from_qr(&format!("kivo:recovery:1:{}", words.as_str())).is_err());
        let legacy = Mnemonic::from_entropy(&[0; 16]).unwrap().to_string();
        assert!(RecoverySecret::parse(&legacy).is_err());
        protected[RECOVERY_OFFSET] = 1;
        assert!(header(&protected).is_err());
        protected[..VAULT_MAGIC.len()].copy_from_slice(b"SIFR1BOX");
        assert!(header(&protected).is_err());
    }

    #[test]
    fn rotation_merges_offline_edits_only_when_both_generations_authenticate() {
        let (base, old_key) = create(&Vault::empty()).unwrap();
        let old_words = RecoverySecret::generate().unwrap();
        let base = old_words.protect(&base, &old_key).unwrap();
        let words = RecoverySecret::generate().unwrap().words();
        assert_eq!(words.split_whitespace().count(), 24);
        assert!(rotate(&base, &old_key, Some(&words), true).is_err());
        let (reused, reused_key) = rotate(&base, &old_key, Some(&old_words.words()), true).unwrap();
        assert_eq!(*old_words.recover(&reused).unwrap(), *reused_key);
        let (remote, new_key) = rotate(&base, &old_key, Some(&words), false).unwrap();
        assert!(has_different_key(&remote, &old_key).unwrap());
        assert_eq!(open(&remote, &old_key).unwrap_err(), KEY_CHANGED);
        assert!(old_words.recover(&remote).is_err());
        assert_eq!(*RecoverySecret::parse(&words).unwrap().recover(&remote).unwrap(), *new_key);

        let edit = |bytes, key, title: &str| {
            let mut vault = open(bytes, key).unwrap();
            let mut entry = crate::model::Entry::blank();
            entry.title = title.into();
            vault.upsert(entry);
            seal(&vault, key, vault.recovery.as_ref()).unwrap()
        };
        let local = edit(&base, &old_key, "Offline edit");
        let remote = edit(&remote, &new_key, "Cloud edit");
        assert!(merge_rekeyed(None, &local, &remote, &old_key, &new_key, false).is_err());
        assert!(merge_rekeyed(Some(&base), &local, &remote, &old_key, &new_key, true).is_err());
        assert_eq!(merge_rekeyed(Some(&base), &base, &remote, &old_key, &new_key, true).unwrap(), remote);
        let merged = merge_rekeyed(Some(&base), &local, &remote, &old_key, &new_key, false).unwrap();
        let vault = open(&merged, &new_key).unwrap();
        assert_eq!(vault.recovery, header(&remote).unwrap().1.copied());
        assert_eq!(vault.entries.iter().map(|entry| entry.title.as_str()).collect::<Vec<_>>(),
                   ["Offline edit", "Cloud edit"]);
        let mut tampered = remote;
        tampered[VAULT_HEADER - 1] = 99;
        assert!(open(&tampered, &new_key).unwrap_err().contains("Update Sifra"));
        assert!(merge_rekeyed(Some(&base), &local, &tampered, &old_key, &new_key, false).is_err());
    }

    #[test]
    fn sync_preserves_a_recovery_change_and_concurrent_entry_edits() {
        let mut vault = Vault::empty();
        let (base, key) = create(&vault).unwrap();
        let secret = RecoverySecret::generate().unwrap();
        let remote = secret.protect(&base, &key).unwrap();
        let mut entry = crate::model::Entry::blank();
        entry.title = "Local edit".into();
        vault.upsert(entry);
        let local = seal(&vault, &key, None).unwrap();

        let merged = merge_remote(&base, &local, &remote, &key).unwrap();
        let recovered = secret.recover(&merged).unwrap();
        vault.recovery = header(&remote).unwrap().1.copied();
        assert_eq!(open(&merged, &recovered).unwrap(), vault);
        let competing = RecoverySecret::generate()
            .unwrap()
            .protect(&local, &key)
            .unwrap();
        assert!(merge_remote(&base, &competing, &remote, &key).is_err());
    }
}
