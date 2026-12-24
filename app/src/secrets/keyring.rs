use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::ptr::null;
use std::sync::LazyLock;

use data_encoding::HEXLOWER;
use libloading::Library;
use zeroize::Zeroizing;

use crate::vault_file::VaultKey;

// Load once so password-only installations can run without libsecret.
static LIBSECRET: LazyLock<Result<Library, libloading::Error>> =
    LazyLock::new(|| unsafe { Library::new("libsecret-1.so.0") });

pub(super) fn available() -> bool {
    LIBSECRET.is_ok()
}

fn with_schema<T>(
    id: &str,
    operation: impl FnOnce(&Library, *const c_void, *const c_char) -> Result<T, String>,
) -> Result<T, String> {
    let library = LIBSECRET
        .as_ref()
        .map_err(|_| "The system keyring is unavailable. Install libsecret to use it.")?;
    let id = CString::new(id).map_err(|_| "Invalid device key identifier.")?;
    unsafe {
        let new = library
            .get::<unsafe extern "C" fn(*const c_char, c_int, ...) -> *mut c_void>(
                b"secret_schema_new",
            )
            .map_err(|error| error.to_string())?;
        let unref = library
            .get::<unsafe extern "C" fn(*mut c_void)>(b"secret_schema_unref")
            .map_err(|error| error.to_string())?;
        // SECRET_SCHEMA_NONE and SECRET_SCHEMA_ATTRIBUTE_STRING are both zero.
        let schema = new(
            c"com.sifra.VaultUnlock".as_ptr(),
            0,
            c"archive".as_ptr(),
            0 as c_int,
            null::<c_char>(),
        );
        if schema.is_null() {
            return Err("Could not initialize the system keyring.".into());
        }
        let result = operation(library, schema, id.as_ptr());
        unref(schema);
        result
    }
}

pub(super) fn store(id: &str, key: &[u8; 32]) -> Result<(), String> {
    let mut encoded = Zeroizing::new([0; 65]);
    HEXLOWER.encode_mut(key, &mut encoded[..64]);
    with_schema(id, |library, schema, id| unsafe {
        let store = library
            .get::<unsafe extern "C" fn(
                *const c_void,
                *const c_char,
                *const c_char,
                *const c_char,
                *const c_void,
                *const c_void,
                ...
            ) -> c_int>(b"secret_password_store_sync")
            .map_err(|error| error.to_string())?;
        let stored = store(
            schema,
            null(),
            c"Sifra vault unlock".as_ptr(),
            encoded.as_ptr().cast(),
            null(),
            null(),
            c"archive".as_ptr(),
            id,
            null::<c_char>(),
        );
        if stored != 0 {
            Ok(())
        } else {
            Err("Could not save the key in the system keyring. Unlock the keyring or define a master password.".into())
        }
    })
}

pub(crate) fn load_keychain_archive(id: &str) -> Result<VaultKey, String> {
    with_schema(id, |library, schema, id| unsafe {
        let lookup =
            library
                .get::<unsafe extern "C" fn(
                    *const c_void,
                    *const c_void,
                    *const c_void,
                    ...
                ) -> *mut c_char>(b"secret_password_lookup_sync")
                .map_err(|error| error.to_string())?;
        let free = library
            .get::<unsafe extern "C" fn(*mut c_char)>(b"secret_password_free")
            .map_err(|error| error.to_string())?;
        let encoded = lookup(
            schema,
            null(),
            null(),
            c"archive".as_ptr(),
            id,
            null::<c_char>(),
        );
        if encoded.is_null() {
            return Err(
                "Could not load the key from the system keyring. Unlock the keyring and try again."
                    .into(),
            );
        }
        let mut key = Zeroizing::new([0; 32]);
        let bytes = CStr::from_ptr(encoded).to_bytes();
        let valid = bytes.len() == 64 && HEXLOWER.decode_mut(bytes, key.as_mut()).is_ok();
        free(encoded);
        if valid {
            Ok(key)
        } else {
            Err("Invalid system keyring key.".into())
        }
    })
}

pub(crate) fn delete_keychain_archive(id: &str) -> Result<(), String> {
    with_schema(id, |library, schema, id| unsafe {
        let clear = library
            .get::<unsafe extern "C" fn(*const c_void, *const c_void, *const c_void, ...) -> c_int>(
                b"secret_password_clear_sync",
            )
            .map_err(|error| error.to_string())?;
        if clear(
            schema,
            null(),
            null(),
            c"archive".as_ptr(),
            id,
            null::<c_char>(),
        ) != 0
        {
            Ok(())
        } else {
            Err("Could not remove the old key from the system keyring.".into())
        }
    })
}

#[cfg(test)]
#[test]
#[ignore = "requires an unlocked Secret Service keyring"]
fn paired_vault_unlocks_from_the_system_keyring() -> Result<(), String> {
    use crate::{crypto, model::Vault, pairing, vault_file};

    let vault = Vault::empty();
    let (bytes, source_key) = vault_file::create(&vault)?;
    let mut device = pairing::Pairing::start_with_profile(&bytes, 0, false)?;
    let response = pairing::reply(&device.request(), &bytes, &source_key)?;
    let paired_key = device.accept(&response, &bytes, 1)?;

    let first_key = super::use_keychain_archive(None, true)?;
    let id = crypto::device_archive_id()?.ok_or("Missing device archive")?;
    let result = (|| {
        crypto::enroll_paired_with_archive_key(&bytes, paired_key, &first_key)?;
        drop(first_key);
        let key = super::use_keychain_archive(None, true)?;
        let (opened, _, _) = crypto::open_with_archive_key(&bytes, &key, None)?;
        if opened != vault {
            return Err("The keyring archive opened a different vault.".into());
        }
        Ok(())
    })();
    let cleanup = delete_keychain_archive(&id);
    result.and(cleanup)
}
