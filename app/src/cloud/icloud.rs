use super::{CloudConfig, CloudError, Precondition, RemoteFile, UploadResult, VaultFile};
use serde::Deserialize;

#[derive(Default, Deserialize)]
#[serde(default)]
struct Response {
    account: String,
    files: Vec<VaultFile>,
    revision: String,
    read_only: bool,
}

pub(super) fn account(config: &CloudConfig) -> Result<String, CloudError> {
    let (info, _) = request("account", config, "", None, "")?;
    Ok(info.account)
}

pub(super) fn list(config: &mut CloudConfig) -> Result<Vec<VaultFile>, CloudError> {
    let (info, _) = request("list", config, "", None, "")?;
    config.account_id = info.account;
    Ok(info.files)
}

pub(super) fn download(config: &CloudConfig) -> Result<Option<RemoteFile>, CloudError> {
    let (info, bytes) = request("get", config, "", None, "")?;
    if let Some(bytes) = &bytes {
        let expected = config
            .remote_file_id
            .strip_prefix("vault-")
            .and_then(|id| id.split_once(':'));
        if expected.map(|(id, _)| id) != crate::crypto::vault_id(bytes) {
            return Err(CloudError::other(
                "The iCloud file belongs to a different vault.",
            ));
        }
    }
    Ok(bytes.map(|bytes| RemoteFile {
        bytes,
        revision: info.revision,
        file_id: config.remote_file_id.clone(),
        read_only: info.read_only,
    }))
}

pub(super) fn upload(
    config: &CloudConfig,
    bytes: &[u8],
    precondition: &Precondition,
) -> Result<UploadResult, CloudError> {
    let revision = match precondition {
        Precondition::Create => "",
        Precondition::Match(revision) => revision,
    };
    let (info, _) = request("put", config, revision, Some(bytes), "")?;
    Ok(UploadResult {
        revision: info.revision,
        file_id: config.remote_file_id.clone(),
    })
}

pub(crate) fn join(url: &str, config: &CloudConfig) -> Result<(), CloudError> {
    request("join", config, "", None, url)?;
    Ok(())
}

pub(crate) fn delete_vault(config: &CloudConfig) -> Result<(), CloudError> {
    request("delete", config, "", None, "")?;
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn request(
    _: &str,
    _: &CloudConfig,
    _: &str,
    _: Option<&[u8]>,
    _: &str,
) -> Result<(Response, Option<Vec<u8>>), CloudError> {
    Err(CloudError::unsupported(
        "iCloud sync is available on Apple devices.",
    ))
}

#[cfg(target_os = "macos")]
use native::request;
#[cfg(target_os = "macos")]
pub(crate) use native::{install_invite_handler, show_sharing, take_invite};

#[cfg(target_os = "macos")]
mod native {
    use super::*;
    use std::{
        ffi::{c_char, c_void, CStr, CString},
        slice,
        sync::mpsc,
        time::Duration,
    };

    type Reply = Result<(Response, Option<Vec<u8>>), CloudError>;
    type Complete =
        extern "C" fn(*mut c_void, *const u8, usize, *const u8, usize, isize, *const c_char);

    unsafe extern "C" {
        fn sifra_cloudkit_install_invite_handler();
        fn sifra_cloudkit_take_invite() -> *mut c_char;
        fn sifra_cloudkit_request(
            json: *const u8,
            json_len: usize,
            data: *const u8,
            data_len: usize,
            context: *mut c_void,
            complete: Complete,
        );
        fn sifra_cloudkit_show_sharing(
            account: *const c_char,
            id: *const c_char,
            title: *const c_char,
            context: *mut c_void,
            complete: Complete,
        );
    }

    extern "C" fn complete(
        context: *mut c_void,
        json: *const u8,
        json_len: usize,
        data: *const u8,
        data_len: usize,
        code: isize,
        error: *const c_char,
    ) {
        let tx = unsafe { Box::from_raw(context.cast::<mpsc::Sender<Reply>>()) };
        let response = if code != 0 {
            let message = if error.is_null() {
                "iCloud is unavailable.".to_owned()
            } else {
                unsafe { CStr::from_ptr(error) }
                    .to_string_lossy()
                    .into_owned()
            };
            Err(if code == 1 {
                CloudError::conflict(message)
            } else {
                CloudError::other(message)
            })
        } else {
            let info = if json_len == 0 {
                Ok(Response::default())
            } else {
                serde_json::from_slice(unsafe { slice::from_raw_parts(json, json_len) })
            };
            info.map(|info| {
                let bytes = (data_len > 0)
                    .then(|| unsafe { slice::from_raw_parts(data, data_len) }.to_vec());
                (info, bytes)
            })
            .map_err(|_| CloudError::other("iCloud returned an invalid response."))
        };
        let _ = tx.send(response);
    }

    fn call(start: impl FnOnce(*mut c_void)) -> Reply {
        let (tx, rx) = mpsc::channel::<Reply>();
        start(Box::into_raw(Box::new(tx)).cast());
        rx.recv_timeout(Duration::from_secs(90))
            .map_err(|_| CloudError::network("iCloud is taking too long. Try again."))?
    }

    pub(super) fn request(
        action: &str,
        config: &CloudConfig,
        revision: &str,
        data: Option<&[u8]>,
        url: &str,
    ) -> Reply {
        let json = serde_json::to_vec(&serde_json::json!({
            "action": action, "account": config.account_id, "id": config.remote_file_id,
            "name": config.remote_name, "revision": revision, "url": url,
        }))
        .map_err(|_| CloudError::other("Could not prepare the iCloud request."))?;
        let (bytes, len) = data.map_or((std::ptr::null(), 0), |data| (data.as_ptr(), data.len()));
        call(|context| unsafe {
            sifra_cloudkit_request(json.as_ptr(), json.len(), bytes, len, context, complete);
        })
    }

    pub(crate) fn install_invite_handler() {
        unsafe {
            sifra_cloudkit_install_invite_handler();
        }
    }

    pub(crate) fn take_invite() -> Option<Result<(), String>> {
        let message = unsafe { sifra_cloudkit_take_invite() };
        if message.is_null() {
            return None;
        }
        let result = unsafe { CStr::from_ptr(message) }
            .to_string_lossy()
            .into_owned();
        unsafe {
            libc::free(message.cast());
        }
        Some(if result.is_empty() {
            Ok(())
        } else {
            Err(result)
        })
    }

    pub(crate) fn show_sharing(config: &CloudConfig, title: &str) -> Result<(), CloudError> {
        let account = CString::new(config.account_id.as_str());
        let id = CString::new(config.remote_file_id.as_str());
        let title = CString::new(title);
        let (Ok(account), Ok(id), Ok(title)) = (account, id, title) else {
            return Err(CloudError::other("The iCloud sharing details are invalid."));
        };
        call(|context| unsafe {
            sifra_cloudkit_show_sharing(
                account.as_ptr(),
                id.as_ptr(),
                title.as_ptr(),
                context,
                complete,
            );
        })?;
        Ok(())
    }
}
