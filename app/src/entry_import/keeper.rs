use super::{
    add_imported_field, add_imported_otp, add_json_field, folder_tag, new_imported_entry,
    ImportSummary,
};
use crate::model::{FieldKind, Vault};
use serde::Deserialize;
use serde_json::{Map, Value};

pub(super) fn matches(document: &Value) -> bool {
    document
        .get("records")
        .and_then(Value::as_array)
        .is_some_and(|records| {
            document.get("shared_folders").is_some_and(Value::is_array)
                || records.iter().any(|record| {
                    record.get("uid").is_some() && record.get("title").is_some_and(Value::is_string)
                })
        })
}

#[derive(Deserialize)]
struct Export {
    records: Vec<Record>,
}

#[derive(Deserialize)]
struct Record {
    title: String,
    #[serde(rename = "$type")]
    kind: Option<String>,
    login: Option<String>,
    password: Option<String>,
    login_url: Option<String>,
    notes: Option<String>,
    custom_fields: Option<Map<String, Value>>,
    folders: Option<Vec<Folder>>,
}

#[derive(Deserialize)]
struct Folder {
    folder: Option<String>,
    shared_folder: Option<String>,
}

pub(super) fn parse(document: Value) -> Result<(Vault, ImportSummary), String> {
    let export: Export = serde_json::from_value(document)
        .map_err(|_| "The Keeper export contains invalid records.")?;
    let mut vault = Vault::empty();
    let mut summary = ImportSummary::default();
    for record in export.records {
        if record.kind.as_deref() == Some("file") {
            summary.attachments += 1;
            continue;
        }
        let mut entry = new_imported_entry(&record.title);
        for folder in record.folders.into_iter().flatten() {
            entry.tags.extend(
                folder
                    .shared_folder
                    .iter()
                    .chain(folder.folder.iter())
                    .map(|name| folder_tag(name)),
            );
        }
        entry.normalize_tags();
        for (label, value, kind) in [
            ("Username", record.login, FieldKind::Text),
            ("Password", record.password, FieldKind::Password),
            ("Website", record.login_url, FieldKind::Url),
            ("Notes", record.notes, FieldKind::Multiline),
        ] {
            add_imported_field(
                &mut entry,
                label,
                value.as_deref().unwrap_or_default(),
                kind,
            );
        }
        for (key, value) in record.custom_fields.into_iter().flatten() {
            let (kind, label) = key
                .strip_prefix('$')
                .and_then(|key| key.split_once(':'))
                .map_or(("", key.as_str()), |(kind, suffix)| {
                    let label = suffix.rsplit_once(':').map_or(suffix, |(label, _)| label);
                    (kind, if label.is_empty() { kind } else { label })
                });
            match kind {
                "oneTimeCode" => {
                    let values = value
                        .as_array()
                        .map(Vec::as_slice)
                        .unwrap_or_else(|| std::slice::from_ref(&value));
                    for value in values {
                        if let Some(value) = value.as_str() {
                            add_imported_otp(&mut entry, label, value, &mut summary);
                        } else {
                            add_json_field(&mut entry, label, value, FieldKind::Secret);
                        }
                    }
                }
                "passkey" => {
                    summary.passkeys += value
                        .as_array()
                        .map_or(usize::from(!value.is_null()), Vec::len)
                }
                "fileRef" => {
                    summary.attachments += value
                        .as_array()
                        .map_or(usize::from(!value.is_null()), Vec::len)
                }
                "url" => add_json_field(&mut entry, label, &value, FieldKind::Url),
                "email" => add_json_field(&mut entry, label, &value, FieldKind::Email),
                "note" | "multiline" => {
                    add_json_field(&mut entry, label, &value, FieldKind::Multiline)
                }
                "text" | "phone" | "name" | "address" => {
                    add_json_field(&mut entry, label, &value, FieldKind::Text)
                }
                "password"
                    if !entry
                        .all_fields()
                        .any(|field| field.kind == FieldKind::Password) =>
                {
                    add_json_field(&mut entry, "Password", &value, FieldKind::Password)
                }
                _ => add_json_field(&mut entry, label, &value, FieldKind::Secret),
            }
        }
        vault.entries.push(entry);
    }
    summary.entries = vault.entries.len();
    Ok((vault, summary))
}
