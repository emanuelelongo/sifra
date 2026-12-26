use super::{
    add_imported_field, add_imported_otp, add_json_field, folder_tag, new_imported_entry,
    ImportSummary,
};
use crate::model::{FieldKind, Vault};
use serde::Deserialize;
use serde_json::{Map, Value};

pub(super) fn matches(document: &Value) -> bool {
    document.get("encrypted").and_then(Value::as_bool) == Some(true)
        && (document.get("data").is_some() || document.get("items").is_some())
        || document.get("items").is_some_and(Value::is_array)
            && ["folders", "collections"]
                .iter()
                .any(|key| document.get(key).is_some_and(Value::is_array))
            && document["items"].as_array().is_some_and(|items| {
                items.is_empty()
                    || items.iter().any(|item| {
                        item.get("type").is_some_and(Value::is_number)
                            && item.get("name").is_some_and(Value::is_string)
                    })
            })
}

#[derive(Deserialize)]
struct Export {
    items: Vec<Item>,
    #[serde(default)]
    folders: Vec<NamedGroup>,
    #[serde(default)]
    collections: Vec<NamedGroup>,
}

#[derive(Deserialize)]
struct NamedGroup {
    id: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    name: String,
    #[serde(default)]
    favorite: bool,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    folder_id: Option<String>,
    #[serde(default)]
    collection_ids: Option<Vec<Option<String>>>,
    #[serde(default)]
    creation_date: Option<String>,
    #[serde(default)]
    revision_date: Option<String>,
    #[serde(default)]
    deleted_date: Option<String>,
    #[serde(default)]
    archived_date: Option<String>,
    #[serde(default)]
    login: Option<Login>,
    #[serde(default)]
    card: Option<Map<String, Value>>,
    #[serde(default)]
    identity: Option<Map<String, Value>>,
    #[serde(default)]
    ssh_key: Option<Map<String, Value>>,
    #[serde(default)]
    fields: Option<Vec<CustomField>>,
    #[serde(default)]
    password_history: Option<Vec<serde::de::IgnoredAny>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Login {
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
    uris: Option<Vec<Website>>,
    fido2_credentials: Option<Vec<serde::de::IgnoredAny>>,
}

#[derive(Deserialize)]
struct Website {
    uri: Option<String>,
    #[serde(rename = "match")]
    match_rule: Option<u8>,
}

#[derive(Deserialize)]
struct CustomField {
    name: Option<String>,
    value: Option<String>,
    #[serde(rename = "type")]
    kind: u8,
}

pub(super) fn parse(document: Value) -> Result<(Vault, ImportSummary), String> {
    if document.get("encrypted").and_then(Value::as_bool) == Some(true) {
        return Err("Export an unencrypted Bitwarden JSON file.".into());
    }
    let export: Export = serde_json::from_value(document)
        .map_err(|_| "The Bitwarden export contains invalid items or groups.")?;
    let tags: std::collections::HashMap<_, _> = export
        .folders
        .into_iter()
        .chain(export.collections)
        .map(|group| (group.id, folder_tag(&group.name)))
        .collect();
    let mut vault = Vault::empty();
    let mut summary = ImportSummary::default();
    for item in export.items {
        if item.deleted_date.is_some() {
            summary.trashed += 1;
            continue;
        }
        let mut entry = new_imported_entry(&item.name);
        entry.favorite = item.favorite;
        entry.tags = item
            .folder_id
            .into_iter()
            .chain(item.collection_ids.into_iter().flatten().flatten())
            .filter_map(|id| tags.get(&id).cloned())
            .collect();
        if item.archived_date.is_some() {
            entry.tags.push("archived".into());
        }
        entry.normalize_tags();
        let parse_date = |date: Option<String>| {
            date.and_then(|date| chrono::DateTime::parse_from_rfc3339(&date).ok())
                .map(|date| date.timestamp())
        };
        entry.created_at = parse_date(item.creation_date).unwrap_or(entry.created_at);
        entry.updated_at = parse_date(item.revision_date).unwrap_or(entry.created_at);
        entry.last_used = entry.updated_at;
        if let Some(login) = item.login {
            add_imported_field(
                &mut entry,
                "Username",
                login.username.as_deref().unwrap_or_default(),
                FieldKind::Text,
            );
            add_imported_field(
                &mut entry,
                "Password",
                login.password.as_deref().unwrap_or_default(),
                FieldKind::Password,
            );
            for website in login.uris.into_iter().flatten() {
                let kind = if matches!(website.match_rule, None | Some(0 | 1)) {
                    FieldKind::Url
                } else {
                    FieldKind::Text
                };
                add_imported_field(
                    &mut entry,
                    "Website",
                    website.uri.as_deref().unwrap_or_default(),
                    kind,
                );
            }
            add_imported_otp(
                &mut entry,
                "One-time code",
                login.totp.as_deref().unwrap_or_default(),
                &mut summary,
            );
            summary.passkeys += login.fido2_credentials.map_or(0, |keys| keys.len());
        }
        add_imported_field(
            &mut entry,
            "Notes",
            item.notes.as_deref().unwrap_or_default(),
            FieldKind::Multiline,
        );
        for (fields, sensitive) in [
            (item.card, true),
            (item.identity, false),
            (item.ssh_key, true),
        ] {
            for (name, value) in fields.into_iter().flatten() {
                let (label, kind) = match name.as_str() {
                    "email" => ("Email", FieldKind::Email),
                    "username" => ("Username", FieldKind::Text),
                    "ssn" | "passportNumber" | "licenseNumber" => {
                        (name.as_str(), FieldKind::Secret)
                    }
                    _ if sensitive => (name.as_str(), FieldKind::Secret),
                    _ => (name.as_str(), FieldKind::Text),
                };
                add_json_field(&mut entry, label, &value, kind);
            }
        }
        for field in item.fields.into_iter().flatten() {
            let value = field.value.as_deref().unwrap_or_default();
            let kind = match field.kind {
                0 if value.contains('\n') => FieldKind::Multiline,
                0 | 2 => FieldKind::Text,
                _ => FieldKind::Secret,
            };
            add_imported_field(
                &mut entry,
                field.name.as_deref().unwrap_or_default(),
                value,
                kind,
            );
        }
        summary.history += item.password_history.map_or(0, |history| history.len());
        vault.entries.push(entry);
    }
    summary.entries = vault.entries.len();
    Ok((vault, summary))
}
