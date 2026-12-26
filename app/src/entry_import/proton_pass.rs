use super::{
    add_imported_field, add_imported_otp, add_json_field, folder_tag, new_imported_entry,
    read_archive_data, timestamp, ImportSummary,
};
use crate::model::{Entry, FieldKind, Section, Vault};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::io::{Read, Seek};
use zip::ZipArchive;

#[derive(Deserialize)]
struct Export {
    encrypted: bool,
    vaults: std::collections::BTreeMap<String, SourceVault>,
}

#[derive(Deserialize)]
struct SourceVault {
    name: String,
    items: Vec<Item>,
    #[serde(default)]
    folders: Vec<Folder>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Folder {
    folder_id: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    data: ItemData,
    state: u8,
    #[serde(default)]
    pinned: bool,
    #[serde(default)]
    create_time: i64,
    #[serde(default)]
    modify_time: i64,
    folder_id: Option<String>,
    alias_email: Option<String>,
    files: Option<Vec<serde::de::IgnoredAny>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ItemData {
    metadata: Metadata,
    content: Map<String, Value>,
    #[serde(default)]
    extra_fields: Vec<ExtraField>,
}

#[derive(Deserialize)]
struct Metadata {
    name: String,
    note: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExtraField {
    field_name: String,
    #[serde(rename = "type")]
    kind: String,
    data: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExtraSection {
    section_name: String,
    section_fields: Vec<ExtraField>,
}

pub(super) fn parse_archive(
    mut archive: ZipArchive<impl Read + Seek>,
) -> Result<(Vault, ImportSummary), String> {
    let path = if archive.index_for_name("Proton Pass/data.json").is_some() {
        "Proton Pass/data.json"
    } else {
        "data.json"
    };
    let buffer = read_archive_data(&mut archive, path)?;
    let export: Export = serde_json::from_slice(&buffer)
        .map_err(|_| "The Proton Pass export contains invalid items or vaults.")?;
    if export.encrypted {
        return Err("Export an unencrypted Proton Pass ZIP file.".into());
    }
    let mut vault = Vault::empty();
    let mut summary = ImportSummary::default();
    for source in export.vaults.into_values() {
        let folders: std::collections::HashMap<_, _> = source
            .folders
            .into_iter()
            .map(|folder| (folder.folder_id, folder_tag(&folder.name)))
            .collect();
        for item in source.items {
            if item.state == 2 {
                summary.trashed += 1;
                continue;
            }
            summary.attachments += item.files.map_or(0, |files| files.len());
            let mut entry = new_imported_entry(&item.data.metadata.name);
            entry.favorite = item.pinned;
            entry.created_at = timestamp(item.create_time).unwrap_or(entry.created_at);
            entry.updated_at = timestamp(item.modify_time).unwrap_or(entry.created_at);
            entry.last_used = entry.updated_at;
            entry.tags.push(folder_tag(&source.name));
            if let Some(tag) = item.folder_id.and_then(|id| folders.get(&id)) {
                entry.tags.push(tag.clone());
            }
            entry.normalize_tags();
            add_imported_field(
                &mut entry,
                "Notes",
                item.data.metadata.note.as_deref().unwrap_or_default(),
                FieldKind::Multiline,
            );
            add_imported_field(
                &mut entry,
                "Alias email",
                item.alias_email.as_deref().unwrap_or_default(),
                FieldKind::Email,
            );
            let mut content = item.data.content;
            summary.passkeys += content
                .remove("passkeys")
                .and_then(|value| value.as_array().map(Vec::len))
                .unwrap_or_default();
            let urls = content.remove("autofillUrls");
            if let Some(urls) = urls
                .as_ref()
                .and_then(Value::as_array)
                .filter(|urls| !urls.is_empty())
            {
                add_websites(&mut entry, urls);
                content.remove("urls");
            }
            if let Some(sections) = content.remove("extraSections") {
                let sections: Vec<ExtraSection> = serde_json::from_value(sections)
                    .map_err(|_| "The Proton Pass export contains invalid custom sections.")?;
                for section in sections {
                    // Reuse the normal field conversion and preserve the original section.
                    let main_len = entry.sections[0].fields.len();
                    for field in section.section_fields {
                        add_extra(&mut entry, field, &mut summary);
                    }
                    let fields = entry.sections[0].fields.split_off(main_len);
                    if !fields.is_empty() {
                        let mut imported = Section::new(&section.section_name);
                        imported.fields = fields;
                        entry.sections.push(imported);
                    }
                }
            }
            add_content(&mut entry, content, &mut summary);
            for field in item.data.extra_fields {
                add_extra(&mut entry, field, &mut summary);
            }
            entry.normalize_sections();
            vault.entries.push(entry);
        }
    }
    summary.entries = vault.entries.len();
    Ok((vault, summary))
}

pub(super) fn add_websites(entry: &mut Entry, urls: &[Value]) {
    for url in urls {
        let kind = if url.get("mode").and_then(Value::as_i64) == Some(0) {
            FieldKind::Url
        } else {
            FieldKind::Text
        };
        add_json_field(entry, "Website", &url["url"], kind);
    }
}

pub(super) fn add_content(
    entry: &mut Entry,
    mut content: Map<String, Value>,
    summary: &mut ImportSummary,
) {
    if let Some(email) = content.remove("itemEmail") {
        let username = content
            .get("itemUsername")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if username.is_empty() {
            add_json_field(entry, "Username", &email, FieldKind::Text);
        } else if email.as_str() != Some(username) {
            add_json_field(entry, "Email", &email, FieldKind::Email);
        }
    }
    for (name, value) in content {
        let (label, kind) = match name.as_str() {
            "username" | "itemUsername" => ("Username", FieldKind::Text),
            "email" => ("Email", FieldKind::Email),
            "password" => ("Password", FieldKind::Password),
            "urls" | "website" | "personalWebsite" => ("Website", FieldKind::Url),
            "note" => ("Notes", FieldKind::Multiline),
            "totpUri" => {
                if let Some(value) = value.as_str() {
                    add_imported_otp(entry, "One-time code", value, summary);
                }
                continue;
            }
            "cardholderName" | "fullName" | "firstName" | "lastName" | "city"
            | "countryOrRegion" | "phoneNumber" | "streetAddress" | "organization" | "company" => {
                (name.as_str(), FieldKind::Text)
            }
            _ => (name.as_str(), FieldKind::Secret),
        };
        add_json_field(entry, label, &value, kind);
    }
}

fn add_extra(entry: &mut Entry, field: ExtraField, summary: &mut ImportSummary) {
    if field.kind == "totp" {
        if let Some(code) = field
            .data
            .get("totpUri")
            .or_else(|| field.data.get("content"))
            .and_then(Value::as_str)
        {
            add_imported_otp(entry, &field.field_name, code, summary);
            return;
        }
    }
    let value = field.data.get("content").unwrap_or(&field.data);
    let kind = match field.kind.as_str() {
        "text" => FieldKind::Text,
        "url" => FieldKind::Url,
        "email" => FieldKind::Email,
        _ => FieldKind::Secret,
    };
    add_json_field(entry, &field.field_name, value, kind);
}
