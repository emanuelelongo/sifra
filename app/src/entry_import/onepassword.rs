use super::{folder_tag, imported_totp, read_archive_data, timestamp, ImportSummary};
use crate::model::{Entry, Field, FieldKind, Section, Vault};
use serde::Deserialize;
use serde_json::Value;
use std::io::{Read, Seek};
use zip::ZipArchive;

pub(super) fn parse_archive(
    mut archive: ZipArchive<impl Read + Seek>,
) -> Result<(Vault, ImportSummary), String> {
    let mut summary = ImportSummary {
        attachments: archive
            .file_names()
            .filter(|name| name.starts_with("files/") && !name.ends_with('/'))
            .count(),
        ..Default::default()
    };
    let buffer = read_archive_data(&mut archive, "export.data")?;
    let export: Export = serde_json::from_slice(&buffer)
        .map_err(|_| "The 1Password export contains invalid items or vaults.")?;

    let mut vault = Vault::empty();
    for item in export
        .accounts
        .into_iter()
        .flat_map(|account| account.vaults)
        .flat_map(|vault| vault.items)
    {
        if matches!(item.state.as_str(), "trashed" | "deleted") {
            summary.trashed += 1;
            continue;
        }
        vault.entries.push(item.convert(&mut summary));
    }
    summary.entries = vault.entries.len();
    Ok((vault, summary))
}

#[derive(Deserialize)]
struct Export {
    accounts: Vec<Account>,
}

#[derive(Deserialize)]
struct Account {
    vaults: Vec<SourceVault>,
}

#[derive(Deserialize)]
struct SourceVault {
    items: Vec<Item>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    overview: Overview,
    details: Details,
    #[serde(default)]
    state: String,
    #[serde(default)]
    fav_index: i64,
    #[serde(default)]
    created_at: i64,
    #[serde(default)]
    updated_at: i64,
}

#[derive(Deserialize)]
struct Overview {
    title: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    url: String,
    #[serde(default)]
    urls: Vec<Website>,
}

#[derive(Deserialize)]
struct Website {
    url: String,
    #[serde(default)]
    label: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Details {
    #[serde(default)]
    login_fields: Vec<LoginField>,
    #[serde(default)]
    password: String,
    #[serde(default)]
    notes_plain: String,
    #[serde(default)]
    sections: Vec<SourceSection>,
    #[serde(default)]
    password_history: Vec<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginField {
    #[serde(default)]
    name: String,
    #[serde(default)]
    designation: String,
    #[serde(default)]
    field_type: String,
    #[serde(default)]
    value: String,
}

#[derive(Deserialize)]
struct SourceSection {
    #[serde(default)]
    title: String,
    #[serde(default)]
    fields: Vec<SectionField>,
}

#[derive(Deserialize)]
struct SectionField {
    #[serde(default)]
    title: String,
    #[serde(default)]
    value: std::collections::BTreeMap<String, Value>,
    #[serde(default)]
    guarded: bool,
    #[serde(default)]
    multiline: bool,
}

impl Item {
    fn convert(self, summary: &mut ImportSummary) -> Entry {
        let mut entry = Entry::blank();
        entry.title = if self.overview.title.trim().is_empty() {
            "Untitled".into()
        } else {
            self.overview.title
        };
        entry.favorite = self.fav_index > 0;
        entry.tags = self
            .overview
            .tags
            .iter()
            .map(|tag| folder_tag(tag))
            .collect();
        if self.state == "archived" {
            entry.tags.push("archived".into());
        }
        entry.normalize_tags();
        entry.created_at = timestamp(self.created_at).unwrap_or(entry.created_at);
        entry.updated_at = timestamp(self.updated_at).unwrap_or(entry.created_at);
        entry.last_used = entry.updated_at;

        let mut main = Section::new("");
        for field in self.details.login_fields {
            if field.value.is_empty() {
                continue;
            }
            let (label, kind) = match (field.designation.as_str(), field.field_type.as_str()) {
                ("username", _) => ("Username", FieldKind::Text),
                ("password", _) => ("Password", FieldKind::Password),
                (_, "P") => (label_or(&field.name, "Secret"), FieldKind::Secret),
                (_, "E") => (label_or(&field.name, "Email"), FieldKind::Email),
                (_, "U") => (label_or(&field.name, "Website"), FieldKind::Url),
                (_, "A") => (label_or(&field.name, "Notes"), FieldKind::Multiline),
                _ => (label_or(&field.name, "Field"), FieldKind::Text),
            };
            main.fields.push(Field::new(label, &field.value, kind));
        }
        if !self.details.password.is_empty()
            && !main.fields.iter().any(|field| {
                field.kind == FieldKind::Password && field.value == self.details.password
            })
        {
            main.fields.push(Field::new(
                "Password",
                &self.details.password,
                FieldKind::Password,
            ));
        }
        let mut websites = self.overview.urls;
        websites.insert(
            0,
            Website {
                url: self.overview.url,
                label: String::new(),
            },
        );
        let mut seen = std::collections::HashSet::new();
        for website in &websites {
            let url = website.url.trim();
            if !url.is_empty() && seen.insert(url) {
                main.fields.push(Field::new(
                    label_or(&website.label, "Website"),
                    url,
                    FieldKind::Url,
                ));
            }
        }
        if !self.details.notes_plain.is_empty() {
            main.fields.push(Field::new(
                "Notes",
                &self.details.notes_plain,
                FieldKind::Multiline,
            ));
        }
        summary.history += self.details.password_history.len();
        entry.sections = vec![main];
        for source in self.details.sections {
            let mut section = Section::new(label_or(&source.title, "Details"));
            for field in source.fields {
                for (kind, value) in field.value {
                    let Some(mut imported) = section_field(&field.title, &kind, value, summary)
                    else {
                        continue;
                    };
                    if field.guarded && imported.kind != FieldKind::OneTimeCode {
                        imported.kind = FieldKind::Secret;
                    } else if field.multiline && imported.kind == FieldKind::Text {
                        imported.kind = FieldKind::Multiline;
                    }
                    if imported.kind == FieldKind::OneTimeCode
                        && section
                            .fields
                            .iter()
                            .any(|field| field.kind == FieldKind::OneTimeCode)
                    {
                        entry.sections.push(section);
                        section = Section::new("One-time code");
                    }
                    section.fields.push(imported);
                }
            }
            if !section.fields.is_empty() {
                entry.sections.push(section);
            }
        }
        entry
    }
}

fn label_or<'a>(label: &'a str, fallback: &'a str) -> &'a str {
    if label.trim().is_empty() {
        fallback
    } else {
        label
    }
}

fn section_field(
    label: &str,
    kind: &str,
    value: Value,
    summary: &mut ImportSummary,
) -> Option<Field> {
    let formatted = match (kind, value) {
        (_, Value::Null) => return None,
        (_, Value::String(text)) => text,
        ("email", Value::Object(email))
            if email.get("email_address").is_some_and(Value::is_string) =>
        {
            email["email_address"].as_str()?.to_owned()
        }
        ("date", Value::Number(date)) => date
            .as_i64()
            .and_then(|seconds| chrono::DateTime::from_timestamp(seconds, 0))
            .map_or_else(
                || date.to_string(),
                |date| date.format("%Y-%m-%d").to_string(),
            ),
        ("monthYear", Value::Number(date)) => date
            .as_u64()
            .filter(|date| (100001..=999912).contains(date) && (1..=12).contains(&(date % 100)))
            .map_or_else(
                || date.to_string(),
                |date| format!("{:04}-{:02}", date / 100, date % 100),
            ),
        (_, value) => value.to_string(),
    };
    if formatted.is_empty() {
        return None;
    }
    let label = label_or(label, kind);
    let kind = match kind {
        "totp" => {
            if let Some(config) = imported_totp(&formatted) {
                return Some(Field::new(label, &config.encode(), FieldKind::OneTimeCode));
            }
            summary.unconfigured_codes += 1;
            FieldKind::Secret
        }
        "url" => FieldKind::Url,
        "email" => FieldKind::Email,
        "string" | "menu" | "creditCardType" | "monthYear" | "date" | "phone" | "gender"
        | "address" => {
            if formatted.contains('\n') {
                FieldKind::Multiline
            } else {
                FieldKind::Text
            }
        }
        _ => FieldKind::Secret,
    };
    Some(Field::new(label, &formatted, kind))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::{write::SimpleFileOptions, ZipWriter};

    #[test]
    fn imports_1pux_from_a_file_and_a_stream() {
        let sample = include_bytes!("../../tests/fixtures/import/01-1password.1pux");
        let (vault, summary) = super::super::parse(sample.as_slice()).unwrap();
        assert_eq!(summary.entries, 1);
        assert_eq!(summary.attachments, 1);
        assert_eq!(summary.unconfigured_codes, 1);
        let entry = &vault.entries[0];
        assert_eq!(entry.title, "Caffè demo");
        assert_eq!(entry.tags, ["Demo"]);
        assert!(entry.favorite);
        assert_eq!(entry.created_at, 1_700_000_000);
        assert_eq!(entry.main_website(), Some("https://login.example.test"));
        assert_eq!(
            entry
                .all_fields()
                .filter(|field| field.kind == FieldKind::Url)
                .count(),
            2
        );
        assert!(
            entry
                .all_fields()
                .any(|field| field.kind == FieldKind::Password
                    && field.value == "demo, \"password\"&")
        );
        assert!(entry
            .all_fields()
            .any(|field| field.kind == FieldKind::Multiline
                && field.value.ends_with("\nSeconda riga.")));
        assert_eq!(entry.sections[1].title, "Security");
        assert!(entry.sections[1]
            .fields
            .iter()
            .any(|field| field.value == "Example"));
        assert!(entry.sections[1].fields.iter().any(|field| {
            field.kind == FieldKind::OneTimeCode
                && crate::model::TotpConfig::decode(&field.value)
                    .is_some_and(|code| code.is_valid())
        }));
        assert_eq!(entry.sections[2].fields[0].kind, FieldKind::OneTimeCode);
        assert_eq!(entry.sections[2].fields[1].kind, FieldKind::Secret);
        assert!(entry.validate_totp().is_ok());

        let path = std::env::temp_dir()
            .join(crate::model::new_id("sifra-1pux-test"))
            .with_extension("1pux");
        std::fs::write(&path, sample).unwrap();
        let imported = super::super::read(&path);
        std::fs::remove_file(path).unwrap();
        let (vault_from_file, summary) = imported.unwrap();
        assert_eq!(vault_from_file.entries[0].title, entry.title);
        assert_eq!(summary.attachments, 1);
    }

    #[test]
    fn rejects_a_zip_without_an_export_and_hides_invalid_data() {
        for (name, expected) in [
            (
                "nested/export.data",
                "The archive does not contain export data.",
            ),
            (
                "export.data",
                "The 1Password export contains invalid items or vaults.",
            ),
        ] {
            let mut archive = ZipWriter::new(std::io::Cursor::new(Vec::new()));
            archive
                .start_file("export.attributes", SimpleFileOptions::default())
                .unwrap();
            archive
                .start_file(name, SimpleFileOptions::default())
                .unwrap();
            archive.write_all(b"example private data").unwrap();
            let Err(error) = super::super::parse_archive(archive.finish().unwrap()) else {
                panic!("unexpected success reading invalid archive");
            };
            assert_eq!(error, expected);
        }
    }
}
