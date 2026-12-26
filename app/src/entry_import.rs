use crate::model::{Entry, Field, FieldKind, Section, TotpAlgorithm, TotpConfig, Vault};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufReader, Cursor, Read, Seek};
use std::path::Path;
use zeroize::Zeroizing;

#[path = "entry_import/csv_exports.rs"]
mod csv_exports;
#[path = "entry_import/onepassword.rs"]
mod onepassword;
#[path = "entry_import/bitwarden.rs"]
mod bitwarden;
#[path = "entry_import/keeper.rs"]
mod keeper;
#[path = "entry_import/proton_pass.rs"]
mod proton_pass;

const SIFRA_BACKUP: &str = "sifra-json-v1";
pub(crate) const IMPORT_LIMIT: u64 = 64 * 1024 * 1024;

#[derive(Deserialize, Serialize)]
struct SifraBackup<T> {
    format: String,
    entries: T,
}

pub fn export_json(vault: &Vault) -> Result<Vec<u8>, String> {
    serde_json::to_vec_pretty(&SifraBackup {
        format: SIFRA_BACKUP.into(),
        entries: &vault.entries,
    }).map_err(|_| "Could not write the Sifra JSON backup.".into())
}

#[derive(Default)]
pub struct ImportSummary {
    pub entries: usize,
    pub trashed: usize,
    pub attachments: usize,
    pub custom_icons: usize,
    pub history: usize,
    pub unconfigured_codes: usize,
    pub passkeys: usize,
}

impl ImportSummary {
    pub fn report(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "Imported {} {}.",
            self.entries,
            if self.entries == 1 { "item" } else { "items" }
        )];
        for (count, singular, plural) in [
            (self.trashed, "trashed item", "trashed items"),
            (self.attachments, "attachment", "attachments"),
            (self.custom_icons, "custom icon", "custom icons"),
            (self.history, "password history record", "password history records"),
            (self.passkeys, "passkey", "passkeys"),
        ] {
            if count > 0 {
                lines.push(format!("Skipped {count} {}.", if count == 1 { singular } else { plural }));
            }
        }
        if self.unconfigured_codes > 0 {
            lines.push(format!(
                "Saved {} unsupported one-time code {} as secret {}.",
                self.unconfigured_codes,
                if self.unconfigured_codes == 1 { "value" } else { "values" },
                if self.unconfigured_codes == 1 { "field" } else { "fields" },
            ));
        }
        lines
    }
}

pub fn read(path: &Path) -> Result<(Vault, ImportSummary), String> {
    let input = File::open(path).map_err(|_| "Could not open the export file.")?;
    if path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("json")) {
        return parse_json(BufReader::new(input));
    }
    if path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("1pux") || ext.eq_ignore_ascii_case("zip")) {
        return parse_archive(input);
    }
    parse(input)
}

pub(crate) fn parse(input: impl Read) -> Result<(Vault, ImportSummary), String> {
    let mut buffer = Zeroizing::new(Vec::new());
    input.take(IMPORT_LIMIT + 1).read_to_end(&mut buffer)
        .map_err(|_| "Could not read the export file.")?;
    if buffer.len() as u64 > IMPORT_LIMIT {
        return Err("The file exceeds 64 MiB.".into());
    }
    if buffer.starts_with(b"PK\x03\x04") || buffer.starts_with(b"PK\x05\x06") {
        return parse_archive(Cursor::new(buffer.as_slice()));
    }
    let bytes = buffer.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&buffer);
    match bytes.iter().find(|byte| !byte.is_ascii_whitespace()) {
        Some(b'{' | b'[') => parse_json(bytes),
        Some(_) => csv_exports::parse(bytes),
        None => Err("The export file is empty.".into()),
    }
}

fn parse_archive(input: impl Read + Seek) -> Result<(Vault, ImportSummary), String> {
    let archive = zip::ZipArchive::new(input).map_err(|_| "Could not open the export archive.")?;
    if archive.index_for_name("export.attributes").is_some() {
        onepassword::parse_archive(archive)
    } else if archive.index_for_name("Proton Pass/data.json").is_some()
        || archive.index_for_name("data.json").is_some()
    {
        proton_pass::parse_archive(archive)
    } else if archive.index_for_name("Proton Pass/data.pgp").is_some() {
        Err("Export an unencrypted Proton Pass ZIP file.".into())
    } else {
        Err("This export archive format is not supported.".into())
    }
}

fn read_archive_data(
    archive: &mut zip::ZipArchive<impl Read + Seek>,
    name: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let data = archive.by_name(name).map_err(|_| "The archive does not contain export data.")?;
    if data.size() > IMPORT_LIMIT {
        return Err("The export data exceeds 64 MiB.".into());
    }
    let mut buffer = Zeroizing::new(Vec::new());
    data.take(IMPORT_LIMIT + 1).read_to_end(&mut buffer)
        .map_err(|_| "Could not read the export data.")?;
    if buffer.len() as u64 > IMPORT_LIMIT {
        return Err("The export data exceeds 64 MiB.".into());
    }
    Ok(buffer)
}

fn parse_json(input: impl Read) -> Result<(Vault, ImportSummary), String> {
    let document: Value =
        serde_json::from_reader(input).map_err(|_| "The export is not valid JSON.")?;
    if document.get("format").and_then(Value::as_str) == Some(SIFRA_BACKUP) {
        let backup: SifraBackup<Vec<Entry>> = serde_json::from_value(document)
            .map_err(|_| "The Sifra JSON backup contains invalid entries.")?;
        let entries = backup.entries.len();
        return Ok((Vault { entries: backup.entries, ..Vault::empty() }, ImportSummary { entries, ..Default::default() }));
    }
    if bitwarden::matches(&document) {
        return bitwarden::parse(document);
    }
    if keeper::matches(&document) {
        return keeper::parse(document);
    }
    if !is_enpass(&document) {
        return Err("This JSON export format is not supported.".into());
    }
    let export: EnpassExport = serde_json::from_value(document).map_err(|_| {
        "The Enpass export contains an unexpected entry, field or folder.".to_string()
    })?;
    Ok(export.convert())
}

fn new_imported_entry(title: &str) -> Entry {
    let mut entry = Entry::blank();
    entry.title = if title.trim().is_empty() { "Untitled" } else { title }.into();
    entry.sections = vec![Section::new("")];
    entry
}

fn add_imported_field(entry: &mut Entry, label: &str, value: &str, kind: FieldKind) {
    if value.is_empty() {
        return;
    }
    if kind == FieldKind::Url && entry.all_fields().any(|field| field.kind == kind && field.value == value) {
        return;
    }
    let field = Field::new(if label.is_empty() { Field::DEFAULT_LABEL } else { label }, value, kind);
    if kind == FieldKind::OneTimeCode && entry.sections[0].fields.iter().any(|field| field.kind == kind) {
        let mut section = Section::new("One-time code");
        section.fields.push(field);
        entry.sections.push(section);
    } else {
        entry.sections[0].fields.push(field);
    }
}

fn add_imported_otp(entry: &mut Entry, label: &str, value: &str, summary: &mut ImportSummary) {
    if !value.is_empty() {
        if let Some(config) = imported_totp(value) {
            add_imported_field(entry, label, &config.encode(), FieldKind::OneTimeCode);
        } else {
            summary.unconfigured_codes += 1;
            add_imported_field(entry, label, value, FieldKind::Secret);
        }
    }
}

fn add_json_field(entry: &mut Entry, label: &str, value: &Value, kind: FieldKind) {
    match value {
        Value::Null => {}
        Value::String(value) => add_imported_field(entry, label, value, kind),
        Value::Array(values) => {
            for value in values {
                add_json_field(entry, label, value, kind);
            }
        }
        Value::Object(object) if object.is_empty() => {}
        value => add_imported_field(entry, label, &value.to_string(), kind),
    }
}

fn is_enpass(document: &Value) -> bool {
    let Some(items) = document.get("items").and_then(Value::as_array) else {
        return false;
    };
    (document.get("folders").is_some_and(Value::is_array)
        && document.get("custom_icons").is_some_and(Value::is_array))
        || items.iter().any(|item| {
            item.get("uuid").is_some_and(Value::is_string)
                && item.get("fields").is_some_and(Value::is_array)
                && item.get("category").is_some_and(Value::is_string)
        })
}

#[derive(Deserialize)]
struct EnpassExport {
    items: Vec<EnpassItem>,
    #[serde(default)]
    folders: Vec<EnpassFolder>,
    #[serde(default)]
    custom_icons: Vec<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
struct EnpassFolder {
    uuid: String,
    title: String,
}

#[derive(Deserialize)]
struct EnpassItem {
    title: String,
    #[serde(default)]
    fields: Vec<EnpassField>,
    #[serde(default)]
    folders: Vec<String>,
    #[serde(default)]
    favorite: u32,
    #[serde(default)]
    archived: u32,
    #[serde(default)]
    trashed: u32,
    #[serde(default)]
    note: String,
    #[serde(default)]
    attachments: Vec<serde::de::IgnoredAny>,
    #[serde(default, rename = "createdAt")]
    created_at: i64,
    #[serde(default)]
    updated_at: i64,
}

#[derive(Deserialize)]
struct EnpassField {
    #[serde(rename = "type")]
    kind: String,
    label: String,
    value: String,
    #[serde(default)]
    deleted: u32,
    #[serde(default)]
    sensitive: u32,
    #[serde(default)]
    history: Vec<serde::de::IgnoredAny>,
}

impl EnpassExport {
    fn convert(self) -> (Vault, ImportSummary) {
        let folders: HashMap<_, _> = self
            .folders
            .iter()
            .map(|folder| (&folder.uuid, &folder.title))
            .collect();
        let mut vault = Vault::empty();
        let mut summary = ImportSummary {
            custom_icons: self.custom_icons.len(),
            ..Default::default()
        };
        for item in self.items {
            if item.trashed != 0 {
                summary.trashed += 1;
                continue;
            }
            summary.attachments += item.attachments.len();
            let mut entry = Entry::blank();
            entry.title = if item.title.trim().is_empty() {
                "Untitled".into()
            } else {
                item.title
            };
            entry.favorite = item.favorite != 0;
            entry.tags = item
                .folders
                .iter()
                .filter_map(|id| folders.get(id))
                .map(|name| folder_tag(name))
                .collect();
            if item.archived != 0 {
                entry.tags.push("archived".into());
            }
            entry.normalize_tags();
            entry.created_at = timestamp(item.created_at).unwrap_or(entry.created_at);
            entry.updated_at = timestamp(item.updated_at).unwrap_or(entry.created_at);
            entry.last_used = entry.updated_at;

            let mut sections = Vec::new();
            let mut section = Section::new("");
            for field in item.fields {
                if field.deleted != 0 {
                    continue;
                }
                summary.history += field.history.len();
                if field.kind == "section" {
                    sections.push(section);
                    section = Section::new(&field.label);
                } else if !field.value.is_empty() {
                    let converted = field.convert(&mut summary);
                    if converted.kind == FieldKind::OneTimeCode
                        && section
                            .fields
                            .iter()
                            .any(|field| field.kind == FieldKind::OneTimeCode)
                    {
                        sections.push(section);
                        section = Section::new("One-time code");
                    }
                    section.fields.push(converted);
                }
            }
            sections.push(section);
            if !item.note.is_empty() {
                sections[0]
                    .fields
                    .push(Field::new("Notes", &item.note, FieldKind::Multiline));
            }
            // The first section is reserved for the main fields and notes.
            entry.sections = sections
                .into_iter()
                .enumerate()
                .filter(|(index, section)| *index == 0 || !section.fields.is_empty())
                .map(|(_, section)| section)
                .collect();
            entry.normalize_sections();
            vault.entries.push(entry);
        }
        summary.entries = vault.entries.len();
        (vault, summary)
    }
}

impl EnpassField {
    fn convert(self, summary: &mut ImportSummary) -> Field {
        if self.kind == "totp" {
            if let Some(config) = imported_totp(&self.value) {
                return Field::new(&self.label, &config.encode(), FieldKind::OneTimeCode);
            }
            summary.unconfigured_codes += 1;
            return Field::new(&self.label, &self.value, FieldKind::Secret);
        }
        let kind = match self.kind.as_str() {
            "password" => FieldKind::Password,
            "pin" => FieldKind::Secret,
            _ if self.sensitive != 0 => FieldKind::Secret,
            "note" | "multiline" => FieldKind::Multiline,
            "url" => FieldKind::Url,
            "email" => FieldKind::Email,
            _ if self.value.contains('\n') => FieldKind::Multiline,
            _ => FieldKind::Text,
        };
        Field::new(&self.label, &self.value, kind)
    }
}

fn folder_tag(name: &str) -> String {
    name.split(|character: char| character.is_whitespace() || matches!(character, '#' | ':'))
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

fn timestamp(value: i64) -> Option<i64> {
    (value > 0).then(|| {
        if value >= 100_000_000_000 {
            value / 1000
        } else {
            value
        }
    })
}

fn imported_totp(value: &str) -> Option<TotpConfig> {
    let mut config = TotpConfig {
        secret: value.to_owned(),
        ..TotpConfig::default()
    };
    if let Ok(uri) = url::Url::parse(value.trim()) {
        if uri.scheme() != "otpauth" || uri.host_str() != Some("totp") {
            return None;
        }
        config.secret.clear();
        let mut seen = HashSet::new();
        for (name, value) in uri.query_pairs() {
            let name = name.to_ascii_lowercase();
            if matches!(
                name.as_str(),
                "secret" | "algorithm" | "digits" | "period" | "t0"
            ) && !seen.insert(name.clone())
            {
                return None;
            }
            match name.as_str() {
                "secret" => config.secret = value.into_owned(),
                "algorithm" => {
                    config.algorithm = match value.to_ascii_uppercase().as_str() {
                        "SHA1" => TotpAlgorithm::SHA1,
                        "SHA256" => TotpAlgorithm::SHA256,
                        "SHA512" => TotpAlgorithm::SHA512,
                        _ => return None,
                    }
                }
                "digits" => config.digits = value.parse().ok()?,
                "period" => config.period = value.parse().ok()?,
                "t0" => config.epoch = value.parse().ok()?,
                _ => {}
            }
        }
    }
    config.is_valid().then_some(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_the_new_password_manager_fixtures() {
        let fixtures: &[(&str, &[u8], bool, bool)] = &[
            ("Bitwarden", include_bytes!("../tests/fixtures/import/02-bitwarden.json"), true, true),
            ("Apple Passwords", include_bytes!("../tests/fixtures/import/03-apple-passwords.csv"), true, false),
            ("NordPass", include_bytes!("../tests/fixtures/import/04-nordpass.csv"), false, true),
            ("Keeper", include_bytes!("../tests/fixtures/import/05-keeper.json"), true, true),
            ("Proton Pass ZIP", include_bytes!("../tests/fixtures/import/06-proton-pass.zip"), true, true),
            ("Proton Pass CSV", include_bytes!("../tests/fixtures/import/06-proton-pass.csv"), true, true),
            ("LastPass", include_bytes!("../tests/fixtures/import/07-lastpass.csv"), false, true),
        ];
        for &(name, input, has_otp, has_tag) in fixtures {
            let (vault, summary) = parse(input).unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(summary.entries, vault.entries.len(), "{name}");
            let entry = vault.entries.iter().find(|entry| entry.title == "Caffè demo").expect(name);
            assert_eq!(entry.main_website(), Some("https://login.example.test"), "{name}");
            assert!(entry.all_fields().any(|field| field.kind == FieldKind::Password && field.value == "demo, \"password\"&"), "{name}");
            assert!(entry.all_fields().any(|field| field.kind == FieldKind::Multiline && field.value.ends_with("\nSeconda riga.")), "{name}");
            assert_eq!(entry.tags.iter().any(|tag| tag == "Demo"), has_tag, "{name}");
            assert_eq!(entry.all_fields().any(|field| field.kind == FieldKind::OneTimeCode), has_otp, "{name}");
            assert!(entry.validate_totp().is_ok(), "{name}");
            match name {
                "Bitwarden" => {
                    assert_eq!(summary.passkeys, 1);
                    assert!(entry.all_fields().any(|field| field.kind == FieldKind::Text && field.value == "https://excluded.example.test"));
                    assert!(entry.favorite);
                }
                "NordPass" => {
                    assert_eq!(summary.entries, 2);
                    assert!(vault.entries.iter().find(|entry| entry.title == "Demo card").unwrap()
                        .all_fields().any(|field| field.label == "PIN" && field.kind == FieldKind::Secret));
                }
                "LastPass" => assert!(entry.favorite),
                _ => {}
            }
        }
    }

    #[test]
    fn rejects_encrypted_exports_without_disclosing_the_payload() {
        let Err(error) = parse(br#"{"encrypted":true,"data":"private ciphertext"}"#.as_slice()) else {
            panic!("accepted an encrypted Bitwarden file");
        };
        assert_eq!(error, "Export an unencrypted Bitwarden JSON file.");
    }

    #[test]
    fn imports_password_safe_csv_with_quoted_fields_and_authenticator_settings() {
        let input = concat!(
            "\u{feff}Titolo;Categoria;Nome utente;Password;Website;Commenti;Favorite;TOTP;Recovery PIN\r\n",
            "\"Example; work\";Work Accounts;alice;\" padded \"\"secret\"\" \";https://example.test;",
            "\"First line\r\nsecond line\";true;",
            "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60;",
            " 0123 \r\n"
        );
        let (vault, report) = parse(input.as_bytes()).unwrap();
        assert_eq!(report.entries, 1);
        let entry = &vault.entries[0];
        assert_eq!(entry.title, "Example; work");
        assert_eq!(entry.tags, ["Work-Accounts"]);
        assert!(entry.favorite);
        assert_eq!(entry.main_website(), Some("https://example.test"));
        let fields = &entry.sections[0].fields;
        assert_eq!(fields[0].label, "Username");
        assert_eq!(fields[1].value, " padded \"secret\" ");
        assert_eq!(fields[1].kind, FieldKind::Password);
        assert_eq!(fields[3].value, "First line\r\nsecond line");
        assert_eq!(fields[3].kind, FieldKind::Multiline);
        let code = TotpConfig::decode(&fields[4].value).unwrap();
        assert_eq!((code.digits, code.period, code.algorithm), (8, 60, TotpAlgorithm::SHA256));
        assert_eq!(fields[5].value, " 0123 ");
        assert_eq!(fields[5].kind, FieldKind::Secret);
        assert!(entry.validate_totp().is_ok());
    }

    #[test]
    fn rejects_incomplete_csv_without_reporting_passwords_or_importing_partial_rows() {
        let input = "Name,Password,Notes\r\nFirst,secret-value,Note\r\nSecond,secret-value";
        let error = parse(input.as_bytes()).err().unwrap();
        assert!(error.contains("row 3"));
        assert!(!error.contains("secret-value"));
    }

    #[test]
    fn sifra_backup_round_trips_entries_without_vault_credentials() {
        let original = Vault::demo();
        let json = export_json(&original).unwrap();
        let text = std::str::from_utf8(&json).unwrap();
        assert!(!text.contains("fixture-managed-password"));
        assert!(!text.contains(&original.vault_id));
        let (restored, summary) = parse(json.as_slice()).unwrap();
        assert_eq!(restored.entries, original.entries);
        assert_eq!(summary.entries, original.entries.len());
        assert_ne!(restored.vault_id, original.vault_id);
    }

    #[test]
    fn imports_enpass_sample() {
        let input = include_bytes!("../tests/fixtures/import/08-enpass.json");
        let (vault, summary) = parse(input.as_slice()).unwrap();
        assert_eq!(summary.entries, 1);
        assert_eq!(summary.attachments, 0);
        let entry = &vault.entries[0];
        assert_eq!(entry.title, "Caffè demo");
        assert_eq!(entry.tags, ["Demo"]);
        assert!(entry.favorite);
        assert!(entry.all_fields().any(|field| {
            field.kind == FieldKind::Multiline && field.value == "Nota dimostrativa, con virgola.\nSeconda riga."
        }));
        assert!(entry.all_fields().any(|field| field.kind == FieldKind::OneTimeCode));
        assert!(entry.validate_totp().is_ok());
    }

    #[test]
    fn imports_enpass_desktop_export_without_folders() {
        let input = include_bytes!("../tests/fixtures/import/08-enpass-native.json");
        let (vault, summary) = parse(input.as_slice()).unwrap();
        assert_eq!(summary.entries, 1);
        assert_eq!(summary.attachments, 0);
        let entry = &vault.entries[0];
        assert_eq!(entry.title, "Sifra Export Sample");
        assert!(entry.tags.is_empty());
        assert!(entry.all_fields().any(|field| {
            field.kind == FieldKind::Url && field.value == "https://login.example.test"
        }));
        assert!(entry.all_fields().any(|field| field.kind == FieldKind::OneTimeCode));
        assert!(entry.validate_totp().is_ok());
    }

    #[test]
    fn converts_enpass_fields_sections_and_metadata() {
        let input = r#"{
            "folders": [{"uuid": "group1", "title": "Work Accounts"}],
            "custom_icons": [{}],
            "items": [{
                "title": "Example", "favorite": 1, "archived": 1, "folders": ["group1"],
                "attachments": [{}], "createdAt": 1700000000000, "updated_at": 1700000001,
                "note": "first line\nsecond line",
                "fields": [
                    {"type": "url", "label": "Website", "value": "https://example.test"},
                    {"type": "text", "sensitive": 1, "label": "Reference", "value": " padded ", "history": ["older"]},
                    {"type": "password", "label": "Deleted", "value": "removed", "deleted": 1},
                    {"type": "section", "label": "Sign-in", "value": ""},
                    {"type": "totp", "label": "Default", "value": "JBSWY3DPEHPK3PXP"},
                    {"type": "totp", "label": "Custom", "value": "otpauth://totp/test?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60"},
                    {"type": "totp", "label": "Unsupported", "value": "otpauth://hotp/test"}
                ]
            }, {"title": "Trash", "trashed": 1, "fields": []}]
        }"#;
        let (vault, summary) = parse(input.as_bytes()).unwrap();
        let entry = &vault.entries[0];
        assert_eq!(summary.entries, 1);
        assert_eq!(summary.trashed, 1);
        assert_eq!(summary.attachments, 1);
        assert_eq!(summary.custom_icons, 1);
        assert_eq!(summary.history, 1);
        assert_eq!(summary.unconfigured_codes, 1);
        assert_eq!(summary.report(), [
            "Imported 1 item.",
            "Skipped 1 trashed item.",
            "Skipped 1 attachment.",
            "Skipped 1 custom icon.",
            "Skipped 1 password history record.",
            "Saved 1 unsupported one-time code value as secret field.",
        ]);
        assert_eq!(entry.tags, ["Work-Accounts", "archived"]);
        assert!(entry.favorite);
        assert_eq!(entry.created_at, 1700000000);
        assert_eq!(entry.updated_at, 1700000001);
        assert_eq!(entry.sections[0].title, "");
        assert_eq!(entry.sections[0].fields[0].kind, FieldKind::Url);
        assert_eq!(entry.sections[0].fields[1].kind, FieldKind::Secret);
        assert_eq!(entry.sections[0].fields[1].value, " padded ");
        assert_eq!(entry.sections[0].fields[2].kind, FieldKind::Multiline);
        assert_eq!(entry.sections[1].title, "Sign-in");
        assert_eq!(entry.sections[1].fields[0].kind, FieldKind::OneTimeCode);
        let custom = TotpConfig::decode(&entry.sections[2].fields[0].value).unwrap();
        assert_eq!(
            (custom.algorithm, custom.digits, custom.period),
            (TotpAlgorithm::SHA256, 8, 60)
        );
        assert_eq!(entry.sections[2].fields[1].kind, FieldKind::Secret);
        assert!(entry.validate_totp().is_ok());
    }

    #[test]
    fn enpass_omits_empty_extra_sections() {
        let input = r#"{
            "folders": [], "custom_icons": [],
            "items": [{
                "title": "Example",
                "fields": [
                    {"type": "section", "label": "Empty before details", "value": ""},
                    {"type": "section", "label": "Sign-in", "value": ""},
                    {"type": "text", "label": "Username", "value": "fixture-user"},
                    {"type": "section", "label": "Additional Details", "value": ""},
                    {"type": "text", "label": "Reference", "value": ""},
                    {"type": "password", "label": "Deleted", "value": "removed", "deleted": 1}
                ]
            }, {
                "title": "Notes only",
                "note": "A note",
                "attachments": [{}]
            }]
        }"#;
        let (vault, summary) = parse(input.as_bytes()).unwrap();
        assert_eq!(summary.entries, 2);
        assert_eq!(summary.attachments, 1);
        let sections = &vault.entries[0].sections;
        assert_eq!(sections.len(), 2);
        assert!(sections[0].title.is_empty() && sections[0].fields.is_empty());
        assert_eq!(sections[1].title, "Sign-in");
        assert_eq!(sections[1].fields[0].value, "fixture-user");

        let notes = &vault.entries[1].sections;
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].fields[0].value, "A note");
    }

    #[test]
    fn rejects_unknown_or_invalid_documents_without_echoing_contents() {
        for input in [
            r#"{"items": [{"private":"fixture-value"}]}"#,
            r#"{"items": [{"title":"entry","fields":"fixture-value"}], "folders":[], "custom_icons":[]}"#,
            r#"{"items":"fixture-value""#,
        ] {
            assert!(!parse(input.as_bytes())
                .err()
                .unwrap()
                .contains("fixture-value"));
        }
    }
}
