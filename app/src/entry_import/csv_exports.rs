use super::{
    add_imported_field, add_imported_otp, folder_tag, imported_totp, new_imported_entry,
    proton_pass, timestamp, ImportSummary,
};
use crate::model::{Entry, Field, FieldKind, Section, Vault};
use csv::{ReaderBuilder, StringRecord};
use serde::Deserialize;
use serde_json::{Map, Value};

enum Column<'a> {
    Title,
    Category,
    Favorite,
    Archived,
    Otp(&'a str),
    Field(&'a str, FieldKind),
}

fn header_key(header: &str) -> String {
    header
        .chars()
        .filter(|ch| ch.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn column(header: &str) -> Column<'_> {
    match header_key(header).as_str() {
        "title" | "name" | "entry" | "entryname" | "entrytitle" | "titolo" | "nome"
        | "nomevoce" | "titel" | "eintrag" => Column::Title,
        "category" | "categories" | "categoria" | "categorie" | "kategorie" | "kategorien" => {
            Column::Category
        }
        "favorite" | "favourite" | "favorit" | "preferito" => Column::Favorite,
        "archived" | "archiviert" | "archiviato" => Column::Archived,
        "totp" | "otp" | "2fa" | "onetimecode" | "otpsecret" | "totpsecret" | "otpauth"
        | "onetimepassword" | "codicemonouso" | "einmalpasswort" => Column::Otp(header),
        "username" | "user" | "login" | "loginname" | "userid" | "nomeutente" | "utente"
        | "benutzername" | "benutzer" => Column::Field("Username", FieldKind::Text),
        "password" | "passwort" => Column::Field("Password", FieldKind::Password),
        "email" | "emailaddress" | "mail" | "indirizzoemail" | "emailadresse" => {
            Column::Field("Email", FieldKind::Email)
        }
        "url" | "website" | "webseite" | "internetadresse" | "sito" | "sitoweb" => {
            Column::Field("Website", FieldKind::Url)
        }
        "notes" | "note" | "comment" | "comments" | "commenti" | "commento" | "notiz"
        | "notizen" | "beschreibung" | "description" | "descrizione" | "bemerkung" => {
            Column::Field(header, FieldKind::Multiline)
        }
        _ => Column::Field(header, FieldKind::Secret),
    }
}

fn flag(value: &str) -> bool {
    matches!(
        value.trim().to_lowercase().as_str(),
        "1" | "true" | "yes" | "ja" | "sì" | "si" | "x"
    )
}

pub(super) fn parse(input: &[u8]) -> Result<(Vault, ImportSummary), String> {
    let reader = |delimiter| ReaderBuilder::new().delimiter(delimiter).from_reader(input);
    let mut csv = [b',', b';', b'\t']
        .into_iter()
        .filter_map(|delimiter| {
            let mut reader = reader(delimiter);
            let header = reader.headers().ok()?;
            (header.len() > 1
                && header
                    .iter()
                    .any(|name| matches!(column(name), Column::Title)))
            .then_some((header.len(), reader))
        })
        .max_by_key(|(count, _)| *count)
        .map(|(_, reader)| reader)
        .ok_or("The CSV is missing the Password Safe entry headings.")?;

    let header = csv
        .headers()
        .map_err(|_| "Could not read the CSV headings.")?
        .clone();
    let keys: Vec<_> = header.iter().map(header_key).collect();
    let has = |names: &[&str]| names.iter().all(|name| keys.iter().any(|key| key == name));
    let provider = if has(&["name", "url", "folder", "type", "cardnumber"]) {
        Some(Provider::NordPass)
    } else if has(&[
        "name", "url", "username", "password", "extra", "grouping", "fav",
    ]) {
        Some(Provider::LastPass)
    } else if has(&["name", "type", "vault", "totp", "createtime", "modifytime"]) {
        Some(Provider::ProtonPass)
    } else {
        None
    };
    let title_column = header
        .iter()
        .enumerate()
        .filter(|(_, header)| matches!(column(header), Column::Title))
        .min_by_key(|(_, header)| matches!(header_key(header).as_str(), "name" | "nome"))
        .map(|(index, _)| index);
    let columns: Vec<_> = header
        .iter()
        .enumerate()
        .map(|(index, name)| {
            let name = name.trim();
            match column(name) {
                Column::Title if Some(index) != title_column => {
                    Column::Field(name, FieldKind::Text)
                }
                column => column,
            }
        })
        .collect();
    let mut vault = Vault::empty();
    let mut summary = ImportSummary::default();
    for (index, row) in csv.records().enumerate() {
        let row =
            row.map_err(|_| format!("The CSV contains an invalid entry at row {}.", index + 2))?;
        if row.iter().all(str::is_empty) {
            continue;
        }
        if let Some(provider) = provider {
            if let Some(entry) = provider.convert(&keys, &row, &mut summary).map_err(|_| {
                format!("The CSV contains invalid export data at row {}.", index + 2)
            })? {
                vault.entries.push(entry);
            }
        } else {
            vault.entries.push(convert(&columns, &row, &mut summary));
        }
    }
    if vault.entries.is_empty() {
        return Err("The CSV contains no entries.".into());
    }
    summary.entries = vault.entries.len();
    Ok((vault, summary))
}

#[derive(Clone, Copy)]
enum Provider {
    NordPass,
    LastPass,
    ProtonPass,
}

#[derive(Deserialize)]
struct NordField {
    label: String,
    #[serde(rename = "type")]
    kind: String,
    value: String,
}

impl Provider {
    fn convert(
        self,
        keys: &[String],
        row: &StringRecord,
        summary: &mut ImportSummary,
    ) -> Result<Option<Entry>, serde_json::Error> {
        let get = |key| {
            keys.iter()
                .position(|name| name == key)
                .and_then(|index| row.get(index))
                .unwrap_or_default()
        };
        let record_type = get("type");
        if matches!(self, Self::NordPass) && record_type == "folder" {
            return Ok(None);
        }
        let mut entry = new_imported_entry(get("name"));
        let (tag, notes) = match self {
            Self::NordPass => (get("folder"), get("note")),
            Self::LastPass => (get("grouping"), get("extra")),
            Self::ProtonPass => (get("vault"), get("note")),
        };
        entry.tags.push(folder_tag(tag));
        entry.normalize_tags();
        entry.favorite = flag(get("fav"));
        let website = get("url");
        let secure_note =
            matches!(self, Self::LastPass) && matches!(website, "http://sn" | "http://sn/");
        if !secure_note && !matches!(self, Self::ProtonPass) {
            add_imported_field(&mut entry, "Website", website, FieldKind::Url);
        }
        for (key, label, kind) in [
            ("username", "Username", FieldKind::Text),
            ("password", "Password", FieldKind::Password),
            ("email", "Email", FieldKind::Email),
        ] {
            add_imported_field(&mut entry, label, get(key), kind);
        }
        add_imported_otp(&mut entry, "One-time code", get("totp"), summary);
        match self {
            Self::NordPass => {
                add_imported_field(&mut entry, "Notes", notes, FieldKind::Multiline);
                for (key, label, kind) in [
                    ("cardholdername", "Cardholder name", FieldKind::Text),
                    ("cardnumber", "Card number", FieldKind::Secret),
                    ("cvc", "CVC", FieldKind::Secret),
                    ("pin", "PIN", FieldKind::Secret),
                    ("expirydate", "Expiration date", FieldKind::Text),
                    ("zipcode", "Postal code", FieldKind::Text),
                    ("fullname", "Full name", FieldKind::Text),
                    ("phonenumber", "Phone number", FieldKind::Text),
                    ("address1", "Address line 1", FieldKind::Text),
                    ("address2", "Address line 2", FieldKind::Text),
                    ("city", "City", FieldKind::Text),
                    ("country", "Country", FieldKind::Text),
                    ("state", "State", FieldKind::Text),
                ] {
                    add_imported_field(&mut entry, label, get(key), kind);
                }
                if !get("additionalurls").is_empty() {
                    for url in serde_json::from_str::<Vec<String>>(get("additionalurls"))? {
                        add_imported_field(&mut entry, "Website", &url, FieldKind::Url);
                    }
                }
                if !get("customfields").is_empty() {
                    for field in serde_json::from_str::<Vec<NordField>>(get("customfields"))? {
                        let kind = match field.kind.as_str() {
                            "text" if field.value.contains('\n') => FieldKind::Multiline,
                            "text" | "date" => FieldKind::Text,
                            _ => FieldKind::Secret,
                        };
                        add_imported_field(&mut entry, &field.label, &field.value, kind);
                    }
                }
            }
            Self::LastPass => {
                let kind = if secure_note {
                    FieldKind::Secret
                } else {
                    FieldKind::Multiline
                };
                add_imported_field(&mut entry, "Notes", notes, kind);
            }
            Self::ProtonPass => {
                entry.created_at = get("createtime")
                    .parse()
                    .ok()
                    .and_then(timestamp)
                    .unwrap_or(entry.created_at);
                entry.updated_at = get("modifytime")
                    .parse()
                    .ok()
                    .and_then(timestamp)
                    .unwrap_or(entry.created_at);
                entry.last_used = entry.updated_at;
                let urls = if get("autofillurls").is_empty() {
                    Vec::new()
                } else {
                    serde_json::from_str::<Vec<Value>>(get("autofillurls"))?
                };
                if urls.is_empty() {
                    for url in website.split(", ") {
                        add_imported_field(&mut entry, "Website", url, FieldKind::Url);
                    }
                } else {
                    proton_pass::add_websites(&mut entry, &urls);
                }
                if matches!(record_type, "creditCard" | "identity") && !notes.is_empty() {
                    proton_pass::add_content(
                        &mut entry,
                        serde_json::from_str::<Map<String, Value>>(notes)?,
                        summary,
                    );
                } else {
                    add_imported_field(&mut entry, "Notes", notes, FieldKind::Multiline);
                }
            }
        }
        Ok(Some(entry))
    }
}

fn convert(columns: &[Column<'_>], row: &StringRecord, summary: &mut ImportSummary) -> Entry {
    let mut entry = Entry::blank();
    entry.title = "Untitled".into();
    let mut main = Section::new("");
    let mut codes = Vec::new();
    for (column, value) in columns
        .iter()
        .zip(row.iter())
        .filter(|(_, value)| !value.is_empty())
    {
        match column {
            Column::Title if !value.trim().is_empty() => entry.title = value.to_owned(),
            Column::Category => entry.tags.push(folder_tag(value)),
            Column::Favorite if flag(value) => entry.favorite = true,
            Column::Archived if flag(value) => entry.tags.push("archived".into()),
            Column::Otp(label) => {
                let field = if let Some(config) = imported_totp(value) {
                    Field::new(label, &config.encode(), FieldKind::OneTimeCode)
                } else {
                    summary.unconfigured_codes += 1;
                    Field::new(label, value, FieldKind::Secret)
                };
                if field.kind == FieldKind::OneTimeCode
                    && main
                        .fields
                        .iter()
                        .any(|field| field.kind == FieldKind::OneTimeCode)
                {
                    let mut section = Section::new("One-time code");
                    section.fields.push(field);
                    codes.push(section);
                } else {
                    main.fields.push(field);
                }
            }
            Column::Field(label, kind) => {
                let label = if label.is_empty() {
                    Field::DEFAULT_LABEL
                } else {
                    label
                };
                main.fields.push(Field::new(label, value, *kind));
            }
            _ => {}
        }
    }
    entry.sections = vec![main];
    entry.sections.extend(codes);
    entry.normalize_tags();
    entry
}
