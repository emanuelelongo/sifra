use super::{folder_tag, imported_totp, ImportSummary};
use crate::model::{Entry, Field, FieldKind, Section, Vault};
use csv::{ReaderBuilder, StringRecord};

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
        .map_err(|_| "Could not read the Password Safe CSV headings.")?
        .clone();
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
        vault.entries.push(convert(&columns, &row, &mut summary));
    }
    if vault.entries.is_empty() {
        return Err("The CSV contains no entries.".into());
    }
    summary.entries = vault.entries.len();
    Ok((vault, summary))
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
