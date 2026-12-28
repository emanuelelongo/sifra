use crate::browser_site::{
    https_origin, login_identifiers, saved_website_origin, LoginIdentifiers,
};
use crate::model::{now_secs, totp_code, Entry, Field, FieldKind, Section, Vault};
use serde::{Deserialize, Serialize};
use url::Url;

pub fn origin(value: &str) -> Result<String, String> {
    https_origin(value).ok_or_else(|| "Open a website using HTTPS.".into())
}

fn fields(section: &Section, site: &str) -> Option<(usize, LoginIdentifiers)> {
    if !section.fields.iter().any(|field| {
        !field.kind.is_secret() && saved_website_origin(&field.value).as_deref() == Some(site)
    }) {
        return None;
    }
    Some((password_field(section)?, login_identifiers(section)))
}

fn password_field(section: &Section) -> Option<usize> {
    let mut passwords = section.fields.iter().enumerate().filter(|(_, field)| {
        field.label.eq_ignore_ascii_case("Password") && field.kind == FieldKind::Password
    });
    let (password, _) = passwords.next()?;
    passwords
        .next()
        .is_none()
        .then_some(password)
}

#[derive(Serialize)]
pub struct Login<'a> {
    id: &'a str,
    title: &'a str,
    username: &'a str,
    #[serde(rename = "hasCode")]
    has_code: bool,
    #[serde(rename = "hasPassword")]
    has_password: bool,
}

#[derive(Serialize)]
pub struct Credential<'a> {
    username: &'a str,
    password: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchEntry<'a> {
    id: &'a str,
    title: String,
    username: Option<String>,
    website: Option<String>,
    vault_name: &'a str,
}

pub fn search_entries<'a>(entries: &'a [Entry], vault_name: &'a str, terms: &'a [String]) -> impl Iterator<Item = SearchEntry<'a>> + 'a {
    entries.iter().filter_map(move |entry| {
        let usernames: Vec<_> = entry.sections.iter().filter_map(|section| {
            login_identifiers(section).read(section).map(|index| section.fields[index].value.as_str())
        }).collect();
        let websites: Vec<_> = entry.all_fields().filter(|field| field.kind == FieldKind::Url)
            .filter_map(|field| saved_website_origin(&field.value)).collect();
        let text = std::iter::once(entry.title.as_str()).chain(std::iter::once(vault_name))
            .chain(entry.tags.iter().map(String::as_str)).chain(usernames.iter().copied())
            .chain(websites.iter().map(String::as_str)).collect::<Vec<_>>().join(" ").to_lowercase();
        terms.iter().all(|term| text.contains(term)).then(|| SearchEntry {
            id: &entry.id,
            title: entry.title.chars().take(256).collect(),
            username: usernames.first().map(|value| value.chars().take(256).collect()),
            website: websites.into_iter().next(),
            vault_name,
        })
    })
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ManualFill {
    Username,
    Password,
    Both,
}

fn manual_username(section: &Section) -> Option<&str> {
    login_identifiers(section).read(section).map(|index| section.fields[index].value.as_str())
}

fn manual_password(section: &Section) -> Option<&str> {
    if let Some(value) = password_field(section).map(|index| section.fields[index].value.as_str()).filter(|value| !value.is_empty()) {
        return Some(value);
    }
    let mut passwords = section.fields.iter()
        .filter(|field| field.kind == FieldKind::Password && !field.value.is_empty());
    let first = passwords.next()?;
    passwords.next().is_none().then_some(first.value.as_str())
}

fn website_field(section: &Section) -> Option<usize> {
    section.fields.iter().position(|field| website_label(field, "Website"))
        .or_else(|| section.fields.iter().position(|field| website_label(field, "URL")))
}

fn website_label(field: &Field, label: &str) -> bool {
    matches!(field.kind, FieldKind::Url | FieldKind::Text) && field.label.eq_ignore_ascii_case(label)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManualSection<'a> {
    id: &'a str,
    title: &'a str,
    username: Option<String>,
    has_password: bool,
    has_website: bool,
    website: Option<String>,
}

pub fn manual_sections(entry: &Entry) -> impl Iterator<Item = ManualSection<'_>> {
    entry.sections.iter().map(|section| ManualSection {
        id: &section.id,
        title: &section.title,
        username: manual_username(section).map(|value| value.chars().take(256).collect()),
        has_password: manual_password(section).is_some(),
        has_website: website_field(section).is_some_and(|index| !section.fields[index].value.trim().is_empty()),
        website: website_field(section).and_then(|index| saved_website_origin(&section.fields[index].value)),
    })
}

pub fn manual_fill<'a>(entry: &'a Entry, section: &str, fields: ManualFill) -> Result<Credential<'a>, String> {
    let section = entry.sections.iter().find(|candidate| candidate.id == section)
        .ok_or("This login is no longer available.")?;
    let username = match fields {
        ManualFill::Username | ManualFill::Both => manual_username(section).ok_or("This login has no username.")?,
        ManualFill::Password => "",
    };
    let password = match fields {
        ManualFill::Password | ManualFill::Both => manual_password(section).ok_or("This login has no password.")?,
        ManualFill::Username => "",
    };
    Ok(Credential { username, password })
}

pub fn set_website(entry: &mut Entry, section: &str, site: &str, revision: i64) -> Result<(), String> {
    if entry.updated_at != revision {
        return Err("The entry changed. Open it again before updating the website.".into());
    }
    let section = entry.sections.iter_mut().find(|candidate| candidate.id == section)
        .ok_or("This login is no longer available.")?;
    if let Some(index) = website_field(section) {
        let field = &mut section.fields[index];
        field.value = site.to_owned();
        field.change_kind(FieldKind::Url);
    } else {
        section.fields.push(Field::new("Website", site, FieldKind::Url));
    }
    entry.updated_at = now_secs().max(entry.updated_at.saturating_add(1));
    Ok(())
}

#[derive(Serialize)]
pub struct Update<'a> {
    pub id: &'a str,
    title: &'a str,
    pub revision: i64,
}

pub fn review<'a>(vault: &'a Vault, site: &str, username: &str, password: &str) -> (bool, Vec<Update<'a>>) {
    let mut updates = Vec::new();
    for entry in &vault.entries {
        for section in &entry.sections {
            let Some((index, identifiers)) = fields(section, site) else { continue };
            if identifiers.read(section).is_none_or(|index| section.fields[index].value != username) {
                continue;
            }
            if section.fields[index].value == password { return (true, Vec::new()); }
            if updates.len() < 100 {
                updates.push(Update { id: &section.id, title: &entry.title, revision: entry.updated_at });
            }
        }
    }
    (false, updates)
}

pub fn list<'a>(vault: &'a Vault, site: &'a str) -> Vec<Login<'a>> {
    list_entries(&vault.entries, site).take(100).collect()
}

pub fn list_entries<'a>(entries: &'a [Entry], site: &'a str) -> impl Iterator<Item = Login<'a>> + 'a {
    entries
        .iter()
        .flat_map(move |entry| {
            entry.sections.iter().filter_map(move |section| {
                let (password, username) = fields(section, site)?;
                let username = username
                    .read(section)
                    .map_or("", |index| section.fields[index].value.as_str());
                let has_password = !section.fields[password].value.is_empty();
                let has_code = entry.browser_totp(section).is_some();
                if username.is_empty() && !has_password && !has_code {
                    return None;
                }
                Some(Login {
                    id: &section.id,
                    title: &entry.title,
                    username,
                    has_code,
                    has_password,
                })
            })
        })
}

pub fn fill<'a>(vault: &'a Vault, site: &str, id: &str) -> Result<Credential<'a>, String> {
    let section = vault
        .entries
        .iter()
        .flat_map(|entry| &entry.sections)
        .find(|section| section.id == id)
        .ok_or("This login is unavailable on the current website.")?;
    let (password, username) =
        fields(section, site).ok_or("This login is unavailable on the current website.")?;
    let password = &section.fields[password].value;
    if password.is_empty() {
        return Err("This login has no password.".into());
    }
    Ok(Credential {
        username: username
            .read(section)
            .map_or("", |index| &section.fields[index].value),
        password,
    })
}

pub fn code(vault: &Vault, site: &str, id: &str, now: u64) -> Result<String, String> {
    let (entry, section) = vault
        .entries
        .iter()
        .find_map(|entry| {
            let section = entry.sections.iter().find(|section| section.id == id)?;
            Some((entry, section))
        })
        .ok_or("This login is unavailable on the current website.")?;
    fields(section, site).ok_or("This login is unavailable on the current website.")?;
    let config = entry
        .browser_totp(section)
        .ok_or("This login needs a single one-time code configured in Sifra.")?;
    totp_code(&config, now).ok_or_else(|| "The one-time code is unavailable.".into())
}

pub fn save(
    vault: &mut Vault,
    site: &str,
    id: Option<&str>,
    username: &str,
    password: &str,
) -> Result<(), String> {
    if password.is_empty() || password.len() > 65_536 || username.len() > 4_096 {
        return Err("Enter a valid username and password.".into());
    }
    save_fields(vault, site, id, username, Some(password))
}

pub fn save_username(
    vault: &mut Vault,
    site: &str,
    id: Option<&str>,
    username: &str,
) -> Result<(), String> {
    let username = username.trim();
    if username.is_empty() || username.len() > 4_096 {
        return Err("Enter an email address or phone number.".into());
    }
    save_fields(vault, site, id, username, None)
}

fn save_fields(
    vault: &mut Vault,
    site: &str,
    id: Option<&str>,
    username: &str,
    password: Option<&str>,
) -> Result<(), String> {
    if let Some(id) = id {
        let (entry, section_index) = vault
            .entries
            .iter_mut()
            .find_map(|entry| {
                let index = entry.sections.iter().position(|section| section.id == id)?;
                Some((entry, index))
            })
            .ok_or("This login is no longer available.")?;
        let section = &mut entry.sections[section_index];
        let (password_index, identifiers) =
            fields(section, site).ok_or("This login is unavailable on the current website.")?;
        if let Some(password) = password {
            section.fields[password_index].value = password.to_owned();
        }
        if !username.is_empty() {
            let index = identifiers.username.or_else(|| {
                username
                    .contains('@')
                    .then_some(identifiers.email)
                    .flatten()
            });
            if let Some(index) = index {
                section.fields[index].value = username.to_owned();
            } else {
                section
                    .fields
                    .push(Field::new("Username", username, FieldKind::Text));
            }
        }
        entry.updated_at = now_secs().max(entry.updated_at.saturating_add(1));
    } else {
        let host = Url::parse(site).map_err(|_| "Open a website using HTTPS.")?;
        let mut entry = Entry::blank();
        entry.title = host.host_str().unwrap_or(site).to_owned();
        entry.sections[0].fields[0].value = username.to_owned();
        if let Some(password) = password {
            entry.sections[0].fields[1].value = password.to_owned();
        }
        entry.sections[0].fields[2].value = site.to_owned();
        vault.entries.push(entry);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_search_includes_entries_without_a_site_but_excludes_secret_fields() {
        let mut vault = Vault::empty();
        save(&mut vault, "https://example.test", None, "alice", "secret phrase").unwrap();
        let mut note = Entry::blank();
        note.title = "Travel notes".into();
        vault.entries.push(note);
        assert_eq!(search_entries(&vault.entries, "family", &["travel".into()]).count(), 1);
        assert_eq!(search_entries(&vault.entries, "family", &["alice".into(), "example.test".into(), "family".into()]).count(), 1);
        assert_eq!(search_entries(&vault.entries, "family", &["secret phrase".into()]).count(), 0);
    }

    #[test]
    fn manual_fill_selects_credentials_without_changing_site_matching() {
        let site = "https://login.example.test";
        let mut vault = Vault::empty();
        let mut entry = Entry::blank();
        let section = entry.sections[0].id.clone();
        entry.sections[0].fields[0].value = "alice".into();
        entry.sections[0].fields[1].value = "password".into();
        assert_eq!(manual_fill(&entry, &section, ManualFill::Username).unwrap().password, "");
        assert_eq!(manual_fill(&entry, &section, ManualFill::Password).unwrap().username, "");
        assert_eq!(manual_fill(&entry, &section, ManualFill::Both).unwrap().password, "password");
        let revision = entry.updated_at;
        set_website(&mut entry, &section, site, revision).unwrap();
        assert!(set_website(&mut entry, &section, "https://other.example.test", revision).is_err());
        vault.entries.push(entry);
        assert_eq!(fill(&vault, site, &section).unwrap().username, "alice");
        assert!(fill(&vault, "https://other.example.test", &section).is_err());
        assert_eq!(manual_fill(&vault.entries[0], &section, ManualFill::Both).unwrap().username, "alice");
    }

    #[test]
    fn automatic_review_distinguishes_new_updated_and_identical_logins() {
        let site = "https://example.test";
        let mut vault = Vault::empty();
        save(&mut vault, site, None, "alice", "old password").unwrap();
        save(&mut vault, site, None, "bob", "new password").unwrap();
        let (identical, updates) = review(&vault, site, "alice", "new password");
        assert!(!identical);
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].id, vault.entries[0].sections[0].id);
        assert_eq!(updates[0].revision, vault.entries[0].updated_at);
        assert!(review(&vault, site, "bob", "new password").0);
        assert!(review(&vault, site, "charlie", "new password").1.is_empty());
        assert!(review(&vault, "https://other.example.test", "alice", "new password").1.is_empty());
    }

    #[test]
    fn uses_a_login_email_when_username_is_missing_but_ignores_recovery_email() {
        let site = "https://www.netflix.com";
        let mut vault = Vault::empty();
        save(&mut vault, site, None, "alex", "fixture password").unwrap();
        let section = &mut vault.entries[0].sections[0];
        let id = section.id.clone();
        section.fields[0].value.clear();
        section.fields.push(Field::new(
            "Recovery email",
            "recovery@example.test",
            FieldKind::Email,
        ));
        assert!(list(&vault, site)[0].username.is_empty());

        vault.entries[0].sections[0].fields.push(Field::new(
            "E-mail address",
            "login@example.test",
            FieldKind::Email,
        ));
        assert_eq!(list(&vault, site)[0].username, "login@example.test");
        assert_eq!(
            fill(&vault, site, &id).unwrap().username,
            "login@example.test"
        );

        vault.entries[0].sections[0].fields[0].value = "explicit-username".into();
        assert_eq!(
            fill(&vault, site, &id).unwrap().username,
            "explicit-username"
        );
    }

    #[test]
    fn reuses_an_existing_login_with_a_schemeless_website() {
        let site = "https://www.netflix.com";
        let mut vault = Vault::empty();
        save(&mut vault, site, None, "alex", "fixture password").unwrap();
        let section = &mut vault.entries[0].sections[0];
        let id = section.id.clone();
        section.fields[2].value = "www.netflix.com".into();

        assert_eq!(list(&vault, site).len(), 1);
        assert_eq!(fill(&vault, site, &id).unwrap().username, "alex");
        assert!(fill(&vault, "https://netflix.com", &id).is_err());
        assert!(fill(&vault, "https://www.netflix.com:8443", &id).is_err());
    }

    #[test]
    fn saves_username_first_and_can_add_a_password_to_the_same_login() {
        let site = "https://example.test";
        let mut vault = Vault::empty();
        assert!(save_username(&mut vault, site, None, "  ").is_err());
        save_username(&mut vault, site, None, "  alex@example.test ").unwrap();
        let id = vault.entries[0].sections[0].id.clone();
        let saved = list(&vault, site);
        assert_eq!(saved[0].username, "alex@example.test");
        assert!(!saved[0].has_password);
        assert!(fill(&vault, site, &id).is_err());
        assert!(list(&vault, "https://other.test").is_empty());

        save(&mut vault, site, Some(&id), "", "fixture password").unwrap();
        assert_eq!(vault.entries.len(), 1);
        assert_eq!(
            fill(&vault, site, &id).unwrap().username,
            "alex@example.test"
        );

        save_username(&mut vault, site, Some(&id), "new@example.test").unwrap();
        let login = fill(&vault, site, &id).unwrap();
        assert_eq!(login.username, "new@example.test");
        assert_eq!(login.password, "fixture password");
    }

    #[test]
    fn supplies_only_the_current_code_for_the_selected_login_and_origin() {
        let site = "https://example.test";
        let mut vault = Vault::empty();
        save(&mut vault, site, None, "alex", "fixture password").unwrap();
        let login = &mut vault.entries[0];
        let id = login.sections[0].id.clone();
        let seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let config = crate::model::TotpConfig {
            secret: seed.into(),
            ..Default::default()
        };
        let mut verification = Section::new("Security");
        verification.fields.push(Field::new(
            "Authenticator",
            &config.encode(),
            FieldKind::OneTimeCode,
        ));
        login.sections.push(verification);
        let matches = list(&vault, site);
        assert!(matches[0].has_code);
        assert_eq!(code(&vault, site, &id, 59).unwrap(), "287082");
        let metadata = serde_json::to_string(&matches).unwrap();
        assert!(!metadata.contains(seed) && !metadata.contains("287082"));
        assert!(code(&vault, "https://other.test", &id, 59).is_err());
        let mut other = Section::new("Another authenticator");
        other.fields.push(Field::new(
            "Other code",
            &config.encode(),
            FieldKind::OneTimeCode,
        ));
        vault.entries[0].sections.push(other);
        assert!(!list(&vault, site)[0].has_code);
        assert!(code(&vault, site, &id, 59).is_err());
    }

    #[test]
    fn fill_and_update_are_bound_to_the_exact_https_origin() {
        let mut vault = Vault::empty();
        let site = "https://example.test";
        save(&mut vault, site, None, "alex", "fixture secret").unwrap();
        let id = vault.entries[0].sections[0].id.clone();
        let matches = list(&vault, site);
        assert_eq!(matches.len(), 1);
        assert!(!serde_json::to_string(&matches)
            .unwrap()
            .contains("fixture secret"));
        assert!(list(&vault, "https://example.test:8443").is_empty());
        assert!(fill(&vault, "https://sub.example.test", &id).is_err());
        assert!(save(
            &mut vault,
            "https://other.test",
            Some(&id),
            "alex",
            "replacement"
        )
        .is_err());
        save(&mut vault, site, Some(&id), "alex", "replacement").unwrap();
        assert_eq!(fill(&vault, site, &id).unwrap().password, "replacement");
        assert_eq!(vault.entries.len(), 1);
        assert!(origin("http://example.test").is_err());
    }
}
