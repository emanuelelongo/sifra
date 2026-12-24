use chrono::{DateTime, Local, TimeZone};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn new_id(prefix: &str) -> String {
    use rand::Rng;
    let n: u64 = rand::thread_rng().gen();
    format!("{prefix}-{n:016x}")
}

pub fn new_uuid() -> String {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex = b.iter().map(|v| format!("{v:02x}")).collect::<String>();
    format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])
}

pub fn is_uuid(value: &str) -> bool {
    value.len() == 36 && value.bytes().enumerate().all(|(index, byte)| {
        if matches!(index, 8 | 13 | 18 | 23) { byte == b'-' }
        else { byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase() }
    })
}

/// Moves one item by `delta` places inside a list. Returns false when the move
/// would leave the list (for example moving the first item up).
#[allow(dead_code)]
pub fn move_item<T>(items: &mut [T], from: usize, delta: isize) -> bool {
    if from >= items.len() {
        return false;
    }
    let target = from as isize + delta;
    if target < 0 || target as usize >= items.len() {
        return false;
    }
    items.swap(from, target as usize);
    true
}

/// Moves the item at `from` so that it lands before `insert_before` in the
/// original list. A drop onto the item's own edges is a no-op.
pub fn reorder_item<T>(items: &mut Vec<T>, from: usize, insert_before: usize) -> bool {
    if from >= items.len() {
        return false;
    }
    let target = insert_before.min(items.len());
    if target == from || target == from + 1 {
        return false;
    }
    let item = items.remove(from);
    let target = if target > from { target - 1 } else { target };
    items.insert(target.min(items.len()), item);
    true
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum FieldKind {
    Text,
    #[serde(rename = "Secret")]
    Password,
    #[serde(rename = "Sensitive")]
    Secret,
    Multiline,
    Url,
    Email,
    OneTimeCode,
}

impl FieldKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Text => "Text",
            Self::Password => "Password",
            Self::Secret => "Secret",
            Self::Multiline => "Paragraph",
            Self::Url => "Link",
            Self::Email => "Email",
            Self::OneTimeCode => "One-time code",
        }
    }

    pub fn is_secret(self) -> bool {
        matches!(self, Self::Password | Self::Secret | Self::OneTimeCode)
    }

    /// The one-character mark that follows a field label in nerd mode.
    /// Plain text has no mark.
    pub fn suffix(self) -> &'static str {
        match self {
            Self::Text => "",
            Self::Password => "!",
            Self::Secret => "%",
            Self::Multiline => "#",
            Self::Url => ">",
            Self::Email => "@",
            Self::OneTimeCode => "~",
        }
    }

    pub fn from_suffix(c: char) -> Option<Self> {
        match c {
            '!' => Some(Self::Password),
            '%' => Some(Self::Secret),
            '#' => Some(Self::Multiline),
            '>' => Some(Self::Url),
            '@' => Some(Self::Email),
            '~' => Some(Self::OneTimeCode),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum TotpAlgorithm {
    #[default]
    SHA1,
    SHA256,
    SHA512,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct TotpConfig {
    pub secret: String,
    pub algorithm: TotpAlgorithm,
    pub digits: u8,
    pub period: u32,
    pub epoch: u64,
}

impl Default for TotpConfig {
    fn default() -> Self {
        Self {
            secret: String::new(),
            algorithm: TotpAlgorithm::SHA1,
            digits: 6,
            period: 30,
            epoch: 0,
        }
    }
}

impl TotpConfig {
    pub fn is_valid(&self) -> bool {
        totp_code(self, self.epoch).is_some()
    }

    pub fn remaining(&self, now: u64) -> Option<u64> {
        let period = u64::from(self.period);
        Some(period - now.checked_sub(self.epoch)?.checked_rem(period)?)
    }

    pub fn encode(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    pub fn decode(value: &str) -> Option<Self> {
        serde_json::from_str(value).ok()
    }
}

pub fn totp_code(config: &TotpConfig, unix_seconds: u64) -> Option<String> {
    if !(6..=8).contains(&config.digits) || config.period == 0 {
        return None;
    }
    let secret: String = config.secret
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if secret.is_empty() {
        return None;
    }
    let key = if secret.ends_with('=') {
        data_encoding::BASE32.decode(secret.as_bytes())
    } else {
        data_encoding::BASE32_NOPAD.decode(secret.as_bytes())
    }.ok()?;
    let counter = (unix_seconds.checked_sub(config.epoch)? / u64::from(config.period)).to_be_bytes();
    macro_rules! digest {
        ($algorithm:ty) => {{
            let mut mac = Hmac::<$algorithm>::new_from_slice(&key).ok()?;
            mac.update(&counter);
            mac.finalize().into_bytes().to_vec()
        }};
    }
    let hash = match config.algorithm {
        TotpAlgorithm::SHA1 => digest!(Sha1),
        TotpAlgorithm::SHA256 => digest!(Sha256),
        TotpAlgorithm::SHA512 => digest!(Sha512),
    };
    let offset = (*hash.last()? & 0x0f) as usize;
    let binary = (u32::from(hash[offset] & 0x7f) << 24)
        | (u32::from(hash[offset + 1]) << 16)
        | (u32::from(hash[offset + 2]) << 8)
        | u32::from(hash[offset + 3]);
    let modulus = 10u32.pow(config.digits as u32);
    Some(format!("{:0width$}", binary % modulus, width = config.digits as usize))
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Field {
    pub id: String,
    pub label: String,
    pub value: String,
    pub kind: FieldKind,
}

impl Field {
    pub const DEFAULT_LABEL: &str = "New field";

    pub fn new(label: &str, value: &str, kind: FieldKind) -> Self {
        Self {
            id: new_id("f"),
            label: label.to_string(),
            value: value.to_string(),
            kind,
        }
    }

    pub fn change_kind(&mut self, kind: FieldKind) {
        if self.kind == kind { return; }
        if self.label == Self::DEFAULT_LABEL {
            self.label = kind.label().into();
        }
        if self.kind == FieldKind::OneTimeCode || kind == FieldKind::OneTimeCode {
            self.value.clear();
        }
        self.kind = kind;
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Section {
    pub id: String,
    pub title: String,
    pub fields: Vec<Field>,
}

impl Section {
    pub fn new(title: &str) -> Self {
        Self {
            id: new_id("s"),
            title: title.to_string(),
            fields: Vec::new(),
        }
    }
    fn login(username: &str, password: &str, website: &str, notes: &str) -> Self {
        let mut section = Self::new("");
        section.fields = vec![
            Field::new("Username", username, FieldKind::Text),
            Field::new("Password", password, FieldKind::Password),
            Field::new("Website", website, FieldKind::Url),
            Field::new("Notes", notes, FieldKind::Multiline),
        ];
        section
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Passkey {
    pub credential_id: String,
    pub relying_party: String,
    pub user_name: String,
    pub user_handle: String,
    pub private_key: String,
}

// Keep the signing key out of diagnostic output.
impl std::fmt::Debug for Passkey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Passkey").field("relying_party", &self.relying_party).finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Entry {
    pub id: String,
    pub title: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub sections: Vec<Section>,
    pub passkeys: Vec<Passkey>,
    pub created_at: i64,
    pub updated_at: i64,
    pub last_used: i64,
}

impl Entry {
    pub fn blank() -> Self {
        let t = now_secs();
        Self {
            id: new_id("e"),
            title: String::new(),
            tags: Vec::new(),
            favorite: false,
            sections: vec![Section::login("", "", "", "")],
            passkeys: Vec::new(),
            created_at: t,
            updated_at: t,
            last_used: t,
        }
    }

    #[allow(dead_code)]
    pub fn browser_totp(&self, login: &Section) -> Option<TotpConfig> {
        fn codes(section: &Section) -> impl Iterator<Item = TotpConfig> + '_ {
            section.fields.iter()
                .filter(|field| field.kind == FieldKind::OneTimeCode)
                .filter_map(|field| TotpConfig::decode(&field.value).filter(TotpConfig::is_valid))
        }

        let mut local = codes(login);
        if let Some(config) = local.next() {
            return local.next().is_none().then_some(config);
        }

        // A separate code section is safe only when the entry represents one login.
        let login_count = self.sections.iter().filter(|section| section.fields.iter().any(|field| {
            field.kind == FieldKind::Password && field.label.eq_ignore_ascii_case("Password")
        })).take(2).count();
        if login_count != 1 {
            return None;
        }
        let mut other = self.sections.iter()
            .filter(|section| section.id != login.id)
            .flat_map(codes);
        let config = other.next()?;
        other.next().is_none().then_some(config)
    }

    pub fn same_editable_content(&self, other: &Self) -> bool {
        self.passkeys == other.passkeys && self.same_fields(other)
    }

    fn same_fields(&self, other: &Self) -> bool {
        self.title == other.title
            && self.tags == other.tags
            && self.favorite == other.favorite
            && self.sections.len() == other.sections.len()
            && self
                .sections
                .iter()
                .zip(&other.sections)
                .all(|(left, right)| {
                    left.title == right.title
                        && left.fields.len() == right.fields.len()
                        && left.fields.iter().zip(&right.fields).all(|(left, right)| {
                            left.label == right.label
                                && left.value == right.value
                                && left.kind == right.kind
                        })
                })
    }

    pub fn move_field(&mut self, field_id: &str, section_id: &str, insertion: usize) -> bool {
        let Some(destination) = self
            .sections
            .iter()
            .position(|section| section.id == section_id)
        else {
            return false;
        };
        if insertion > self.sections[destination].fields.len() {
            return false;
        }
        let Some((source, index)) =
            self.sections
                .iter()
                .enumerate()
                .find_map(|(section_index, section)| {
                    section
                        .fields
                        .iter()
                        .position(|field| field.id == field_id)
                        .map(|field_index| (section_index, field_index))
                })
        else {
            return false;
        };
        if source == destination {
            return reorder_item(&mut self.sections[source].fields, index, insertion);
        }
        if self.sections[source].fields[index].kind == FieldKind::OneTimeCode
            && self.sections[destination].fields.iter().any(|field| field.kind == FieldKind::OneTimeCode)
        {
            return false;
        }
        let field = self.sections[source].fields.remove(index);
        self.sections[destination].fields.insert(insertion, field);
        true
    }

    pub fn duplicate(&self, include_values: bool) -> Self {
        let mut copy = self.clone();
        copy.passkeys.clear();
        let now = now_secs();
        copy.id = new_id("e");
        copy.title = format!("{} (copy)", self.title);
        copy.favorite = false;
        copy.created_at = now;
        copy.updated_at = now;
        copy.last_used = now;
        for section in &mut copy.sections {
            section.id = new_id("s");
            for field in &mut section.fields {
                field.id = new_id("f");
                if !include_values {
                    field.value.clear();
                }
            }
        }
        copy
    }

    pub fn subtitle(&self) -> String {
        if let Some(field) = self
            .all_fields()
            .find(|field| !field.kind.is_secret() && !field.value.trim().is_empty())
        {
            if field.kind == FieldKind::Url {
                return clean_url(&field.value);
            }
            return first_line(&field.value);
        }
        self.sections
            .iter()
            .skip(1)
            .find(|section| !section.title.is_empty())
            .map(|section| section.title.clone())
            .unwrap_or_default()
    }

    pub fn haystack(&self) -> String {
        let mut text = format!("{} {}", self.title, self.tags.join(" "));
        for section in &self.sections {
            text.push(' ');
            text.push_str(&section.title);
            for field in &section.fields {
                text.push(' ');
                text.push_str(&field.label);
                text.push(' ');
                if field.kind != FieldKind::OneTimeCode {
                    text.push_str(&field.value);
                }
            }
        }
        text.to_lowercase()
    }

    pub fn validate_totp(&self) -> Result<(), String> {
        for section in &self.sections {
            let mut fields = section.fields.iter().filter(|field| field.kind == FieldKind::OneTimeCode);
            if let Some(field) = fields.next() {
                if fields.next().is_some() {
                    return Err(format!("Only one one-time code is allowed per section ({0}).", section.title));
                }
                if !field.value.is_empty() && !TotpConfig::decode(&field.value).is_some_and(|config| config.is_valid()) {
                    return Err(format!("Invalid one-time code configuration in {0}.", section.title));
                }
            }
        }
        Ok(())
    }

    pub fn normalize_sections(&mut self) {
        if self.sections.is_empty() {
            self.sections.push(Section::new(""));
        }
        self.sections[0].title.clear();
        for section in self.sections.iter_mut().skip(1) {
            let title = section.title.trim();
            section.title = if title.is_empty() { "New section" } else { title }.to_owned();
        }
    }

    pub fn prune_empty_fields(&mut self) {
        for section in &mut self.sections {
            section.fields.retain(|field| {
                if matches!(field.kind, FieldKind::Password | FieldKind::Secret) { !field.value.is_empty() }
                else { !field.value.trim().is_empty() }
            });
        }
        // The first section is reserved for the main login fields.
        let mut main = true;
        self.sections.retain(|section| std::mem::take(&mut main) || !section.fields.is_empty());
        if self.sections.len() == 1 && self.sections[0].fields.is_empty() {
            self.sections.clear();
        }
    }

    pub fn main_website(&self) -> Option<&str> {
        self.sections.first()?.fields.iter()
            .find(|field| field.kind == FieldKind::Url && !field.value.trim().is_empty())
            .map(|field| field.value.trim())
    }

    pub fn normalize_tags(&mut self) {
        let mut seen = Vec::new();
        for tag in self.tags.iter() {
            let t = tag.trim();
            if valid_tag(t) && !seen.iter().any(|x: &String| x.eq_ignore_ascii_case(t)) {
                seen.push(t.to_string());
            }
        }
        self.tags = seen;
    }

    pub fn all_fields(&self) -> impl Iterator<Item = &Field> {
        self.sections.iter().flat_map(|s| s.fields.iter())
    }
}

pub fn valid_tag(tag: &str) -> bool {
    !tag.is_empty()
        && !tag
            .chars()
            .any(|ch| ch.is_whitespace() || matches!(ch, '#' | ':'))
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Vault {
    pub schema: u32,
    pub vault_id: String,
    pub entries: Vec<Entry>,
    #[serde(skip)]
    pub(crate) recovery: Option<crate::vault_file::RecoveryEnvelope>,
}

pub fn move_entry(
    entry: &Entry,
    source: &mut Vault,
    destination: &mut Vault,
    save_destination: impl FnOnce(&Vault) -> Result<(), String>,
    save_source: impl FnOnce(&Vault) -> Result<(), String>,
) -> Result<(), String> {
    move_entries(std::slice::from_ref(entry), source, destination, save_destination, save_source)
}

pub(crate) fn move_entries(
    entries: &[Entry],
    source: &mut Vault,
    destination: &mut Vault,
    save_destination: impl FnOnce(&Vault) -> Result<(), String>,
    save_source: impl FnOnce(&Vault) -> Result<(), String>,
) -> Result<(), String> {
    if source.vault_id == destination.vault_id {
        return Err("Choose a different vault.".into());
    }
    if entries.is_empty() {
        return Ok(());
    }
    let mut additions = Vec::new();
    for entry in entries {
        if source.find(&entry.id) != Some(entry) {
            return Err("A source entry changed. Reopen it and try again.".into());
        }
        match destination.find(&entry.id) {
            Some(existing) if existing != entry => {
                return Err("The destination already contains a different version of a selected entry.".into());
            }
            Some(_) => {} // A previous attempt saved the destination copy.
            None => additions.push(entry),
        }
    }
    if !additions.is_empty() {
        let mut updated = destination.clone();
        for entry in additions { updated.upsert(entry.clone()); }
        save_destination(&updated)?;
        *destination = updated;
    }

    let mut updated = source.clone();
    let moved_ids: std::collections::HashSet<_> = entries.iter().map(|entry| entry.id.as_str()).collect();
    updated.entries.retain(|entry| !moved_ids.contains(entry.id.as_str()));
    save_source(&updated).map_err(|error| {
        format!("The destination was saved, but the source could not be updated. Try the move again. {error}")
    })?;
    *source = updated;
    Ok(())
}

impl Vault {
    pub fn empty() -> Self {
        Self {
            schema: 1,
            vault_id: new_uuid(),
            recovery: None,
            entries: Vec::new(),
        }
    }

    pub fn find(&self, id: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.id == id)
    }

    pub fn find_mut(&mut self, id: &str) -> Option<&mut Entry> {
        self.entries.iter_mut().find(|e| e.id == id)
    }

    pub fn check_passkey_duplicates(&self, entry: &Entry) -> Result<(), String> {
        if entry.passkeys.is_empty() { return Ok(()); }
        let keys: std::collections::HashSet<_> = entry.passkeys.iter()
            .map(|key| (&key.relying_party, &key.credential_id))
            .collect();
        if keys.len() != entry.passkeys.len() {
            return Err("This entry contains the same passkey more than once.".into());
        }
        if let Some(other) = self.entries.iter().find(|other| other.id != entry.id &&
            other.passkeys.iter().any(|key| keys.contains(&(&key.relying_party, &key.credential_id))))
        {
            return Err(format!("A passkey is already saved in “{}”. Remove it there first.", other.title));
        }
        Ok(())
    }

    pub fn upsert(&mut self, entry: Entry) {
        if let Some(existing) = self.find_mut(&entry.id) {
            *existing = entry;
        } else {
            self.entries.insert(0, entry);
        }
    }

    pub fn remove(&mut self, id: &str) -> Option<Entry> {
        if let Some(pos) = self.entries.iter().position(|e| e.id == id) {
            Some(self.entries.remove(pos))
        } else {
            None
        }
    }

    pub fn tags(&self) -> Vec<(String, usize)> {
        let mut map = BTreeMap::new();
        for entry in &self.entries {
            for tag in &entry.tags {
                map.entry(tag.to_ascii_lowercase())
                    .or_insert_with(|| (tag.clone(), 0))
                    .1 += 1;
            }
        }
        map.into_values().collect()
    }

    pub fn demo() -> Self {
        let now = now_secs();
        let day = 86_400;
        let mk = |title: &str,
                  username: &str,
                  password: &str,
                  url: &str,
                  notes: &str,
                  tags: &[&str],
                  favorite: bool,
                  sections: Vec<Section>,
                  age_days: i64| {
            let mut login = Section::login(username, password, url, notes);
            // Preview ids are stable so screenshots and test fixtures can select rows.
            let id = format!("demo-{}", slug(title));
            login.id = format!("{id}-login");
            for (index, field) in login.fields.iter_mut().enumerate() {
                field.id = format!("{id}-login-{index}");
            }
            Entry {
                id,
                title: title.to_string(),
                tags: tags.iter().map(|t| t.to_string()).collect(),
                favorite,
                sections: std::iter::once(login).chain(sections).collect(),
                passkeys: Vec::new(),
                created_at: now - age_days * day,
                updated_at: now - (age_days * day) / 3,
                last_used: now - 3_600,
            }
        };

        let workspace = Section {
            id: "demo-s-workspace".into(),
            title: "Workspace".into(),
            fields: vec![
                Field {
                    id: "demo-f-workspace-id".into(),
                    label: "Workspace ID".into(),
                    value: "northwind-prod".into(),
                    kind: FieldKind::Text,
                },
                Field {
                    id: "demo-f-region".into(),
                    label: "Region".into(),
                    value: "eu-west-1".into(),
                    kind: FieldKind::Text,
                },
                Field {
                    id: "demo-f-token".into(),
                    label: "API token".into(),
                    value: "lumen_sk_9f3c7a2e41d84b06".into(),
                    kind: FieldKind::Password,
                },
            ],
        };
        let recovery = Section {
            id: "demo-s-recovery".into(),
            title: "Recovery".into(),
            fields: vec![
                Field {
                    id: "demo-f-recovery-mail".into(),
                    label: "Recovery email".into(),
                    value: "alex@northwind.studio".into(),
                    kind: FieldKind::Email,
                },
                Field {
                    id: "demo-f-backup-code".into(),
                    label: "Backup code".into(),
                    value: "4Q7K-2M9P-XR6T".into(),
                    kind: FieldKind::Password,
                },
            ],
        };

        let mail_app = Section {
            id: "demo-s-mail".into(),
            title: "Mail app".into(),
            fields: vec![
                Field {
                    id: "demo-f-imap".into(),
                    label: "IMAP server".into(),
                    value: "mail.northwind.example".into(),
                    kind: FieldKind::Text,
                },
                Field {
                    id: "demo-f-port".into(),
                    label: "Port".into(),
                    value: "993".into(),
                    kind: FieldKind::Text,
                },
                Field {
                    id: "demo-f-app-pass".into(),
                    label: "App password".into(),
                    value: "nw-mail-8842-kq".into(),
                    kind: FieldKind::Password,
                },
            ],
        };

        let bank_account = Section {
            id: "demo-s-account".into(),
            title: "Account".into(),
            fields: vec![
                Field {
                    id: "demo-f-customer".into(),
                    label: "Customer number".into(),
                    value: "AT-4471-092".into(),
                    kind: FieldKind::Text,
                },
                Field {
                    id: "demo-f-branch".into(),
                    label: "Branch".into(),
                    value: "Riverside".into(),
                    kind: FieldKind::Text,
                },
                Field {
                    id: "demo-f-pin".into(),
                    label: "Card PIN".into(),
                    value: "6094".into(),
                    kind: FieldKind::Password,
                },
            ],
        };

        let orbit_team = Section {
            id: "demo-s-orbit".into(),
            title: "Team".into(),
            fields: vec![
                Field {
                    id: "demo-f-orbit-ws".into(),
                    label: "Workspace".into(),
                    value: "Orbit Studio".into(),
                    kind: FieldKind::Text,
                },
                Field {
                    id: "demo-f-orbit-role".into(),
                    label: "Role".into(),
                    value: "Editor".into(),
                    kind: FieldKind::Text,
                },
                Field {
                    id: "demo-f-orbit-link".into(),
                    label: "Invite link".into(),
                    value: "https://orbit.example/join/studio".into(),
                    kind: FieldKind::Url,
                },
            ],
        };

        let wifi = Section {
            id: "demo-s-wifi".into(),
            title: "Network".into(),
            fields: vec![
                Field {
                    id: "demo-f-router".into(),
                    label: "Router".into(),
                    value: "192.168.1.1".into(),
                    kind: FieldKind::Url,
                },
                Field {
                    id: "demo-f-guest".into(),
                    label: "Guest network".into(),
                    value: "Hilltop-Guest".into(),
                    kind: FieldKind::Text,
                },
                Field {
                    id: "demo-f-admin".into(),
                    label: "Admin PIN".into(),
                    value: "8130".into(),
                    kind: FieldKind::Password,
                },
            ],
        };

        let passport_doc = Section {
            id: "demo-s-passport".into(),
            title: "Document".into(),
            fields: vec![
                Field {
                    id: "demo-f-passport-no".into(),
                    label: "Passport number".into(),
                    value: "P4X92017".into(),
                    kind: FieldKind::Password,
                },
                Field {
                    id: "demo-f-issued".into(),
                    label: "Issued".into(),
                    value: "12 Mar 2022".into(),
                    kind: FieldKind::Text,
                },
                Field {
                    id: "demo-f-expires".into(),
                    label: "Expires".into(),
                    value: "11 Mar 2032".into(),
                    kind: FieldKind::Text,
                },
            ],
        };
        let emergency = Section {
            id: "demo-s-emergency".into(),
            title: "Emergency contact".into(),
            fields: vec![
                Field {
                    id: "demo-f-contact".into(),
                    label: "Name".into(),
                    value: "Sam Morgan".into(),
                    kind: FieldKind::Text,
                },
                Field {
                    id: "demo-f-phone".into(),
                    label: "Phone".into(),
                    value: "+44 7700 900 184".into(),
                    kind: FieldKind::Text,
                },
            ],
        };

        let mut vault = Self {
            schema: 1,
            vault_id: new_uuid(),
            recovery: None,
            entries: vec![
                mk(
                    "Lumen Cloud",
                    "alex@northwind.studio",
                    "n7K!pQ2#vL9x-R4",
                    "https://cloud.lumen.example",
                    "Main workspace for client projects.\nSingle sign-on is enabled for the design team.",
                    &["Work", "Cloud"],
                    true,
                    vec![workspace, recovery],
                    420,
                ),
                mk(
                    "Northwind Mail",
                    "alex@northwind.studio",
                    "m@ilBox-2026!x",
                    "https://mail.northwind.example",
                    "Work account. Two-factor is on; recovery codes live in the Lumen Cloud entry.",
                    &["Work", "Email"],
                    true,
                    vec![mail_app],
                    380,
                ),
                mk(
                    "Atlas Bank",
                    "alex.morgan",
                    "Atlas#8842-safe",
                    "https://secure.atlas.example",
                    "Personal current account and savings.",
                    &["Finance"],
                    false,
                    vec![bank_account],
                    240,
                ),
                mk(
                    "Orbit Design",
                    "alex@northwind.studio",
                    "orbit!Studio-71",
                    "https://app.orbit.example",
                    "",
                    &["Work", "Design"],
                    false,
                    vec![orbit_team],
                    160,
                ),
                mk(
                    "Hilltop Wi-Fi",
                    "hilltop",
                    "cedar-river-9052",
                    "http://192.168.1.1",
                    "Home network. The guest network is separate.",
                    &["Home"],
                    false,
                    vec![wifi],
                    90,
                ),
                mk(
                    "Passport",
                    "Alex Morgan",
                    "",
                    "",
                    "Renewal is due in 2032.",
                    &["Personal", "Travel"],
                    false,
                    vec![passport_doc, emergency],
                    620,
                ),
                mk(
                    "Studio NAS",
                    "admin",
                    "baobab-42-cedar",
                    "https://nas.studio.example",
                    "Backups for the studio archive. Reachable over Tailscale.",
                    &["Work", "Home"],
                    false,
                    vec![Section {
                        id: "demo-s-nas".into(),
                        title: "Volumes".into(),
                        fields: vec![
                            Field {
                                id: "demo-f-vol1".into(),
                                label: "Archive share".into(),
                                value: "smb://nas.studio.example/archive".into(),
                                kind: FieldKind::Url,
                            },
                            Field {
                                id: "demo-f-vol2".into(),
                                label: "Backup key".into(),
                                value: "NAS-7710-CEDAR".into(),
                                kind: FieldKind::Secret,
                            },
                        ],
                    }],
                    55,
                ),
            ],
        };
        if let Some(entry) = vault.entries.iter_mut().find(|e| e.title == "Lumen Cloud") {
            entry.updated_at = now - 900;
            entry.last_used = now - 600;
        }
        vault
    }
}

/// Reconciles two copies against the last common version. Changes to different
/// entries are combined. Concurrent changes to one entry preserve both copies;
/// a deletion wins over an unchanged copy, while a modified copy survives with
/// a conflict suffix.
pub fn merge_vault_versions(base: &Vault, local: &Vault, remote: &Vault) -> Vault {
    if base.vault_id != local.vault_id || remote.vault_id != local.vault_id {
        return local.clone();
    }
    let mut ids = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for entry in local.entries.iter().chain(&remote.entries).chain(&base.entries) {
        if seen.insert(entry.id.clone()) { ids.push(entry.id.clone()); }
    }
    let mut entries = Vec::new();
    let mut used_titles: std::collections::HashSet<String> = base.entries.iter()
        .chain(&local.entries).chain(&remote.entries)
        .map(|entry| entry.title.to_lowercase()).collect();
    for id in ids {
        let b = base.entries.iter().find(|entry| entry.id == id);
        let l = local.entries.iter().find(|entry| entry.id == id);
        let r = remote.entries.iter().find(|entry| entry.id == id);
        match (b, l, r) {
            (None, Some(l), Some(r)) if !l.same_editable_content(r) => {
                entries.push(l.clone());
                let mut copy = conflict_copy(r, &mut used_titles);
                copy.passkeys.retain(|key| !l.passkeys.contains(key));
                entries.push(copy);
            }
            (None, Some(l), _) => entries.push(l.clone()),
            (None, _, Some(r)) => entries.push(r.clone()),
            (Some(b), Some(l), Some(r)) => {
                let local_changed = !b.same_fields(l);
                let remote_changed = !b.same_fields(r);
                let mut chosen = if !local_changed && remote_changed { r.clone() } else { l.clone() };
                // A passkey has no mutable fields. Keep additions from either
                // device and honor removals of credentials both knew about.
                chosen.passkeys = l.passkeys.iter()
                    .filter(|key| !b.passkeys.contains(key) || r.passkeys.contains(key))
                    .cloned()
                    .collect();
                for key in &r.passkeys {
                    if !b.passkeys.contains(key) && !chosen.passkeys.contains(key) {
                        chosen.passkeys.push(key.clone());
                    }
                }
                chosen.updated_at = l.updated_at.max(r.updated_at);
                entries.push(chosen);
                if local_changed && remote_changed && !l.same_fields(r) {
                    let mut copy = conflict_copy(r, &mut used_titles);
                    copy.passkeys.clear();
                    entries.push(copy);
                }
            }
            (Some(b), Some(l), None) => {
                if !b.same_editable_content(l) { entries.push(conflict_copy(l, &mut used_titles)); }
            }
            (Some(b), None, Some(r)) => {
                if !b.same_editable_content(r) { entries.push(conflict_copy(r, &mut used_titles)); }
            }
            _ => {}
        }
    }
    let recovery = if local.recovery == base.recovery {
        remote.recovery
    } else {
        local.recovery
    };
    Vault {
        schema: local.schema.max(remote.schema),
        vault_id: local.vault_id.clone(),
        entries,
        recovery,
    }
}

fn conflict_copy(source: &Entry, used_titles: &mut std::collections::HashSet<String>) -> Entry {
    let mut copy = source.clone();
    copy.id = new_id("e");
    let base = if source.title.trim().is_empty() { "Untitled" } else { source.title.trim() };
    let candidate = format!("{base}-conflict");
    copy.title = if !used_titles.contains(&candidate.to_lowercase()) { candidate } else {
        let mut index = 2;
        loop {
            let next = format!("{base}-conflict-{index}");
            if !used_titles.contains(&next.to_lowercase()) { break next; }
            index += 1;
        }
    };
    used_titles.insert(copy.title.to_lowercase());
    copy.created_at = now_secs();
    copy.updated_at = copy.created_at;
    copy.last_used = 0;
    copy
}

fn slug(s: &str) -> String {
    s.to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

pub fn clean_url(url: &str) -> String {
    let mut s = url.trim().to_string();
    for prefix in ["https://", "http://"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.to_string();
            break;
        }
    }
    if let Some(rest) = s.strip_prefix("www.") {
        s = rest.to_string();
    }
    s.trim_end_matches('/').to_string()
}

pub fn first_line(text: &str) -> String {
    text.lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
        .to_string()
}

pub fn initials(title: &str) -> String {
    let words: Vec<&str> = title
        .split(|c: char| c.is_whitespace() || c == '·' || c == '-' || c == '_')
        .filter(|w| !w.is_empty())
        .collect();
    match words.as_slice() {
        [] => "·".to_string(),
        [one] => one.chars().take(1).collect::<String>().to_uppercase(),
        [a, b, ..] => {
            let mut s = String::new();
            s.push_str(&a.chars().take(1).collect::<String>().to_uppercase());
            s.push_str(&b.chars().take(1).collect::<String>().to_uppercase());
            s
        }
    }
}

pub fn avatar_color_index(seed: &str) -> usize {
    let mut hash: u64 = 1469598103934665603;
    for b in seed.bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(1099511628211);
    }
    (hash % 8) as usize
}

pub fn relative_time(ts: i64) -> String {
    let now = now_secs();
    let diff = (now - ts).max(0);
    if diff < 45 {
        "just now".to_string()
    } else if diff < 3_600 {
        format!("{} min ago", diff / 60)
    } else if diff < 86_400 {
        let h = diff / 3_600;
        format!("{h} hr ago")
    } else if diff < 172_800 {
        "yesterday".to_string()
    } else if diff < 604_800 {
        format!("{} days ago", diff / 86_400)
    } else {
        date_label(ts)
    }
}

pub fn date_label(ts: i64) -> String {
    let dt: DateTime<Local> = Local
        .timestamp_opt(ts, 0)
        .single()
        .unwrap_or_else(Local::now);
    dt.format("%d %b %Y").to_string()
}

pub fn date_time_label(ts: i64) -> String {
    let dt: DateTime<Local> = Local
        .timestamp_opt(ts, 0)
        .single()
        .unwrap_or_else(Local::now);
    dt.format("%d %b %Y, %H:%M").to_string()
}

pub fn strength(password: &str) -> (u8, &'static str) {
    if password.is_empty() {
        return (0, "Empty");
    }
    let mut score: i32 = 0;
    let len = password.chars().count();
    if len >= 8 {
        score += 1;
    }
    if len >= 12 {
        score += 1;
    }
    if len >= 18 {
        score += 1;
    }
    let has_lower = password.chars().any(|c| c.is_lowercase());
    let has_upper = password.chars().any(|c| c.is_uppercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_symbol = password.chars().any(|c| !c.is_alphanumeric());
    let classes = [has_lower, has_upper, has_digit, has_symbol]
        .iter()
        .filter(|v| **v)
        .count();
    score += classes as i32 - 1;
    if password
        .chars()
        .collect::<std::collections::HashSet<_>>()
        .len()
        < len / 2
    {
        score -= 1;
    }
    let score = score.clamp(0, 4) as u8;
    let label = match score {
        0 | 1 => "Weak",
        2 => "Fair",
        3 => "Strong",
        _ => "Excellent",
    };
    (score, label)
}

pub fn password_strength_level(password: &str) -> u8 {
    if password.is_empty() {
        return 0;
    }
    strength(password).0.clamp(1, 3)
}

const PASSWORD_LOWERCASE: &str = "abcdefghijkmnopqrstuvwxyz";
const PASSWORD_UPPERCASE: &str = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const PASSWORD_DIGITS: &str = "23456789";
pub const DEFAULT_PASSWORD_SYMBOLS: &str = "!@#$%^&*-_=+?";

#[allow(dead_code)]
pub fn generate_password(
    length: usize,
    upper: bool,
    lower: bool,
    digits: bool,
    symbols: bool,
) -> String {
    let symbols = if symbols { DEFAULT_PASSWORD_SYMBOLS } else { "" };
    random_password(length, upper, lower, digits, symbols)
}

fn random_password(length: usize, upper: bool, lower: bool, digits: bool, symbols: &str) -> String {
    let mut alphabet = Vec::new();
    if lower { alphabet.extend(PASSWORD_LOWERCASE.bytes()); }
    if upper { alphabet.extend(PASSWORD_UPPERCASE.bytes()); }
    if digits { alphabet.extend(PASSWORD_DIGITS.bytes()); }
    alphabet.extend(symbols.bytes());
    if alphabet.is_empty() {
        alphabet.extend(PASSWORD_LOWERCASE.bytes().chain(PASSWORD_DIGITS.bytes()));
    }
    use rand::seq::SliceRandom;
    let mut rng = rand::thread_rng();
    (0..length.clamp(8, 64))
        .map(|_| char::from(*alphabet.choose(&mut rng).expect("nonempty password alphabet")))
        .collect()
}

pub struct GeneratedPassword {
    pub value: String,
    pub bits: f64,
}

impl GeneratedPassword {
    pub fn strength_level(&self) -> u8 {
        let letters = PASSWORD_LOWERCASE.len() + PASSWORD_UPPERCASE.len();
        let symbols = DEFAULT_PASSWORD_SYMBOLS.len();
        if self.bits >= random_password_bits(15, letters, symbols) {
            3
        } else if self.bits >= random_password_bits(8, letters, symbols) {
            2
        } else {
            1
        }
    }
}

fn random_password_bits(length: usize, other_chars: usize, symbols: usize) -> f64 {
    let length = length as i32;
    let total = ((other_chars + symbols) as f64).powi(length);
    // When symbols are enabled, the generator rejects strings that contain none.
    let excluded = if symbols == 0 { 0.0 } else { (other_chars as f64).powi(length) };
    (total - excluded).log2()
}

pub fn generate_custom_password(
    length: usize,
    upper: bool,
    lower: bool,
    digits: bool,
    symbols: Option<&str>,
    pronounceable: bool,
) -> Result<GeneratedPassword, &'static str> {
    let length = length.clamp(8, 64);
    let mut allowed_symbols = String::new();
    if let Some(symbols) = symbols {
        if symbols.is_empty() {
            return Err("Enter at least one symbol or turn off Symbols.");
        }
        for symbol in symbols.chars() {
            if !symbol.is_ascii_punctuation() {
                return Err("Symbols must be ASCII punctuation.");
            }
            if !allowed_symbols.contains(symbol) { allowed_symbols.push(symbol); }
        }
    }

    if !(upper || lower || digits || !allowed_symbols.is_empty()) {
        return Err("Select a character type or enter allowed symbols.");
    }
    if !pronounceable {
        loop {
            let password = random_password(length, upper, lower, digits, &allowed_symbols);
            if allowed_symbols.is_empty() || password.chars().any(|ch| allowed_symbols.contains(ch)) {
                let other_chars = usize::from(upper) * PASSWORD_UPPERCASE.len()
                    + usize::from(lower) * PASSWORD_LOWERCASE.len()
                    + usize::from(digits) * PASSWORD_DIGITS.len();
                let bits = random_password_bits(length, other_chars, allowed_symbols.len());
                return Ok(GeneratedPassword { value: password, bits });
            }
        }
    }
    if !(upper || lower) {
        return Err("Enable letters to generate a pronounceable password.");
    }

    use rand::seq::SliceRandom;
    let mut rng = rand::thread_rng();
    let suffix_symbols: Vec<u8> = allowed_symbols.bytes().filter(|&symbol| symbol != b'-').collect();
    // A separating hyphen also serves as the symbol when it is the only one allowed.
    let trailing_hyphen = suffix_symbols.is_empty() && !allowed_symbols.is_empty();
    let suffix_len = usize::from(digits) + usize::from(!suffix_symbols.is_empty());
    let word_count = (length + 1).div_ceil(8 + suffix_len).max(2);
    let letters = length - (word_count - 1) - word_count * suffix_len - usize::from(trailing_hyphen);
    if letters < 2 * word_count {
        return Err("Choose a longer length for a pronounceable password.");
    }

    let mut password = String::with_capacity(length);
    let mut bits = 0.0;
    for word in 0..word_count {
        if word > 0 { password.push('-'); }
        let word_len = letters / word_count + usize::from(word < letters % word_count);
        for index in 0..word_len {
            let alphabet: &[u8] = if index % 2 == 0 { b"bcdfghjkmnprstvwxz" } else { b"aeiou" };
            bits += (alphabet.len() as f64).log2();
            let letter = char::from(*alphabet.choose(&mut rng).expect("nonempty syllable alphabet"));
            password.push(if upper && (!lower || index == 0) { letter.to_ascii_uppercase() } else { letter });
        }
        if digits {
            bits += (PASSWORD_DIGITS.len() as f64).log2();
            password.push(char::from(*PASSWORD_DIGITS.as_bytes().choose(&mut rng).expect("nonempty digit alphabet")));
        }
        if let Some(symbol) = suffix_symbols.choose(&mut rng) {
            bits += (suffix_symbols.len() as f64).log2();
            password.push(char::from(*symbol));
        }
    }
    if trailing_hyphen { password.push('-'); }
    Ok(GeneratedPassword { value: password, bits })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_strength_levels_distinguish_empty_weak_medium_and_strong() {
        assert_eq!(password_strength_level(""), 0);
        assert_eq!(password_strength_level("abc"), 1);
        assert_eq!(password_strength_level("abcdefghi2"), 2);
        assert_eq!(password_strength_level("V7!qL2#zR9@wK4$p"), 3);
    }

    #[test]
    fn generator_strength_uses_the_actual_space_and_reference_boundaries() {
        let random = |length| generate_custom_password(length, true, true, false, Some(DEFAULT_PASSWORD_SYMBOLS), false).unwrap();
        assert_eq!(random(8).strength_level(), 2);
        assert_eq!(random(14).strength_level(), 2);
        let reference = random(15);
        assert_eq!(reference.strength_level(), 3);
        assert!((reference.bits - 89.270_022_170_825_9).abs() < 1e-10);
        let pronounceable = generate_custom_password(15, true, true, true, Some(DEFAULT_PASSWORD_SYMBOLS), true).unwrap();
        assert_eq!(pronounceable.strength_level(), 2);
        assert!((pronounceable.bits - 47.477_187_389_645_636).abs() < 1e-10);
        let fixed = generate_custom_password(15, false, false, false, Some("~"), false).unwrap();
        assert_eq!(fixed.bits, 0.0);
        assert_eq!(fixed.strength_level(), 1);
    }

    #[test]
    fn custom_password_always_includes_a_symbol_when_enabled() {
        for _ in 0..64 {
            let password = generate_custom_password(10, true, true, true, Some("~"), false).unwrap().value;
            assert_eq!(password.len(), 10);
            assert!(password.contains('~'));
            assert!(password.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '~'));
        }
        assert!(generate_custom_password(10, true, true, true, Some(""), false).is_err());
        let password = generate_custom_password(10, true, true, true, None, false).unwrap().value;
        assert!(password.bytes().all(|ch| ch.is_ascii_alphanumeric()));
    }

    #[test]
    fn pronounceable_passwords_apply_case_and_suffixes_to_each_word() {
        for length in 10..=48 {
            for (upper, lower) in [(true, true), (true, false), (false, true)] {
                for (digits, symbols) in [(false, None), (true, None), (false, Some("!")), (true, Some("!-"))] {
                    let password = generate_custom_password(length, upper, lower, digits, symbols, true).unwrap().value;
                    assert_eq!(password.len(), length);
                    let words: Vec<_> = password.split('-').collect();
                    assert!(words.len() >= 2);
                    for word in words {
                        let letters = word.trim_end_matches(|ch: char| ch.is_ascii_digit() || ch == '!');
                        assert!(letters.len() >= 2);
                        for (index, letter) in letters.bytes().enumerate() {
                            assert!(letter.is_ascii_alphabetic());
                            assert_eq!(letter.is_ascii_uppercase(), upper && (!lower || index == 0));
                        }
                        let suffix = &word.as_bytes()[letters.len()..];
                        assert_eq!(suffix.len(), usize::from(digits) + usize::from(symbols.is_some()));
                        if digits { assert!(PASSWORD_DIGITS.as_bytes().contains(&suffix[0])); }
                        if symbols.is_some() { assert_eq!(suffix.last(), Some(&b'!')); }
                    }
                }
            }
        }

        let password = generate_custom_password(10, true, true, true, Some("-"), true).unwrap().value;
        assert_eq!(password.len(), 10);
        let words: Vec<_> = password.strip_suffix('-').unwrap().split('-').collect();
        assert!(words.len() >= 2);
        assert!(words.iter().all(|word| word.ends_with(|ch: char| ch.is_ascii_digit())));
    }

    #[test]
    fn move_preserves_the_source_when_a_write_fails_and_can_resume() {
        let mut source = Vault::empty();
        let mut destination = Vault::empty();
        let mut entry = Entry::blank();
        entry.title = "Original".into();
        entry.favorite = true;
        entry.sections[0].fields[1].value = "secret".into();
        source.upsert(entry.clone());

        assert!(move_entry(&entry, &mut source, &mut destination, |_| Err("disk full".into()), |_| {
            panic!("source removal must wait for the destination")
        }).is_err());
        assert_eq!(source.find(&entry.id), Some(&entry));
        assert!(destination.find(&entry.id).is_none());

        assert!(move_entry(&entry, &mut source, &mut destination, |_| Ok(()), |_| Err("read only".into())).is_err());
        assert_eq!(source.find(&entry.id), Some(&entry));
        assert_eq!(destination.find(&entry.id), Some(&entry));

        let mut conflict = entry.clone();
        conflict.title = "Changed in destination".into();
        destination.upsert(conflict.clone());
        assert!(move_entry(&entry, &mut source, &mut destination, |_| panic!("overwrite"), |_| panic!("delete")).is_err());
        assert_eq!(source.find(&entry.id), Some(&entry));
        assert_eq!(destination.find(&entry.id), Some(&conflict));

        destination.upsert(entry.clone());
        move_entry(&entry, &mut source, &mut destination, |_| panic!("already saved"), |_| Ok(())).unwrap();
        assert!(source.find(&entry.id).is_none());
        assert_eq!(destination.entries, vec![entry]);
    }


    #[test]
    fn pruning_drops_blank_fields_and_sections_without_promoting_a_named_section() {
        let mut entry = Entry::blank();
        entry.sections[0].fields.push(Field::new("Label", " \n ", FieldKind::Text));
        entry.sections.push(Section::new("Empty"));
        let mut accounts = Section::new("Accounts");
        accounts.fields.push(Field::new("Password", " ", FieldKind::Password));
        accounts.fields.push(Field::new("Unused", "", FieldKind::Password));
        entry.sections.push(accounts);

        entry.prune_empty_fields();
        assert_eq!(entry.sections.len(), 2);
        assert!(entry.sections[0].fields.is_empty());
        assert_eq!(entry.sections[1].title, "Accounts");
        assert_eq!(entry.sections[1].fields.len(), 1);
        assert_eq!(entry.sections[1].fields[0].value, " ");
        entry.sections[1].fields.clear();
        entry.prune_empty_fields();
        assert!(entry.sections.is_empty());
    }

    #[test]
    fn tags_are_unique_and_search_works() {
        let mut e = Entry::blank();
        e.title = "Lumen Cloud".into();
        e.tags = vec!["Work".into(), "work".into(), " Cloud ".into(), "".into()];
        e.normalize_tags();
        assert_eq!(e.tags, vec!["Work".to_string(), "Cloud".to_string()]);
        assert!(e.haystack().contains("lumen"));
    }

    #[test]
    fn demo_has_sections_and_fields() {
        let vault = Vault::demo();
        assert!(vault.entries.len() >= 5);
        assert!(vault.entries[0].sections.len() >= 2);
        assert!(vault.entries[0]
            .sections
            .iter()
            .any(|s| s.fields.iter().any(|f| f.kind == FieldKind::Password)));
    }

    #[test]
    fn password_strength_is_sensible() {
        assert_eq!(strength("").1, "Empty");
        assert!(strength("abc").0 <= 1);
        assert!(strength("V7!qL2#zR9@wK4$p").0 >= 3);
    }

    #[test]
    fn move_item_swaps_within_bounds_only() {
        let mut items = vec!["a", "b", "c"];
        assert!(move_item(&mut items, 0, 1));
        assert_eq!(items, vec!["b", "a", "c"]);
        assert!(move_item(&mut items, 2, -1));
        assert_eq!(items, vec!["b", "c", "a"]);
        assert!(!move_item(&mut items, 0, -1));
        assert!(!move_item(&mut items, 2, 1));
        assert!(!move_item(&mut items, 9, 1));
        assert_eq!(items, vec!["b", "c", "a"]);
    }

    #[test]
    fn reorder_item_handles_drag_positions() {
        let mut items = vec!["a", "b", "c"];
        assert!(reorder_item(&mut items, 0, 3));
        assert_eq!(items, vec!["b", "c", "a"]);
        assert!(reorder_item(&mut items, 2, 0));
        assert_eq!(items, vec!["a", "b", "c"]);
        assert!(!reorder_item(&mut items, 1, 1));
        assert!(!reorder_item(&mut items, 1, 2));
        assert!(!reorder_item(&mut items, 9, 0));
        assert_eq!(items, vec!["a", "b", "c"]);
    }

    #[test]
    fn moves_fields_between_sections_without_changing_the_field() {
        let mut entry = Entry::blank();
        let mut section = Section::new("Other");
        section
            .fields
            .push(Field::new("Existing", "", FieldKind::Text));
        let section_id = section.id.clone();
        let login_id = entry.sections[0].id.clone();
        entry.sections.push(section);
        entry.sections[0].fields[1].value = "a value".into();
        let field = entry.sections[0].fields[1].clone();
        assert!(!entry.move_field(&field.id, &section_id, 2));
        assert_eq!(entry.sections[0].fields[1], field);
        assert!(entry.move_field(&field.id, &section_id, 0));
        assert_eq!(entry.sections[1].fields[0], field);
        assert!(entry.move_field(&field.id, &section_id, 2));
        assert_eq!(entry.sections[1].fields[1], field);
        assert!(entry.move_field(&field.id, &login_id, 3));
        assert_eq!(entry.sections[0].fields[3], field);
    }

    #[test]
    fn blank_fields_are_ordinary_and_duplicates_have_fresh_ids() {
        let mut entry = Entry::blank();
        let section = &mut entry.sections[0];
        assert_eq!(
            section
                .fields
                .iter()
                .map(|f| f.label.as_str())
                .collect::<Vec<_>>(),
            ["Username", "Password", "Website", "Notes"]
        );
        section.fields[1].value = "secret".into();
        section.fields.swap(0, 1);
        let fields_only = entry.duplicate(false);
        let all_values = entry.duplicate(true);
        assert_ne!(fields_only.id, entry.id);
        assert_ne!(fields_only.sections[0].id, entry.sections[0].id);
        assert_ne!(
            fields_only.sections[0].fields[0].id,
            entry.sections[0].fields[0].id
        );
        assert_eq!(fields_only.sections[0].fields[0].label, "Password");
        assert!(fields_only.sections[0]
            .fields
            .iter()
            .all(|field| field.value.is_empty()));
        assert_eq!(all_values.sections[0].fields[0].value, "secret");
    }
}
