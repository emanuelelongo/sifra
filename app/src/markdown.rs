use crate::model::{now_secs, valid_tag, Entry, Field, FieldKind, Passkey, Section, TotpConfig};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::collections::HashSet;
use zeroize::Zeroizing;

const PASSKEY_PREFIX: &str = "Passkey^:";

#[derive(Debug, Clone, PartialEq)]
pub struct NerdError {
    pub line: usize,
    pub message: String,
}

impl NerdError {
    fn new(line: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
    }
}

pub fn to_nerd(entry: &Entry) -> String {
    let mut out = format!("# {}\n", name_or(&entry.title, "Untitled"));
    if !entry.tags.is_empty() {
        for (index, tag) in entry.tags.iter().enumerate() {
            if index > 0 {
                out.push(' ');
            }
            out.push('#');
            out.push_str(tag);
        }
        out.push('\n');
    }
    if entry.favorite {
        out.push_str("favorite: true\n");
    }
    for (index, section) in entry.sections.iter().enumerate() {
        if index == 0 {
            if !section.fields.is_empty() { out.push('\n'); }
        } else {
            out.push_str("\n## ");
            out.push_str(name_or(&section.title, "New section"));
            out.push('\n');
        }
        for field in &section.fields {
            let label = name_or(&field.label, "Field");
            if label == "favorite" && field.kind == FieldKind::Text {
                out.push('\\');
            }
            for ch in label.chars() {
                if matches!(ch, '\\' | ':' | '!' | '%' | '#' | '>' | '@' | '~' | '^') {
                    out.push('\\');
                }
                out.push(ch);
            }
            out.push_str(field.kind.suffix());
            out.push(':');
            let value = &field.value;
            if value.is_empty() {
                out.push('\n');
            } else if field.kind == FieldKind::Multiline
                || value.contains('\n')
                || value.trim() != value
            {
                out.push('\n');
                for line in value.split('\n') {
                    out.push_str("  ");
                    out.push_str(line);
                    out.push('\n');
                }
            } else {
                out.push(' ');
                out.push_str(value);
                out.push('\n');
            }
        }
    }
    if !entry.passkeys.is_empty() {
        out.push('\n');
    }
    for passkey in &entry.passkeys {
        let json = Zeroizing::new(serde_json::to_string(passkey).expect("Passkeys contain only strings"));
        out.push_str(PASSKEY_PREFIX);
        out.push(' ');
        out.push_str(&json);
        out.push('\n');
    }
    out
}

fn name_or<'a>(name: &'a str, fallback: &'a str) -> &'a str {
    let name = name.trim();
    if name.is_empty() {
        fallback
    } else {
        name
    }
}

pub fn from_nerd(text: &str, previous: &Entry) -> Result<Entry, NerdError> {
    let mut entry = previous.clone();
    entry.title = "Untitled".into();
    entry.tags.clear();
    entry.sections = vec![Section::new("")];
    entry.passkeys.clear();
    let mut have_title = false;
    let mut passkey_ids = HashSet::new();
    let mut lines = text.lines().enumerate().peekable();

    while let Some((index, raw)) = lines.next() {
        let line_no = index + 1;
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(json) = line.strip_prefix(PASSKEY_PREFIX) {
            let passkey: Passkey = serde_json::from_str(json).map_err(|_| {
                NerdError::new(line_no, "Expected a passkey record in JSON.")
            })?;
            validate_passkey(&passkey).map_err(|message| NerdError::new(line_no, message))?;
            if !passkey_ids.insert((passkey.relying_party.clone(), passkey.credential_id.clone())) {
                return Err(NerdError::new(line_no, "This entry contains the same passkey more than once."));
            }
            entry.passkeys.push(passkey);
        } else if let Some(title) = line.strip_prefix("# ") {
            if have_title {
                return Err(NerdError::new(line_no, "Keep just one '# Title' line."));
            }
            entry.title = title.trim().to_string();
            have_title = true;
        } else if let Some(title) = line.strip_prefix("## ") {
            entry.sections.push(Section::new(title.trim()));
        } else if line.starts_with('#')
            && line
                .split_whitespace()
                .all(|word| word.strip_prefix('#').is_some_and(valid_tag))
        {
            entry
                .tags
                .extend(line.split_whitespace().map(|word| word[1..].to_string()));
        } else if let Some(value) = line.strip_prefix("favorite:") {
            entry.favorite = matches!(value.trim(), "true" | "yes" | "1" | "on");
        } else {
            let section = entry.sections.last_mut().expect("principal section exists");
            let (label, kind, inline) = split_field(line, line_no)?;
            let mut parts = Vec::new();
            if !inline.is_empty() {
                parts.push(inline);
            }
            let mut blank_lines = 0;
            while let Some((_, raw)) = lines.peek() {
                // Accept a single space or tab as well as the generated two-space indent.
                if let Some(part) = raw
                    .strip_prefix("  ")
                    .or_else(|| raw.strip_prefix([' ', '\t']))
                {
                    parts.extend(std::iter::repeat_n("", blank_lines));
                    parts.push(part);
                    blank_lines = 0;
                    lines.next();
                } else if raw.is_empty() {
                    blank_lines += 1;
                    lines.next();
                } else {
                    break;
                }
            }
            let value = parts.join("\n");
            if kind == FieldKind::OneTimeCode {
                if section.fields.iter().any(|field| field.kind == FieldKind::OneTimeCode) {
                    return Err(NerdError::new(line_no, "Only one one-time code is allowed per section."));
                }
                if !value.is_empty() && !TotpConfig::decode(&value).is_some_and(|config| config.is_valid()) {
                    return Err(NerdError::new(line_no, "Invalid one-time code configuration."));
                }
            }
            section.fields.push(Field::new(&label, &value, kind));
        }
    }

    entry.normalize_sections();
    reuse_ids(&mut entry.sections, &previous.sections);
    entry.normalize_tags();
    entry.updated_at = now_secs();
    Ok(entry)
}

pub(crate) fn validate_passkey(passkey: &Passkey) -> Result<(), &'static str> {
    if !url::Url::parse(&format!("https://{}", passkey.relying_party))
        .is_ok_and(|url| url.host_str() == Some(passkey.relying_party.as_str()))
    {
        return Err("The passkey relying_party must be a hostname.");
    }
    if !STANDARD.decode(&passkey.credential_id).is_ok_and(|id| !id.is_empty()) {
        return Err("The passkey credential_id must be nonempty Base64.");
    }
    if !STANDARD.decode(&passkey.user_handle).is_ok_and(|handle| (1..=64).contains(&handle.len())) {
        return Err("The passkey user_handle must encode 1 to 64 bytes in Base64.");
    }
    if !STANDARD.decode(&passkey.private_key).is_ok_and(|key| Zeroizing::new(key).len() == 32) {
        return Err("The passkey private_key must encode 32 bytes in Base64.");
    }
    Ok(())
}

fn split_field(line: &str, line_no: usize) -> Result<(String, FieldKind, &str), NerdError> {
    let mut label = String::new();
    let mut chars = line.char_indices();
    let mut suffix = None;
    while let Some((offset, ch)) = chars.next() {
        match ch {
            '\\' => {
                if let Some((_, escaped)) = chars.next() {
                    label.push(escaped);
                    suffix = None;
                }
            }
            ':' => {
                let kind = suffix.unwrap_or(FieldKind::Text);
                if suffix.is_some() {
                    label.pop();
                }
                let label = label.trim();
                if label.is_empty() {
                    return Err(NerdError::new(
                        line_no,
                        "This field needs a label before ':'.",
                    ));
                }
                return Ok((label.to_string(), kind, line[offset + 1..].trim()));
            }
            _ => {
                label.push(ch);
                suffix = FieldKind::from_suffix(ch);
            }
        }
    }
    Err(NerdError::new(
        line_no,
        "Expected 'Label: value' or a line with only tags.",
    ))
}

fn reuse_ids(sections: &mut [Section], previous: &[Section]) {
    let mut old_sections: Vec<_> = previous.iter().map(Some).collect();
    for section in sections {
        let Some(old) = old_sections
            .iter_mut()
            .find(|old| {
                old.is_some_and(|old| {
                    old.title.eq_ignore_ascii_case(&section.title)
                })
            })
            .and_then(Option::take)
        else {
            continue;
        };
        section.id.clone_from(&old.id);
        let mut old_fields: Vec<_> = old.fields.iter().map(Some).collect();
        for field in &mut section.fields {
            if let Some(old) = old_fields
                .iter_mut()
                .find(|old| {
                    old.is_some_and(|old| {
                        name_or(&old.label, "Field").eq_ignore_ascii_case(&field.label)
                    })
                })
                .and_then(Option::take)
            {
                field.id.clone_from(&old.id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nerd_passkeys_can_be_cut_from_one_entry_and_pasted_into_another() {
        let mut source = Entry::blank();
        source.passkeys.push(Passkey {
            credential_id: STANDARD.encode([1; 32]),
            relying_party: "example.test".into(),
            user_name: "test@example.test".into(),
            user_handle: STANDARD.encode([2; 32]),
            private_key: STANDARD.encode([3; 32]),
        });
        source.sections[0].fields.push(Field::new("Passkey^", "ordinary field", FieldKind::Text));
        let text = to_nerd(&source);
        let parsed = from_nerd(&text, &source).unwrap();
        assert_eq!(parsed.passkeys, source.passkeys);
        assert_eq!(parsed.sections, source.sections);

        let (fields, passkey) = text.split_once(PASSKEY_PREFIX).unwrap();
        assert!(from_nerd(fields, &source).unwrap().passkeys.is_empty());
        let destination = Entry::blank();
        assert!(!to_nerd(&destination).contains(PASSKEY_PREFIX));
        let pasted = format!("# Destination\n{PASSKEY_PREFIX}{passkey}");
        let updated = from_nerd(&pasted, &destination).unwrap();
        assert_eq!(updated.id, destination.id);
        assert_eq!(updated.passkeys, source.passkeys);

        let text = format!("{pasted}{PASSKEY_PREFIX}{passkey}");
        assert!(from_nerd(&text, &destination).unwrap_err().message.contains("more than once"));
    }

    #[test]
    fn passwords_and_secrets_use_distinct_marks_and_vault_values() {
        let input = "# Account\n\nPassword!: example\nPIN%: 0123";
        let entry = from_nerd(input, &Entry::blank()).unwrap();
        let fields = &entry.sections[0].fields;
        assert_eq!(fields[0].kind, FieldKind::Password);
        assert_eq!(fields[1].kind, FieldKind::Secret);
        assert_eq!(serde_json::to_value(fields[0].kind).unwrap(), "Secret");
        assert_eq!(serde_json::to_value(fields[1].kind).unwrap(), "Sensitive");
        assert!(to_nerd(&entry).contains("PIN%: 0123"));
    }

    #[test]
    fn tag_lines_can_be_anywhere_and_fields_keep_hashes() {
        let text = "#before\n# Vault\n#work #cloud\nURL>: https://example.com/#fragment\nNotes#:\n  #literal\n#after #WORK\nLabel: #inline\n";
        let entry = from_nerd(text, &Entry::blank()).unwrap();
        assert_eq!(entry.tags, ["before", "work", "cloud", "after"]);
        let fields = &entry.sections[0].fields;
        assert_eq!(fields[0].kind, FieldKind::Url);
        assert_eq!(fields[0].value, "https://example.com/#fragment");
        assert_eq!(fields[1].value, "#literal");
        assert_eq!(fields[2].value, "#inline");
        assert!(to_nerd(&entry).starts_with("# Vault\n#before #work #cloud #after\n"));
    }

    #[test]
    fn ordinary_sections_round_trip_with_reordered_and_empty_fields() {
        let mut entry = Entry::blank();
        entry.title = "Vault".into();
        entry.sections[0].fields.swap(0, 3);
        entry.sections[0]
            .fields
            .push(Field::new("#Why!: @", " |\n\n", FieldKind::Text));
        entry.sections[0]
            .fields
            .push(Field::new("Password", "other", FieldKind::Password));
        entry.sections.push(Section::new("Customized"));
        let text = to_nerd(&entry);
        assert!(text.contains("Username:\n"));
        assert_eq!(from_nerd(&text, &entry).unwrap().sections, entry.sections);
        assert!(from_nerd("# Entry\n## Section\nno colon\n", &entry).is_err());
    }

    #[test]
    fn indentation_continues_fields_without_a_marker() {
        let text = "# Entry\nNotes#: First line\n Second line\n\n\tThird line\n   Indented line\n\n#work\nEmpty#:\n\n## Other\nPipe: |\n";
        let entry = from_nerd(text, &Entry::blank()).unwrap();
        assert_eq!(
            entry.sections[0].fields[0].value,
            "First line\nSecond line\n\nThird line\n Indented line"
        );
        assert_eq!(entry.tags, ["work"]);
        assert!(entry.sections[0].fields[1].value.is_empty());
        assert_eq!(entry.sections[1].fields[0].value, "|");
        let formatted = to_nerd(&entry);
        assert!(formatted
            .contains("Notes#:\n  First line\n  Second line\n  \n  Third line\n   Indented line"));
        assert_eq!(
            from_nerd(&formatted, &entry).unwrap().sections,
            entry.sections
        );
    }
}
