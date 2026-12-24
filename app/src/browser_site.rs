use crate::model::{FieldKind, Section};
use url::Url;

pub fn https_origin(value: &str) -> Option<String> {
    let url = Url::parse(value).ok()?;
    (url.scheme() == "https" && url.username().is_empty() && url.password().is_none())
        .then(|| url.origin().ascii_serialization())
}

/// Interpret a saved website without a scheme as HTTPS, like the vault's Open Website action.
pub fn saved_website_origin(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty()
        || value.starts_with(['/', '\\', '?', '#'])
        || value.chars().any(char::is_control)
    {
        return None;
    }
    if value.contains("://") {
        https_origin(value)
    } else {
        https_origin(&format!("https://{value}"))
    }
}

#[derive(Default)]
pub struct LoginIdentifiers {
    pub username: Option<usize>,
    pub email: Option<usize>,
}

impl LoginIdentifiers {
    pub fn read(&self, section: &Section) -> Option<usize> {
        [self.username, self.email]
            .into_iter()
            .flatten()
            .find(|index| !section.fields[*index].value.trim().is_empty())
    }
}

pub fn login_identifiers(section: &Section) -> LoginIdentifiers {
    let candidates = |labels: &[&str]| {
        let mut matches = section.fields.iter().enumerate().filter(|(_, field)| {
            if !matches!(field.kind, FieldKind::Text | FieldKind::Email) {
                return false;
            }
            let label: String = field
                .label
                .bytes()
                .filter(u8::is_ascii_alphanumeric)
                .map(|byte| byte.to_ascii_lowercase() as char)
                .collect();
            labels.contains(&label.as_str())
        });
        let (index, _) = matches.next()?;
        matches.next().is_none().then_some(index)
    };
    LoginIdentifiers {
        username: candidates(&["username", "nomeutente"]),
        email: candidates(&["email", "emailaddress", "indirizzoemail"]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_a_saved_host_without_a_scheme_and_keeps_its_exact_origin() {
        assert_eq!(
            saved_website_origin("  www.netflix.com/it-en/login  ").as_deref(),
            Some("https://www.netflix.com")
        );
        assert_eq!(
            saved_website_origin("www.netflix.com:8443").as_deref(),
            Some("https://www.netflix.com:8443")
        );
        assert_eq!(
            saved_website_origin("https://www.netflix.com").as_deref(),
            Some("https://www.netflix.com")
        );
        for invalid in [
            "",
            "/login",
            "http://www.netflix.com",
            "https://alice@www.netflix.com",
            "www.netflix.com@outside.example",
        ] {
            assert_eq!(saved_website_origin(invalid), None);
        }
        assert_eq!(https_origin("www.netflix.com"), None);
    }
}
