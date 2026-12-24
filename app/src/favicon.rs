//! Look up website icons without passing the saved address, cookies, or credentials.
use image::{ImageFormat, ImageReader, Limits};
use scraper::{Html, Selector};
use std::collections::HashSet;
use std::io::Cursor;
use std::time::Duration;
use url::{Host, Url};

const DOCUMENT_LIMIT: u64 = 384 * 1024;
const IMAGE_LIMIT: u64 = 512 * 1024;

#[derive(Clone, Copy)]
enum Resource {
    Page,
    Icon,
}

impl Resource {
    fn allows_redirect(self, origin: &Url, url: &Url) -> bool {
        same_site(origin, url)
            || (matches!(self, Self::Icon)
                && allowed(url)
                && url.port_or_known_default() == Some(443))
    }

    fn limit(self) -> u64 {
        match self {
            Self::Page => DOCUMENT_LIMIT,
            Self::Icon => IMAGE_LIMIT,
        }
    }
}

pub fn origin(value: &str) -> Option<Url> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let url = if value.contains("://") {
        Url::parse(value).ok()?
    } else {
        Url::parse(&format!("https://{value}")).ok()?
    };
    if !allowed(&url) {
        return None;
    }

    // Rebuild from the origin to discard paths, fragments and query strings.
    Url::parse(&format!("{}/", url.origin().ascii_serialization())).ok()
}

fn allowed(url: &Url) -> bool {
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && matches!(url.host(), Some(Host::Domain(host)) if {
            let name = host.trim_end_matches('.');
            name.contains('.') && !name.ends_with(".local") && !name.ends_with(".localhost")
        })
}

fn same_site(origin: &Url, candidate: &Url) -> bool {
    let host = |url: &Url| {
        url.host_str()
            .unwrap_or_default()
            .trim_start_matches("www.")
            .to_owned()
    };
    allowed(candidate)
        && host(origin) == host(candidate)
        && origin.port_or_known_default() == candidate.port_or_known_default()
}

fn download(
    agent: &ureq::Agent,
    origin: &Url,
    mut url: Url,
    resource: Resource,
) -> Option<(Url, Vec<u8>)> {
    if !same_site(origin, &url) {
        return None;
    }
    for _ in 0..3 {
        let mut response = agent.get(url.as_str()).call().ok()?;
        if response.status().is_redirection() {
            let next = url
                .join(response.headers().get("location")?.to_str().ok()?)
                .ok()?;
            if !resource.allows_redirect(origin, &next) {
                return None;
            }
            url = next;
            continue;
        }
        if response.status().is_success() {
            return Some((
                url,
                response
                    .body_mut()
                    .with_config()
                    .limit(resource.limit())
                    .read_to_vec()
                    .ok()?,
            ));
        }
        return None;
    }
    None
}

fn raster_icon(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut reader = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .ok()?;
    if !matches!(
        reader.format()?,
        ImageFormat::Png | ImageFormat::Ico | ImageFormat::Jpeg | ImageFormat::WebP
    ) {
        return None;
    }
    let mut limits = Limits::default();
    limits.max_image_width = Some(1024);
    limits.max_image_height = Some(1024);
    limits.max_alloc = Some(16 * 1024 * 1024);
    reader.limits(limits);
    let icon = reader.decode().ok()?.thumbnail(96, 96);
    let mut encoded = Cursor::new(Vec::new());
    icon.write_to(&mut encoded, ImageFormat::Png).ok()?;
    Some(encoded.into_inner())
}

fn meta_refresh(origin: &Url, page: &Url, document: &Html) -> Option<Url> {
    let selector = Selector::parse("head meta[http-equiv][content]").expect("valid selector");
    document.select(&selector).find_map(|meta| {
        let attrs = meta.value();
        if !attrs
            .attr("http-equiv")?
            .trim()
            .eq_ignore_ascii_case("refresh")
        {
            return None;
        }
        let (delay, redirect) = attrs.attr("content")?.split_once(';')?;
        let (key, target) = redirect.split_once('=')?;
        if delay.trim().parse::<u32>().ok()? != 0 || !key.trim().eq_ignore_ascii_case("url") {
            return None;
        }
        let target = target.trim().trim_matches(['\'', '"']);
        if target.is_empty() {
            return None;
        }
        let mut url = page.join(target).ok()?;
        url.set_fragment(None);
        (&url != page && same_site(origin, &url)).then_some(url)
    })
}

fn fetch_pages(agent: &ureq::Agent, origin: &Url) -> Vec<(Url, Html)> {
    let mut next = origin.clone();
    let mut visited = HashSet::new();
    let mut pages = Vec::new();
    for _ in 0..3 {
        if !visited.insert(next.clone()) {
            break;
        }
        let Some((page, bytes)) = download(agent, origin, next, Resource::Page) else {
            break;
        };
        let document = Html::parse_document(&String::from_utf8_lossy(&bytes));
        let redirect = meta_refresh(origin, &page, &document);
        pages.push((page, document));
        let Some(redirect) = redirect else { break };
        next = redirect;
    }
    pages
}

fn declared_icons(origin: &Url, page: &Url, document: &Html) -> Vec<Url> {
    let mut candidates = Vec::new();
    let selector = Selector::parse("head link[rel][href]").expect("valid selector");
    for element in document.select(&selector) {
        let attrs = element.value();
        let rel = attrs.attr("rel").unwrap_or_default();
        let touch = rel
            .split_ascii_whitespace()
            .any(|part| part.eq_ignore_ascii_case("apple-touch-icon"));
        if !touch
            && !rel
                .split_ascii_whitespace()
                .any(|part| part.eq_ignore_ascii_case("icon"))
        {
            continue;
        }
        let Some(url) = attrs.attr("href").and_then(|href| page.join(href).ok()) else {
            continue;
        };
        if same_site(origin, &url) {
            candidates.push((!touch, url));
        }
    }
    candidates.sort_by_key(|(regular, _)| *regular);
    candidates.into_iter().map(|(_, url)| url).collect()
}

fn header_logos(origin: &Url, page: &Url, document: &Html) -> Vec<Url> {
    let brand = Selector::parse(".navbar-brand img[src]").expect("valid selector");
    let header = Selector::parse("header img[src], nav img[src], [role=banner] img[src]")
        .expect("valid selector");
    let resolve = |image: scraper::ElementRef<'_>| {
        let url = page.join(image.value().attr("src")?).ok()?;
        same_site(origin, &url).then_some(url)
    };
    let has_logo_token = |value: &str| {
        value
            .split(|character: char| !character.is_ascii_alphanumeric())
            .any(|token| token.eq_ignore_ascii_case("logo"))
    };
    document
        .select(&brand)
        .filter_map(resolve)
        .chain(document.select(&header).filter_map(|image| {
            let url = resolve(image)?;
            let marked = ["id", "class", "alt"]
                .iter()
                .filter_map(|attribute| image.value().attr(attribute))
                .any(has_logo_token);
            let filename = url.path_segments()?.next_back()?;
            (marked || has_logo_token(filename)).then_some(url)
        }))
        .collect()
}

fn candidates(origin: &Url, pages: &[(Url, Html)]) -> Vec<Url> {
    let mut seen = HashSet::new();
    let mut urls: Vec<_> = pages
        .iter()
        .flat_map(|(url, document)| declared_icons(origin, url, document))
        .filter(|icon| seen.insert(icon.clone()))
        .take(3)
        .collect();
    urls.extend(
        ["favicon.ico", "apple-touch-icon.png"]
            .into_iter()
            .filter_map(|path| origin.join(path).ok())
            .filter(|icon| seen.insert(icon.clone())),
    );
    urls.extend(
        pages
            .iter()
            .rev()
            .flat_map(|(url, document)| header_logos(origin, url, document))
            .filter(|icon| seen.insert(icon.clone()))
            .take(2),
    );
    urls
}

pub fn fetch(website: &str) -> Option<Vec<u8>> {
    let origin = origin(website)?;
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(3)))
        .build()
        .into();

    let pages = fetch_pages(&agent, &origin);
    for url in candidates(&origin, &pages) {
        if let Some(icon) = download(&agent, &origin, url, Resource::Icon)
            .and_then(|(_, bytes)| raster_icon(&bytes))
        {
            return Some(icon);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_https_cdn_redirects_for_icons_only() {
        let origin = origin("example.test").unwrap();
        let same_site = origin.join("/icons/favicon.ico").unwrap();
        let cdn = Url::parse("https://static.example-assets.test/asset?v=2").unwrap();
        assert!(Resource::Icon.allows_redirect(&origin, &same_site));
        assert!(Resource::Page.allows_redirect(&origin, &same_site));
        assert!(Resource::Icon.allows_redirect(&origin, &cdn));
        assert!(!Resource::Page.allows_redirect(&origin, &cdn));
        for destination in [
            "http://static.example-assets.test/asset",
            "https://static.example-assets.test:8443/asset",
            "https://user@static.example-assets.test/asset",
            "https://127.0.0.1/asset",
            "https://printer.local./asset",
        ] {
            let destination = Url::parse(destination).unwrap();
            assert!(!Resource::Icon.allows_redirect(&origin, &destination));
        }
    }

    #[test]
    fn follows_immediate_same_site_meta_refresh() {
        let origin = Url::parse("https://example.test/").unwrap();
        for (content, expected) in [
            (
                "0; URL='/public/home'",
                Some("https://example.test/public/home"),
            ),
            (
                "0;url=https://www.example.test/home",
                Some("https://www.example.test/home"),
            ),
            ("0;url=https://different.test/home", None),
            ("5;url=/public/home", None),
            ("0;url=#start", None),
        ] {
            let document = Html::parse_document(&format!(
                r#"<meta http-equiv="REFRESH" content="{content}">"#,
            ));
            let redirect = meta_refresh(&origin, &origin, &document);
            assert_eq!(redirect.as_ref().map(Url::as_str), expected);
        }
    }

    #[test]
    fn tries_same_site_brand_images_after_favicons() {
        let origin = Url::parse("https://example.test/").unwrap();
        let page = origin.join("public/home").unwrap();
        let document = Html::parse_document(
            r#"<link rel="icon" href="/declared.png">
               <nav>
                 <img src="/hero.jpg">
                 <img src="https://unrelated.test/logo.png">
                 <a class="navbar-brand"><img src="brand.png"></a>
                 <img src="/brand-mark.png" alt="Example Logo">
               </nav>
               <main><img src="/product-logo.png"></main>"#,
        );
        let icons = candidates(&origin, &[(page, document)]);
        assert_eq!(
            icons.iter().map(Url::path).collect::<Vec<_>>(),
            [
                "/declared.png",
                "/favicon.ico",
                "/apple-touch-icon.png",
                "/public/brand.png",
                "/brand-mark.png"
            ],
        );
    }
}
