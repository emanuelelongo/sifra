//! Desktop OAuth with PKCE, a system browser and a short-lived loopback
//! callback. No embedded web view and no Sifra server: the browser returns the
//! one-time code straight to 127.0.0.1.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::Rng;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::model::now_secs;

/// Fixed callback port so each provider's registered redirect URI never
/// changes between launches.
pub const CALLBACK_PORT: u16 = 53682;

#[derive(Clone, Debug)]
pub struct App {
    pub client_id: String,
    pub client_secret: Option<String>,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct Tokens {
    #[serde(default)]
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: String,
    #[serde(default)]
    pub expires_at: i64,
    #[serde(default)]
    pub account: String,
}

impl Tokens {
    pub fn fresh(&self) -> bool {
        !self.access_token.is_empty() && self.expires_at > now_secs() + 30
    }
}

#[derive(Clone, Debug)]
pub enum OAuthError {
    Auth(String),
    Network(String),
    Other(String),
}

impl std::fmt::Display for OAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auth(m) | Self::Network(m) | Self::Other(m) => f.write_str(m),
        }
    }
}

/// Generates a PKCE verifier and its S256 challenge.
pub fn pkce_pair() -> (String, String) {
    let mut rng = rand::thread_rng();
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
    let verifier: String = (0..64)
        .map(|_| alphabet[rng.gen_range(0..alphabet.len())] as char)
        .collect();
    let digest = Sha256::digest(verifier.as_bytes());
    (verifier, URL_SAFE_NO_PAD.encode(digest))
}

fn random_state() -> String {
    let mut rng = rand::thread_rng();
    let bytes: [u8; 24] = rng.gen();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The path the browser is sent back to, taken from the registered redirect
/// URI. Each provider has its own path, so a callback meant for one provider
/// can never be accepted by another.
fn redirect_path(redirect: &str) -> Result<String, OAuthError> {
    let parsed = url::Url::parse(redirect)
        .map_err(|e| OAuthError::Other(format!("Bad sign-in callback address: {e}")))?;
    if parsed.scheme() != "http" {
        return Err(OAuthError::Other(
            "The sign-in callback must be a local http address.".into(),
        ));
    }
    let host = parsed.host_str().unwrap_or("");
    if host != "127.0.0.1" && host != "localhost" && host != "::1" {
        return Err(OAuthError::Other(
            "The sign-in callback must stay on this computer.".into(),
        ));
    }
    let path = parsed.path().to_string();
    if path.is_empty() || path == "/" {
        return Err(OAuthError::Other(
            "The sign-in callback address needs a path.".into(),
        ));
    }
    Ok(path)
}

/// Runs the browser flow and returns tokens. Blocks the calling background
/// thread until the person finishes or five minutes pass.
pub fn authorize(
    app: &App,
    auth_endpoint: &str,
    token_endpoint: &str,
    scopes: &str,
    redirect: &str,
    extra: &[(&str, &str)],
    cancelled: Option<&AtomicBool>,
) -> Result<Tokens, OAuthError> {
    #[cfg(target_os = "android")]
    return authorize_with(app, auth_endpoint, token_endpoint, scopes, redirect, extra, cancelled, crate::android_cloud::open_browser);
    #[cfg(not(target_os = "android"))]
    return authorize_with(app, auth_endpoint, token_endpoint, scopes, redirect, extra, cancelled, |url| webbrowser::open(url).is_ok());
}

fn authorize_with(
    app: &App, auth_endpoint: &str, token_endpoint: &str, scopes: &str, redirect: &str,
    extra: &[(&str, &str)], cancelled: Option<&AtomicBool>, open_browser: impl FnOnce(&str) -> bool,
) -> Result<Tokens, OAuthError> {
    let callback_path = redirect_path(redirect)?;
    let (verifier, challenge) = pkce_pair();
    let state = random_state();

    let mut url = url::Url::parse(auth_endpoint)
        .map_err(|e| OAuthError::Other(format!("Bad sign-in address: {e}")))?;
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("client_id", &app.client_id);
        q.append_pair("redirect_uri", redirect);
        q.append_pair("response_type", "code");
        q.append_pair("scope", scopes);
        q.append_pair("state", &state);
        q.append_pair("code_challenge", &challenge);
        q.append_pair("code_challenge_method", "S256");
        for (k, v) in extra {
            q.append_pair(k, v);
        }
    }

    let mut listeners = Vec::new();
    let v4 = TcpListener::bind(("127.0.0.1", CALLBACK_PORT)).map_err(|e| {
        OAuthError::Other(format!(
            "Could not open the sign-in callback on port {CALLBACK_PORT}: {e}. Close the other copy of Sifra and try again."
        ))
    })?;
    listeners.push(v4);
    // Some browsers resolve "localhost" to ::1 first. Listen there too when
    // the system offers IPv6, so the callback works either way.
    if let Ok(v6) = TcpListener::bind(("::1", CALLBACK_PORT)) {
        listeners.push(v6);
    }
    for listener in &listeners {
        listener
            .set_nonblocking(true)
            .map_err(|e| OAuthError::Other(e.to_string()))?;
    }

    check_cancelled(cancelled)?;
    if !open_browser(url.as_str()) {
        return Err(OAuthError::Other(format!(
            "Could not open your browser. Open this address yourself, then try again:\n{}",
            url
        )));
    }

    let code = wait_for_code(&listeners, &state, &callback_path, cancelled)?;
    check_cancelled(cancelled)?;
    drop(listeners);
    let tokens = exchange_code(app, token_endpoint, &code, redirect, &verifier)?;
    check_cancelled(cancelled)?;
    Ok(tokens)
}

fn check_cancelled(cancelled: Option<&AtomicBool>) -> Result<(), OAuthError> {
    if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        return Err(OAuthError::Other("Sign-in cancelled.".into()));
    }
    Ok(())
}

fn wait_for_code(
    listeners: &[TcpListener],
    expected_state: &str,
    expected_path: &str,
    cancelled: Option<&AtomicBool>,
) -> Result<String, OAuthError> {
    let deadline = Instant::now() + Duration::from_secs(300);
    loop {
        check_cancelled(cancelled)?;
        if Instant::now() > deadline {
            return Err(OAuthError::Auth(
                "Sign-in timed out. Start the connection again.".into(),
            ));
        }
        for listener in listeners {
            match listener.accept() {
                Ok((stream, _)) => match handle_callback(stream, expected_state, expected_path) {
                    Some(Ok(code)) => return Ok(code),
                    Some(Err(e)) => return Err(e),
                    None => {}
                },
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => {
                    return Err(OAuthError::Other(format!(
                        "The sign-in callback stopped: {e}"
                    )))
                }
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn handle_callback(
    mut stream: std::net::TcpStream,
    expected_state: &str,
    expected_path: &str,
) -> Option<Result<String, OAuthError>> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let mut buf = [0u8; 16 * 1024];
    let read = stream.read(&mut buf).unwrap_or(0);
    let request = String::from_utf8_lossy(&buf[..read]);
    let target = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");
    let full = format!("http://localhost:{CALLBACK_PORT}{target}");
    let parsed = match url::Url::parse(&full) {
        Ok(url) => url,
        Err(_) => return None,
    };
    if parsed.path() != expected_path {
        let _ = write_page(&mut stream, "Not found", false);
        return None;
    }
    let mut code = None;
    let mut returned_state = None;
    let mut error = None;
    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "code" => code = Some(v.to_string()),
            "state" => returned_state = Some(v.to_string()),
            "error" => error = Some(v.to_string()),
            "error_description" => {
                if error.is_none() {
                    error = Some(v.to_string());
                }
            }
            _ => {}
        }
    }
    if let Some(err) = error {
        let _ = write_page(&mut stream, "Sign-in was cancelled.", false);
        return Some(Err(OAuthError::Auth(format!(
            "Sign-in was not completed: {err}"
        ))));
    }
    if returned_state.as_deref() != Some(expected_state) {
        let _ = write_page(&mut stream, "The sign-in response was not valid.", false);
        return Some(Err(OAuthError::Auth(
            "The sign-in response did not match this request. Try again.".into(),
        )));
    }
    let Some(code) = code else {
        let _ = write_page(&mut stream, "The sign-in response was incomplete.", false);
        return None;
    };
    let _ = write_page(
        &mut stream,
        "You can close this window and return to Sifra.",
        true,
    );
    Some(Ok(code))
}

fn write_page(stream: &mut std::net::TcpStream, message: &str, ok: bool) -> std::io::Result<()> {
    let accent = if ok { "#F5B848" } else { "#BE3A37" };
    let body = format!(
        "<!doctype html><meta charset=\"utf-8\"><title>Sifra</title>\
         <body style=\"margin:0;background:#12141a;color:#eef0f5;font:15px -apple-system,system-ui,sans-serif;display:grid;place-items:center;height:100vh\">\
         <div style=\"max-width:420px;text-align:center;padding:32px\">\
         <div style=\"width:54px;height:54px;border-radius:14px;background:{accent};color:#1a1407;font:600 30px system-ui;display:grid;place-items:center;margin:0 auto 22px\">K</div>\
         <h1 style=\"font-size:20px;font-weight:600;margin:0 0 8px\">Sifra</h1>\
         <p style=\"color:#a7aebc;line-height:1.5\">{message}</p></div></body>"
    );
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(response.as_bytes())
}

fn exchange_code(
    app: &App,
    token_endpoint: &str,
    code: &str,
    redirect: &str,
    verifier: &str,
) -> Result<Tokens, OAuthError> {
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect),
        ("client_id", app.client_id.as_str()),
        ("code_verifier", verifier),
    ];
    if let Some(secret) = app.client_secret.as_deref() {
        form.push(("client_secret", secret));
    }
    post_token(token_endpoint, &form)
}

pub fn refresh(app: &App, token_endpoint: &str, refresh_token: &str) -> Result<Tokens, OAuthError> {
    let mut form = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", app.client_id.as_str()),
    ];
    if let Some(secret) = app.client_secret.as_deref() {
        form.push(("client_secret", secret));
    }
    let mut tokens = post_token(token_endpoint, &form)?;
    if tokens.refresh_token.is_empty() {
        tokens.refresh_token = refresh_token.to_string();
    }
    Ok(tokens)
}

fn post_token(token_endpoint: &str, form: &[(&str, &str)]) -> Result<Tokens, OAuthError> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
        .into();
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish();
    let mut resp = agent
        .post(token_endpoint)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Accept", "application/json")
        .send(body.as_bytes())
        .map_err(|e| OAuthError::Network(format!("Could not reach the sign-in service: {e}")))?;
    let status = resp.status().as_u16();
    let text = resp
        .body_mut()
        .read_to_string()
        .map_err(|e| OAuthError::Network(format!("Could not read the sign-in answer: {e}")))?;
    let value: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    if !(200..300).contains(&status) {
        let detail = value
            .get("error_description")
            .or_else(|| value.get("error"))
            .and_then(|v| v.as_str())
            .unwrap_or("The sign-in service refused the request.");
        return Err(if status == 400 || status == 401 {
            OAuthError::Auth(detail.to_string())
        } else {
            OAuthError::Network(format!("Sign-in failed ({status}): {detail}"))
        });
    }
    let access_token = value
        .get("access_token")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if access_token.is_empty() {
        return Err(OAuthError::Auth(
            "The sign-in service did not return an access token.".into(),
        ));
    }
    let refresh_token = value
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let expires_in = value
        .get("expires_in")
        .and_then(|v| v.as_i64())
        .unwrap_or(3600);
    let account = value
        .get("account_id")
        .or_else(|| value.get("uid"))
        .map(|v| match v {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .unwrap_or_default();
    Ok(Tokens {
        access_token,
        refresh_token,
        expires_at: now_secs() + expires_in,
        account,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelling_sign_in_stops_waiting_for_the_browser() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let cancelled = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let (done, result) = std::sync::mpsc::channel();
            let flag = &cancelled;
            scope.spawn(move || {
                let result = wait_for_code(&[listener], "state", "/callback", Some(flag));
                let _ = done.send(result);
            });
            let waiting = result.recv_timeout(Duration::from_millis(150));
            cancelled.store(true, Ordering::Relaxed);
            assert!(matches!(waiting, Err(std::sync::mpsc::RecvTimeoutError::Timeout)));
            assert!(matches!(result.recv_timeout(Duration::from_secs(2)), Ok(Err(OAuthError::Other(message)))
                if message == "Sign-in cancelled."));
        });
        assert!(TcpListener::bind(address).is_ok());
    }

    #[test]
    fn pkce_challenge_is_base64url_sha256() {
        let (verifier, challenge) = pkce_pair();
        assert!(verifier.len() >= 43);
        let digest = Sha256::digest(verifier.as_bytes());
        assert_eq!(challenge, URL_SAFE_NO_PAD.encode(digest));
        assert!(!challenge.contains('='));
        assert!(!challenge.contains('+'));
        assert!(!challenge.contains('/'));
    }

    #[test]
    fn state_is_unpredictable_and_long() {
        let a = random_state();
        let b = random_state();
        assert_eq!(a.len(), 48);
        assert_ne!(a, b);
    }

    #[test]
    fn each_provider_gets_its_own_callback_path() {
        assert_eq!(
            redirect_path("http://127.0.0.1:53682/oauth2/callback").unwrap(),
            "/oauth2/callback"
        );
        assert_eq!(
            redirect_path("http://localhost:53682/oauth/dropbox/callback").unwrap(),
            "/oauth/dropbox/callback"
        );
    }

    #[test]
    fn callbacks_must_stay_on_this_computer() {
        assert!(redirect_path("https://example.com/oauth2/callback").is_err());
        assert!(redirect_path("http://example.com/oauth2/callback").is_err());
        assert!(redirect_path("http://localhost:53682").is_err());
    }
}
