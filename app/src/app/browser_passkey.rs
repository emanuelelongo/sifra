use super::SifraApp;
use crate::{browser_bridge, browser_site, model, secrets};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    sync::mpsc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

struct AssertionRequest {
    origin: String,
    rp_id: String,
    challenge: String,
    allowed: Vec<String>,
}

impl AssertionRequest {
    fn new(origin: String, rp_id: String, challenge: String, allowed: Vec<String>) -> Option<Self> {
        let url = url::Url::parse(&origin).ok()?;
        // Restrict this integration to requests for the exact HTTPS host.
        if browser_site::https_origin(&origin).as_deref() != Some(&origin)
            || url.domain() != Some(&rp_id)
            || challenge.len() > 1366
            || !(16..=1024).contains(&URL_SAFE_NO_PAD.decode(&challenge).ok()?.len())
            || allowed.len() > 64
        {
            return None;
        }
        let allowed = allowed
            .iter()
            .map(|id| {
                if id.len() > 1364 {
                    return None;
                }
                let bytes = URL_SAFE_NO_PAD.decode(id).ok()?;
                (!bytes.is_empty()).then(|| STANDARD.encode(bytes))
            })
            .collect::<Option<_>>()?;
        Some(Self {
            origin,
            rp_id,
            challenge,
            allowed,
        })
    }

    fn accepts(&self, passkey: &model::Passkey) -> bool {
        passkey.relying_party == self.rp_id
            && (self.allowed.is_empty() || self.allowed.contains(&passkey.credential_id))
    }

    fn sign(&self, passkey: &model::Passkey) -> Result<Value, &'static str> {
        if !self.accepts(passkey) {
            return Err("This passkey is unavailable for the current website.");
        }
        let invalid = "The saved passkey is invalid.";
        let credential_id = STANDARD
            .decode(&passkey.credential_id)
            .map_err(|_| invalid)?;
        let user_handle = STANDARD.decode(&passkey.user_handle).map_err(|_| invalid)?;
        if !(1..=1023).contains(&credential_id.len()) || !(1..=64).contains(&user_handle.len()) {
            return Err(invalid);
        }
        let key = Zeroizing::new(STANDARD.decode(&passkey.private_key).map_err(|_| invalid)?);
        let raw: &[u8; 32] = key.as_slice().try_into().map_err(|_| invalid)?;
        let key = SigningKey::from_slice(raw).map_err(|_| invalid)?;
        let client_data = serde_json::to_vec(&json!({
            "type": "webauthn.get", "challenge": self.challenge, "origin": self.origin, "crossOrigin": false,
        })).expect("client data contains only strings and a boolean");
        let mut signed = Sha256::digest(self.rp_id.as_bytes()).to_vec();
        // This runs after device authentication. Sifra passkeys are backed up and syncable.
        signed.extend_from_slice(&[0x1d, 0, 0, 0, 0]);
        let auth_data_len = signed.len();
        signed.extend_from_slice(&Sha256::digest(&client_data));
        let signature: Signature = key
            .try_sign(&signed)
            .map_err(|_| "Could not sign in with this passkey.")?;
        let id = URL_SAFE_NO_PAD.encode(credential_id);
        Ok(json!({
            "id": id, "rawId": id, "type": "public-key", "authenticatorAttachment": "platform",
            "clientExtensionResults": {},
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
                "authenticatorData": URL_SAFE_NO_PAD.encode(&signed[..auth_data_len]),
                "signature": URL_SAFE_NO_PAD.encode(signature.to_der()),
                "userHandle": URL_SAFE_NO_PAD.encode(user_handle),
            },
        }))
    }
}

struct Choice {
    path: PathBuf,
    entry_id: String,
    credential_id: String,
    label: String,
}

pub(super) struct PendingPasskey {
    id: String,
    expires: Instant,
    request: AssertionRequest,
    choices: Vec<Choice>,
    verification: Option<(usize, mpsc::Receiver<Option<bool>>)>,
}

impl PendingPasskey {
    fn matches(&self, origin: &str, id: &str) -> bool {
        self.id == id && self.request.origin == origin && self.expires > Instant::now()
    }
}

impl SifraApp {
    pub(super) fn start_browser_passkey(
        &mut self,
        origin: String,
        rp_id: String,
        challenge: String,
        allowed: Vec<String>,
    ) -> Value {
        if self
            .browser_passkey
            .as_ref()
            .is_some_and(|pending| pending.expires > Instant::now())
        {
            return browser_bridge::failure("busy", "Finish the open passkey request first.");
        }
        let Some(request) = AssertionRequest::new(origin, rp_id, challenge, allowed) else {
            return browser_bridge::success(json!({"state": "unavailable"}));
        };
        let app = &*self;
        let choices: Vec<_> = app
            .scoped_entries()
            .flat_map(|(path, entry)| {
                entry
                    .passkeys
                    .iter()
                    .filter(|passkey| request.accepts(passkey))
                    .map(move |passkey| Choice {
                        path: path.to_owned(),
                        entry_id: entry.id.clone(),
                        credential_id: passkey.credential_id.clone(),
                        label: format!(
                            "{} · {} · {}",
                            entry.title.chars().take(128).collect::<String>(),
                            passkey.user_name.chars().take(128).collect::<String>(),
                            app.vault_name(path).chars().take(128).collect::<String>()
                        ),
                    })
            })
            .take(100)
            .collect();
        if self.demo || choices.is_empty() {
            return browser_bridge::success(json!({"state": "unavailable"}));
        }
        let id = model::new_id("passkey");
        let labels: Vec<_> = choices.iter().map(|choice| &choice.label).collect();
        let response =
            browser_bridge::success(json!({"state": "pending", "id": id, "choices": labels}));
        self.browser_passkey = Some(PendingPasskey {
            id,
            expires: Instant::now() + Duration::from_secs(60),
            request,
            choices,
            verification: None,
        });
        response
    }

    pub(super) fn approve_browser_passkey(
        &mut self,
        origin: &str,
        id: &str,
        choice: usize,
    ) -> Value {
        let Some(pending) = self
            .browser_passkey
            .as_mut()
            .filter(|pending| pending.matches(origin, id) && choice < pending.choices.len())
        else {
            return browser_bridge::failure("passkey", "Start passkey sign-in again.");
        };
        if pending.verification.is_some() {
            return browser_bridge::failure("busy", "Finish the macOS confirmation first.");
        }
        let (send, receive) = mpsc::channel();
        let reason = format!("use your passkey for {}", pending.request.origin);
        std::thread::spawn(move || {
            let _ = send.send(secrets::confirm_passkey_use(&reason));
        });
        pending.verification = Some((choice, receive));
        browser_bridge::success(json!({"state": "pending"}))
    }

    pub(super) fn browser_passkey_status(&mut self, origin: &str, id: &str) -> Value {
        let Some(pending) = self
            .browser_passkey
            .as_ref()
            .filter(|pending| pending.matches(origin, id))
        else {
            return browser_bridge::success(json!({"state": "cancelled"}));
        };
        let Some((selected, verification)) = &pending.verification else {
            return browser_bridge::success(json!({"state": "pending"}));
        };
        match verification.try_recv() {
            Err(mpsc::TryRecvError::Empty) => browser_bridge::success(json!({"state": "pending"})),
            Ok(Some(true)) => {
                let selected = *selected;
                let pending = self
                    .browser_passkey
                    .take()
                    .expect("verification was pending");
                let choice = &pending.choices[selected];
                let result = self
                    .scoped_entries()
                    .find(|(path, entry)| *path == choice.path && entry.id == choice.entry_id)
                    .and_then(|(_, entry)| {
                        entry.passkeys.iter().find(|passkey| {
                            passkey.credential_id == choice.credential_id
                                && pending.request.accepts(passkey)
                        })
                    })
                    .ok_or("This passkey is no longer available.")
                    .and_then(|passkey| pending.request.sign(passkey));
                match result {
                    Ok(assertion) => {
                        self.last_activity = super::TimeoutStart::now();
                        browser_bridge::success(
                            json!({"state": "complete", "assertion": assertion}),
                        )
                    }
                    Err(error) => browser_bridge::failure("passkey", error),
                }
            }
            _ => {
                self.browser_passkey = None;
                browser_bridge::success(json!({"state": "cancelled"}))
            }
        }
    }

    pub(super) fn cancel_browser_passkey(&mut self, origin: &str, id: &str) {
        if self
            .browser_passkey
            .as_ref()
            .is_some_and(|pending| pending.id == id && pending.request.origin == origin)
        {
            self.browser_passkey = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui;
    use p256::ecdsa::signature::Verifier;

    #[test]
    fn signs_for_the_requested_https_origin_and_credential_only() {
        let origin = "https://login.example.test:8443";
        let rp_id = "login.example.test";
        let challenge = URL_SAFE_NO_PAD.encode([7; 32]);
        let request = AssertionRequest::new(
            origin.into(),
            rp_id.into(),
            challenge.clone(),
            vec![URL_SAFE_NO_PAD.encode([4; 32])],
        )
        .unwrap();
        assert!(AssertionRequest::new(
            origin.into(),
            "example.test".into(),
            challenge.clone(),
            vec![]
        )
        .is_none());
        assert!(AssertionRequest::new(
            format!("{origin}/path"),
            rp_id.into(),
            challenge.clone(),
            vec![]
        )
        .is_none());
        let key = SigningKey::from_slice(&[9; 32]).unwrap();
        let mut passkey = model::Passkey {
            credential_id: STANDARD.encode([4; 32]),
            relying_party: rp_id.into(),
            user_name: "test".into(),
            user_handle: STANDARD.encode([5; 16]),
            private_key: STANDARD.encode(key.to_bytes()),
        };
        let assertion = request.sign(&passkey).unwrap();
        let response = &assertion["response"];
        let decode = |key| {
            URL_SAFE_NO_PAD
                .decode(response[key].as_str().unwrap())
                .unwrap()
        };
        let client = decode("clientDataJSON");
        let data: Value = serde_json::from_slice(&client).unwrap();
        assert_eq!(
            data,
            json!({"type": "webauthn.get", "challenge": challenge, "origin": origin, "crossOrigin": false})
        );
        let mut signed = decode("authenticatorData");
        assert_eq!(signed[..32], Sha256::digest(rp_id.as_bytes())[..]);
        assert_eq!(signed[32..], [0x1d, 0, 0, 0, 0]);
        signed.extend_from_slice(&Sha256::digest(client));
        key.verifying_key()
            .verify(&signed, &Signature::from_der(&decode("signature")).unwrap())
            .unwrap();
        passkey.credential_id = STANDARD.encode([6; 32]);
        assert!(request.sign(&passkey).is_err());
    }

    #[test]
    fn a_request_requires_verification_and_returns_only_one_assertion() {
        let ctx = eframe::CreationContext::_new_kittest(egui::Context::default());
        let mut app = SifraApp::new(&ctx, Some(PathBuf::new()), false);
        let rp_id = "login.example.test";
        let origin = "https://login.example.test";
        let request = AssertionRequest::new(
            origin.into(),
            rp_id.into(),
            URL_SAFE_NO_PAD.encode([7; 32]),
            vec![],
        )
        .unwrap();
        let passkey = model::Passkey {
            credential_id: STANDARD.encode([4; 32]),
            relying_party: rp_id.into(),
            user_name: "test".into(),
            user_handle: STANDARD.encode([5; 16]),
            private_key: STANDARD.encode([9; 32]),
        };
        let mut entry = model::Entry::blank();
        let choice = Choice {
            path: app.vault_path.clone(),
            entry_id: entry.id.clone(),
            credential_id: passkey.credential_id.clone(),
            label: entry.title.clone(),
        };
        entry.passkeys.push(passkey);
        app.vault.as_mut().unwrap().entries.push(entry);
        let (send, receive) = mpsc::channel();
        app.browser_passkey = Some(PendingPasskey {
            id: "request".into(),
            expires: Instant::now() + Duration::from_secs(60),
            request,
            choices: vec![choice],
            verification: Some((0, receive)),
        });
        assert_eq!(
            app.browser_passkey_status(origin, "request")["data"]["state"],
            "pending"
        );
        assert_eq!(
            app.approve_browser_passkey("https://example.test", "request", 0)["ok"],
            false
        );
        assert_eq!(
            app.approve_browser_passkey(origin, "request", 1)["ok"],
            false
        );
        assert_eq!(
            app.approve_browser_passkey(origin, "request", 0)["code"],
            "busy"
        );
        send.send(Some(true)).unwrap();
        assert_eq!(
            app.browser_passkey_status("https://example.test", "request")["data"]["state"],
            "cancelled"
        );
        assert_eq!(
            app.browser_passkey_status(origin, "request")["data"]["state"],
            "complete"
        );
        assert_eq!(
            app.browser_passkey_status(origin, "request")["data"]["state"],
            "cancelled"
        );
    }
}
