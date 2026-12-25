use super::SifraApp;
use crate::{browser_bridge, browser_site, model, secrets};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use p256::{
    ecdsa::{signature::Signer, Signature, SigningKey},
    pkcs8::EncodePublicKey,
};
use rand::{rngs::OsRng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    sync::mpsc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

struct PasskeyRequest {
    origin: String,
    rp_id: String,
    challenge: String,
    credentials: Vec<String>,
}

const VERIFIED_VAULT_FLAGS: u8 = 0x01 | 0x04 | 0x08 | 0x10;

impl PasskeyRequest {
    fn new(
        origin: String,
        rp_id: String,
        challenge: String,
        credentials: Vec<String>,
    ) -> Option<Self> {
        let url = url::Url::parse(&origin).ok()?;
        // Restrict this integration to requests for the exact HTTPS host.
        if browser_site::https_origin(&origin).as_deref() != Some(&origin)
            || url.domain() != Some(&rp_id)
            || challenge.len() > 1366
            || !(16..=1024).contains(&URL_SAFE_NO_PAD.decode(&challenge).ok()?.len())
            || credentials.len() > 64
        {
            return None;
        }
        let credentials = credentials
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
            credentials,
        })
    }

    fn accepts(&self, passkey: &model::Passkey) -> bool {
        passkey.relying_party == self.rp_id
            && (self.credentials.is_empty() || self.credentials.contains(&passkey.credential_id))
    }

    fn client_data(&self, ceremony: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "type": ceremony, "challenge": self.challenge, "origin": self.origin, "crossOrigin": false,
        })).expect("client data contains only strings and a boolean")
    }

    fn authenticator_data(&self, flags: u8) -> Vec<u8> {
        let mut data = Sha256::digest(self.rp_id.as_bytes()).to_vec();
        data.extend_from_slice(&[flags, 0, 0, 0, 0]);
        data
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
        let client_data = self.client_data("webauthn.get");
        let mut signed = self.authenticator_data(VERIFIED_VAULT_FLAGS);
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

    fn create(&self, account: Registration) -> Result<(model::Passkey, Value), String> {
        let mut random = OsRng;
        let mut id = [0; 32];
        random
            .try_fill_bytes(&mut id)
            .map_err(|_| "Could not create a passkey identifier.")?;
        let key = SigningKey::random(&mut random);
        let public_key = key.verifying_key();
        let point = public_key.to_encoded_point(false);
        let der = p256::PublicKey::from(public_key)
            .to_public_key_der()
            .map_err(|_| "Could not encode the passkey public key.")?;
        let mut auth_data = self.authenticator_data(VERIFIED_VAULT_FLAGS | 0x40);
        auth_data.extend_from_slice(&[0; 16]); // AAGUID for none attestation.
        auth_data.extend_from_slice(&(id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&id);
        // Same ES256 COSE key format as the mobile providers.
        auth_data.extend_from_slice(&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 32]);
        auth_data.extend_from_slice(point.x().expect("uncompressed P-256 point"));
        auth_data.extend_from_slice(&[0x22, 0x58, 32]);
        auth_data.extend_from_slice(point.y().expect("uncompressed P-256 point"));
        let mut attestation = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58".to_vec();
        attestation.push(u8::try_from(auth_data.len()).expect("fixed size authenticator data"));
        attestation.extend_from_slice(&auth_data);

        let encoded_id = URL_SAFE_NO_PAD.encode(id);
        Ok((
            model::Passkey {
                credential_id: STANDARD.encode(id),
                relying_party: self.rp_id.clone(),
                user_name: account.name,
                user_handle: account.handle,
                private_key: STANDARD.encode(Zeroizing::new(key.to_bytes()).as_slice()),
            },
            json!({
                "id": encoded_id, "rawId": encoded_id, "type": "public-key", "authenticatorAttachment": "platform",
                "clientExtensionResults": {},
                "response": {
                    "clientDataJSON": URL_SAFE_NO_PAD.encode(self.client_data("webauthn.create")),
                    "authenticatorData": URL_SAFE_NO_PAD.encode(auth_data),
                    "attestationObject": URL_SAFE_NO_PAD.encode(attestation),
                    "publicKey": URL_SAFE_NO_PAD.encode(der.as_bytes()),
                    "publicKeyAlgorithm": -7,
                    "transports": ["internal"],
                }
            }),
        ))
    }
}

struct Registration {
    name: String,
    handle: String,
}

enum Destination {
    Use {
        path: PathBuf,
        entry_id: String,
        credential_id: String,
    },
    Save {
        vault_id: String,
        vault_name: String,
        existing: Option<(String, i64)>,
    },
}

struct Choice {
    destination: Destination,
    label: String,
}

pub(super) struct PendingPasskey {
    id: String,
    expires: Instant,
    request: PasskeyRequest,
    registration: Option<Registration>,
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
        let Some(request) = PasskeyRequest::new(origin, rp_id, challenge, allowed) else {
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
                        destination: Destination::Use {
                            path: path.to_owned(),
                            entry_id: entry.id.clone(),
                            credential_id: passkey.credential_id.clone(),
                        },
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
        self.begin_passkey(request, None, choices)
    }

    pub(super) fn start_browser_passkey_registration(
        &mut self,
        origin: String,
        rp_id: String,
        challenge: String,
        excluded: Vec<String>,
        user_name: String,
        user_handle: String,
    ) -> Value {
        if self
            .browser_passkey
            .as_ref()
            .is_some_and(|pending| pending.expires > Instant::now())
        {
            return browser_bridge::failure("busy", "Finish the open passkey request first.");
        }
        let unavailable = || browser_bridge::success(json!({"state": "unavailable"}));
        let Some(request) = PasskeyRequest::new(origin, rp_id, challenge, excluded) else {
            return unavailable();
        };
        if user_name.trim().is_empty()
            || user_name.len() > 256
            || user_name.chars().any(char::is_control)
            || user_handle.len() > 86
        {
            return unavailable();
        }
        let Ok(handle) = URL_SAFE_NO_PAD.decode(user_handle) else {
            return unavailable();
        };
        if !(1..=64).contains(&handle.len()) {
            return unavailable();
        }

        let mut choices = Vec::new();
        let mut matches = Vec::new();
        let mut other_entries = Vec::new();
        for profile in std::iter::once(&self.config.vault).chain(&self.config.recent_vaults) {
            if profile.cloud.read_only {
                continue;
            }
            let path = std::path::Path::new(&profile.vault_path);
            let opened;
            let vault = if path == self.vault_path {
                let Some(vault) = self.vault.as_ref() else {
                    continue;
                };
                vault
            } else {
                let Ok((vault, _, _)) = self.open_managed_vault(path, &profile.managed_id) else {
                    continue;
                };
                opened = vault;
                &opened
            };
            let vault_id = &vault.vault_id;
            if choices.iter().any(|choice: &Choice| {
                matches!(&choice.destination,
                Destination::Save { vault_id: candidate, .. } if candidate == vault_id)
            }) {
                continue;
            }
            let name: String = self.vault_name(path).chars().take(128).collect();
            choices.push(Choice {
                destination: Destination::Save {
                    vault_id: vault_id.clone(),
                    vault_name: name.clone(),
                    existing: None,
                },
                label: String::new(),
            });
            for entry in &vault.entries {
                let same_site = entry.all_fields().any(|field| {
                    field.kind == model::FieldKind::Url
                        && browser_site::saved_website_origin(&field.value).as_deref()
                            == Some(&request.origin)
                });
                let entries = if same_site {
                    &mut matches
                } else {
                    &mut other_entries
                };
                entries.push(Choice {
                    destination: Destination::Save {
                        vault_id: vault_id.clone(),
                        vault_name: name.clone(),
                        existing: Some((entry.id.clone(), entry.updated_at)),
                    },
                    label: entry.title.clone(),
                });
            }
        }
        choices.extend(matches.into_iter().chain(other_entries));
        self.begin_passkey(
            request,
            Some(Registration {
                name: user_name,
                handle: STANDARD.encode(handle),
            }),
            choices,
        )
    }

    fn begin_passkey(
        &mut self,
        request: PasskeyRequest,
        registration: Option<Registration>,
        choices: Vec<Choice>,
    ) -> Value {
        if self.demo || choices.is_empty() {
            return browser_bridge::success(json!({"state": "unavailable"}));
        }
        let id = model::new_id("passkey");
        let labels: Vec<_> = choices
            .iter()
            .filter_map(|choice| match &choice.destination {
                Destination::Save {
                    vault_id,
                    vault_name,
                    existing: None,
                } => Some(json!({
                    "vault": vault_id, "vaultName": vault_name,
                })),
                Destination::Save { .. } => None,
                Destination::Use { .. } => Some(json!(choice.label)),
            })
            .collect();
        let response =
            browser_bridge::success(json!({"state": "pending", "id": id, "choices": labels}));
        self.browser_passkey = Some(PendingPasskey {
            id,
            expires: Instant::now() + Duration::from_secs(60),
            request,
            registration,
            choices,
            verification: None,
        });
        response
    }

    pub(super) fn search_browser_passkey_entries(
        &self,
        origin: &str,
        id: &str,
        vault: &str,
        query: &str,
        offset: usize,
    ) -> Value {
        const PAGE_SIZE: usize = 50;
        if query.len() > 1024 || vault.len() > 256 {
            return browser_bridge::failure("search", "Enter a shorter search.");
        }
        let Some(pending) = self.browser_passkey.as_ref().filter(|pending| {
            pending.matches(origin, id)
                && pending.registration.is_some()
                && pending.verification.is_none()
        }) else {
            return browser_bridge::failure("passkey", "Start passkey registration again.");
        };
        let query = query.to_lowercase();
        let mut results = pending
            .choices
            .iter()
            .enumerate()
            .filter_map(|(index, choice)| {
                let Destination::Save {
                    vault_id,
                    vault_name,
                    existing: Some(_),
                } = &choice.destination
                else {
                    return None;
                };
                if !vault.is_empty() && vault != vault_id {
                    return None;
                }
                if !query.is_empty() {
                    let searchable = format!("{} {}", choice.label, vault_name).to_lowercase();
                    if !query
                        .split_whitespace()
                        .all(|term| searchable.contains(term))
                    {
                        return None;
                    }
                }
                Some((index, &choice.label, vault_name))
            })
            .skip(offset);
        let entries: Vec<_> = results
            .by_ref()
            .take(PAGE_SIZE)
            .map(|(index, label, vault_name)| {
                let title: String = label.chars().take(128).collect();
                json!({"index": index, "title": title, "vaultName": vault_name})
            })
            .collect();
        browser_bridge::success(json!({"entries": entries, "more": results.next().is_some()}))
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
        let action = if pending.registration.is_some() {
            "save a passkey"
        } else {
            "use your passkey"
        };
        let reason = format!("{action} for {}", pending.request.origin);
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
                match &pending.choices[selected].destination {
                    Destination::Use {
                        path,
                        entry_id,
                        credential_id,
                    } => {
                        let result = self
                            .scoped_entries()
                            .find(|(candidate, entry)| *candidate == path && &entry.id == entry_id)
                            .and_then(|(_, entry)| {
                                entry.passkeys.iter().find(|passkey| {
                                    &passkey.credential_id == credential_id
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
                    Destination::Save {
                        vault_id, existing, ..
                    } => {
                        let Some(registration) = pending.registration else {
                            return browser_bridge::failure("passkey", "Start registration again.");
                        };
                        self.finish_passkey_registration(
                            &pending.request,
                            registration,
                            vault_id,
                            existing.as_ref(),
                        )
                    }
                }
            }
            _ => {
                self.browser_passkey = None;
                browser_bridge::success(json!({"state": "cancelled"}))
            }
        }
    }

    fn finish_passkey_registration(
        &mut self,
        request: &PasskeyRequest,
        registration: Registration,
        vault_id: &str,
        existing: Option<&(String, i64)>,
    ) -> Value {
        // Check exclusions only after user verification, so the website cannot
        // silently learn that a credential already exists.
        if !request.credentials.is_empty()
            && std::iter::once(&self.config.vault)
                .chain(&self.config.recent_vaults)
                .any(|profile| {
                    let path = std::path::Path::new(&profile.vault_path);
                    let opened;
                    let vault = if path == self.vault_path {
                        let Some(vault) = self.vault.as_ref() else {
                            return false;
                        };
                        vault
                    } else {
                        let Ok((vault, _, _)) = self.open_managed_vault(path, &profile.managed_id)
                        else {
                            return false;
                        };
                        opened = vault;
                        &opened
                    };
                    vault
                        .entries
                        .iter()
                        .flat_map(|entry| &entry.passkeys)
                        .any(|key| request.accepts(key))
                })
        {
            return browser_bridge::success(json!({"state": "excluded"}));
        }
        let result = self.with_browser_save_target(vault_id, |app| {
            if app.config.vault.cloud.read_only
                || app.mode != super::Mode::View
                || app.pending_remote.is_some()
                || app.cloud_busy
                || app.cloud_foreground
                || app.delete_auth.is_some()
                || app.delete_request.is_some()
            {
                return Err("Finish the open vault operation in Sifra and register again.".into());
            }
            let vault = app.vault.as_ref().ok_or("Unlock Sifra first.")?;
            let key = app.key.as_ref().ok_or("Unlock Sifra first.")?;
            let disk =
                crate::crypto::open_with_key(&crate::storage::read_bytes(&app.vault_path)?, key)?;
            if disk != *vault {
                return Err("The vault changed. Start passkey registration again.".into());
            }
            let (passkey, response) = request.create(registration)?;
            let backup = vault.clone();
            let vault = app.vault.as_mut().expect("unlocked vault");
            let entry = if let Some((id, revision)) = existing {
                vault
                    .entries
                    .iter_mut()
                    .find(|entry| &entry.id == id && &entry.updated_at == revision)
                    .ok_or("The entry changed. Start passkey registration again.")?
            } else {
                let mut entry = model::Entry::blank();
                entry.title = request.rp_id.clone();
                entry.sections[0].fields[0].value = passkey.user_name.clone();
                entry.sections[0].fields[2].value = request.origin.clone();
                vault.entries.push(entry);
                vault.entries.last_mut().expect("entry was added")
            };
            entry.updated_at = model::now_secs().max(entry.updated_at.saturating_add(1));
            entry.passkeys.push(passkey);
            app.save_browser_vault().map_err(|error| {
                app.vault = Some(backup);
                error
            })?;
            app.last_activity = super::TimeoutStart::now();
            Ok(response)
        });
        match result {
            Ok(registration) => {
                browser_bridge::success(json!({"state": "complete", "registration": registration}))
            }
            Err(error) => browser_bridge::failure("passkey", error),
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
    use p256::pkcs8::DecodePublicKey;

    #[test]
    fn signs_for_the_requested_https_origin_and_credential_only() {
        let origin = "https://login.example.test:8443";
        let rp_id = "login.example.test";
        let challenge = URL_SAFE_NO_PAD.encode([7; 32]);
        let request = PasskeyRequest::new(
            origin.into(),
            rp_id.into(),
            challenge.clone(),
            vec![URL_SAFE_NO_PAD.encode([4; 32])],
        )
        .unwrap();
        assert!(PasskeyRequest::new(
            origin.into(),
            "example.test".into(),
            challenge.clone(),
            vec![]
        )
        .is_none());
        assert!(PasskeyRequest::new(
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
    fn creates_a_portable_credential_with_the_public_key_used_for_sign_in() {
        let origin = "https://login.example.test:8443";
        let rp_id = "login.example.test";
        let challenge = URL_SAFE_NO_PAD.encode([7; 32]);
        let request =
            PasskeyRequest::new(origin.into(), rp_id.into(), challenge.clone(), vec![]).unwrap();
        let (passkey, registration) = request
            .create(Registration {
                name: "test".into(),
                handle: STANDARD.encode([5; 16]),
            })
            .unwrap();
        let response = &registration["response"];
        let decode = |key| {
            URL_SAFE_NO_PAD
                .decode(response[key].as_str().unwrap())
                .unwrap()
        };
        assert_eq!(
            serde_json::from_slice::<Value>(&decode("clientDataJSON")).unwrap(),
            json!({"type": "webauthn.create", "challenge": challenge, "origin": origin, "crossOrigin": false})
        );
        let auth_data = decode("authenticatorData");
        assert_eq!(auth_data[..32], Sha256::digest(rp_id.as_bytes())[..]);
        assert_eq!(auth_data[32], VERIFIED_VAULT_FLAGS | 0x40);
        assert_eq!(&auth_data[53..55], &[0, 32]);
        assert_eq!(
            registration["rawId"],
            URL_SAFE_NO_PAD.encode(&auth_data[55..87])
        );
        assert_eq!(passkey.credential_id, STANDARD.encode(&auth_data[55..87]));
        assert!(decode("attestationObject").ends_with(&auth_data));

        let key = p256::ecdsa::VerifyingKey::from(
            p256::PublicKey::from_public_key_der(&decode("publicKey")).unwrap(),
        );
        let point = key.to_encoded_point(false);
        assert_eq!(&auth_data[97..129], point.x().unwrap().as_slice());
        assert_eq!(&auth_data[132..164], point.y().unwrap().as_slice());
        let assertion = request.sign(&passkey).unwrap();
        let response = &assertion["response"];
        let decode = |key| {
            URL_SAFE_NO_PAD
                .decode(response[key].as_str().unwrap())
                .unwrap()
        };
        let client = decode("clientDataJSON");
        let mut signed = decode("authenticatorData");
        signed.extend_from_slice(&Sha256::digest(client));
        key.verify(&signed, &Signature::from_der(&decode("signature")).unwrap())
            .unwrap();
    }

    #[test]
    fn registration_saves_only_after_confirmation_and_honors_exclusion() {
        use crate::{crypto, storage};
        let dir = std::env::temp_dir().join(model::new_id("browser-register-test"));
        let path = dir.join("personal.vault");
        storage::TEST_CONFIG_DIR.set(Some(dir.join("settings")));
        let context = eframe::CreationContext::_new_kittest(egui::Context::default());
        let mut app = SifraApp::new(&context, Some(dir.join("preview.png")), false);
        app.demo = false;
        app.config = storage::Config::default();
        app.onboarding.file_text = path.to_string_lossy().into_owned();
        app.onboarding.password = "local-password".into();
        app.onboarding.confirm = "local-password".into();
        app.onboarding.require_master_password = true;
        app.create_vault();
        let read = |app: &SifraApp| {
            crypto::open_with_key(
                &storage::read_bytes(&path).unwrap(),
                app.key.as_ref().unwrap(),
            )
            .unwrap()
        };
        let origin = "https://login.example.test";
        let start = |app: &mut SifraApp, excluded| {
            let result = app.start_browser_passkey_registration(
                origin.into(),
                "login.example.test".into(),
                URL_SAFE_NO_PAD.encode([7; 32]),
                excluded,
                "test".into(),
                URL_SAFE_NO_PAD.encode([5; 16]),
            );
            assert_eq!(result["data"]["state"], "pending");
            let choices = result["data"]["choices"].as_array().unwrap();
            assert!(choices[0]["vaultName"].is_string());
            assert_eq!(choices.len(), 1);
            result["data"]["id"].as_str().unwrap().to_owned()
        };
        let id = start(&mut app, vec![]);
        assert_eq!(
            app.browser_passkey_status(origin, &id)["data"]["state"],
            "pending"
        );
        assert!(read(&app).entries.is_empty());
        let approve = |app: &mut SifraApp, choice| {
            let (send, receive) = mpsc::channel();
            send.send(Some(true)).unwrap();
            app.browser_passkey.as_mut().unwrap().verification = Some((choice, receive));
        };
        approve(&mut app, 0);
        let result = app.browser_passkey_status(origin, &id);
        assert_eq!(result["data"]["state"], "complete");
        let raw_id = result["data"]["registration"]["rawId"]
            .as_str()
            .unwrap()
            .to_owned();
        let vault = read(&app);
        assert_eq!(vault.entries[0].passkeys.len(), 1);
        assert_eq!(
            vault.entries[0].passkeys[0].credential_id,
            STANDARD.encode(URL_SAFE_NO_PAD.decode(&raw_id).unwrap())
        );
        assert_eq!(
            app.browser_passkey_status(origin, &id)["data"]["state"],
            "cancelled"
        );
        let excluded = start(&mut app, vec![raw_id]);
        approve(&mut app, 1);
        assert_eq!(
            app.browser_passkey_status(origin, &excluded)["data"]["state"],
            "excluded"
        );
        assert_eq!(read(&app).entries[0].passkeys.len(), 1);
        let existing = start(&mut app, vec![]);
        approve(&mut app, 1);
        assert_eq!(
            app.browser_passkey_status(origin, &existing)["data"]["state"],
            "complete"
        );
        let vault = read(&app);
        assert_eq!(vault.entries.len(), 1);
        assert_eq!(vault.entries[0].passkeys.len(), 2);

        let entries = &mut app.vault.as_mut().unwrap().entries;
        entries.extend((0..110).map(|index| {
            let mut entry = model::Entry::blank();
            entry.title = format!("Example {index}");
            entry
        }));
        let id = start(&mut app, vec![]);
        let first = app.search_browser_passkey_entries(origin, &id, "", "", 0);
        assert_eq!(first["data"]["entries"].as_array().unwrap().len(), 50);
        assert_eq!(first["data"]["more"], true);
        let last = app.search_browser_passkey_entries(origin, &id, "", "", 100);
        assert_eq!(last["data"]["entries"].as_array().unwrap().len(), 11);
        assert_eq!(last["data"]["more"], false);
        let found = app.search_browser_passkey_entries(origin, &id, "", "EXAMPLE 109", 0);
        assert_eq!(found["data"]["entries"][0]["title"], "Example 109");
        assert_eq!(found["data"]["entries"][0]["index"], 111);
        let wrong_vault = app.search_browser_passkey_entries(origin, &id, "other-vault", "", 0);
        assert_eq!(wrong_vault["data"]["entries"], json!([]));
        let wrong_origin = app.search_browser_passkey_entries("https://other.test", &id, "", "", 0);
        assert_eq!(wrong_origin["ok"], false);
        storage::TEST_CONFIG_DIR.set(None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_request_requires_verification_and_returns_only_one_assertion() {
        let ctx = eframe::CreationContext::_new_kittest(egui::Context::default());
        let mut app = SifraApp::new(&ctx, Some(PathBuf::new()), false);
        let rp_id = "login.example.test";
        let origin = "https://login.example.test";
        let request = PasskeyRequest::new(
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
            destination: Destination::Use {
                path: app.vault_path.clone(),
                entry_id: entry.id.clone(),
                credential_id: passkey.credential_id.clone(),
            },
            label: entry.title.clone(),
        };
        entry.passkeys.push(passkey);
        app.vault.as_mut().unwrap().entries.push(entry);
        let (send, receive) = mpsc::channel();
        app.browser_passkey = Some(PendingPasskey {
            id: "request".into(),
            expires: Instant::now() + Duration::from_secs(60),
            request,
            registration: None,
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
