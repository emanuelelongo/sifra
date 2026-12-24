#[cfg(feature = "xwing")]
use hpke::kem::XWing;
use data_encoding::BASE64URL_NOPAD;
use hpke::{
    aead::AesGcm256, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem, OpModeR, OpModeS,
    Serializable,
};
use zeroize::Zeroizing;

use crate::{
    model::is_uuid,
    vault_file::{self, VaultKey},
};

type Exchange = X25519HkdfSha256;
const INFO: &[u8] = b"Sifra V1 offline vault pairing";
const REQUEST: &str = "sifra:pair:1:";
const RESPONSE: &str = "sifra:reply:1:";
const ID_LEN: usize = 36;
const SESSION_LEN: usize = 16;
const PUBLIC_KEY_LEN: usize = 32;
const XWING_PUBLIC_KEY_LEN: usize = 1216;
#[cfg(feature = "xwing")]
const XWING_ENCAPSULATION_LEN: usize = 1120;
pub(crate) const XWING_AVAILABLE: bool = cfg!(feature = "xwing");
const BOX_LEN: usize = 48;
const REQUEST_LEN: usize = ID_LEN + SESSION_LEN + PUBLIC_KEY_LEN;
const RESPONSE_LEN: usize = SESSION_LEN + PUBLIC_KEY_LEN + BOX_LEN;
const LIFETIME_MS: u64 = 120_000;

fn decode(qr: &str, prefix: &str, length: usize) -> Result<Vec<u8>, String> {
    let encoded = qr.strip_prefix(prefix).ok_or("Unexpected Sifra QR code.")?;
    if encoded.len() != BASE64URL_NOPAD.encode_len(length) {
        return Err("Invalid Sifra QR code size.".into());
    }
    let bytes = BASE64URL_NOPAD
        .decode(encoded.as_bytes())
        .map_err(|_| "Invalid Sifra QR code.")?;
    if bytes.len() != length {
        return Err("Invalid Sifra QR code size.".into());
    }
    Ok(bytes)
}

enum PrivateKey {
    X25519(<Exchange as Kem>::PrivateKey),
    #[cfg(feature = "xwing")]
    XWing(<XWing as Kem>::PrivateKey),
}

pub(crate) struct Pairing {
    private: Option<PrivateKey>,
    request: Vec<u8>,
    start_ms: u64,
}

impl Pairing {
    pub(crate) fn start(vault_bytes: &[u8], now_ms: u64) -> Result<Self, String> {
        Self::start_with_profile(vault_bytes, now_ms, false)
    }

    pub(crate) fn start_with_profile(vault_bytes: &[u8], now_ms: u64, xwing: bool) -> Result<Self, String> {
        let (id, _) = vault_file::header(vault_bytes)?;
        let seed = Zeroizing::new(vault_file::random::<32>()?);
        let classical = || {
            let (private, public) = Exchange::derive_keypair(seed.as_ref());
            (PrivateKey::X25519(private), public.to_bytes().to_vec())
        };
        #[cfg(feature = "xwing")]
        let (private, public) = if xwing {
            let (private, public) = XWing::derive_keypair(seed.as_ref());
            (PrivateKey::XWing(private), public.to_bytes().to_vec())
        } else {
            classical()
        };
        #[cfg(not(feature = "xwing"))]
        let (private, public) = {
            let _ = xwing; // A saved preference may come from a build with X-Wing.
            classical()
        };
        let mut request = Vec::with_capacity(ID_LEN + SESSION_LEN + public.len());
        request.extend_from_slice(id.as_bytes());
        request.extend_from_slice(&vault_file::random::<SESSION_LEN>()?);
        request.extend_from_slice(&public);
        Ok(Self { private: Some(private), request, start_ms: now_ms })
    }

    pub(crate) fn request(&self) -> String {
        format!("{REQUEST}{}", BASE64URL_NOPAD.encode(&self.request))
    }

    pub(crate) fn accept(
        &mut self,
        response: &str,
        vault_bytes: &[u8],
        now_ms: u64,
    ) -> Result<VaultKey, String> {
        if now_ms.checked_sub(self.start_ms).is_none_or(|age| age >= LIFETIME_MS) {
            self.private = None;
            return Err("The pairing session expired. Start again.".into());
        }
        let private = self.private.as_ref().ok_or("The pairing session has already been used.")?;
        let (id, _) = vault_file::header(vault_bytes)?;
        let (expected_id, rest) = self.request.split_at(ID_LEN);
        if id.as_bytes() != expected_id {
            return Err("The vault changed during pairing. Start again.".into());
        }
        let response = match private {
            PrivateKey::X25519(_) => decode(response, RESPONSE, RESPONSE_LEN)?,
            #[cfg(feature = "xwing")]
            PrivateKey::XWing(_) => decode(response, RESPONSE, SESSION_LEN + XWING_ENCAPSULATION_LEN + BOX_LEN)?,
        };
        let (session, sealed) = response.split_at(SESSION_LEN);
        if session != &rest[..SESSION_LEN] {
            return Err("This QR code belongs to a different pairing session.".into());
        }
        let plain = match private {
            PrivateKey::X25519(key) => open_reply::<Exchange>(key, sealed, PUBLIC_KEY_LEN, &self.request)?,
            #[cfg(feature = "xwing")]
            PrivateKey::XWing(key) => open_reply::<XWing>(key, sealed, XWING_ENCAPSULATION_LEN, &self.request)?,
        };
        let key = Zeroizing::new(plain.as_slice().try_into().map_err(|_| "Invalid vault key.")?);
        vault_file::open(vault_bytes, &key)?;
        self.private = None;
        Ok(key)
    }
}

fn open_reply<K: Kem>(
    private: &K::PrivateKey, sealed: &[u8], encapsulation_len: usize, request: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let (encapsulated, ciphertext) = sealed.split_at(encapsulation_len);
    let encapsulated = K::EncappedKey::from_bytes(encapsulated).map_err(|_| "Invalid pairing key.")?;
    hpke::single_shot_open::<AesGcm256, HkdfSha256, K>(
        &OpModeR::Base, private, &encapsulated, INFO, ciphertext, request,
    )
    .map(Zeroizing::new)
    .map_err(|_| "Could not authenticate the pairing reply.".into())
}

fn seal_reply<K: Kem>(public: &[u8], key: &[u8; 32], request: &[u8], response: &mut Vec<u8>) -> Result<(), String> {
    let public = K::PublicKey::from_bytes(public).map_err(|_| "Invalid pairing key.")?;
    let (encapsulated, ciphertext) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, K>(
        &OpModeS::Base, &public, INFO, key, request,
    ).map_err(|_| "Could not encrypt the pairing reply.")?;
    response.extend_from_slice(&encapsulated.to_bytes());
    response.extend_from_slice(&ciphertext);
    Ok(())
}

pub(crate) fn reply(request: &str, source: &[u8], key: &[u8; 32]) -> Result<String, String> {
    // The public key sizes unambiguously identify the two supported wire profiles.
    let xwing = request.len() == REQUEST.len() + BASE64URL_NOPAD.encode_len(ID_LEN + SESSION_LEN + XWING_PUBLIC_KEY_LEN);
    if xwing && !XWING_AVAILABLE {
        return Err("This build supports X25519 pairing. Start a new X25519 request on the other device.".into());
    }
    let request = decode(request, REQUEST, if xwing { ID_LEN + SESSION_LEN + XWING_PUBLIC_KEY_LEN } else { REQUEST_LEN })?;
    let (id, rest) = request.split_at(ID_LEN);
    let id = std::str::from_utf8(id).ok().filter(|id| is_uuid(id)).ok_or("Invalid pairing vault identity.")?;
    let vault = vault_file::open(source, key)?;
    if vault.vault_id != id {
        return Err("Select the vault requested by the other device.".into());
    }
    let (session, public) = rest.split_at(SESSION_LEN);
    let mut response = session.to_vec();
    #[cfg(feature = "xwing")]
    if xwing {
        seal_reply::<XWing>(public, key, &request, &mut response)?;
        return Ok(format!("{RESPONSE}{}", BASE64URL_NOPAD.encode(&response)));
    }
    seal_reply::<Exchange>(public, key, &request, &mut response)?;
    Ok(format!("{RESPONSE}{}", BASE64URL_NOPAD.encode(&response)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Vault;
    use crate::vault_file::LocalKeys;

    #[test]
    fn replies_are_bound_to_the_requested_vault_and_consumed_once() {
        let (bytes, key) = vault_file::create(&Vault::empty()).unwrap();
        let (foreign, foreign_key) = vault_file::create(&Vault::empty()).unwrap();
        let mut receiver = Pairing::start(&bytes, 10).unwrap();
        let mut other = Pairing::start(&bytes, 10).unwrap();
        let request = receiver.request();
        assert!(reply(&request, &foreign, &foreign_key).is_err());
        let response = reply(&request, &bytes, &key).unwrap();
        assert!(other.accept(&response, &bytes, 20).is_err());
        assert!(receiver.accept(&response, &foreign, 20).is_err());
        let mut altered = decode(&response, RESPONSE, RESPONSE_LEN).unwrap();
        altered[RESPONSE_LEN - 1] ^= 1;
        let altered = format!("{RESPONSE}{}", BASE64URL_NOPAD.encode(&altered));
        assert!(receiver.accept(&altered, &bytes, 20).is_err());
        assert_eq!(*receiver.accept(&response, &bytes, 20).unwrap(), *key);
        assert!(receiver.accept(&response, &bytes, 21).is_err());
        let mut expired = Pairing::start(&bytes, 10).unwrap();
        let response = reply(&expired.request(), &bytes, &key).unwrap();
        assert!(expired.accept(&response, &bytes, 10 + LIFETIME_MS).is_err());
        assert!(expired.accept(&response, &bytes, 20).is_err());
    }

    #[cfg(not(feature = "xwing"))]
    #[test]
    fn classical_build_preserves_pairing_with_a_saved_hybrid_preference() {
        let (bytes, key) = vault_file::create(&Vault::empty()).unwrap();
        let mut receiver = Pairing::start_with_profile(&bytes, 10, true).unwrap();
        let response = reply(&receiver.request(), &bytes, &key).unwrap();
        assert_eq!(*receiver.accept(&response, &bytes, 20).unwrap(), *key);
        let hybrid = format!("{REQUEST}{}", BASE64URL_NOPAD.encode(&[0; ID_LEN + SESSION_LEN + XWING_PUBLIC_KEY_LEN]));
        assert!(reply(&hybrid, &bytes, &key).unwrap_err().contains("Start a new X25519 request"));
    }

    #[cfg(feature = "xwing")]
    #[test]
    fn hybrid_pairing_uses_its_own_wire_profile_without_classical_fallback() {
        let (bytes, key) = vault_file::create(&Vault::empty()).unwrap();
        let mut hybrid = Pairing::start_with_profile(&bytes, 10, true).unwrap();
        let mut classical = Pairing::start(&bytes, 10).unwrap();
        let hybrid_reply = reply(&hybrid.request(), &bytes, &key).unwrap();
        let classical_reply = reply(&classical.request(), &bytes, &key).unwrap();
        assert!(hybrid.accept(&classical_reply, &bytes, 20).is_err());
        assert!(classical.accept(&hybrid_reply, &bytes, 20).is_err());
        assert_eq!(*hybrid.accept(&hybrid_reply, &bytes, 20).unwrap(), *key);
    }

    #[test]
    fn a_paired_installation_opens_the_shared_vault_with_its_own_password() {
        let vault = Vault::empty();
        let (shared, key) = vault_file::create(&vault).unwrap();
        let mut source = LocalKeys::default();
        source.add(&shared, key).unwrap();
        let source_archive = source.encode("source device password").unwrap();
        let source = LocalKeys::decode(&source_archive, "source device password").unwrap();
        let mut receiver = Pairing::start(&shared, 0).unwrap();
        let (_, key) = source.unlock(&shared).unwrap();
        let response = reply(&receiver.request(), &shared, key).unwrap();
        let key = receiver.accept(&response, &shared, 1).unwrap();

        let mut destination = LocalKeys::default();
        destination.add(&shared, key).unwrap();
        let destination_archive = destination.encode("destination device password").unwrap();
        assert!(LocalKeys::decode(&destination_archive, "source device password").is_err());
        let destination =
            LocalKeys::decode(&destination_archive, "destination device password").unwrap();
        assert_eq!(destination.unlock(&shared).unwrap().0, vault);
    }
}
