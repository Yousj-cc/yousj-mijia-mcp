//! Xiaomi cloud (api.io.mi.com) request signing + RC4 encryption.
//!
//! Scheme (reverse-engineered, no official Xiaomi documentation):
//!   nonce       = base64(8 random bytes || u32 BE minutes since epoch)
//!   signedNonce = base64(SHA256(b64decode(ssecurity) || b64decode(nonce)))
//!   rc4_hash__  = base64(SHA1("POST&{path}&data={plain}&{signedNonce}"))
//!   data'       = base64(RC4-drop1024(signedNonce_key, data))
//!   rc4_hash__' = base64(RC4-drop1024(signedNonce_key, rc4_hash__))
//!   signature   = base64(SHA1("POST&{path}&data={data'}&rc4_hash__={rc4_hash__'}&{signedNonce}"))
//! `path` is the API path WITHOUT the `/app` prefix, e.g. `/home/device_list`.
//! The response body is base64 RC4 ciphertext under the same signedNonce.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::RngCore;
use rc4::{KeyInit, Rc4, StreamCipher};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug)]
pub enum CryptoError {
    Base64(base64::DecodeError),
    BadKeyLength,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::Base64(e) => write!(f, "base64 decode error: {e}"),
            CryptoError::BadKeyLength => write!(f, "invalid RC4 key length"),
        }
    }
}

impl std::error::Error for CryptoError {}

impl From<base64::DecodeError> for CryptoError {
    fn from(e: base64::DecodeError) -> Self {
        CryptoError::Base64(e)
    }
}

pub type Result<T> = std::result::Result<T, CryptoError>;

/// Generate a fresh nonce: base64(8 random bytes || u32 BE minutes).
pub fn gen_nonce() -> String {
    let mut buf = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut buf[..8]);
    let mins = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
        / 60_000) as u32;
    buf[8..].copy_from_slice(&mins.to_be_bytes());
    B64.encode(buf)
}

/// Returns (signedNonce base64 string, raw 32-byte RC4 key).
pub fn signed_nonce(ssecurity: &str, nonce: &str) -> Result<(String, Vec<u8>)> {
    let mut h = Sha256::new();
    h.update(B64.decode(ssecurity)?);
    h.update(B64.decode(nonce)?);
    let key = h.finalize().to_vec();
    Ok((B64.encode(&key), key))
}

/// RC4 with the first 1024 keystream bytes dropped (Xiaomi variant).
/// Encryption and decryption are the same operation.
pub fn rc4_crypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut cipher = Rc4::<rc4::consts::U32>::new_from_slice(key).map_err(|_| CryptoError::BadKeyLength)?;
    let mut drop = [0u8; 1024];
    cipher.apply_keystream(&mut drop);
    let mut buf = data.to_vec();
    cipher.apply_keystream(&mut buf);
    Ok(buf)
}

/// SHA1 signature over `POST&{path}&k=v&...&{signedNonce}`, base64-encoded.
/// Parameter order matters; callers must pass params in wire order.
pub fn enc_signature(path: &str, signed_nonce: &str, params: &[(&str, &str)]) -> String {
    let mut parts: Vec<String> = Vec::with_capacity(params.len() + 3);
    parts.push("POST".to_string());
    parts.push(path.to_string());
    for (k, v) in params {
        parts.push(format!("{k}={v}"));
    }
    parts.push(signed_nonce.to_string());
    B64.encode(Sha1::digest(parts.join("&").as_bytes()))
}

/// An encrypted, signed form ready to POST, plus the nonce needed to
/// decrypt the response.
pub struct EncryptedForm {
    /// Ordered form fields: data, rc4_hash__, signature, ssecurity, _nonce.
    pub fields: Vec<(String, String)>,
    pub nonce: String,
}

/// Build the encrypted form for one API call.
///
/// * `path` - API path without `/app`, e.g. `/miotspec/prop/set`
/// * `data_json` - compact JSON string for the `data` parameter
/// * `ssecurity` - base64 session secret from login
///
/// Note: each value is encrypted with a freshly-initialised RC4 (micloud
/// behaviour, verified against cn/de servers by that project). An alternative
/// continuous-stream variant exists in some implementations; if the server
/// rejects signatures, that is the first thing to A/B test.
pub fn build_encrypted_form(
    path: &str,
    data_json: &str,
    ssecurity: &str,
) -> Result<EncryptedForm> {
    let nonce = gen_nonce();
    let (sn, key) = signed_nonce(ssecurity, &nonce)?;

    let rc4_hash = enc_signature(path, &sn, &[("data", data_json)]);
    let enc_data = B64.encode(rc4_crypt(&key, data_json.as_bytes())?);
    let enc_hash = B64.encode(rc4_crypt(&key, rc4_hash.as_bytes())?);
    let signature = enc_signature(
        path,
        &sn,
        &[("data", enc_data.as_str()), ("rc4_hash__", enc_hash.as_str())],
    );

    Ok(EncryptedForm {
        fields: vec![
            ("data".to_string(), enc_data),
            ("rc4_hash__".to_string(), enc_hash),
            ("signature".to_string(), signature),
            ("ssecurity".to_string(), ssecurity.to_string()),
            ("_nonce".to_string(), nonce.clone()),
        ],
        nonce,
    })
}

/// Decrypt a response body (base64 RC4 ciphertext) for the given nonce.
pub fn decrypt_response(ssecurity: &str, nonce: &str, body: &str) -> Result<Vec<u8>> {
    let (_sn, key) = signed_nonce(ssecurity, nonce)?;
    let ciphertext = B64.decode(body.trim())?;
    rc4_crypt(&key, &ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixed vectors cross-checked against a Python reference implementation.
    const SSECURITY: &str = "AAECAwQFBgcICQoLDA0ODw==";
    const NONCE: &str = "AAECAwQFBgcICQoL";
    const SIGNED_NONCE: &str = "Nz6YMO70n75ITJeXTWpiyXXLp6IBZ0yT0/hEJB0FDOg=";

    #[test]
    fn signed_nonce_vector() {
        let (sn, key) = signed_nonce(SSECURITY, NONCE).unwrap();
        assert_eq!(sn, SIGNED_NONCE);
        assert_eq!(key.len(), 32);
    }

    #[test]
    fn enc_signature_vector() {
        let sig = enc_signature("/home/device_list", SIGNED_NONCE, &[("data", "{\"a\":1}")]);
        assert_eq!(sig, "MjLE7ab3DkscK6iNe4PKUoficak=");
    }

    #[test]
    fn rc4_roundtrip_with_drop() {
        let (_sn, key) = signed_nonce(SSECURITY, NONCE).unwrap();
        let plain = b"{\"params\":[{\"did\":\"123\",\"siid\":2,\"piid\":1,\"value\":true}]}";
        let cipher = rc4_crypt(&key, plain).unwrap();
        assert_ne!(cipher, plain);
        let back = rc4_crypt(&key, &cipher).unwrap();
        assert_eq!(back, plain);
    }

    #[test]
    fn form_field_order() {
        let form = build_encrypted_form("/home/device_list", "{}", SSECURITY).unwrap();
        let names: Vec<&str> = form.fields.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            names,
            ["data", "rc4_hash__", "signature", "ssecurity", "_nonce"]
        );
        // Response decryption uses the same nonce the form carried.
        let body = B64.encode(
            rc4_crypt(
                &signed_nonce(SSECURITY, &form.nonce).unwrap().1,
                b"{\"code\":0}",
            )
            .unwrap(),
        );
        let plain = decrypt_response(SSECURITY, &form.nonce, &body).unwrap();
        assert_eq!(plain, b"{\"code\":0}");
    }
}
