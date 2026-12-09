use anyhow::{anyhow, Result};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use scrypt::{scrypt, Params};
use sha2::{Digest, Sha256};

const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

pub fn generate_pairing_code() -> String {
    let mut bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes
        .iter()
        .map(|b| CODE_ALPHABET[(*b as usize) % CODE_ALPHABET.len()] as char)
        .collect()
}

pub fn normalize_code(code: &str) -> Result<String> {
    let code = code.trim().to_uppercase();
    if code.len() != 8 || !code.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(anyhow!("Pairing code must be 8 alphanumeric characters"));
    }
    Ok(code)
}

pub fn scrypt_base(code: &str, salt: &str) -> Result<[u8; 32]> {
    let code = normalize_code(code)?;
    let params = Params::new(15, 8, 1, 32).map_err(|e| anyhow!("{e}"))?;
    let mut base = [0u8; 32];
    scrypt(code.as_bytes(), salt.as_bytes(), &params, &mut base).map_err(|e| anyhow!("{e}"))?;
    Ok(base)
}

pub fn derive_key_from_base(base: &[u8; 32], session_id: &str) -> Result<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(session_id.as_bytes()), base);
    let mut okm = [0u8; 32];
    hk.expand(b"zusb-bridge-signal-v1", &mut okm).map_err(|e| anyhow!("{e}"))?;
    Ok(okm)
}

pub fn derive_endpoint_key(base: &[u8; 32]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(b"endpoint"), base);
    let mut okm = [0u8; 32];
    hk.expand(b"zusb-bridge-endpoint-v1", &mut okm)
        .expect("HKDF accepts a 32-byte output");
    okm
}

pub fn hmac_hex(key: &[u8], data: &str) -> String {
    let mut mac = <Hmac<Sha256> as hmac::Mac>::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(data.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;

pub fn encrypt_json(key: &[u8; 32], value: &serde_json::Value) -> Result<serde_json::Value> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| anyhow!("{e}"))?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plaintext = serde_json::to_vec(value)?;
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_slice())
        .map_err(|e| anyhow!("{e}"))?;
    Ok(serde_json::json!({
        "iv": base64::engine::general_purpose::STANDARD.encode(nonce_bytes),
        "data": base64::engine::general_purpose::STANDARD.encode(ciphertext),
    }))
}

pub fn decrypt_json(key: &[u8; 32], envelope: &serde_json::Value) -> Result<serde_json::Value> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| anyhow!("{e}"))?;
    let iv = envelope
        .get("iv")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing iv"))?;
    let data = envelope
        .get("data")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing data"))?;
    let iv = base64::engine::general_purpose::STANDARD
        .decode(iv)
        .map_err(|e| anyhow!("{e}"))?;
    let ciphertext = base64::engine::general_purpose::STANDARD
        .decode(data)
        .map_err(|e| anyhow!("{e}"))?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&iv), ciphertext.as_slice())
        .map_err(|e| anyhow!("{e}"))?;
    Ok(serde_json::from_slice(&plaintext)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn encrypted_json_roundtrip() {
        let key = [7u8; 32];
        let value = json!({ "type": "offer", "sdp": "v=0" });
        let envelope = encrypt_json(&key, &value).unwrap();
        assert_ne!(envelope, value);
        assert_eq!(decrypt_json(&key, &envelope).unwrap(), value);
    }

    #[test]
    fn wrong_key_fails() {
        let value = json!({ "hello": "world" });
        let envelope = encrypt_json(&[1u8; 32], &value).unwrap();
        assert!(decrypt_json(&[2u8; 32], &envelope).is_err());
    }

    #[test]
    fn endpoint_key_is_deterministic() {
        let base = [9u8; 32];
        assert_eq!(derive_endpoint_key(&base), derive_endpoint_key(&base));
        assert_ne!(derive_endpoint_key(&base), derive_endpoint_key(&[8u8; 32]));
    }
}
