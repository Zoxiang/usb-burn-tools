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

pub fn hash_code(code: &str, salt: &str) -> Result<String> {
    let code = normalize_code(code)?;
    let params = Params::new(15, 8, 1, 32).map_err(|e| anyhow!("{e}"))?;
    let mut out = [0u8; 32];
    scrypt(code.as_bytes(), salt.as_bytes(), &params, &mut out).map_err(|e| anyhow!("{e}"))?;
    Ok(hex::encode(out))
}

pub fn derive_key(code: &str, salt: &str, session_id: &str) -> Result<[u8; 32]> {
    let code = normalize_code(code)?;
    let params = Params::new(15, 8, 1, 32).map_err(|e| anyhow!("{e}"))?;
    let mut base = [0u8; 32];
    scrypt(code.as_bytes(), salt.as_bytes(), &params, &mut base).map_err(|e| anyhow!("{e}"))?;
    let hk = Hkdf::<Sha256>::new(Some(session_id.as_bytes()), &base);
    let mut okm = [0u8; 32];
    hk.expand(b"zusb-bridge-signal-v1", &mut okm).map_err(|e| anyhow!("{e}"))?;
    Ok(okm)
}

pub fn hmac_hex(key: &[u8], data: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(data.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}
