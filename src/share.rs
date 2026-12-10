use anyhow::{bail, Result};
use rand::RngCore;
use url::Url;

const PREFIX: &str = "ZUSB1";
const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

#[derive(Debug, Clone)]
pub struct ConnectString {
    pub signal: Option<String>,
    pub access: Option<String>,
    pub port: u16,
    pub code: String,
    pub busid: String,
    pub service: Option<String>,
    pub share_id: Option<String>,
}

fn push_string(payload: &mut Vec<u8>, value: &str) {
    payload.extend_from_slice(&(value.len() as u32).to_be_bytes());
    payload.extend_from_slice(value.as_bytes());
}

fn read_string(payload: &[u8], index: &mut usize) -> Result<String> {
    if *index + 4 > payload.len() {
        bail!("Connection string is truncated");
    }
    let length = u32::from_be_bytes([
        payload[*index],
        payload[*index + 1],
        payload[*index + 2],
        payload[*index + 3],
    ]) as usize;
    *index += 4;
    if *index + length > payload.len() {
        bail!("Connection string is truncated");
    }
    let value = String::from_utf8(payload[*index..*index + length].to_vec())?;
    *index += length;
    Ok(value)
}

fn base62_encode(data: &[u8]) -> String {
    // A leading 1 prevents the big-integer representation from dropping
    // leading zero bytes.
    let mut buffer = Vec::with_capacity(data.len() + 1);
    buffer.push(1);
    buffer.extend_from_slice(data);
    let mut digits: Vec<u8> = Vec::new();
    for byte in buffer {
        let mut carry = byte as u32;
        for digit in digits.iter_mut() {
            let value = (*digit as u32) * 256 + carry;
            *digit = (value % 62) as u8;
            carry = value / 62;
        }
        while carry > 0 {
            digits.push((carry % 62) as u8);
            carry /= 62;
        }
    }
    digits
        .iter()
        .rev()
        .map(|digit| ALPHABET[*digit as usize] as char)
        .collect()
}

fn base62_decode(text: &str) -> Result<Vec<u8>> {
    let mut bytes: Vec<u8> = Vec::new();
    for character in text.chars() {
        let Some(value) = ALPHABET
            .iter()
            .position(|candidate| *candidate == character as u8)
        else {
            bail!("Connection string contains an invalid character");
        };
        let mut carry = value as u32;
        for byte in bytes.iter_mut() {
            let value = (*byte as u32) * 62 + carry;
            *byte = (value % 256) as u8;
            carry = value / 256;
        }
        while carry > 0 {
            bytes.push((carry % 256) as u8);
            carry /= 256;
        }
    }
    bytes.reverse();
    if bytes.first() != Some(&1) {
        bail!("Connection string has an invalid encoding");
    }
    bytes.remove(0);
    Ok(bytes)
}

/// Encode the connection data as a case-sensitive alphanumeric token:
/// `ZUSB1` + base62(binary payload).
pub fn encode(info: &ConnectString) -> String {
    let share_id = info.share_id.clone().unwrap_or_else(|| {
        let mut bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut bytes);
        hex::encode(bytes)
    });
    let share_id = hex::decode(&share_id).unwrap_or_else(|_| {
        let mut bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut bytes);
        bytes.to_vec()
    });
    let mut payload = vec![2u8];
    let mut flags = 0u8;
    if info.signal.is_some() {
        flags |= 1;
    }
    if info.access.is_some() {
        flags |= 2;
    }
    if !info.busid.is_empty() {
        flags |= 4;
    }
    if info.service.is_some() {
        flags |= 8;
    }
    payload.push(flags);
    payload.extend_from_slice(&info.port.to_be_bytes());
    payload.extend_from_slice(info.code.as_bytes());
    payload.extend_from_slice(&share_id);
    if let Some(signal) = &info.signal {
        push_string(&mut payload, signal);
    }
    if let Some(access) = &info.access {
        push_string(&mut payload, access);
    }
    if !info.busid.is_empty() {
        push_string(&mut payload, &info.busid);
    }
    if let Some(service) = &info.service {
        push_string(&mut payload, service);
    }
    format!("{PREFIX}{}", base62_encode(&payload))
}

/// Decode either the new `ZUSB1...` alphanumeric token or the legacy
/// `zusb-bridge://connect?...` URL.
pub fn decode(value: &str) -> Result<ConnectString> {
    let value = value.trim();
    if let Some(body) = value.strip_prefix(PREFIX) {
        return decode_payload(&base62_decode(body)?);
    }
    if value.starts_with("zusb-bridge://") {
        return decode_url(value);
    }
    bail!("Connection string must start with ZUSB1");
}

fn decode_payload(payload: &[u8]) -> Result<ConnectString> {
    if payload.len() < 12 {
        bail!("Connection string is too short");
    }
    let version = payload[0];
    if version != 1 && version != 2 {
        bail!("Unsupported connection string version");
    }
    let flags = payload[1];
    if flags & !0x0F != 0 {
        bail!("Connection string has unknown flags");
    }
    let port = u16::from_be_bytes([payload[2], payload[3]]);
    let code = String::from_utf8(payload[4..12].to_vec())?;
    if code.len() != 8 || !code.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        bail!("Connection string has an invalid pairing code");
    }
    let mut index = 12;
    let share_id = if version == 2 {
        if payload.len() < index + 16 {
            bail!("Connection string is truncated");
        }
        let id = hex::encode(&payload[index..index + 16]);
        index += 16;
        Some(id)
    } else {
        None
    };
    let signal = if flags & 1 != 0 {
        Some(read_string(payload, &mut index)?)
    } else {
        None
    };
    let access = if flags & 2 != 0 {
        Some(read_string(payload, &mut index)?)
    } else {
        None
    };
    let busid = if flags & 4 != 0 {
        read_string(payload, &mut index)?
    } else {
        String::new()
    };
    let service = if flags & 8 != 0 {
        Some(read_string(payload, &mut index)?)
    } else {
        None
    };
    if index != payload.len() {
        bail!("Connection string has trailing data");
    }
    if signal.is_none() && access.is_none() {
        bail!("Connection string has neither a signaling URL nor an access address");
    }
    if busid.is_empty() && service.is_none() {
        bail!("Connection string has no device busid or service");
    }
    Ok(ConnectString {
        signal,
        access,
        port,
        code,
        busid,
        service,
        share_id,
    })
}

fn decode_url(value: &str) -> Result<ConnectString> {
    let url =
        Url::parse(value).map_err(|error| anyhow::anyhow!("Invalid connection string: {error}"))?;
    let mut signal = None;
    let mut access = None;
    let mut port = None;
    let mut code = String::new();
    let mut busid = String::new();
    let mut service = None;
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "signal" => signal = Some(value.into_owned()),
            "access" => access = Some(value.into_owned()),
            "port" => port = value.parse::<u16>().ok(),
            "code" => code = value.into_owned(),
            "busid" => busid = value.into_owned(),
            "service" => service = Some(value.into_owned()),
            _ => {}
        }
    }
    let port = port.unwrap_or(9443);
    if code.len() != 8 {
        bail!("Connection string has an invalid pairing code");
    }
    if busid.is_empty() && service.is_none() {
        bail!("Connection string has no device busid or service");
    }
    if signal.is_none() && access.is_none() {
        bail!("Connection string has neither a signaling URL nor an access address");
    }
    Ok(ConnectString {
        signal,
        access,
        port,
        code,
        busid,
        service,
        share_id: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_with_signal() {
        let info = ConnectString {
            signal: Some("https://zusb-bridge-signal.example.workers.dev".to_string()),
            access: Some("192.168.0.10:9443".to_string()),
            port: 9443,
            code: "ABCD1234".to_string(),
            busid: "1-1".to_string(),
            service: None,
            share_id: None,
        };
        let encoded = encode(&info);
        assert!(encoded.starts_with(PREFIX));
        assert!(encoded.chars().all(|character| character.is_ascii_alphanumeric()));
        let decoded = decode(&encoded).unwrap();
        assert_eq!(decoded.signal.as_deref(), info.signal.as_deref());
        assert_eq!(decoded.access.as_deref(), info.access.as_deref());
        assert_eq!(decoded.port, info.port);
        assert_eq!(decoded.code, info.code);
        assert_eq!(decoded.busid, info.busid);
    }

    #[test]
    fn roundtrip_direct_only() {
        let info = ConnectString {
            signal: None,
            access: Some("192.168.0.10:9443".to_string()),
            port: 9443,
            code: "ABCD1234".to_string(),
            busid: "1-2".to_string(),
            service: None,
            share_id: None,
        };
        let decoded = decode(&encode(&info)).unwrap();
        assert!(decoded.signal.is_none());
        assert_eq!(decoded.access.as_deref(), Some("192.168.0.10:9443"));
    }

    #[test]
    fn roundtrip_service() {
        let info = ConnectString {
            signal: Some("https://zusb-bridge-signal.example.workers.dev".to_string()),
            access: None,
            port: 8710,
            code: "ABCD1234".to_string(),
            busid: String::new(),
            service: Some("hdc".to_string()),
            share_id: None,
        };
        let decoded = decode(&encode(&info)).unwrap();
        assert_eq!(decoded.service.as_deref(), Some("hdc"));
        assert!(decoded.busid.is_empty());
        assert_eq!(decoded.port, 8710);
    }

    #[test]
    fn rejects_invalid_code() {
        let info = ConnectString {
            signal: None,
            access: Some("192.168.0.10:9443".to_string()),
            port: 9443,
            code: "SHORT".to_string(),
            busid: "1-1".to_string(),
            service: None,
            share_id: None,
        };
        assert!(decode(&encode(&info)).is_err());
    }

    #[test]
    fn decodes_legacy_url() {
        let value = "zusb-bridge://connect?access=192.168.0.10%3A9443&service=hdc&port=8710&code=ABCD1234";
        let decoded = decode(value).unwrap();
        assert_eq!(decoded.service.as_deref(), Some("hdc"));
        assert_eq!(decoded.port, 8710);
        assert_eq!(decoded.access.as_deref(), Some("192.168.0.10:9443"));
    }

    #[test]
    fn every_share_is_unique() {
        let info = ConnectString {
            signal: None,
            access: Some("192.168.0.10:9443".to_string()),
            port: 9443,
            code: "ABCD1234".to_string(),
            busid: "1-1".to_string(),
            service: None,
            share_id: None,
        };
        let first = encode(&info);
        let second = encode(&info);
        assert_ne!(first, second);
        assert!(decode(&first).unwrap().share_id.is_some());
        assert!(decode(&second).unwrap().share_id.is_some());
    }

    #[test]
    fn base62_roundtrip() {
        for data in [
            vec![1u8],
            vec![1, 0, 255, 7, 8, 9],
            (0..=255).collect::<Vec<u8>>(),
        ] {
            let encoded = base62_encode(&data);
            assert!(encoded.chars().all(|character| character.is_ascii_alphanumeric()));
            assert_eq!(base62_decode(&encoded).unwrap(), data);
        }
    }
}
