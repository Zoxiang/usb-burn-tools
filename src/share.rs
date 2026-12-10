use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectString {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<String>,
    pub port: u16,
    pub code: String,
    pub busid: String,
}

pub fn encode(info: &ConnectString) -> String {
    let mut url = Url::parse("zusb-bridge://connect").expect("valid base URL");
    if let Some(signal) = &info.signal {
        url.query_pairs_mut().append_pair("signal", signal);
    }
    if let Some(access) = &info.access {
        url.query_pairs_mut().append_pair("access", access);
    }
    url.query_pairs_mut()
        .append_pair("port", &info.port.to_string())
        .append_pair("code", &info.code)
        .append_pair("busid", &info.busid);
    url.to_string()
}

pub fn decode(value: &str) -> Result<ConnectString> {
    let url = Url::parse(value.trim())
        .map_err(|error| anyhow::anyhow!("Invalid connection string: {error}"))?;
    if url.scheme() != "zusb-bridge" {
        bail!("Connection string must start with zusb-bridge://");
    }

    let mut signal = None;
    let mut access = None;
    let mut port = None;
    let mut code = String::new();
    let mut busid = String::new();
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "signal" => signal = Some(value.into_owned()),
            "access" => access = Some(value.into_owned()),
            "port" => port = value.parse::<u16>().ok(),
            "code" => code = value.into_owned(),
            "busid" => busid = value.into_owned(),
            _ => {}
        }
    }

    let port = port.unwrap_or(9443);
    if code.len() != 8 {
        bail!("Connection string has an invalid pairing code");
    }
    if busid.is_empty() {
        bail!("Connection string has no device busid");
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
        };
        let encoded = encode(&info);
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
        };
        let decoded = decode(&encode(&info)).unwrap();
        assert!(decoded.signal.is_none());
        assert_eq!(decoded.access.as_deref(), Some("192.168.0.10:9443"));
    }

    #[test]
    fn rejects_invalid_code() {
        let info = ConnectString {
            signal: None,
            access: Some("192.168.0.10:9443".to_string()),
            port: 9443,
            code: "SHORT".to_string(),
            busid: "1-1".to_string(),
        };
        assert!(decode(&encode(&info)).is_err());
    }
}
