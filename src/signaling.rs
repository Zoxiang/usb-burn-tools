use crate::secure;
use anyhow::{anyhow, bail, Result};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};
use tokio::{
    net::TcpStream,
    sync::{mpsc, Mutex},
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::Message,
    MaybeTlsStream, WebSocketStream,
};

type WsSink = futures_util::stream::SplitSink<WebSocketStream<MaybeTlsStream<TcpStream>>, Message>;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug)]
pub enum SignalEvent {
    Signal(Value),
    Closed,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SignalInfo {
    pub salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalEndpoint {
    pub address: String,
    pub hmac: String,
    #[serde(default)]
    pub kind: String,
}

fn http_url(base: &str) -> Result<url::Url> {
    let mut url = url::Url::parse(base)?;
    match url.scheme() {
        "http" | "https" => {}
        "ws" => {
            url.set_scheme("http").map_err(|_| anyhow!("invalid signaling URL"))?;
        }
        "wss" => {
            url.set_scheme("https").map_err(|_| anyhow!("invalid signaling URL"))?;
        }
        _ => bail!("signaling URL must use http, https, ws or wss"),
    }
    Ok(url)
}

fn ws_url(base: &str) -> Result<url::Url> {
    let mut url = url::Url::parse(base)?;
    match url.scheme() {
        "ws" | "wss" => {}
        "http" => {
            url.set_scheme("ws").map_err(|_| anyhow!("invalid signaling URL"))?;
        }
        "https" => {
            url.set_scheme("wss").map_err(|_| anyhow!("invalid signaling URL"))?;
        }
        _ => bail!("signaling URL must use http, https, ws or wss"),
    }
    Ok(url)
}

pub async fn fetch_info(base: &str) -> Result<SignalInfo> {
    let mut url = http_url(base)?;
    url.set_path("/api/info");
    url.set_query(None);
    let info: SignalInfo = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()?
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    if info.salt.len() < 16 || info.salt.len() > 256 || !info.salt.bytes().all(|b| b.is_ascii_graphic()) {
        bail!("Signaling server returned an invalid salt");
    }
    Ok(info)
}

pub struct SignalingClient {
    sink: Arc<Mutex<WsSink>>,
    events: Mutex<Option<mpsc::Receiver<SignalEvent>>>,
    key: Arc<StdMutex<Option<[u8; 32]>>>,
    pub endpoint: StdMutex<String>,
}

impl SignalingClient {
    async fn open(url_base: &str, role: &str, hash: &str, scrypt_base: [u8; 32]) -> Result<Self> {
        let mut url = ws_url(url_base)?;
        url.set_path("/signal");
        url.set_query(None);
        url.query_pairs_mut()
            .append_pair("role", role)
            .append_pair("hash", hash);
        let (ws, _) = connect_async(url.as_str()).await?;
        let (sink, stream) = ws.split();
        let (tx, rx) = mpsc::channel(64);

        let key = Arc::new(StdMutex::new(None));
        let reader_key = key.clone();
        let reader_base = scrypt_base;
        tokio::spawn(async move {
            let mut stream = stream;
            while let Some(Ok(msg)) = stream.next().await {
                match msg {
                    Message::Text(text) => {
                        let Ok(value) = serde_json::from_str::<Value>(&text) else {
                            continue;
                        };
                        if value.get("type").and_then(|t| t.as_str()) == Some("paired") {
                            if let Some(session) = value
                                .get("sessionId")
                                .and_then(|s| s.as_str())
                            {
                                if let Ok(key) =
                                    secure::derive_key_from_base(&reader_base, session)
                                {
                                    *reader_key.lock().unwrap() = Some(key);
                                }
                            }
                        }
                        if tx.send(SignalEvent::Signal(value)).await.is_err() {
                            break;
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            let _ = tx.send(SignalEvent::Closed).await;
        });

        Ok(Self {
            sink: Arc::new(Mutex::new(sink)),
            events: Mutex::new(Some(rx)),
            key,
            endpoint: StdMutex::new(String::new()),
        })
    }

    async fn recv_raw(&self) -> Option<SignalEvent> {
        let mut guard = self.events.lock().await;
        match guard.as_mut() {
            Some(rx) => rx.recv().await,
            None => Some(SignalEvent::Closed),
        }
    }

    async fn send_raw(&self, value: Value) -> Result<()> {
        self.sink
            .lock()
            .await
            .send(Message::Text(value.to_string()))
            .await?;
        Ok(())
    }

    /// Connect as the access side and publish all direct endpoints for this
    /// pairing code. Each endpoint is authenticated with an HMAC derived from
    /// the code, so the signaling server cannot substitute another address.
    pub async fn connect_access(
        base: &str,
        code: &str,
        endpoints: &[(String, String)],
    ) -> Result<Self> {
        if endpoints.is_empty() {
            bail!("No access endpoints to publish");
        }
        let salt = fetch_info(base).await?.salt;
        let scrypt_base = secure::scrypt_base(code, &salt)?;
        let hash = hex::encode(scrypt_base);
        let client = Self::open(base, "access", &hash, scrypt_base).await?;
        let endpoint_key = secure::derive_endpoint_key(&scrypt_base);
        let endpoints: Vec<SignalEndpoint> = endpoints
            .iter()
            .map(|(address, kind)| SignalEndpoint {
                address: address.clone(),
                hmac: secure::hmac_hex(&endpoint_key, address),
                kind: kind.clone(),
            })
            .collect();
        let primary = &endpoints[0];
        client
            .send_raw(serde_json::json!({
                "type": "register",
                "endpoint": primary.address,
                "hmac": primary.hmac,
                "endpoints": endpoints,
            }))
            .await?;

        let mut registered = false;
        let wait = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            while let Some(event) = client.recv_raw().await {
                match event {
                    SignalEvent::Signal(value) => match value.get("type").and_then(|t| t.as_str()) {
                        Some("registered") => {
                            registered = true;
                            break;
                        }
                        Some("error") => {
                            let message = value
                                .get("message")
                                .and_then(|m| m.as_str())
                                .unwrap_or("signaling error");
                            bail!("{message}");
                        }
                        _ => {}
                    },
                    SignalEvent::Closed => bail!("Signaling connection closed before registration"),
                }
            }
            Ok::<(), anyhow::Error>(())
        })
        .await;
        match wait {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return Err(error),
            Err(_) => bail!("Signaling registration timed out"),
        }
        if !registered {
            bail!("Signaling server did not acknowledge registration");
        }
        *client.endpoint.lock().unwrap() = primary.address.clone();
        Ok(client)
    }

    /// Connect as the use side and resolve all access endpoints for this pairing code.
    pub async fn connect_use(base: &str, code: &str) -> Result<(Self, Vec<String>)> {
        let salt = fetch_info(base).await?.salt;
        let scrypt_base = secure::scrypt_base(code, &salt)?;
        let hash = hex::encode(scrypt_base);
        let client = Self::open(base, "use", &hash, scrypt_base).await?;

        let mut endpoints: Option<Vec<String>> = None;
        let wait = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            while let Some(event) = client.recv_raw().await {
                match event {
                    SignalEvent::Signal(value) => match value.get("type").and_then(|t| t.as_str()) {
                        Some("paired") => {
                            let endpoint_key = secure::derive_endpoint_key(&scrypt_base);
                            let mut verified = Vec::new();
                            if let Some(list) = value.get("endpoints").and_then(|e| e.as_array()) {
                                for item in list {
                                    let address = item
                                        .get("address")
                                        .and_then(|a| a.as_str())
                                        .unwrap_or("");
                                    let got = item
                                        .get("hmac")
                                        .and_then(|h| h.as_str())
                                        .unwrap_or("");
                                    if address.is_empty()
                                        || got.len() != 64
                                        || !got.eq_ignore_ascii_case(
                                            &secure::hmac_hex(&endpoint_key, address),
                                        )
                                    {
                                        continue;
                                    }
                                    if !verified.iter().any(|known| known == address) {
                                        verified.push(address.to_string());
                                    }
                                    if verified.len() >= 16 {
                                        break;
                                    }
                                }
                            }
                            if verified.is_empty() {
                                let address = value
                                    .get("endpoint")
                                    .and_then(|e| e.as_str())
                                    .unwrap_or("");
                                let got = value.get("hmac").and_then(|h| h.as_str()).unwrap_or("");
                                if !address.is_empty()
                                    && got.eq_ignore_ascii_case(
                                        &secure::hmac_hex(&endpoint_key, address),
                                    )
                                {
                                    verified.push(address.to_string());
                                }
                            }
                            if verified.is_empty() {
                                bail!("Signaling server returned no verified access endpoints");
                            }
                            endpoints = Some(verified);
                            break;
                        }
                        Some("error") => {
                            let message = value
                                .get("message")
                                .and_then(|m| m.as_str())
                                .unwrap_or("signaling error");
                            bail!("{message}");
                        }
                        _ => {}
                    },
                    SignalEvent::Closed => bail!("Signaling connection closed before pairing"),
                }
            }
            Ok::<(), anyhow::Error>(())
        })
        .await;
        match wait {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return Err(error),
            Err(_) => bail!("Signaling pairing timed out (is the access side online?)"),
        }
        let endpoints =
            endpoints.ok_or_else(|| anyhow!("Signaling server did not provide an endpoint"))?;
        *client.endpoint.lock().unwrap() = endpoints[0].clone();
        Ok((client, endpoints))
    }

    pub fn key_is_ready(&self) -> bool {
        self.key.lock().unwrap().is_some()
    }

    pub async fn send_signal(&self, value: Value) -> Result<()> {
        let key = self
            .key
            .lock()
            .unwrap()
            .ok_or_else(|| anyhow!("signaling session is not paired"))?;
        let envelope = secure::encrypt_json(&key, &value)?;
        self.send_raw(serde_json::json!({ "type": "signal", "data": envelope }))
            .await
    }

    pub async fn recv_signal(&self) -> Result<Value> {
        loop {
            match self.recv_raw().await {
                Some(SignalEvent::Signal(value)) => {
                    let kind = value.get("type").and_then(|t| t.as_str()).unwrap_or("");
                    if kind == "signal" {
                        let key = self
                            .key
                            .lock()
                            .unwrap()
                            .ok_or_else(|| anyhow!("signaling session is not paired"))?;
                        let envelope = value
                            .get("data")
                            .cloned()
                            .ok_or_else(|| anyhow!("missing signal data"))?;
                        return secure::decrypt_json(&key, &envelope);
                    }
                    if kind == "error" {
                        let message = value
                            .get("message")
                            .and_then(|m| m.as_str())
                            .unwrap_or("signal error")
                            .to_string();
                        bail!("{}", message);
                    }
                }
                _ => bail!("Signaling connection closed"),
            }
        }
    }

    pub async fn close(&self) {
        let _ = self.sink.lock().await.close().await;
    }
}
