use crate::secure;
use anyhow::{anyhow, bail, Result};
use futures_util::{SinkExt, StreamExt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::SignatureScheme;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc, Mutex as StdMutex,
    },
    time::Duration,
};
use tokio::{net::TcpStream, sync::{mpsc, Mutex}};
use tokio_rustls::{client::TlsStream, TlsConnector};
use tokio_tungstenite::{tungstenite::{protocol::Role, Message}, WebSocketStream};

type WsSink = futures_util::stream::SplitSink<WebSocketStream<TlsStream<TcpStream>>, Message>;

#[derive(Debug)]
struct CapturingVerifier {
    certs: Arc<StdMutex<Vec<Vec<u8>>>>,
}

impl ServerCertVerifier for CapturingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.certs
            .lock()
            .unwrap()
            .push(end_entity.as_ref().to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ED25519,
        ]
    }
}

#[derive(Debug)]
pub enum ClientEvent {
    Control(serde_json::Value),
    Binary { channel: u32, payload: Vec<u8> },
    ChannelClosed(u32),
    Closed,
}

#[derive(Debug, Clone)]
pub struct PairResult {
    pub devices: Vec<crate::devices::Device>,
    pub services: Vec<crate::devices::Service>,
}

pub struct DirectClient {
    sink: Arc<Mutex<WsSink>>,
    control: Mutex<mpsc::Receiver<ClientEvent>>,
    channels: Arc<StdMutex<HashMap<u32, mpsc::Sender<ClientEvent>>>>,
    pub fingerprint: String,
    key: StdMutex<Option<[u8; 32]>>,
    next_channel: AtomicU32,
}

impl DirectClient {
    pub async fn connect(host: &str, port: u16) -> Result<Self> {
        let certs = Arc::new(StdMutex::new(Vec::new()));
        let verifier = Arc::new(CapturingVerifier { certs: certs.clone() });
        let config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|_| anyhow!("Invalid server name"))?;
        let tcp = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect((host, port)))
            .await
            .map_err(|_| anyhow!("Connection to {host}:{port} timed out"))??;
        let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(server_name, tcp))
            .await
            .map_err(|_| anyhow!("TLS handshake with {host}:{port} timed out"))??;
        let ws = WebSocketStream::from_raw_socket(tls, Role::Client, None).await;
        let (sink, stream) = ws.split();
        let (control_tx, control_rx) = mpsc::channel(64);
        let channels: Arc<StdMutex<HashMap<u32, mpsc::Sender<ClientEvent>>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        let reader_channels = channels.clone();
        tokio::spawn(async move {
            let mut stream = stream;
            while let Some(Ok(msg)) = stream.next().await {
                match msg {
                    Message::Text(text) => {
                        let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                            continue;
                        };
                        let kind = value.get("type").and_then(|t| t.as_str()).unwrap_or("");
                        if kind == "close" {
                            if let Some(channel) =
                                value.get("channel").and_then(|c| c.as_u64())
                            {
                                let sender = reader_channels
                                    .lock()
                                    .unwrap()
                                    .get(&(channel as u32))
                                    .cloned();
                                if let Some(sender) = sender {
                                    let _ = sender
                                        .send(ClientEvent::ChannelClosed(channel as u32))
                                        .await;
                                }
                                continue;
                            }
                        }
                        let _ = control_tx.send(ClientEvent::Control(value)).await;
                    }
                    Message::Binary(data) => {
                        if data.len() >= 4 {
                            let channel =
                                u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                            let payload = data[4..].to_vec();
                            let sender =
                                reader_channels.lock().unwrap().get(&channel).cloned();
                            if let Some(sender) = sender {
                                let _ = sender.send(ClientEvent::Binary { channel, payload }).await;
                            }
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            let _ = control_tx.send(ClientEvent::Closed).await;
            let senders: Vec<_> = reader_channels
                .lock()
                .unwrap()
                .drain()
                .map(|(_, sender)| sender)
                .collect();
            for sender in senders {
                let _ = sender.send(ClientEvent::Closed).await;
            }
        });

        let fingerprint = certs
            .lock()
            .unwrap()
            .first()
            .map(|der| secure::sha256_hex(der))
            .unwrap_or_default();
        if fingerprint.is_empty() {
            bail!("Failed to read the server certificate fingerprint");
        }

        Ok(Self {
            sink: Arc::new(Mutex::new(sink)),
            control: Mutex::new(control_rx),
            channels,
            fingerprint,
            key: StdMutex::new(None),
            next_channel: AtomicU32::new(1),
        })
    }

    async fn send_json(&self, value: serde_json::Value) -> Result<()> {
        self.sink
            .lock()
            .await
            .send(Message::Text(value.to_string()))
            .await?;
        Ok(())
    }

    pub async fn send_binary(&self, channel: u32, payload: Vec<u8>) -> Result<()> {
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&channel.to_be_bytes());
        frame.extend_from_slice(&payload);
        self.sink.lock().await.send(Message::Binary(frame)).await?;
        Ok(())
    }

    pub async fn recv_control(&self) -> ClientEvent {
        let mut guard = self.control.lock().await;
        guard.recv().await.unwrap_or(ClientEvent::Closed)
    }

    pub fn alloc_channel(&self) -> u32 {
        let channel = self.next_channel.fetch_add(1, Ordering::Relaxed);
        if channel == 0 {
            self.next_channel.fetch_add(1, Ordering::Relaxed)
        } else {
            channel
        }
    }

    pub fn release_channel(&self, channel: u32) {
        self.channels.lock().unwrap().remove(&channel);
    }

    pub async fn open_target(
        &self,
        channel: u32,
        target: &str,
        busid: &str,
    ) -> Result<mpsc::Receiver<ClientEvent>> {
        let (sender, receiver) = mpsc::channel(64);
        self.channels.lock().unwrap().insert(channel, sender);
        self.send_json(serde_json::json!({
            "type": "open",
            "channel": channel,
            "target": target,
            "busid": busid,
        }))
        .await?;

        loop {
            match self.recv_control().await {
                ClientEvent::Control(value) => {
                    let event_channel = value
                        .get("channel")
                        .and_then(|c| c.as_u64())
                        .unwrap_or(0) as u32;
                    if event_channel != channel {
                        continue;
                    }
                    match value.get("type").and_then(|t| t.as_str()).unwrap_or("") {
                        "open_ok" => return Ok(receiver),
                        "open_error" => {
                            self.release_channel(channel);
                            let message = value
                                .get("message")
                                .and_then(|m| m.as_str())
                                .unwrap_or("open failed");
                            bail!("{message}");
                        }
                        _ => {}
                    }
                }
                ClientEvent::Closed => {
                    self.release_channel(channel);
                    bail!("Connection closed while opening a channel");
                }
                _ => {}
            }
        }
    }

    pub async fn pair(&self, code: &str) -> Result<PairResult> {
        let code = secure::normalize_code(code)?;
        self.send_json(serde_json::json!({ "type": "hello" })).await?;

        let salt = loop {
            match self.recv_control().await {
                ClientEvent::Control(v) => {
                    match v.get("type").and_then(|t| t.as_str()).unwrap_or("") {
                        "hello_ack" => {
                            break v.get("codeSalt").and_then(|s| s.as_str()).unwrap_or("").to_string();
                        }
                        "error" => {
                            let message = v.get("message").and_then(|m| m.as_str()).unwrap_or("Handshake failed").to_string();
                            bail!("{}", message)
                        }
                        _ => {}
                    }
                }
                ClientEvent::Closed => bail!("Connection closed during handshake"),
                _ => {}
            }
        };
        if salt.is_empty() {
            bail!("Server did not provide a pairing salt");
        }

        let scrypt_base = secure::scrypt_base(&code, &salt)?;
        let hash = hex::encode(scrypt_base);
        self.send_json(serde_json::json!({ "type": "pair", "pairingHash": hash })).await?;

        let paired = loop {
            match self.recv_control().await {
                ClientEvent::Control(v) => match v.get("type").and_then(|t| t.as_str()).unwrap_or("") {
                    "paired" => break v,
                    "error" => {
                        let message = v.get("message").and_then(|m| m.as_str()).unwrap_or("Pairing failed").to_string();
                        bail!("{}", message)
                    }
                    _ => {}
                },
                ClientEvent::Closed => bail!("Connection closed during pairing"),
                _ => {}
            }
        };
        let session_id = paired
            .get("sessionId")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();
        if session_id.is_empty() {
            bail!("Server did not provide a session id");
        }
        let key = secure::derive_key_from_base(&scrypt_base, &session_id)?;
        let expected = secure::hmac_hex(&key, &format!("server:{}", self.fingerprint));
        let got = paired.get("serverHmac").and_then(|h| h.as_str()).unwrap_or("");
        if got != expected {
            bail!("Server certificate verification failed (possible man-in-the-middle)");
        }

        self.send_json(serde_json::json!({
            "type": "verify",
            "hmac": secure::hmac_hex(&key, &format!("client:{}", self.fingerprint)),
        })).await?;

        loop {
            match self.recv_control().await {
                ClientEvent::Control(v) => match v.get("type").and_then(|t| t.as_str()).unwrap_or("") {
                    "verified" => break,
                    "error" => {
                        let message = v.get("message").and_then(|m| m.as_str()).unwrap_or("Verification failed").to_string();
                        bail!("{}", message)
                    }
                    _ => {}
                },
                ClientEvent::Closed => bail!("Connection closed during verification"),
                _ => {}
            }
        }

        *self.key.lock().unwrap() = Some(key);
        let devices = paired
            .get("devices")
            .cloned()
            .and_then(|d| serde_json::from_value::<Vec<crate::devices::Device>>(d).ok())
            .unwrap_or_default();
        let services = paired
            .get("services")
            .cloned()
            .and_then(|s| serde_json::from_value::<Vec<crate::devices::Service>>(s).ok())
            .unwrap_or_default();
        Ok(PairResult { devices, services })
    }

    pub async fn close(&self) {
        let _ = self.sink.lock().await.close().await;
    }
}

impl DirectClient {
    pub async fn close_channel(&self, channel: u32) -> Result<()> {
        self.send_json(serde_json::json!({ "type": "close", "channel": channel })).await
    }
}

impl DirectClient {
    pub async fn test_connection(&self) -> Result<()> {
        self.send_json(serde_json::json!({ "type": "hello" })).await?;
        loop {
            match self.recv_control().await {
                ClientEvent::Control(v) => match v.get("type").and_then(|t| t.as_str()).unwrap_or("") {
                    "hello_ack" => return Ok(()),
                    "error" => {
                        let message = v.get("message").and_then(|m| m.as_str()).unwrap_or("Handshake failed").to_string();
                        bail!("{}", message)
                    }
                    _ => {}
                },
                ClientEvent::Closed => bail!("Connection closed during handshake"),
                _ => {}
            }
        }
    }
}
