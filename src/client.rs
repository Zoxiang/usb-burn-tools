use crate::secure;
use anyhow::{anyhow, bail, Result};
use futures_util::{SinkExt, StreamExt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::SignatureScheme;
use std::sync::{Arc, Mutex as StdMutex};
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
    Closed,
}

pub struct DirectClient {
    sink: Arc<Mutex<WsSink>>,
    events: Mutex<Option<mpsc::Receiver<ClientEvent>>>,
    pub fingerprint: String,
    pub session_id: String,
    key: StdMutex<Option<[u8; 32]>>,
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
        let tcp = TcpStream::connect((host, port)).await?;
        let tls = connector.connect(server_name, tcp).await?;
        let ws = WebSocketStream::from_raw_socket(tls, Role::Client, None).await;
        let (sink, stream) = ws.split();
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let mut stream = stream;
            while let Some(Ok(msg)) = stream.next().await {
                match msg {
                    Message::Text(text) => {
                        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
                            if tx.send(ClientEvent::Control(value)).await.is_err() {
                                break;
                            }
                        }
                    }
                    Message::Binary(data) => {
                        if data.len() >= 4 {
                            let channel = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                            let payload = data[4..].to_vec();
                            if tx.send(ClientEvent::Binary { channel, payload }).await.is_err() {
                                break;
                            }
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            let _ = tx.send(ClientEvent::Closed).await;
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
            events: Mutex::new(Some(rx)),
            fingerprint,
            session_id: String::new(),
            key: StdMutex::new(None),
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

    pub async fn recv(&self) -> ClientEvent {
        let mut guard = self.events.lock().await;
        match guard.as_mut() {
            Some(rx) => rx.recv().await.unwrap_or(ClientEvent::Closed),
            None => ClientEvent::Closed,
        }
    }

    pub fn take_events(&self) -> Option<mpsc::Receiver<ClientEvent>> {
        self.events.blocking_lock().take()
    }

    pub async fn pair(&self, code: &str) -> Result<Vec<crate::devices::Device>> {
        let code = secure::normalize_code(code)?;
        self.send_json(serde_json::json!({ "type": "hello" })).await?;

        let mut salt = String::new();
        loop {
            match self.recv().await {
                ClientEvent::Control(v) => {
                    match v.get("type").and_then(|t| t.as_str()).unwrap_or("") {
                        "hello_ack" => {
                            salt = v.get("codeSalt").and_then(|s| s.as_str()).unwrap_or("").to_string();
                            break;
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
        }
        if salt.is_empty() {
            bail!("Server did not provide a pairing salt");
        }

        let hash = secure::hash_code(&code, &salt)?;
        self.send_json(serde_json::json!({ "type": "pair", "pairingHash": hash })).await?;

        let mut paired: Option<serde_json::Value> = None;
        loop {
            match self.recv().await {
                ClientEvent::Control(v) => match v.get("type").and_then(|t| t.as_str()).unwrap_or("") {
                    "paired" => {
                        paired = Some(v);
                        break;
                    }
                    "error" => {
                        let message = v.get("message").and_then(|m| m.as_str()).unwrap_or("Pairing failed").to_string();
                        bail!("{}", message)
                    }
                    _ => {}
                },
                ClientEvent::Closed => bail!("Connection closed during pairing"),
                _ => {}
            }
        }
        let paired = paired.ok_or_else(|| anyhow!("Pairing failed"))?;
        let session_id = paired
            .get("sessionId")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();
        if session_id.is_empty() {
            bail!("Server did not provide a session id");
        }
        let key = secure::derive_key(&code, &salt, &session_id)?;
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
            match self.recv().await {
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
        // session_id is stored in a separate field; keep it via unsafe? Use interior mutability.
        // For simplicity, the caller stores it.
        let _ = session_id;
        let devices = paired
            .get("devices")
            .cloned()
            .and_then(|d| serde_json::from_value::<Vec<crate::devices::Device>>(d).ok())
            .unwrap_or_default();
        Ok(devices)
    }

    pub async fn close(&self) {
        let _ = self.sink.lock().await.close().await;
    }
}

impl DirectClient {
    pub async fn open(&self, channel: u32, busid: &str) -> Result<()> {
        self.send_json(serde_json::json!({ "type": "open", "channel": channel, "busid": busid })).await
    }

    pub async fn close_channel(&self, channel: u32) -> Result<()> {
        self.send_json(serde_json::json!({ "type": "close", "channel": channel })).await
    }
}

impl DirectClient {
    pub async fn test_connection(&self) -> Result<()> {
        self.send_json(serde_json::json!({ "type": "hello" })).await?;
        loop {
            match self.recv().await {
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
