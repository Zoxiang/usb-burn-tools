use crate::{devices::Device, secure};
use anyhow::{anyhow, Result};
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::{collections::HashMap, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch, Mutex},
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{tungstenite::{protocol::Role, Message}, WebSocketStream};

enum SocketEvent {
    Data(u32, Vec<u8>),
    Closed(u32),
}

#[derive(Default)]
struct ConnState {
    paired: bool,
    verified: bool,
    session_id: String,
    key: Option<[u8; 32]>,
    channels: HashMap<u32, tokio::net::tcp::OwnedWriteHalf>,
}

pub struct DirectServer {
    pub devices: Arc<Mutex<Vec<Device>>>,
    shutdown: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl DirectServer {
    pub async fn start(port: u16, code: String, devices: Arc<Mutex<Vec<Device>>>) -> Result<Self> {
        let certified = rcgen::generate_simple_self_signed(vec!["zusb-bridge".to_string()])?;
        let cert_der = certified.cert.der().clone();
        let key_der = PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der());
        let fingerprint = secure::sha256_hex(cert_der.as_ref());
        let mut salt_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt_bytes);
        let salt = hex::encode(salt_bytes);

        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], PrivateKeyDer::Pkcs8(key_der))?;
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind(("0.0.0.0", port)).await?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let code_for_task = code.clone();
        let salt_for_task = salt.clone();
        let fingerprint_for_task = fingerprint.clone();
        let devices_for_task = devices.clone();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        if let Ok((stream, _)) = accepted {
                            let acceptor = acceptor.clone();
                            let code = code_for_task.clone();
                            let salt = salt_for_task.clone();
                            let fingerprint = fingerprint_for_task.clone();
                            let devices = devices_for_task.clone();
                            tokio::spawn(async move {
                                if let Err(err) = handle_connection(stream, acceptor, code, salt, fingerprint, devices).await {
                                    eprintln!("[direct] connection error: {err}");
                                }
                            });
                        }
                    }
                }
            }
        });

        Ok(Self {
            devices,
            shutdown: shutdown_tx,
            task: Some(task),
        })
    }

    pub async fn stop(mut self) {
        let _ = self.shutdown.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

fn frame(channel: u32, payload: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&channel.to_be_bytes());
    out.extend_from_slice(&payload);
    out
}

async fn handle_connection(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    code: String,
    salt: String,
    fingerprint: String,
    devices: Arc<Mutex<Vec<Device>>>,
) -> Result<()> {
    let tls = acceptor.accept(stream).await?;
    let ws = WebSocketStream::from_raw_socket(tls, Role::Server, None).await;
    let (mut sink, mut stream) = ws.split();
    let (tx, mut rx) = mpsc::channel::<SocketEvent>(64);
    let mut state = ConnState::default();

    loop {
        tokio::select! {
            msg = stream.next() => {
                let msg = match msg {
                    Some(Ok(msg)) => msg,
                    _ => break,
                };
                match msg {
                    Message::Text(text) => {
                        let value: serde_json::Value = match serde_json::from_str(&text) {
                            Ok(v) => v,
                            Err(_) => continue,
                        };
                        let msg_type = value.get("type").and_then(|v| v.as_str()).unwrap_or("");
                        match msg_type {
                            "hello" => {
                                let _ = sink.send(Message::Text(
                                    serde_json::json!({ "type": "hello_ack", "codeSalt": salt }).to_string(),
                                )).await;
                            }
                            "pair" => {
                                if state.paired {
                                    continue;
                                }
                                let scrypt_base = secure::scrypt_base(&code, &salt)?;
                                let expected = hex::encode(scrypt_base);
                                let got = value.get("pairingHash").and_then(|v| v.as_str()).unwrap_or("");
                                if got != expected {
                                    let _ = sink.send(Message::Text(
                                        serde_json::json!({ "type": "error", "code": "INVALID_CODE", "message": "Invalid pairing code" }).to_string(),
                                    )).await;
                                    continue;
                                }
                                let session_bytes = rand::random::<[u8; 8]>();
                                state.paired = true;
                                state.session_id = hex::encode(session_bytes);
                                let key = secure::derive_key_from_base(&scrypt_base, &state.session_id)?;
                                state.key = Some(key);
                                let server_hmac = secure::hmac_hex(&key, &format!("server:{fingerprint}"));
                                let list = devices.lock().await.clone();
                                let services = crate::devices::services();
                                let _ = sink.send(Message::Text(
                                    serde_json::json!({
                                        "type": "paired",
                                        "sessionId": state.session_id,
                                        "devices": list,
                                        "services": services,
                                        "serverHmac": server_hmac,
                                    }).to_string(),
                                )).await;
                            }
                            "verify" => {
                                if !state.paired || state.verified {
                                    continue;
                                }
                                let key = state
                                    .key
                                    .ok_or_else(|| anyhow!("session key missing"))?;
                                let expected = secure::hmac_hex(&key, &format!("client:{fingerprint}"));
                                let got = value.get("hmac").and_then(|v| v.as_str()).unwrap_or("");
                                if got != expected {
                                    let _ = sink.send(Message::Text(
                                        serde_json::json!({ "type": "error", "code": "VERIFY_FAILED", "message": "Certificate verification failed (possible MITM)" }).to_string(),
                                    )).await;
                                    break;
                                }
                                state.verified = true;
                                let _ = sink.send(Message::Text(
                                    serde_json::json!({ "type": "verified" }).to_string(),
                                )).await;
                            }
                            "open" => {
                                if !state.verified {
                                    continue;
                                }
                                let channel = value.get("channel").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                                if channel == 0 || state.channels.contains_key(&channel) {
                                    let _ = sink.send(Message::Text(
                                        serde_json::json!({ "type": "open_error", "channel": channel, "message": "Invalid or duplicate channel" }).to_string(),
                                    )).await;
                                    continue;
                                }
                                let target = value
                                    .get("target")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("usbip");
                                let port = match target {
                                    "usbip" => 3240,
                                    "hdc" => 8710,
                                    "adb" => 5037,
                                    _ => {
                                        let _ = sink.send(Message::Text(
                                            serde_json::json!({
                                                "type": "open_error",
                                                "channel": channel,
                                                "message": format!("unsupported target {target}")
                                            }).to_string(),
                                        )).await;
                                        continue;
                                    }
                                };
                                match TcpStream::connect(("127.0.0.1", port)).await {
                                    Ok(socket) => {
                                        let (mut reader, writer) = socket.into_split();
                                        let tx = tx.clone();
                                        let ch = channel;
                                        tokio::spawn(async move {
                                            let mut buf = vec![0u8; 65536];
                                            loop {
                                                match reader.read(&mut buf).await {
                                                    Ok(0) | Err(_) => {
                                                        let _ = tx.send(SocketEvent::Closed(ch)).await;
                                                        break;
                                                    }
                                                    Ok(n) => {
                                                        if tx.send(SocketEvent::Data(ch, buf[..n].to_vec())).await.is_err() {
                                                            break;
                                                        }
                                                    }
                                                }
                                            }
                                        });
                                        state.channels.insert(channel, writer);
                                        let _ = sink.send(Message::Text(
                                            serde_json::json!({ "type": "open_ok", "channel": channel }).to_string(),
                                        )).await;
                                    }
                                    Err(_) => {
                                        let _ = sink.send(Message::Text(
                                            serde_json::json!({
                                                "type": "open_error",
                                                "channel": channel,
                                                "message": format!("Cannot connect to local service {target} (127.0.0.1:{port})")
                                            }).to_string(),
                                        )).await;
                                    }
                                }
                            }
                            "close" => {
                                let channel = value.get("channel").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                                if let Some(mut writer) = state.channels.remove(&channel) {
                                    let _ = writer.shutdown().await;
                                }
                            }
                            _ => {}
                        }
                    }
                    Message::Binary(data) => {
                        if !state.verified || data.len() < 4 {
                            continue;
                        }
                        let channel = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                        if let Some(writer) = state.channels.get_mut(&channel) {
                            let _ = writer.write_all(&data[4..]).await;
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            event = rx.recv() => {
                match event {
                    Some(SocketEvent::Data(channel, data)) => {
                        if sink.send(Message::Binary(frame(channel, data))).await.is_err() {
                            break;
                        }
                    }
                    Some(SocketEvent::Closed(channel)) => {
                        state.channels.remove(&channel);
                        let _ = sink.send(Message::Text(
                            serde_json::json!({ "type": "close", "channel": channel, "reason": "usbipd_close" }).to_string(),
                        )).await;
                    }
                    None => break,
                }
            }
        }
    }

    for (_, mut writer) in state.channels.drain() {
        let _ = writer.shutdown().await;
    }
    let _ = sink.close().await;
    Ok(())
}
