use crate::client::{ClientEvent, DirectClient};
use anyhow::Result;
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};

/// Use-side local tunnel for USB/IP:
///   usbip.exe attach -r 127.0.0.1 -b <busid>
///   -> 127.0.0.1:<port> -> WSS -> access side -> local usbipd:3240
pub async fn run_tunnel(client: Arc<DirectClient>, port: u16, busid: String) -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    let (socket, _) = listener.accept().await?;
    let channel = client.alloc_channel();
    let mut events = client.open_target(channel, "usbip", &busid).await?;
    let result = pipe(client.clone(), socket, channel, &mut events).await;
    let _ = client.close_channel(channel).await;
    client.release_channel(channel);
    result
}

/// Use-side local listener for a protocol service (HDC/ADB). Each local
/// connection opens a new WSS channel to the access-side service port.
pub async fn run_service_tunnel(
    client: Arc<DirectClient>,
    listener: TcpListener,
    target: &str,
) -> Result<()> {
    loop {
        let (socket, _) = listener.accept().await?;
        let client = client.clone();
        let target = target.to_string();
        tokio::spawn(async move {
            let channel = client.alloc_channel();
            match client.open_target(channel, &target, "").await {
                Ok(mut events) => {
                    if let Err(error) = pipe(client.clone(), socket, channel, &mut events).await {
                        eprintln!("[service] {error}");
                    }
                    let _ = client.close_channel(channel).await;
                    client.release_channel(channel);
                }
                Err(error) => eprintln!("[service] {error}"),
            }
        });
    }
}

async fn pipe(
    client: Arc<DirectClient>,
    socket: TcpStream,
    channel: u32,
    events: &mut mpsc::Receiver<ClientEvent>,
) -> Result<()> {
    let (mut reader, mut writer) = socket.into_split();
    let mut buf = vec![0u8; 65536];

    loop {
        tokio::select! {
            read = reader.read(&mut buf) => {
                match read {
                    Ok(0) | Err(_) => {
                        let _ = client.close_channel(channel).await;
                        break;
                    }
                    Ok(n) => {
                        client.send_binary(channel, buf[..n].to_vec()).await?;
                    }
                }
            }
            event = events.recv() => {
                match event {
                    Some(ClientEvent::Binary { channel: ch, payload }) => {
                        if ch == channel {
                            if writer.write_all(&payload).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(ClientEvent::ChannelClosed(ch)) if ch == channel => break,
                    Some(ClientEvent::Closed) | None => break,
                    _ => {}
                }
            }
        }
    }
    Ok(())
}
