use crate::client::{ClientEvent, DirectClient};
use anyhow::{bail, Result};
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

/*
 * Use-side local tunnel:
 *   usbip.exe attach -r 127.0.0.1 -b <busid>
 *   -> 127.0.0.1:<port> -> WSS -> access side -> local usbipd:3240
 */
pub async fn run_tunnel(client: Arc<DirectClient>, port: u16, busid: String) -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    let (socket, _) = listener.accept().await?;
    let (mut reader, mut writer) = socket.into_split();
    let channel = 1u32;
    client.open(channel, &busid).await?;

    let mut events = client
        .take_events()
        .ok_or_else(|| anyhow::anyhow!("tunnel events already consumed"))?;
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
                    Some(ClientEvent::Control(value)) => {
                        let kind = value.get("type").and_then(|t| t.as_str()).unwrap_or("");
                        if kind == "open_error" {
                            let message = value.get("message").and_then(|m| m.as_str()).unwrap_or("open failed");
                            bail!("open failed: {message}");
                        }
                        if kind == "close" {
                            break;
                        }
                    }
                    Some(ClientEvent::Closed) | None => break,
                }
            }
        }
    }
    Ok(())
}
