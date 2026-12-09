use anyhow::{bail, Result};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

fn request_sync(port: u16, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(request.as_bytes())?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    let text = String::from_utf8_lossy(&response);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").trim();
    let value: Value = serde_json::from_str(body)?;
    if value.get("ok").and_then(|v| v.as_bool()) == Some(false) {
        let message = value.get("error").and_then(|e| e.as_str()).unwrap_or("request failed");
        bail!(message.to_string());
    }
    Ok(value)
}

pub async fn request(port: u16, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
    let method = method.to_string();
    let path = path.to_string();
    tokio::task::spawn_blocking(move || request_sync(port, &method, &path, body))
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?
}
