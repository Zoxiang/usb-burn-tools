use crate::{
    client::{DirectClient, PairResult},
    config::Config,
    devices::{self, Device, Service},
    secure, server::DirectServer, signaling::SignalingClient, tunnel,
};
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use std::{collections::VecDeque, process::Command, sync::Arc, time::Duration};
use tokio::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Check {
    pub name: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub ts: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceTunnelStatus {
    pub id: String,
    pub local_port: u16,
}

struct ServiceTunnel {
    id: String,
    local_port: u16,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub role: String,
    pub access_running: bool,
    pub pairing_code: String,
    pub listen_port: u16,
    pub addresses: Vec<String>,
    pub access_devices: Vec<Device>,
    pub shared: Vec<Device>,
    pub use_paired: bool,
    pub use_devices: Vec<Device>,
    pub use_services: Vec<Service>,
    pub service_tunnels: Vec<ServiceTunnelStatus>,
    pub access_address: String,
    pub tunnel_port: u16,
    pub services: Vec<Service>,
    pub signal_url: String,
    pub signal_state: String,
    pub signal_endpoint: String,
}

pub struct AccessRuntime {
    pub code: String,
    pub port: u16,
    pub server: DirectServer,
}

pub struct AppState {
    pub cfg: Config,
    pub access: Option<AccessRuntime>,
    pub client: Option<Arc<DirectClient>>,
    pub signal: Option<Arc<SignalingClient>>,
    pub use_devices: Vec<Device>,
    pub use_services: Vec<Service>,
    service_tunnels: Vec<ServiceTunnel>,
    pub paired: bool,
    pub logs: VecDeque<LogEntry>,
    pub tunnel_running: bool,
    pub tunnel_task: Option<tokio::task::JoinHandle<()>>,
}

fn now() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs();
    format!("{:02}:{:02}:{:02}", (secs / 3600) % 24, (secs / 60) % 60, secs % 60)
}

fn normalize_endpoint(value: &str) -> String {
    value
        .trim()
        .trim_start_matches("wss://")
        .trim_start_matches("ws://")
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches("/ws")
        .trim_end_matches('/')
        .to_string()
}

fn default_route_ip() -> Option<String> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    let addr = socket.local_addr().ok()?;
    if addr.ip().is_loopback() {
        None
    } else {
        Some(addr.ip().to_string())
    }
}

fn parse_address(value: &str) -> (String, u16) {
    let value = value
        .trim()
        .trim_start_matches("wss://")
        .trim_start_matches("ws://")
        .trim_end_matches("/ws")
        .trim_end_matches('/');
    let (host, port) = value.split_once(':').unwrap_or((value, "9443"));
    (host.to_string(), port.parse().unwrap_or(9443))
}

impl AppState {
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            access: None,
            client: None,
            signal: None,
            use_devices: Vec::new(),
            use_services: Vec::new(),
            service_tunnels: Vec::new(),
            paired: false,
            logs: VecDeque::new(),
            tunnel_running: false,
            tunnel_task: None,
        }
    }

    pub fn log(&mut self, level: &str, message: impl Into<String>) {
        let entry = LogEntry {
            ts: now(),
            level: level.to_string(),
            message: message.into(),
        };
        eprintln!("[{}] [{}] {}", entry.ts, entry.level, entry.message);
        if self.logs.len() >= 500 {
            self.logs.pop_front();
        }
        self.logs.push_back(entry);
    }

    pub fn status(&self) -> Status {
        let devices = devices::list_devices();
        Status {
            role: if self.access.is_some() {
                "access".into()
            } else if self.paired {
                "use".into()
            } else {
                self.cfg.role.clone()
            },
            access_running: self.access.is_some(),
            pairing_code: self.access.as_ref().map(|a| a.code.clone()).unwrap_or_default(),
            listen_port: self.cfg.listen_port,
            addresses: devices::local_addresses(),
            access_devices: devices.clone(),
            shared: devices.into_iter().filter(|d| d.exported).collect(),
            use_paired: self.paired,
            use_devices: self.use_devices.clone(),
            use_services: self.use_services.clone(),
            service_tunnels: self
                .service_tunnels
                .iter()
                .map(|tunnel| ServiceTunnelStatus {
                    id: tunnel.id.clone(),
                    local_port: tunnel.local_port,
                })
                .collect(),
            access_address: self.cfg.access_address.clone(),
            tunnel_port: self.cfg.tunnel_port,
            services: devices::services(),
            signal_url: self.cfg.signal_url.clone(),
            signal_state: if self.signal.is_some() {
                "connected".into()
            } else if self.cfg.signal_url.trim().is_empty() {
                "off".into()
            } else {
                "disconnected".into()
            },
            signal_endpoint: self.signal_endpoint(),
        }
    }

    pub async fn start_access(&mut self) -> Result<Status> {
        if self.access.is_some() {
            return Ok(self.status());
        }
        if cfg!(target_os = "windows") && !devices::is_admin() {
            bail!("Windows access side requires administrator rights (usbipd bind)");
        }
        if !cfg!(any(target_os = "linux", target_os = "windows")) {
            bail!("Access side is not supported on this platform");
        }
        let port = self.cfg.listen_port;
        tokio::task::spawn_blocking(devices::ensure_usbipd)
            .await
            .map_err(|e| anyhow!("{e}"))??;
        let code = secure::generate_pairing_code();
        devices::invalidate_device_cache();
        let list = devices::list_devices();
        let shared: Vec<Device> = list.iter().filter(|d| d.exported).cloned().collect();
        let device_state = Arc::new(Mutex::new(shared));
        let server = DirectServer::start(port, code.clone(), device_state).await?;
        self.access = Some(AccessRuntime { code, port, server });
        self.log("info", format!("Access side listening on wss://0.0.0.0:{port}/ws"));
        if !self.cfg.signal_url.trim().is_empty() {
            if let Err(error) = self.publish_signal().await {
                self.log("warn", format!("Cloudflare signaling unavailable: {error}"));
            }
        }
        Ok(self.status())
    }

    pub async fn refresh_code(&mut self) -> Result<String> {
        let runtime = self
            .access
            .take()
            .ok_or_else(|| anyhow!("Access side is not running"))?;
        runtime.server.stop().await;
        let code = secure::generate_pairing_code();
        let shared: Vec<Device> = devices::list_devices()
            .into_iter()
            .filter(|d| d.exported)
            .collect();
        let server = DirectServer::start(
            runtime.port,
            code.clone(),
            Arc::new(Mutex::new(shared)),
        )
        .await?;
        self.access = Some(AccessRuntime {
            code: code.clone(),
            port: runtime.port,
            server,
        });
        self.log("info", format!("Pairing code refreshed: {code}"));
        if let Some(signal) = self.signal.take() {
            signal.close().await;
        }
        if !self.cfg.signal_url.trim().is_empty() {
            if let Err(error) = self.publish_signal().await {
                self.log("warn", format!("Cloudflare signaling unavailable: {error}"));
            }
        }
        Ok(code)
    }

    pub async fn list_access_devices(&mut self) -> Result<Vec<Device>> {
        devices::invalidate_device_cache();
        let list = devices::list_devices();
        if let Some(access) = &self.access {
            let shared: Vec<Device> = list.iter().filter(|d| d.exported).cloned().collect();
            *access.server.devices.lock().await = shared;
        }
        Ok(list)
    }

    pub async fn set_shared(&mut self, busid: &str, shared: bool, force: bool) -> Result<Vec<Device>> {
        if self.access.is_none() {
            bail!("Access side is not running");
        }
        let busid = busid.to_string();
        let busid_task = busid.clone();
        let list = tokio::task::spawn_blocking(move || {
            if shared {
                devices::export_device(&busid_task, force)
            } else {
                devices::unexport_device(&busid_task)
            }
        })
        .await
        .map_err(|e| anyhow!("{e}"))??;
        if let Some(access) = &self.access {
            let shared: Vec<Device> = list.iter().filter(|d| d.exported).cloned().collect();
            *access.server.devices.lock().await = shared;
        }
        if let Some(warning) = list
            .iter()
            .find(|device| device.busid == busid && !device.warning.is_empty())
            .map(|device| device.warning.clone())
        {
            self.log("warn", warning);
        }
        self.log(
            "info",
            format!("{} {busid}", if shared { "Shared" } else { "Unshared" }),
        );
        Ok(list)
    }

    /// All direct endpoints to publish: the configured public endpoint plus
    /// every non-loopback local address (LAN candidates). The use side ranks
    /// them and prefers a same-subnet LAN route.
    pub fn signal_endpoints(&self) -> Vec<(String, String)> {
        let mut result = Vec::new();
        let configured = self.cfg.public_endpoint.trim();
        if !configured.is_empty() {
            let address = normalize_endpoint(configured);
            if !address.is_empty() {
                result.push((address, "public".to_string()));
            }
        }
        for ip in devices::local_addresses() {
            if ip.starts_with("169.254.") || ip == "127.0.0.1" {
                continue;
            }
            result.push((format!("{ip}:{}", self.cfg.listen_port), "lan".to_string()));
        }
        if result.is_empty() {
            if let Some(ip) = default_route_ip() {
                result.push((format!("{ip}:{}", self.cfg.listen_port), "auto".to_string()));
            }
        }
        let mut seen = std::collections::HashSet::new();
        result.retain(|(address, _)| seen.insert(address.clone()));
        result.truncate(16);
        result
    }

    pub fn signal_endpoint(&self) -> String {
        self.signal_endpoints()
            .first()
            .map(|(address, _)| address.clone())
            .unwrap_or_else(|| format!("127.0.0.1:{}", self.cfg.listen_port))
    }

    pub async fn publish_signal(&mut self) -> Result<()> {
        let url = self.cfg.signal_url.trim().to_string();
        if url.is_empty() {
            return Ok(());
        }
        let endpoints = self.signal_endpoints();
        if endpoints.is_empty() {
            bail!("No access endpoint available; set public-endpoint or connect a network");
        }
        let code = self
            .access
            .as_ref()
            .map(|runtime| runtime.code.clone())
            .ok_or_else(|| anyhow!("Access side is not running"))?;
        let client = SignalingClient::connect_access(&url, &code, &endpoints).await?;
        self.signal = Some(Arc::new(client));
        let list = endpoints
            .iter()
            .map(|(address, kind)| format!("{address} ({kind})"))
            .collect::<Vec<_>>()
            .join(", ");
        self.log("info", format!("Registered with Cloudflare signaling: {list}"));
        Ok(())
    }

    pub async fn pair_signal(&mut self, url: &str, code: &str) -> Result<PairResult> {
        self.cfg.signal_url = url.to_string();
        let _ = crate::config::save(&self.cfg);
        let (signal, endpoints) = SignalingClient::connect_use(url, code).await?;
        self.signal = Some(Arc::new(signal));
        let local = devices::local_subnets();
        let ranked = crate::route::rank(endpoints, &local).await;
        if ranked.is_empty() {
            if let Some(signal) = self.signal.take() {
                signal.close().await;
            }
            bail!("Signaling server did not provide a reachable access endpoint");
        }
        self.log(
            "info",
            format!(
                "Cloudflare signaling resolved {} endpoint(s); best candidate: {}",
                ranked.len(),
                ranked[0]
            ),
        );
        let mut last_error = None;
        for endpoint in ranked {
            match self.pair(&endpoint, code).await {
                Ok(result) => {
                    let _ = crate::config::save(&self.cfg);
                    return Ok(result);
                }
                Err(error) => {
                    self.log("warn", format!("Endpoint {endpoint} failed: {error}"));
                    last_error = Some(error);
                }
            }
        }
        if let Some(signal) = self.signal.take() {
            signal.close().await;
        }
        Err(last_error.unwrap_or_else(|| anyhow!("No reachable access endpoint")))
    }

    pub async fn pair(&mut self, address: &str, code: &str) -> Result<PairResult> {
        let (host, port) = parse_address(address);
        if host.is_empty() {
            bail!("Access-side address is required (host:port)");
        }
        let client = DirectClient::connect(&host, port).await?;
        let result = client.pair(code).await?;
        self.client = Some(Arc::new(client));
        self.paired = true;
        self.use_devices = result.devices.clone();
        self.use_services = result.services.clone();
        self.cfg.access_address = format!("{host}:{port}");
        self.log("info", format!("Paired with {host}:{port}"));
        Ok(result)
    }

    pub async fn start_service(&mut self, id: &str) -> Result<u16> {
        if let Some(tunnel) = self.service_tunnels.iter().find(|tunnel| tunnel.id == id) {
            return Ok(tunnel.local_port);
        }
        let service = self
            .use_services
            .iter()
            .find(|service| service.id == id)
            .cloned()
            .ok_or_else(|| anyhow!("Service {id} is not available on the access side"))?;
        let client = self
            .client
            .clone()
            .ok_or_else(|| anyhow!("Pair with the access side first"))?;
        let base = service.port.saturating_add(10_000);
        let mut last_error = None;
        for offset in 0..10u16 {
            let local_port = base.saturating_add(offset);
            match tokio::net::TcpListener::bind(("127.0.0.1", local_port)).await {
                Ok(listener) => {
                    let target = service.id.clone();
                    let task = tokio::spawn(async move {
                        if let Err(error) =
                            tunnel::run_service_tunnel(client, listener, &target).await
                        {
                            eprintln!("[service] {error}");
                        }
                    });
                    self.service_tunnels.push(ServiceTunnel {
                        id: id.to_string(),
                        local_port,
                        task,
                    });
                    self.log(
                        "info",
                        format!("Service {id} listening on 127.0.0.1:{local_port}"),
                    );
                    return Ok(local_port);
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(anyhow!(
            "No free local port for {id}: {}",
            last_error
                .map(|error| error.to_string())
                .unwrap_or_else(|| "unknown error".to_string())
        ))
    }

    pub fn stop_service(&mut self, id: &str) {
        if let Some(index) = self.service_tunnels.iter().position(|tunnel| tunnel.id == id) {
            let tunnel = self.service_tunnels.remove(index);
            tunnel.task.abort();
            self.log("info", format!("Service {id} stopped"));
        }
    }

    pub async fn test_access(&self, address: &str) -> Result<String> {
        let (host, port) = parse_address(address);
        if host.is_empty() {
            bail!("Access-side address is required (host:port)");
        }
        let client = DirectClient::connect(&host, port).await?;
        client.test_connection().await?;
        client.close().await;
        Ok(format!("{host}:{port}"))
    }

    fn usbip_exe(&self) -> String {
        if cfg!(windows) {
            self.cfg.usbip_exe.clone()
        } else if self.cfg.usbip_exe.is_empty() || self.cfg.usbip_exe == "usbip.exe" {
            "usbip".to_string()
        } else {
            self.cfg.usbip_exe.clone()
        }
    }

    pub async fn attach(&mut self, busid: &str) -> Result<()> {
        if self.tunnel_running {
            bail!("A tunnel is already running; detach or re-pair first");
        }
        #[cfg(target_os = "linux")]
        {
            if !devices::vhci_loaded() && devices::is_root() {
                let _ = Command::new("modprobe").arg("vhci-hcd").status();
            }
            if !devices::vhci_loaded() {
                bail!("vhci_hcd is not loaded; run: sudo modprobe vhci-hcd");
            }
        }
        let client = self
            .client
            .clone()
            .ok_or_else(|| anyhow!("Pair with the access side first"))?;
        let port = self.cfg.tunnel_port;
        let busid = busid.to_string();
        let busid_task = busid.clone();
        let handle = tokio::spawn(async move {
            if let Err(err) = tunnel::run_tunnel(client, port, busid_task).await {
                eprintln!("[tunnel] {err}");
            }
        });
        self.tunnel_task = Some(handle);
        self.tunnel_running = true;

        tokio::time::sleep(Duration::from_millis(300)).await;
        let exe = self.usbip_exe();
        let output = Command::new(&exe)
            .args(["attach", "-r", "127.0.0.1", "-b", &busid])
            .output()?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .trim()
        .to_string();
        if !output.status.success() {
            if let Some(task) = self.tunnel_task.take() {
                task.abort();
            }
            self.tunnel_running = false;
            if text.is_empty() {
                bail!("usbip attach failed ({exe})");
            }
            bail!(text);
        }
        self.log("info", format!("Attached {busid}"));
        Ok(())
    }

    pub async fn detach(&mut self, port: &str) -> Result<String> {
        let output = Command::new(self.usbip_exe())
            .args(["detach", "-p", port])
            .output()?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .trim()
        .to_string();
        if !output.status.success() {
            if text.is_empty() {
                bail!("usbip detach failed");
            }
            bail!(text);
        }
        self.log("info", format!("Detached port {port}"));
        Ok(text)
    }

    pub fn ports(&self) -> Result<String> {
        let output = Command::new(self.usbip_exe()).arg("port").output()?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .trim()
        .to_string();
        Ok(text)
    }

    pub fn doctor(&self) -> Vec<Check> {
        let mut checks = Vec::new();
        if cfg!(target_os = "linux") {
            let root = devices::is_root();
            let service = devices::usbipd_running();
            checks.push(Check {
                name: "root".into(),
                status: if root { "ok" } else { "fail" }.into(),
                detail: if root {
                    "Running as root; usbip bind is available".into()
                } else {
                    "Access side must run as root".into()
                },
            });
            checks.push(Check {
                name: "usbipd".into(),
                status: if service { "ok" } else { "fail" }.into(),
                detail: if service {
                    "Listening on 127.0.0.1:3240".into()
                } else {
                    "Not running; the client will start it when root".into()
                },
            });
            let count = devices::list_devices().len();
            checks.push(Check {
                name: "devices".into(),
                status: if count > 0 { "ok" } else { "warn" }.into(),
                detail: format!("{count} USB devices"),
            });
            checks.push(Check {
                name: "listen".into(),
                status: if self.access.is_some() { "ok" } else { "warn" }.into(),
                detail: format!("wss://0.0.0.0:{}/ws", self.cfg.listen_port),
            });
            let has_usbip = Command::new("usbip")
                .arg("version")
                .output()
                .map(|output| output.status.success())
                .unwrap_or(false);
            checks.push(Check {
                name: "usbip client".into(),
                status: if has_usbip { "ok" } else { "fail" }.into(),
                detail: if has_usbip { "available".into() } else { "install linux-tools-generic".into() },
            });
            checks.push(Check {
                name: "vhci_hcd".into(),
                status: if devices::vhci_loaded() { "ok" } else { "warn" }.into(),
                detail: if devices::vhci_loaded() { "loaded".into() } else { "run: sudo modprobe vhci-hcd".into() },
            });
        } else {
            let admin = devices::is_admin();
            let installed = devices::usbipd_available();
            let service = devices::usbipd_running();
            checks.push(Check {
                name: "administrator".into(),
                status: if admin { "ok" } else { "fail" }.into(),
                detail: if admin {
                    "Running as administrator; usbipd bind is available".into()
                } else {
                    "Run as administrator to share devices (usbipd bind)".into()
                },
            });
            checks.push(Check {
                name: "usbipd-win".into(),
                status: if installed { "ok" } else { "fail" }.into(),
                detail: if installed {
                    "usbipd-win is installed".into()
                } else {
                    "Install usbipd-win from https://github.com/dorssel/usbipd-win".into()
                },
            });
            checks.push(Check {
                name: "usbipd service".into(),
                status: if service { "ok" } else { "fail" }.into(),
                detail: if service {
                    "Listening on 127.0.0.1:3240".into()
                } else {
                    "Start the 'usbipd' service (or reinstall usbipd-win)".into()
                },
            });
            let count = devices::list_devices().len();
            checks.push(Check {
                name: "devices".into(),
                status: if count > 0 { "ok" } else { "warn" }.into(),
                detail: format!("{count} USB devices"),
            });
            checks.push(Check {
                name: "listen".into(),
                status: if self.access.is_some() { "ok" } else { "warn" }.into(),
                detail: format!("wss://0.0.0.0:{}/ws", self.cfg.listen_port),
            });
            checks.push(Check {
                name: "usbip.exe".into(),
                status: if Command::new(&self.cfg.usbip_exe)
                    .arg("version")
                    .output()
                    .map(|output| output.status.success())
                    .unwrap_or(false)
                {
                    "ok"
                } else {
                    "warn"
                }
                .into(),
                detail: format!("configured as {} (used by the use side; verify it is in PATH)", self.cfg.usbip_exe),
            });
            checks.push(Check {
                name: "access address".into(),
                status: if self.cfg.access_address.is_empty() { "warn" } else { "ok" }.into(),
                detail: self.cfg.access_address.clone(),
            });
        }
        checks
    }

    pub async fn stop(&mut self) {
        if let Some(task) = self.tunnel_task.take() {
            task.abort();
        }
        self.tunnel_running = false;
        if let Some(client) = self.client.take() {
            client.close().await;
        }
        self.paired = false;
        for tunnel in self.service_tunnels.drain(..) {
            tunnel.task.abort();
        }
        if let Some(signal) = self.signal.take() {
            signal.close().await;
        }
        if let Some(runtime) = self.access.take() {
            runtime.server.stop().await;
        }
    }
}
