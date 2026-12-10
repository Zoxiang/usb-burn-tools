mod client;
mod config;
mod control;
mod devices;
mod diagnose;
mod http;
#[cfg(target_os = "windows")]
mod gui;
mod route;
mod secure;
mod signaling;
mod server;
mod share;
mod state;
mod tunnel;
mod update;

use clap::{Parser, Subcommand};
use serde_json::Value;
use state::AppState;
use std::{
    io::{self, Write},
    net::TcpStream,
    process::{exit, Command},
    sync::Arc,
    thread,
    time::Duration,
};
use tokio::sync::Mutex;

#[derive(Parser)]
#[command(
    name = "zusb-bridge",
    about = "Client-only USB over IP (direct P2P)",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the access side and serve the local UI/API
    Access {
        #[arg(long, default_value_t = 9443)]
        listen_port: u16,
        #[arg(long)]
        share: Vec<String>,
        #[arg(long)]
        unshare: Vec<String>,
        #[arg(long)]
        force: bool,
        /// Optional Cloudflare signaling URL (publishes this access endpoint)
        #[arg(long)]
        signal_url: Option<String>,
        /// Endpoint to publish instead of the auto-detected local IP:port
        #[arg(long)]
        public_endpoint: Option<String>,
    },
    /// Run the use side
    Use {
        #[arg(long)]
        pair: String,
        #[arg(long)]
        host: Option<String>,
        /// Optional Cloudflare signaling URL (resolves the access endpoint by pairing code)
        #[arg(long)]
        signal_url: Option<String>,
        #[arg(long)]
        attach: Option<String>,
        #[arg(long)]
        detach: Option<String>,
        /// Start a protocol service tunnel after pairing (hdc or adb)
        #[arg(long)]
        service: Option<String>,
    },
    List {
        #[arg(long)]
        json: bool,
    },
    Status {
        #[arg(long)]
        json: bool,
    },
    Share {
        /// Device index from `list` or a busid
        selectors: Vec<String>,
        #[arg(long)]
        force: bool,
        /// Force USB/IP sharing even when an HDC/ADB service is detected
        #[arg(long)]
        usbip: bool,
        /// Share a protocol service instead of a USB device (hdc|adb)
        #[arg(long)]
        service: Option<String>,
    },
    /// Connect using a share string (alias: conn)
    #[command(alias = "conn")]
    Connect {
        /// String printed by `zusb-bridge share`
        value: String,
    },
    Unshare {
        busids: Vec<String>,
    },
    Code {
        #[arg(long)]
        refresh: bool,
    },
    Doctor,
    /// Run a full diagnostic report
    Diagnose {
        /// Focus on one device busid
        #[arg(long)]
        busid: Option<String>,
        /// Perform a real bind/unbind test (requires root; may reset the device)
        #[arg(long)]
        test_export: bool,
        /// Skip network checks
        #[arg(long)]
        no_network: bool,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    Stop,
    /// Install this executable into a system PATH directory
    Install {
        /// Copy the binary instead of creating a symlink
        #[arg(long)]
        copy: bool,
        /// Install directory
        #[arg(long, default_value = "/usr/local/bin")]
        prefix: String,
    },
    /// Show all local sharing and connection sessions
    Sessions {
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Stop all local sharing and usage sessions
    StopAll,
    /// Check for a new GitHub release and optionally install it
    Update {
        /// Only check; do not download or install
        #[arg(long)]
        check: bool,
        /// Install without asking for confirmation
        #[arg(long)]
        yes: bool,
    },
    /// Test a Cloudflare signaling deployment
    Signal {
        #[arg(long)]
        url: String,
        #[arg(long)]
        role: String,
        #[arg(long)]
        code: String,
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long)]
        send: Option<String>,
        #[arg(long, default_value_t = 15)]
        wait: u64,
    },
    /// Launch the native UI (web UI with --web; default when no command is given)
    Gui {
        #[arg(long, default_value_t = 8322)]
        port: u16,
        #[arg(long)]
        no_browser: bool,
        /// Serve the browser UI instead of the native window
        #[arg(long)]
        web: bool,
    },
}

fn print_devices(devices: &[devices::Device]) {
    if devices.is_empty() {
        println!("No devices found");
        return;
    }
    println!(
        "{:<4} {:<10} {:<11} {:<16} {:<6} {}",
        "#", "BUSID", "VID:PID", "CLASS", "SHARED", "DEVICE"
    );
    for (index, device) in devices.iter().enumerate() {
        println!(
            "{:<4} {:<10} {:<11} {:<16} {:<6} {} {}",
            index + 1,
            device.busid,
            format!("{}:{}", device.vid, device.pid),
            device.class_name,
            if device.exported { "yes" } else { "no" },
            device.vendor,
            device.product
        );
    }
    if devices.iter().any(is_hdc_device) && devices::services().iter().any(|service| service.id == "hdc") {
        println!("Note: HDC devices are shared through the HDC service channel, not USB/IP.");
        println!("      The SHARED column only reflects USB/IP export; see `zusb-bridge sessions`.");
    }
}

fn free_control_port(start: u16) -> u16 {
    for offset in 0..10u16 {
        let port = start.saturating_add(offset);
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    start
}

fn port_open(port: u16) -> bool {
    TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(),
        Duration::from_millis(200),
    )
    .is_ok()
}

fn is_hdc_device(device: &devices::Device) -> bool {
    device.vid.eq_ignore_ascii_case("2207") && device.pid.eq_ignore_ascii_case("5000")
}

fn ensure_debug_service(service_id: &str) -> anyhow::Result<u16> {
    let port = if service_id == "hdc" { 8710 } else { 5037 };
    if port_open(port) {
        return Ok(port);
    }
    let mut command = if service_id == "hdc" {
        let mut command = Command::new("hdc");
        command.args(["start", "-r"]);
        command
    } else {
        let mut command = Command::new("adb");
        command.arg("start-server");
        command
    };
    let output = command
        .output()
        .map_err(|error| anyhow::anyhow!("failed to start {service_id} server: {error}"))?;
    for _ in 0..50 {
        if port_open(port) {
            return Ok(port);
        }
        thread::sleep(Duration::from_millis(100));
    }
    anyhow::bail!(
        "{service_id} server did not start on 127.0.0.1:{port}: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn resolve_selector(devices: &[devices::Device], selector: &str) -> anyhow::Result<String> {
    if let Ok(index) = selector.parse::<usize>() {
        if index > 0 {
            return devices
                .get(index - 1)
                .map(|device| device.busid.clone())
                .ok_or_else(|| anyhow::anyhow!("Device index {index} not found"));
        }
    }
    Ok(selector.to_string())
}

fn holders_for(busid: &str) -> Vec<(u32, String)> {
    #[cfg(target_os = "linux")]
    {
        devices::device_holders(busid)
            .into_iter()
            .map(|holder| (holder.pid, holder.cmd))
            .collect()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = busid;
        Vec::new()
    }
}

fn signal_access(status: &state::Status) -> (Option<String>, Option<String>) {
    let signal = if status.signal_url.trim().is_empty() {
        None
    } else {
        Some(status.signal_url.clone())
    };
    let access = if !status.access_address.trim().is_empty() {
        Some(status.access_address.clone())
    } else {
        status
            .addresses
            .iter()
            .find(|ip| !ip.starts_with("169.254."))
            .map(|ip| format!("{ip}:{}", status.listen_port))
    };
    (signal, access)
}

fn connection_string(status: &state::Status, busid: &str) -> String {
    let (signal, access) = signal_access(status);
    share::encode(&share::ConnectString {
        signal,
        access,
        port: status.listen_port,
        code: status.pairing_code.clone(),
        busid: busid.to_string(),
        service: None,
        share_id: None,
    })
}

fn service_connection_string(status: &state::Status, service_id: &str, port: u16) -> String {
    let (signal, access) = signal_access(status);
    share::encode(&share::ConnectString {
        signal,
        access,
        port,
        code: status.pairing_code.clone(),
        busid: String::new(),
        service: Some(service_id.to_string()),
        share_id: None,
    })
}

async fn find_control_port(cfg: &config::Config) -> Option<u16> {
    let mut ports: Vec<u16> = (8322..=8335).collect();
    ports.push(cfg.control_port);
    ports.sort();
    ports.dedup();
    for port in ports {
        if control::request(port, "GET", "/api/status", None)
            .await
            .is_ok()
        {
            return Some(port);
        }
    }
    None
}

fn spawn_background_access(cfg: &config::Config) -> anyhow::Result<()> {
    let executable = std::env::current_exe()?;
    let mut command = Command::new(executable);
    command
        .arg("access")
        .arg("--listen-port")
        .arg(cfg.listen_port.to_string());
    command.stdin(std::process::Stdio::null());
    command.stdout(std::process::Stdio::null());
    command.stderr(std::process::Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0000_0200 | 0x0000_0008);
    }
    command.spawn()?;
    Ok(())
}

async fn ensure_control_port(cfg: &config::Config) -> anyhow::Result<u16> {
    if let Some(port) = find_control_port(cfg).await {
        return Ok(port);
    }
    spawn_background_access(cfg)?;
    for _ in 0..100 {
        if control::request(cfg.control_port, "GET", "/api/status", None)
            .await
            .is_ok()
        {
            return Ok(cfg.control_port);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!(
        "background access side did not start on 127.0.0.1:{}",
        cfg.control_port
    )
}

async fn status_from(port: u16) -> anyhow::Result<state::Status> {
    let value = control::request(port, "GET", "/api/status", None).await?;
    Ok(serde_json::from_value(value["status"].clone())?)
}

async fn devices_for_share(port: u16) -> anyhow::Result<Vec<devices::Device>> {
    let value = control::request(port, "GET", "/api/devices", None).await?;
    Ok(serde_json::from_value(value["devices"].clone())?)
}

fn print_status(status: &state::Status) {
    println!("Role: {}", if status.role.is_empty() { "(none)" } else { &status.role });
    if status.access_running {
        println!("Pairing code: {}", status.pairing_code);
        println!("Listen: wss://0.0.0.0:{}/ws", status.listen_port);
        println!(
            "Addresses: {}",
            status
                .addresses
                .iter()
                .map(|ip| format!("{ip}:{}", status.listen_port))
                .collect::<Vec<_>>()
                .join(", ")
        );
        println!(
            "Shared: {}",
            status
                .shared
                .iter()
                .map(|d| d.busid.clone())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if status.use_paired {
        println!("Access side: {}", status.access_address);
        println!(
            "Devices: {}",
            status
                .use_devices
                .iter()
                .map(|d| d.busid.clone())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
}

fn print_checks(checks: &[state::Check]) {
    for check in checks {
        let icon = match check.status.as_str() {
            "ok" => "✓",
            "warn" => "!",
            _ => "✕",
        };
        println!("{icon} {}: {}", check.name, check.detail);
    }
}

fn split_busids(values: &[String]) -> Vec<String> {
    values
        .iter()
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let result = run(cli).await;
    if let Err(error) = result {
        eprintln!("Error: {error:#}");
        exit(1);
    }
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    update::cleanup_previous();
    let command = cli.command.unwrap_or(Commands::Gui {
        port: 0,
        no_browser: false,
        web: false,
    });

    match command {
        Commands::Access {
            listen_port,
            share,
            unshare,
            force,
            signal_url,
            public_endpoint,
        } => {
            let mut cfg = config::load();
            cfg.listen_port = listen_port;
            cfg.role = "access".into();
            if let Some(url) = signal_url {
                cfg.signal_url = url;
            }
            if let Some(endpoint) = public_endpoint {
                cfg.public_endpoint = endpoint;
            }
            config::save(&cfg)?;
            let mut state = AppState::new(cfg.clone());
            let status = state.start_access().await?;
            for busid in split_busids(&share) {
                state.set_shared(&busid, true, force).await?;
            }
            for busid in split_busids(&unshare) {
                state.set_shared(&busid, false, false).await?;
            }
            println!("Pairing code: {}", status.pairing_code);
            println!(
                "Access side: {}",
                status
                    .addresses
                    .iter()
                    .map(|ip| format!("{ip}:{}", status.listen_port))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if status.signal_state != "off" {
                println!(
                    "Cloudflare signaling: {} ({})",
                    status.signal_state, status.signal_endpoint
                );
            }
            println!("Control API: http://127.0.0.1:{}", cfg.control_port);
            let shared = Arc::new(Mutex::new(state));
            http::serve(shared, cfg.control_port, false).await
        }
        Commands::Use {
            pair,
            host,
            signal_url,
            attach,
            detach,
            service,
        } => {
            let mut cfg = config::load();
            cfg.role = "use".into();
            let host = host.unwrap_or_default();
            cfg.access_address = host.clone();
            if let Some(url) = signal_url.clone() {
                cfg.signal_url = url.clone();
            }
            config::save(&cfg)?;
            let mut state = AppState::new(cfg.clone());
            let paired = if let Some(url) = signal_url {
                state.pair_signal(&url, &pair).await?
            } else {
                state.pair(&host, &pair).await?
            };
            println!(
                "Paired; shared devices: {}",
                paired
                    .devices
                    .iter()
                    .map(|d| d.busid.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if let Some(service) = &service {
                let local_port = state.start_service(service).await?;
                println!("Service {service} listening on 127.0.0.1:{local_port}");
                match service.as_str() {
                    "hdc" => println!("Set OHOS_HDC_SERVER_PORT={local_port}"),
                    "adb" => println!("Set ANDROID_ADB_SERVER_PORT={local_port}"),
                    _ => {}
                }
            }
            if let Some(busid) = attach {
                state.attach(&busid).await?;
                println!("Attached {busid}");
            }
            if let Some(port) = detach {
                state.detach(&port).await?;
                println!("Detached port {port}");
            }
            println!("Control API: http://127.0.0.1:{}", cfg.control_port);
            let shared = Arc::new(Mutex::new(state));
            http::serve(shared, cfg.control_port, false).await
        }
        Commands::Gui {
            port,
            no_browser,
            web,
        } => {
            let cfg = config::load();
            let port = if port == 0 { cfg.control_port } else { port };
            #[cfg(target_os = "windows")]
            if !web {
                return gui::run(cfg, port);
            }
            #[cfg(not(target_os = "windows"))]
            let _ = web;
            let shared = Arc::new(Mutex::new(AppState::new(cfg)));
            http::serve(shared, port, !no_browser).await
        }
        Commands::List { json } => {
            let cfg = config::load();
            let value = control::request(cfg.control_port, "GET", "/api/devices", None).await;
            let devices = match value {
                Ok(value) => value
                    .get("devices")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<Vec<devices::Device>>(v).ok())
                    .unwrap_or_default(),
                Err(_) => {
                    let mut state = AppState::new(cfg);
                    state.list_access_devices().await?
                }
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&devices)?);
            } else {
                print_devices(&devices);
            }
            Ok(())
        }
        Commands::Status { json } => {
            let cfg = config::load();
            let value = control::request(cfg.control_port, "GET", "/api/status", None).await;
            match value {
                Ok(value) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&value)?);
                    } else if let Some(status) = value.get("status") {
                        let status: state::Status = serde_json::from_value(status.clone())?;
                        print_status(&status);
                    }
                }
                Err(_) => {
                    let state = AppState::new(cfg);
                    let status = state.status();
                    if json {
                        println!("{}", serde_json::to_string_pretty(&status)?);
                    } else {
                        print_status(&status);
                    }
                }
            }
            Ok(())
        }
        Commands::Share {
            selectors,
            force,
            usbip,
            service,
        } => {
            if let Some(service) = &service {
                if !selectors.is_empty() {
                    anyhow::bail!("--service cannot be combined with a device selector");
                }
                let cfg = config::load();
                let control_port = ensure_control_port(&cfg).await?;
                let status = status_from(control_port).await?;
                let service_port = ensure_debug_service(service)?;
                eprintln!("Shared {service} service channel (USB/IP export is not used).");
                println!(
                    "{}",
                    service_connection_string(&status, service, service_port)
                );
                return Ok(());
            }

            if selectors.is_empty() {
                anyhow::bail!("share requires a device index from `list` or a busid");
            }
            let cfg = config::load();
            let control_port = ensure_control_port(&cfg).await?;
            let devices = devices_for_share(control_port).await?;
            let status = status_from(control_port).await?;
            let mut strings = Vec::new();
            for selector in selectors {
                let busid = resolve_selector(&devices, &selector)?;
                let device = devices
                    .iter()
                    .find(|device| device.busid == busid)
                    .cloned();
                let mut routed_service = None;
                if !usbip {
                    let holders = holders_for(&busid);
                    for (_pid, command) in &holders {
                        let command = command.to_ascii_lowercase();
                        if command.contains("hdc") || command.contains("adb") {
                            routed_service =
                                Some(if command.contains("hdc") { "hdc" } else { "adb" });
                            break;
                        }
                    }
                    if routed_service.is_none()
                        && device.as_ref().is_some_and(is_hdc_device)
                    {
                        routed_service = Some("hdc");
                    }
                    if let Some(service_id) = routed_service {
                        let service_port = ensure_debug_service(service_id)?;
                        eprintln!(
                            "Shared {busid} via {service_id} service channel (USB/IP export is not used)."
                        );
                        strings
                            .push(service_connection_string(&status, service_id, service_port));
                        continue;
                    }
                    if !holders.is_empty() {
                        anyhow::bail!(
                            "Device {busid} is held by a local process; use --usbip --force or the matching HDC/ADB service"
                        );
                    }
                }
                control::request(
                    control_port,
                    "POST",
                    "/api/access/share",
                    Some(serde_json::json!({
                        "busid": busid,
                        "shared": true,
                        "force": force,
                    })),
                )
                .await?;
                strings.push(connection_string(&status, &busid));
            }
            for string in strings {
                println!("{string}");
            }
            Ok(())
        }
        Commands::Sessions { json } => {
            let cfg = config::load();
            let mut ports: Vec<u16> = (8322..=8335).collect();
            ports.push(cfg.control_port);
            ports.sort();
            ports.dedup();
            let mut sessions = Vec::new();
            for port in ports {
                if let Ok(status) = status_from(port).await {
                    sessions.push((port, status));
                }
            }
            if json {
                let value: Vec<Value> = sessions
                    .iter()
                    .map(|(port, status)| {
                        serde_json::json!({ "controlPort": port, "status": status })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&value)?);
                return Ok(());
            }
            if sessions.is_empty() {
                println!("No zusb-bridge sessions found");
            }
            for (port, status) in &sessions {
                println!("Control API 127.0.0.1:{port}");
                println!(
                    "  Role: {}",
                    if status.role.is_empty() {
                        "(none)"
                    } else {
                        status.role.as_str()
                    }
                );
                if status.access_running {
                    println!("  Pairing code: {}", status.pairing_code);
                    println!("  Listen: wss://0.0.0.0:{}/ws", status.listen_port);
                    println!(
                        "  Shared: {}",
                        if status.shared.is_empty() {
                            "(none)".to_string()
                        } else {
                            status
                                .shared
                                .iter()
                                .map(|device| device.busid.clone())
                                .collect::<Vec<_>>()
                                .join(", ")
                        }
                    );
                    if !status.services.is_empty() {
                        println!(
                            "  Services: {}",
                            status
                                .services
                                .iter()
                                .map(|service| format!("{} ({})", service.id, service.port))
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                    }
                }
                if status.use_paired {
                    println!("  Access side: {}", status.access_address);
                    println!(
                        "  Use devices: {}",
                        if status.use_devices.is_empty() {
                            "(none)".to_string()
                        } else {
                            status
                                .use_devices
                                .iter()
                                .map(|device| device.busid.clone())
                                .collect::<Vec<_>>()
                                .join(", ")
                        }
                    );
                    for tunnel in &status.service_tunnels {
                        println!(
                            "  Service tunnel: {} -> 127.0.0.1:{}",
                            tunnel.id, tunnel.local_port
                        );
                    }
                }
                println!();
            }
            Ok(())
        }
        Commands::Connect { value } => {
            let info = share::decode(&value)?;
            let mut cfg = config::load();
            cfg.role = "use".into();
            if let Some(signal) = &info.signal {
                cfg.signal_url = signal.clone();
            }
            config::save(&cfg)?;
            let mut state = AppState::new(cfg.clone());
            let paired = if let Some(signal) = &info.signal {
                match state.pair_signal(signal, &info.code).await {
                    Ok(paired) => paired,
                    Err(error) => {
                        if let Some(access) = &info.access {
                            let access = if access.contains(':') {
                                access.clone()
                            } else {
                                format!("{access}:{}", info.port)
                            };
                            state.log(
                                "warn",
                                format!("Signaling pairing failed: {error}; trying {access}"),
                            );
                            state.pair(&access, &info.code).await?
                        } else {
                            return Err(error);
                        }
                    }
                }
            } else if let Some(access) = &info.access {
                let access = if access.contains(':') {
                    access.clone()
                } else {
                    format!("{access}:{}", info.port)
                };
                state.pair(&access, &info.code).await?
            } else {
                anyhow::bail!("Connection string has neither a signaling URL nor an access address");
            };
            if let Some(share_id) = &info.share_id {
                println!("Share ID: {share_id}");
            }
            println!(
                "Paired; shared devices: {}",
                paired
                    .devices
                    .iter()
                    .map(|device| device.busid.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if let Some(service) = &info.service {
                let local_port = state.start_service(service).await?;
                println!("Service {service} listening on 127.0.0.1:{local_port}");
                match service.as_str() {
                    "hdc" => println!("Set OHOS_HDC_SERVER_PORT={local_port}"),
                    "adb" => println!("Set ANDROID_ADB_SERVER_PORT={local_port}"),
                    _ => {}
                }
            } else {
                state.attach(&info.busid).await?;
                println!("Connected {}", info.busid);
            }
            let control_port = free_control_port(cfg.control_port);
            println!("Control API: http://127.0.0.1:{control_port}");
            let shared = Arc::new(Mutex::new(state));
            http::serve(shared, control_port, false).await
        }
        Commands::Unshare { busids } => {
            let cfg = config::load();
            let mut result = Vec::new();
            for busid in busids {
                let value = control::request(
                    cfg.control_port,
                    "POST",
                    "/api/access/share",
                    Some(serde_json::json!({ "busid": busid, "shared": false })),
                )
                .await?;
                result.push(value);
            }
            println!("{}", serde_json::to_string_pretty(&Value::Array(result))?);
            Ok(())
        }
        Commands::Code { refresh } => {
            let cfg = config::load();
            if refresh {
                let value = control::request(cfg.control_port, "POST", "/api/access/refresh-code", None).await?;
                println!("{}", value.get("code").and_then(|c| c.as_str()).unwrap_or(""));
            } else {
                let value = control::request(cfg.control_port, "GET", "/api/status", None).await?;
                println!(
                    "{}",
                    value
                        .get("status")
                        .and_then(|s| s.get("pairing_code"))
                        .and_then(|c| c.as_str())
                        .unwrap_or("")
                );
            }
            Ok(())
        }
        Commands::Signal {
            url,
            role,
            code,
            endpoint,
            send,
            wait,
        } => {
            let wait = std::time::Duration::from_secs(wait);
            match role.to_lowercase().as_str() {
                "access" => {
                    let endpoint = endpoint.unwrap_or_else(|| "127.0.0.1:9443".to_string());
                    let endpoints = vec![(endpoint.clone(), "public".to_string())];
                    let client =
                        signaling::SignalingClient::connect_access(&url, &code, &endpoints).await?;
                    println!("Registered endpoint: {endpoint}");
                    if let Some(message) = send {
                        let value: Value = serde_json::from_str(&message)?;
                        let _ = tokio::time::timeout(wait, async {
                            while !client.key_is_ready() {
                                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                            }
                        })
                        .await;
                        client.send_signal(value).await?;
                        println!("Sent signal");
                    }
                    tokio::time::sleep(wait).await;
                    client.close().await;
                }
                "use" => {
                    let (client, endpoints) =
                        signaling::SignalingClient::connect_use(&url, &code).await?;
                    println!("Resolved endpoints: {}", endpoints.join(", "));
                    if let Some(message) = send {
                        let value: Value = serde_json::from_str(&message)?;
                        client.send_signal(value).await?;
                        println!("Sent signal");
                    }
                    let value = tokio::time::timeout(wait, client.recv_signal()).await??;
                    println!("{}", serde_json::to_string_pretty(&value)?);
                    client.close().await;
                }
                _ => anyhow::bail!("role must be access or use"),
            }
            Ok(())
        }
        Commands::Install { copy, prefix } => {
            #[cfg(unix)]
            {
                if !devices::is_admin() {
                    let executable = std::env::current_exe()?;
                    eprintln!("Root privileges are required; invoking sudo...");
                    let mut command = std::process::Command::new("sudo");
                    command
                        .arg(&executable)
                        .arg("install")
                        .arg("--prefix")
                        .arg(&prefix);
                    if copy {
                        command.arg("--copy");
                    }
                    let status = command.status()?;
                    if !status.success() {
                        anyhow::bail!("install failed");
                    }
                    return Ok(());
                }

                use std::os::unix::fs::PermissionsExt;
                let current = std::env::current_exe()?;
                let directory = std::path::Path::new(&prefix);
                std::fs::create_dir_all(directory)?;
                let target = directory.join("zusb-bridge");
                if target.exists() {
                    if let (Ok(current_path), Ok(target_path)) =
                        (current.canonicalize(), target.canonicalize())
                    {
                        if current_path == target_path {
                            println!("Already installed: {}", target.display());
                            println!("Run: sudo zusb-bridge ...");
                            return Ok(());
                        }
                    }
                    std::fs::remove_file(&target)?;
                }
                if copy {
                    std::fs::copy(&current, &target)?;
                    std::fs::set_permissions(
                        &target,
                        std::fs::Permissions::from_mode(0o755),
                    )?;
                } else {
                    std::os::unix::fs::symlink(&current, &target)?;
                }
                println!("Installed {}", target.display());
                println!("Run: sudo zusb-bridge ...");
            }

            #[cfg(not(unix))]
            {
                let _ = (copy, prefix);
                anyhow::bail!("system install is only implemented on Unix");
            }
            #[cfg(unix)]
            Ok(())
        }
        Commands::StopAll => {
            let cfg = config::load();
            let mut ports: Vec<u16> = (8322..=8335).collect();
            ports.push(cfg.control_port);
            ports.sort();
            ports.dedup();

            let mut stopped = 0;
            for port in ports {
                if control::request(port, "GET", "/api/status", None)
                    .await
                    .is_ok()
                {
                    match control::request(port, "POST", "/api/stop", None).await {
                        Ok(_) => {
                            println!("Stopped control API on 127.0.0.1:{port}");
                            stopped += 1;
                        }
                        Err(error) => eprintln!("Failed to stop 127.0.0.1:{port}: {error}"),
                    }
                }
            }

            let devices = devices::list_devices();
            for device in devices.iter().filter(|device| device.exported) {
                match devices::unexport_device(&device.busid) {
                    Ok(_) => println!("Unshared {}", device.busid),
                    Err(error) => eprintln!("Failed to unshare {}: {error}", device.busid),
                }
            }

            let usbip = if cfg.usbip_exe.is_empty() {
                "usbip"
            } else {
                cfg.usbip_exe.as_str()
            };
            if let Ok(output) = Command::new(usbip).arg("port").output() {
                let text = format!(
                    "{}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                for line in text.lines() {
                    let Some(rest) = line.trim().strip_prefix("Port ") else {
                        continue;
                    };
                    let Some(port) = rest.split([':', ' ']).next() else {
                        continue;
                    };
                    if port.is_empty() {
                        continue;
                    }
                    match Command::new(usbip).args(["detach", "-p", port]).output() {
                        Ok(output) if output.status.success() => {
                            println!("Detached port {port}")
                        }
                        Ok(output) => eprintln!(
                            "Failed to detach {port}: {}{}",
                            String::from_utf8_lossy(&output.stdout),
                            String::from_utf8_lossy(&output.stderr)
                        ),
                        Err(error) => eprintln!("Failed to detach {port}: {error}"),
                    }
                }
            }

            #[cfg(unix)]
            {
                let _ = Command::new("pkill")
                    .args(["-f", "zusb-bridge (access|use|connect|gui)"])
                    .output();
            }

            if stopped == 0 {
                println!("No running zusb-bridge control API found");
            }
            Ok(())
        }
        Commands::Update { check, yes } => {
            let info = update::check().await?;
            println!("Current version: {}", info.current);
            println!("Latest version:  {}", info.latest);
            println!("Release: {}", info.release_url);
            if !info.release_notes.trim().is_empty() {
                println!("\nRelease notes:\n{}", info.release_notes.trim());
            }
            if !info.update_available {
                println!("\nAlready up to date.");
                return Ok(());
            }
            if check {
                println!("\nUpdate available. Run `zusb-bridge update` to install.");
                return Ok(());
            }
            if !yes {
                print!("Download and install {}? [y/N] ", info.latest);
                io::stdout().flush()?;
                let mut answer = String::new();
                io::stdin().read_line(&mut answer)?;
                if !answer.trim().eq_ignore_ascii_case("y") {
                    println!("Cancelled.");
                    return Ok(());
                }
            }
            let installed = update::install(&info).await?;
            println!(
                "Installed {} ({} bytes) to {}",
                info.latest, installed.size, installed.path
            );
            println!("Restart zusb-bridge to apply the update.");
            Ok(())
        }
        Commands::Diagnose {
            busid,
            test_export,
            no_network,
            json,
        } => {
            let args = diagnose::DiagnoseArgs {
                busid,
                test_export,
                no_network,
            };
            let report = diagnose::run(args).await?;
            diagnose::print_report(&report, json);
            Ok(())
        }
        Commands::Doctor => {
            let state = AppState::new(config::load());
            print_checks(&state.doctor());
            Ok(())
        }
        Commands::Stop => {
            let cfg = config::load();
            control::request(cfg.control_port, "POST", "/api/stop", None).await?;
            println!("Stopped");
            Ok(())
        }
    }
}
