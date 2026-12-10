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
mod state;
mod tunnel;
mod update;

use clap::{Parser, Subcommand};
use serde_json::Value;
use state::AppState;
use std::{
    io::{self, Write},
    process::exit,
    sync::Arc,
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
        busids: Vec<String>,
        #[arg(long)]
        force: bool,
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
    println!("{:<10} {:<11} {:<16} {:<6} {}", "BUSID", "VID:PID", "CLASS", "SHARED", "DEVICE");
    for d in devices {
        println!(
            "{:<10} {:<11} {:<16} {:<6} {} {}",
            d.busid,
            format!("{}:{}", d.vid, d.pid),
            d.class_name,
            if d.exported { "yes" } else { "no" },
            d.vendor,
            d.product
        );
    }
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
        Commands::Share { busids, force } => {
            let cfg = config::load();
            let mut result = Vec::new();
            for busid in busids {
                let value = control::request(
                    cfg.control_port,
                    "POST",
                    "/api/access/share",
                    Some(serde_json::json!({ "busid": busid, "shared": true, "force": force })),
                )
                .await?;
                result.push(value);
            }
            println!("{}", serde_json::to_string_pretty(&Value::Array(result))?);
            Ok(())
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
