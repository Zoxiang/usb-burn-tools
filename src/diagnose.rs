use crate::{
    config::{self, Config},
    devices::{self},
    route, signaling, state::AppState, update,
};
use anyhow::Result;
use serde::Serialize;
use std::{
    fs,
    net::TcpStream,
    path::Path,
    process::Command,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone)]
pub struct DiagnoseArgs {
    pub busid: Option<String>,
    pub test_export: bool,
    pub no_network: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Diagnostic {
    pub section: String,
    pub id: String,
    pub name: String,
    pub status: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub ok: usize,
    pub warn: usize,
    pub fail: usize,
    pub skip: usize,
    pub info: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub version: String,
    pub platform: String,
    pub generated_at_unix: u64,
    pub summary: Summary,
    pub checks: Vec<Diagnostic>,
}

impl Report {
    fn push(
        &mut self,
        section: &str,
        id: &str,
        name: &str,
        status: &str,
        detail: impl Into<String>,
    ) {
        self.checks.push(Diagnostic {
            section: section.to_string(),
            id: id.to_string(),
            name: name.to_string(),
            status: status.to_string(),
            detail: detail.into(),
            suggestion: None,
        });
    }

    fn push_suggestion(
        &mut self,
        section: &str,
        id: &str,
        name: &str,
        status: &str,
        detail: impl Into<String>,
        suggestion: impl Into<String>,
    ) {
        self.checks.push(Diagnostic {
            section: section.to_string(),
            id: id.to_string(),
            name: name.to_string(),
            status: status.to_string(),
            detail: detail.into(),
            suggestion: Some(suggestion.into()),
        });
    }
}

pub async fn run(args: DiagnoseArgs) -> Result<Report> {
    let mut report = Report {
        version: env!("CARGO_PKG_VERSION").to_string(),
        platform: format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
        generated_at_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0),
        summary: Summary::default(),
        checks: Vec::new(),
    };
    let cfg = config::load();

    program_checks(&mut report, &cfg);
    dependency_checks(&mut report, &cfg);
    device_checks(&mut report, args.busid.as_deref());

    if args.test_export {
        match args.busid.as_deref() {
            Some(busid) => export_test(&mut report, &cfg, busid),
            None => report.push(
                "export",
                "test-export",
                "Export test",
                "fail",
                "--test-export requires --busid <BUSID>",
            ),
        }
    }

    if !args.no_network {
        network_checks(&mut report, &cfg).await;
        update_checks(&mut report).await;
    }

    report.summary = summarize(&report.checks);
    Ok(report)
}

fn program_checks(report: &mut Report, cfg: &Config) {
    report.push(
        "program",
        "version",
        "Version",
        "ok",
        format!("zusb-bridge {}", env!("CARGO_PKG_VERSION")),
    );

    let executable = std::env::current_exe()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|error| format!("unknown: {error}"));
    report.push(
        "program",
        "binary",
        "Executable",
        if Path::new(&executable).exists() { "ok" } else { "fail" },
        executable,
    );

    let role = if cfg.role.is_empty() {
        "(none)"
    } else {
        cfg.role.as_str()
    };
    report.push(
        "program",
        "role",
        "Role",
        if cfg.role.is_empty() { "warn" } else { "ok" },
        format!(
            "role={role}; the access side needs usbipd/usbipd-win, the use side needs usbip.exe/usbip"
        ),
    );

    let admin = devices::is_admin();
    report.push(
        "program",
        "privilege",
        "Privileges",
        if admin { "ok" } else { "fail" },
        if admin {
            "running with administrator/root privileges".to_string()
        } else {
            "not running as administrator/root; access-side bind requires elevation".to_string()
        },
    );

    let path = config::path();
    let (status, detail) = match fs::read_to_string(&path) {
        Ok(text) => match serde_json::from_str::<Config>(&text) {
            Ok(parsed) => (
                "ok",
                format!(
                    "valid config at {} (role={}, controlPort={})",
                    path.display(),
                    if parsed.role.is_empty() { "(none)" } else { parsed.role.as_str() },
                    parsed.control_port
                ),
            ),
            Err(error) => ("fail", format!("invalid config at {}: {error}", path.display())),
        },
        Err(error) => (
            "warn",
            format!("no config at {}: {error}", path.display()),
        ),
    };
    report.push("program", "config", "Configuration", status, detail);

    let control_port = cfg.control_port;
    let listening = TcpStream::connect_timeout(
        &format!("127.0.0.1:{control_port}").parse().unwrap(),
        Duration::from_millis(300),
    )
    .is_ok();
    report.push(
        "program",
        "control-api",
        "Control API",
        "info",
        if listening {
            format!("another instance is listening on 127.0.0.1:{control_port}")
        } else {
            format!("not listening on 127.0.0.1:{control_port} (normal when not running)")
        },
    );
}

fn dependency_checks(report: &mut Report, cfg: &Config) {
    let usbip = if cfg.usbip_exe.is_empty() {
        "usbip"
    } else {
        cfg.usbip_exe.as_str()
    };
    let (ok, text) = command_output(usbip, &["version"]);
    if ok {
        report.push("dependencies", "usbip", "usbip client", "ok", text);
    } else {
        let suggestion = if cfg!(windows) {
            "install the usbip-win client (usbip.exe) from https://github.com/cezanne/usbip-win/releases, add it to PATH, or set usbipExe in Settings"
        } else {
            "install the usbip client (Ubuntu: sudo apt install linux-tools-generic)"
        };
        report.push_suggestion(
            "dependencies",
            "usbip",
            "usbip client",
            "fail",
            if text.is_empty() { "not found".to_string() } else { text },
            suggestion,
        );
    }

    let (_, help) = command_output("usbipd", &["--help"]);
    let usbipd_installed = help.to_ascii_lowercase().contains("usage");
    report.push(
        "dependencies",
        "usbipd-binary",
        "usbipd binary",
        if usbipd_installed { "ok" } else { "fail" },
        if usbipd_installed {
            "usbipd is installed".to_string()
        } else {
            "usbipd is not installed or not on PATH".to_string()
        },
    );

    let running = devices::usbipd_running();
    let service_status = if cfg.role == "access" {
        if running { "ok" } else { "warn" }
    } else if running {
        "info"
    } else {
        "info"
    };
    report.push(
        "dependencies",
        "usbipd-service",
        "usbipd service",
        service_status,
        if running {
            "listening on 127.0.0.1:3240".to_string()
        } else if cfg.role == "access" {
            "not listening on 127.0.0.1:3240; start the usbipd service (or run the access side as administrator/root)".to_string()
        } else {
            "not listening on 127.0.0.1:3240; not required for the use side".to_string()
        },
    );

    #[cfg(target_os = "linux")]
    {
        let loaded = fs::read_to_string("/proc/modules")
            .map(|text| text.lines().any(|line| line.starts_with("usbip_host")))
            .unwrap_or(false);
        report.push(
            "dependencies",
            "usbip-host",
            "usbip-host module",
            if loaded { "ok" } else { "fail" },
            if loaded {
                "loaded".to_string()
            } else {
                "not loaded; run: sudo modprobe usbip-host".to_string()
            },
        );

        let vhci = devices::vhci_loaded();
        report.push(
            "dependencies",
            "vhci",
            "vhci_hcd",
            if vhci {
                "ok"
            } else if cfg.role == "use" {
                "warn"
            } else {
                "info"
            },
            if vhci {
                "loaded".to_string()
            } else {
                "not loaded; required for the use side (sudo modprobe vhci-hcd)".to_string()
            },
        );
    }

    #[cfg(not(target_os = "linux"))]
    {
        report.push(
            "dependencies",
            "usbip-host",
            "usbip-host module",
            "skip",
            "not applicable on this platform",
        );
    }

    #[cfg(target_os = "linux")]
    {
        let sysfs = Path::new("/sys/bus/usb/devices").exists();
        report.push(
            "dependencies",
            "sysfs",
            "sysfs USB devices",
            if sysfs { "ok" } else { "warn" },
            if sysfs {
                "/sys/bus/usb/devices is available".to_string()
            } else {
                "sysfs is not available".to_string()
            },
        );

        let (ok, text) = command_output(usbip, &["list", "-r", "localhost"]);
        report.push(
            "dependencies",
            "usbip-list",
            "usbip list -r localhost",
            if ok { "ok" } else { "warn" },
            if text.is_empty() { "no output".to_string() } else { text },
        );
    }

    #[cfg(not(target_os = "linux"))]
    {
        report.push(
            "dependencies",
            "sysfs",
            "sysfs USB devices",
            "skip",
            "not applicable on this platform",
        );
        report.push(
            "dependencies",
            "usbip-list",
            "usbip list -r localhost",
            "skip",
            "not applicable on this platform; the use side uses usbip.exe attach",
        );
    }
}

fn device_checks(report: &mut Report, focus: Option<&str>) {
    let devices = devices::list_devices();
    if devices.is_empty() {
        report.push("devices", "list", "Device list", "warn", "no USB devices found");
    } else {
        report.push(
            "devices",
            "list",
            "Device list",
            "ok",
            format!("{} USB device(s)", devices.len()),
        );
    }

    let (ok, lsusb) = command_output("lsusb", &[]);
    if ok && !lsusb.is_empty() {
        report.push("devices", "lsusb", "lsusb", "info", lsusb);
    }

    let Some(focus) = focus else {
        let detail = devices
            .iter()
            .map(|device| {
                format!(
                    "{} {}:{} driver={} shared={}",
                    device.busid,
                    device.vid,
                    device.pid,
                    if device.driver.is_empty() { "-" } else { device.driver.as_str() },
                    if device.exported { "yes" } else { "no" }
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        report.push("devices", "summary", "Devices", "info", detail);

        let mut holders = Vec::new();
        for device in &devices {
            for (pid, command) in holders_for(&device.busid) {
                holders.push(format!("{} PID {} ({})", device.busid, pid, command));
            }
        }
        if holders.is_empty() {
            report.push(
                "devices",
                "holders",
                "Device holders",
                "ok",
                "no process holds a device node",
            );
        } else {
            report.push_suggestion(
                "devices",
                "holders",
                "Device holders",
                "warn",
                holders.join("; "),
                "stop hdc/adb (hdc kill server, adb kill-server) before export",
            );
        }
        return;
    };

    let Some(device) = devices.iter().find(|device| device.busid == focus) else {
        report.push(
            "devices",
            "focus",
            "Device",
            "fail",
            format!("device {focus} not found"),
        );
        return;
    };

    report.push(
        "devices",
        "focus",
        "Device",
        "ok",
        format!(
            "{} {}:{} {} ({})",
            device.busid, device.vid, device.pid, device.product, device.class_name
        ),
    );

    let driver = driver_of(focus);
    report.push(
        "devices",
        "driver",
        "Device driver",
        if driver == "usbip-host" { "ok" } else { "warn" },
        if driver.is_empty() {
            "unbound".to_string()
        } else {
            driver
        },
    );

    let holders = holders_for(focus);
    if holders.is_empty() {
        report.push(
            "devices",
            "holders",
            "Holders",
            "ok",
            "no process holds the device node",
        );
    } else {
        let detail = holders
            .iter()
            .map(|(pid, command)| format!("PID {} ({})", pid, command))
            .collect::<Vec<_>>()
            .join("; ");
        report.push_suggestion(
            "devices",
            "holders",
            "Holders",
            "warn",
            detail,
            "stop hdc/adb (hdc kill server, adb kill-server) and retry",
        );
    }

    let processes = processes_matching(&["hdc", "adb"]);
    if processes.is_empty() {
        report.push(
            "devices",
            "processes",
            "hdc/adb processes",
            "ok",
            "none running",
        );
    } else {
        let detail = processes
            .iter()
            .map(|(pid, command)| format!("PID {pid} ({command})"))
            .collect::<Vec<_>>()
            .join("; ");
        report.push_suggestion(
            "devices",
            "processes",
            "hdc/adb processes",
            "warn",
            detail,
            "stop hdc/adb before export; they can reset the device",
        );
    }

    for (name, value) in [
        ("class", read_sysfs(focus, "bDeviceClass")),
        ("interfaces", interface_classes(focus)),
        ("power", read_sysfs(focus, "power/control")),
        ("authorized", read_sysfs(focus, "authorized")),
        ("devnum", read_sysfs(focus, "devnum")),
    ] {
        report.push(
            "devices",
            &format!("prop-{name}"),
            &format!("Device {name}"),
            "info",
            value,
        );
    }
}

fn export_test(report: &mut Report, cfg: &Config, busid: &str) {
    if !cfg!(target_os = "linux") {
        report.push(
            "export",
            "test",
            "Export test",
            "skip",
            "the bind test is only implemented on Linux",
        );
        return;
    }
    if !devices::is_admin() {
        report.push_suggestion(
            "export",
            "privilege",
            "Export test",
            "fail",
            "the bind test requires root",
            "run zusb-bridge diagnose as root (or with sudo)",
        );
        return;
    }

    let usbip = if cfg.usbip_exe.is_empty() {
        "usbip"
    } else {
        cfg.usbip_exe.as_str()
    };
    let devices = devices::list_devices();
    let Some(device) = devices.iter().find(|device| device.busid == busid) else {
        report.push(
            "export",
            "device",
            "Export test",
            "fail",
            format!("device {busid} not found"),
        );
        return;
    };
    if device.exported {
        report.push(
            "export",
            "state",
            "Export test",
            "info",
            "device is already exported; skipping the bind test",
        );
        return;
    }

    let initial_devnum = read_sysfs(busid, "devnum");
    let initial_driver = driver_of(busid);

    let (ok, output) = command_output(usbip, &["bind", "-b", busid]);
    report.push(
        "export",
        "bind",
        "usbip bind",
        if ok { "ok" } else { "fail" },
        output,
    );
    if !ok {
        let (fallback_ok, fallback_output) =
            command_output(usbip, &["bind", &format!("--busid={busid}")]);
        report.push(
            "export",
            "bind-fallback",
            "usbip bind (--busid=)",
            if fallback_ok { "ok" } else { "fail" },
            fallback_output,
        );
    }

    let mut final_driver = String::new();
    let mut final_devnum = String::new();
    let mut reenumerated = false;
    for _ in 0..20 {
        thread::sleep(Duration::from_millis(250));
        final_driver = driver_of(busid);
        final_devnum = read_sysfs(busid, "devnum");
        if final_driver == "usbip-host" {
            break;
        }
        if !initial_devnum.is_empty() && !final_devnum.is_empty() && final_devnum != initial_devnum {
            reenumerated = true;
        }
    }

    let (list_ok, list_output) = command_output(usbip, &["list", "-r", "localhost"]);
    let exported = final_driver == "usbip-host" && list_output.contains(busid);

    report.push(
        "export",
        "driver",
        "Driver after bind",
        if final_driver == "usbip-host" { "ok" } else { "fail" },
        format!(
            "driver={} devnum={} (initial driver={}, devnum={})",
            if final_driver.is_empty() { "-" } else { final_driver.as_str() },
            final_devnum,
            if initial_driver.is_empty() { "-" } else { initial_driver.as_str() },
            initial_devnum
        ),
    );
    report.push(
        "export",
        "list",
        "usbip list",
        if list_ok && exported { "ok" } else { "warn" },
        if list_output.is_empty() { "no output".to_string() } else { list_output },
    );

    let log = kernel_log(busid);
    report.push(
        "export",
        "kernel",
        "Kernel log",
        "info",
        if log.is_empty() { "no matching kernel log lines".to_string() } else { log.clone() },
    );

    if exported {
        let (unbind_ok, unbind_output) = command_output(usbip, &["unbind", "-b", busid]);
        report.push(
            "export",
            "restore",
            "Restore",
            if unbind_ok { "ok" } else { "warn" },
            if unbind_output.is_empty() {
                "device unbound after the test".to_string()
            } else {
                unbind_output
            },
        );
        report.push(
            "export",
            "result",
            "Export test result",
            "ok",
            "device stayed exported; USB/IP export is usable",
        );
    } else {
        let reenumerated = reenumerated || log.contains("USB disconnect");
        let suggestion = if reenumerated {
            "the device disconnects immediately after usbip-host binds (device-initiated reset). Try keeping hdc running with --force, use HDC TCP mode (hdc tmode port), or boot the device into fastboot/Loader mode."
        } else {
            "check the usbip bind output and kernel log; another process may hold the device."
        };
        report.push_suggestion(
            "export",
            "result",
            "Export test result",
            "fail",
            if reenumerated {
                "device re-enumerated after usbip-host bind"
            } else {
                "device did not stay exported"
            },
            suggestion,
        );
    }
}

fn command_output(program: &str, args: &[&str]) -> (bool, String) {
    match Command::new(program).args(args).output() {
        Ok(output) => {
            let mut text = String::new();
            text.push_str(&String::from_utf8_lossy(&output.stdout));
            text.push_str(&String::from_utf8_lossy(&output.stderr));
            (output.status.success(), text.trim().to_string())
        }
        Err(error) => (false, error.to_string()),
    }
}

fn read_sysfs(busid: &str, name: &str) -> String {
    fs::read_to_string(Path::new("/sys/bus/usb/devices").join(busid).join(name))
        .map(|value| value.trim().to_string())
        .unwrap_or_default()
}

fn driver_of(busid: &str) -> String {
    fs::read_link(Path::new("/sys/bus/usb/devices").join(busid).join("driver"))
        .ok()
        .and_then(|path| {
            path.file_name()
                .map(|name| name.to_string_lossy().to_string())
        })
        .unwrap_or_default()
}

fn interface_classes(busid: &str) -> String {
    let Ok(entries) = fs::read_dir(Path::new("/sys/bus/usb/devices").join(busid)) else {
        return "unknown".to_string();
    };
    let mut classes = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.contains(':') {
            continue;
        }
        let class = read_sysfs(&name, "bInterfaceClass");
        if !class.is_empty() {
            classes.push(class);
        }
    }
    if classes.is_empty() {
        "none".to_string()
    } else {
        classes.join(",")
    }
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

fn processes_matching(names: &[&str]) -> Vec<(u32, String)> {
    let mut result = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return result;
    };
    for entry in entries.flatten() {
        let pid = entry.file_name().to_string_lossy().to_string();
        if !pid.chars().all(|character| character.is_ascii_digit()) {
            continue;
        }
        let Ok(raw) = fs::read_to_string(format!("/proc/{pid}/cmdline")) else {
            continue;
        };
        let first = raw.split('\0').next().unwrap_or("");
        let program = Path::new(first)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if names.iter().any(|name| program.eq_ignore_ascii_case(name)) {
            result.push((pid.parse().unwrap_or(0), raw.replace('\0', " ")));
        }
    }
    result
}

fn kernel_log(busid: &str) -> String {
    let (ok, mut text) = command_output("dmesg", &[]);
    if !ok || text.is_empty() {
        let (_, journal) = command_output("journalctl", &["-k", "-n", "80", "--no-pager"]);
        text = journal;
    }
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| {
            line.contains(busid)
                || line.contains("usbip")
                || line.contains("disconnect")
                || line.contains("new high-speed")
        })
        .collect();
    lines
        .iter()
        .rev()
        .take(20)
        .rev()
        .copied()
        .collect::<Vec<_>>()
        .join("\n")
}

async fn network_checks(report: &mut Report, cfg: &Config) {
    let addresses = devices::local_addresses();
    let subnets = devices::local_subnets();
    report.push(
        "network",
        "addresses",
        "Local addresses",
        if addresses.is_empty() { "warn" } else { "ok" },
        format!(
            "addresses: {}; subnets: {}",
            addresses.join(", "),
            subnets
                .iter()
                .map(|(ip, mask)| format!("{ip}/{mask}"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    );

    let public = cfg.public_endpoint.trim();
    report.push(
        "network",
        "public-endpoint",
        "Public endpoint",
        if public.is_empty() { "info" } else { "ok" },
        if public.is_empty() {
            "not configured; LAN addresses will still be published".to_string()
        } else {
            public.to_string()
        },
    );

    let port = cfg.listen_port;
    let listening = TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(),
        Duration::from_millis(300),
    )
    .is_ok();
    report.push(
        "network",
        "listen",
        "WSS listener",
        if listening { "ok" } else { "info" },
        if listening {
            format!("127.0.0.1:{port} is listening")
        } else {
            format!("127.0.0.1:{port} is not listening (start the access side)")
        },
    );

    if cfg.signal_url.trim().is_empty() {
        report.push(
            "network",
            "signaling",
            "Cloudflare signaling",
            "info",
            "not configured",
        );
    } else {
        match signaling::fetch_info(cfg.signal_url.trim()).await {
            Ok(info) => report.push(
                "network",
                "signaling",
                "Cloudflare signaling",
                "ok",
                format!("reachable, salt length {}", info.salt.len()),
            ),
            Err(error) => report.push_suggestion(
                "network",
                "signaling",
                "Cloudflare signaling",
                "fail",
                error.to_string(),
                "check the Worker URL and network connectivity",
            ),
        }
    }

    if cfg.role == "use" {
        report.push(
            "network",
            "routes",
            "Route candidates",
            "skip",
            "not applicable for the use side",
        );
        return;
    }

    let state = AppState::new(cfg.clone());
    let endpoints = state.signal_endpoints();
    if endpoints.is_empty() {
        report.push(
            "network",
            "routes",
            "Route candidates",
            "warn",
            "no endpoints available",
        );
    } else {
        let candidates = endpoints
            .iter()
            .map(|(address, _)| address.clone())
            .collect::<Vec<_>>();
        let ranked = route::rank(candidates.clone(), &subnets).await;
        report.push(
            "network",
            "routes",
            "Route candidates",
            if ranked.is_empty() { "warn" } else { "ok" },
            format!(
                "candidates: {}; ranked: {}",
                candidates.join(", "),
                ranked.join(", ")
            ),
        );
    }
}

async fn update_checks(report: &mut Report) {
    match update::check().await {
        Ok(info) => report.push(
            "update",
            "github",
            "GitHub release",
            if info.update_available { "info" } else { "ok" },
            format!(
                "current {} latest {} ({})",
                info.current, info.latest, info.release_url
            ),
        ),
        Err(error) => report.push(
            "update",
            "github",
            "GitHub release",
            "warn",
            format!("check failed: {error}"),
        ),
    }
}

fn summarize(checks: &[Diagnostic]) -> Summary {
    let mut summary = Summary::default();
    for check in checks {
        match check.status.as_str() {
            "ok" => summary.ok += 1,
            "warn" => summary.warn += 1,
            "fail" => summary.fail += 1,
            "skip" => summary.skip += 1,
            _ => summary.info += 1,
        }
    }
    summary
}

pub fn print_report(report: &Report, json: bool) {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(report).unwrap_or_else(|error| error.to_string())
        );
        return;
    }

    println!("zusb-bridge {} diagnostic report", report.version);
    println!("Platform: {}", report.platform);
    println!("Generated (unix): {}", report.generated_at_unix);
    println!();

    let mut section = String::new();
    for check in &report.checks {
        if check.section != section {
            section = check.section.clone();
            println!("[{}]", section);
        }
        let icon = match check.status.as_str() {
            "ok" => "✓",
            "warn" => "!",
            "fail" => "✕",
            "skip" => "-",
            _ => "i",
        };
        println!("{icon} {}: {}", check.name, check.detail);
        if let Some(suggestion) = &check.suggestion {
            println!("  → {suggestion}");
        }
    }

    println!();
    println!(
        "Summary: {} ok, {} warn, {} fail, {} info, {} skip",
        report.summary.ok,
        report.summary.warn,
        report.summary.fail,
        report.summary.info,
        report.summary.skip
    );
}
