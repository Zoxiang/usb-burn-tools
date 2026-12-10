use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use std::{net::TcpStream, process::Command, thread, time::Duration};
#[cfg(target_os = "linux")]
use std::{fs, path::Path};
#[cfg(target_os = "windows")]
use std::{sync::Mutex as StdMutex, time::Instant};

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Holder {
    pub pid: u32,
    pub cmd: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Service {
    pub id: String,
    pub name: String,
    pub port: u16,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    pub busid: String,
    pub vid: String,
    pub pid: String,
    pub vendor: String,
    pub product: String,
    pub serial: String,
    pub class: String,
    #[serde(rename = "className")]
    pub class_name: String,
    pub speed: String,
    pub driver: String,
    pub exported: bool,
    #[serde(default)]
    pub warning: String,
}

#[cfg(target_os = "linux")]
const SYSFS: &str = "/sys/bus/usb/devices";
#[cfg(target_os = "linux")]
const CLASS_NAMES: &[(&str, &str)] = &[
    ("00", "composite"), ("01", "audio"), ("02", "comm"), ("03", "hid"),
    ("05", "physical"), ("06", "image"), ("07", "printer"), ("08", "storage"),
    ("09", "hub"), ("0a", "cdc-data"), ("0b", "smartcard"), ("0e", "video"),
    ("10", "audio-video"), ("ef", "miscellaneous"), ("fe", "application-specific"),
    ("ff", "vendor-specific"),
];

#[cfg(target_os = "windows")]
static LIST_CACHE: StdMutex<Option<(Instant, Vec<Device>)>> = StdMutex::new(None);
#[cfg(target_os = "windows")]
const LIST_CACHE_TTL: Duration = Duration::from_secs(3);

pub fn list_devices() -> Vec<Device> {
    #[cfg(target_os = "linux")]
    {
        list_linux()
    }
    #[cfg(target_os = "windows")]
    {
        // `usbipd list` spawns a process; cache briefly because the local UI
        // polls the status endpoint every two seconds.
        if let Ok(cache) = LIST_CACHE.lock() {
            if let Some((at, devices)) = cache.as_ref() {
                if at.elapsed() < LIST_CACHE_TTL {
                    return devices.clone();
                }
            }
        }
        let devices = list_windows();
        if let Ok(mut cache) = LIST_CACHE.lock() {
            *cache = Some((Instant::now(), devices.clone()));
        }
        devices
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Vec::new()
    }
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn invalidate_device_cache() {
    #[cfg(target_os = "windows")]
    {
        if let Ok(mut cache) = LIST_CACHE.lock() {
            *cache = None;
        }
    }
}

#[cfg(target_os = "linux")]
fn read_prop(busid: &str, name: &str) -> String {
    fs::read_to_string(Path::new(SYSFS).join(busid).join(name))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

#[cfg(target_os = "linux")]
fn driver_of(busid: &str) -> String {
    fs::read_link(Path::new(SYSFS).join(busid).join("driver"))
        .map(|p| p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default())
        .unwrap_or_default()
}

#[cfg(target_os = "linux")]
fn class_name(code: &str) -> String {
    CLASS_NAMES
        .iter()
        .find(|(k, _)| *k == code.to_lowercase())
        .map(|(_, v)| v.to_string())
        .unwrap_or_else(|| if code.is_empty() { "-".into() } else { code.to_string() })
}

#[cfg(target_os = "linux")]
fn list_linux() -> Vec<Device> {
    if !Path::new(SYSFS).exists() {
        return Vec::new();
    }
    let mut devices = Vec::new();
    let entries = match fs::read_dir(SYSFS) {
        Ok(e) => e,
        Err(_) => return devices,
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.contains(':') {
            continue;
        }
        let class = read_prop(&name, "bDeviceClass");
        if class == "09" {
            continue;
        }
        let driver = driver_of(&name);
        devices.push(Device {
            busid: name.clone(),
            vid: read_prop(&name, "idVendor"),
            pid: read_prop(&name, "idProduct"),
            vendor: read_prop(&name, "manufacturer"),
            product: read_prop(&name, "product"),
            serial: read_prop(&name, "serial"),
            class: class.clone(),
            class_name: class_name(&class),
            speed: read_prop(&name, "speed"),
            exported: driver == "usbip-host",
            driver,
            warning: String::new(),
        });
    }
    devices.sort_by(|a, b| a.busid.cmp(&b.busid));
    devices
}

#[cfg(target_os = "windows")]
fn usbipd_exe() -> String {
    std::env::var("ZUSB_USBIPD").unwrap_or_else(|_| "usbipd".to_string())
}

#[cfg(target_os = "windows")]
fn list_windows() -> Vec<Device> {
    match Command::new(usbipd_exe()).arg("list").output() {
        Ok(output) => parse_usbipd_list(&String::from_utf8_lossy(&output.stdout)),
        Err(_) => Vec::new(),
    }
}

#[cfg(any(target_os = "windows", test))]
/// Parse the table printed by `usbipd list`.
///
/// Only the `Connected:` section is used. Rows look like:
/// `1-3    046d:c077  Logitech USB Optical Mouse   Not shared`
/// State may be `Not shared`, `Shared`, or `Attached`.
pub fn parse_usbipd_list(output: &str) -> Vec<Device> {
    let mut devices = Vec::new();
    let mut connected = false;
    for line in output.lines() {
        let line = line.trim_end();
        let trimmed = line.trim().trim_start_matches('\u{feff}');
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("connected:") {
            connected = true;
            continue;
        }
        if lower.starts_with("persisted:") {
            connected = false;
            continue;
        }
        if !connected || trimmed.is_empty() || lower.starts_with("busid") {
            continue;
        }

        let normalized = line.replace('\t', "  ");
        let columns: Vec<&str> = normalized
            .split("  ")
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .collect();
        if columns.len() < 4 {
            continue;
        }
        let state = columns[columns.len() - 1].to_ascii_lowercase();
        let shared = state.starts_with("shared") || state.starts_with("attached");
        let not_shared = state.starts_with("not shared") || state.starts_with("allowed");
        if !shared && !not_shared {
            continue;
        }
        let Some((vid, pid)) = columns[1].split_once(':') else {
            continue;
        };
        if vid.len() != 4
            || pid.len() != 4
            || !vid.bytes().all(|b| b.is_ascii_hexdigit())
            || !pid.bytes().all(|b| b.is_ascii_hexdigit())
        {
            continue;
        }
        devices.push(Device {
            busid: columns[0].to_string(),
            vid: vid.to_ascii_lowercase(),
            pid: pid.to_ascii_lowercase(),
            vendor: String::new(),
            product: columns[2..columns.len() - 1].join(" "),
            serial: String::new(),
            class: String::new(),
            class_name: "usb".into(),
            speed: String::new(),
            driver: String::new(),
            exported: shared,
            warning: String::new(),
        });
    }
    devices.sort_by(|a, b| a.busid.cmp(&b.busid));
    devices
}

#[cfg(target_os = "linux")]
pub fn device_holders(busid: &str) -> Vec<Holder> {
    let base = Path::new(SYSFS).join(busid);
    let busnum = match fs::read_to_string(base.join("busnum")) {
        Ok(s) => s.trim().parse::<u32>().unwrap_or(0),
        Err(_) => return Vec::new(),
    };
    let devnum = match fs::read_to_string(base.join("devnum")) {
        Ok(s) => s.trim().parse::<u32>().unwrap_or(0),
        Err(_) => return Vec::new(),
    };
    let node = format!("/dev/bus/usb/{:03}/{:03}", busnum, devnum);
    let mut holders = Vec::new();
    let entries = match fs::read_dir("/proc") {
        Ok(e) => e,
        Err(_) => return holders,
    };
    for entry in entries.flatten() {
        let pid = entry.file_name().to_string_lossy().to_string();
        if !pid.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let fd_dir = Path::new("/proc").join(&pid).join("fd");
        let fds = match fs::read_dir(&fd_dir) {
            Ok(f) => f,
            Err(_) => continue,
        };
        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path()) {
                if target.to_string_lossy() == node {
                    let cmd = fs::read_to_string(Path::new("/proc").join(&pid).join("cmdline"))
                        .map(|s| s.replace('\0', " ").trim().to_string())
                        .unwrap_or_default();
                    holders.push(Holder { pid: pid.parse().unwrap_or(0), cmd });
                    break;
                }
            }
        }
    }
    holders
}

pub fn vhci_loaded() -> bool {
    if !cfg!(target_os = "linux") {
        return true;
    }
    std::fs::read_to_string("/proc/modules")
        .map(|s| s.lines().any(|l| l.starts_with("vhci_hcd")))
        .unwrap_or(false)
}

pub fn usbipd_running() -> bool {
    TcpStream::connect_timeout(&"127.0.0.1:3240".parse().unwrap(), Duration::from_millis(800)).is_ok()
}

pub fn is_root() -> bool {
    #[cfg(unix)]
    {
        // Safe: geteuid does not fail on Linux.
        unsafe { libc_geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// True when the current process can export devices (root on Linux,
/// administrator on Windows).
pub fn is_admin() -> bool {
    #[cfg(unix)]
    {
        is_root()
    }
    #[cfg(windows)]
    {
        if Command::new("net")
            .args(["session"])
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
        {
            return true;
        }
        // `net session` can fail when the Server service is disabled; fall back
        // to the Administrators group SID (S-1-5-32-544).
        Command::new("whoami")
            .args(["/groups"])
            .output()
            .map(|output| String::from_utf8_lossy(&output.stdout).contains("S-1-5-32-544"))
            .unwrap_or(false)
    }
    #[cfg(not(any(unix, windows)))]
    {
        true
    }
}

#[cfg(unix)]
extern "C" {
    #[link_name = "geteuid"]
    fn libc_geteuid() -> u32;
}

#[cfg(target_os = "windows")]
pub fn usbipd_available() -> bool {
    Command::new(usbipd_exe()).arg("--version").output().is_ok()
}

#[cfg(not(target_os = "windows"))]
pub fn usbipd_available() -> bool {
    false
}

pub fn ensure_usbipd() -> Result<()> {
    if usbipd_running() {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        ensure_usbipd_linux()
    }
    #[cfg(target_os = "windows")]
    {
        ensure_usbipd_windows()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        bail!("usbipd is not supported on this platform")
    }
}

#[cfg(target_os = "linux")]
fn ensure_usbipd_linux() -> Result<()> {
    if !is_root() {
        bail!("usbipd is not running and the client is not root; run as root or install usbipd");
    }
    let _child = Command::new("usbipd").arg("-4").spawn()?;
    for _ in 0..20 {
        if usbipd_running() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(250));
    }
    bail!("usbipd failed to start on 3240")
}

#[cfg(target_os = "windows")]
fn ensure_usbipd_windows() -> Result<()> {
    if !usbipd_available() {
        bail!(
            "usbipd-win is not installed or not on PATH; install it from https://github.com/dorssel/usbipd-win"
        );
    }
    if is_admin() {
        let _ = Command::new("sc").args(["start", "usbipd"]).output();
    }
    for _ in 0..20 {
        if usbipd_running() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(250));
    }
    bail!("usbipd-win service is not listening on 127.0.0.1:3240; start the 'usbipd' service or reinstall usbipd-win")
}

#[cfg(target_os = "linux")]
fn run_usbip(args: &[&str]) -> (i32, String) {
    match Command::new("usbip").args(args).output() {
        Ok(out) => {
            let mut text = String::new();
            text.push_str(&String::from_utf8_lossy(&out.stdout));
            text.push_str(&String::from_utf8_lossy(&out.stderr));
            (out.status.code().unwrap_or(1), text.trim().to_string())
        }
        Err(err) => (127, err.to_string()),
    }
}

pub fn export_device(busid: &str, force: bool) -> Result<Vec<Device>> {
    #[cfg(target_os = "linux")]
    {
        export_linux(busid, force)
    }
    #[cfg(target_os = "windows")]
    {
        export_windows(busid, force)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (busid, force);
        bail!("Device export is not supported on this platform")
    }
}

#[cfg(target_os = "linux")]
fn export_linux(busid: &str, force: bool) -> Result<Vec<Device>> {
    if !is_root() {
        bail!("Exporting devices requires root (usbip bind)");
    }
    let devices = list_devices();
    let dev = devices
        .iter()
        .find(|d| d.busid == busid)
        .ok_or_else(|| anyhow!("Device {} not found", busid))?;
    if dev.exported {
        return Ok(devices);
    }
    let holders = device_holders(busid);
    if !holders.is_empty() && !force {
        let detail = holders
            .iter()
            .map(|h| format!("PID {} ({})", h.pid, h.cmd))
            .collect::<Vec<_>>()
            .join("; ");
        bail!("Device is held by a local process and will reset after export: {}. Stop it (e.g. hdc kill) or use force.", detail);
    }
    if (dev.class == "03" || dev.class == "08") && !force {
        bail!("{} devices are not exported by default (affects server keyboard/storage); use force", dev.class_name);
    }
    ensure_usbipd()?;
    let target = (dev.vid.clone(), dev.pid.clone(), dev.serial.clone());
    let mut busid = busid.to_string();
    let mut last_output = String::new();
    for attempt in 0..3 {
        if attempt > 0 {
            // A bind can reset the device and change its busid. Re-find it by
            // VID:PID/serial before binding again.
            let devices = list_devices();
            let current = devices
                .iter()
                .find(|device| device.busid == busid && !device.exported)
                .or_else(|| {
                    devices.iter().find(|device| {
                        !device.exported
                            && device.vid == target.0
                            && device.pid == target.1
                            && device.serial == target.2
                    })
                });
            let Some(current) = current else {
                break;
            };
            busid = current.busid.clone();
        }
        // The generic "usb" driver can keep a device attached after a failed
        // bind; release it before asking usbip-host to take over.
        let _ = std::fs::write("/sys/bus/usb/drivers/usb/unbind", &busid);
        let (mut code, mut output) = run_usbip(&["bind", "-b", &busid]);
        if code != 0 {
            let busid_arg = format!("--busid={}", busid);
            let (c2, o2) = run_usbip(&["bind", &busid_arg]);
            code = c2;
            output = o2;
        }
        last_output = output;
        if code != 0 {
            break;
        }
        thread::sleep(Duration::from_millis(1500));
        let after = list_devices();
        if after.iter().any(|device| {
            device.exported
                && (device.busid == busid
                    || (device.vid == target.0
                        && device.pid == target.1
                        && device.serial == target.2))
        }) {
            return Ok(after);
        }
    }
    bail!(
        "Device did not stay exported after usbip bind. It may be reset by a local holder (adb/hdc) or not support USB/IP export. Stop adb/hdc (adb kill-server, hdc kill) and retry. Last usbip output: {}",
        last_output
    )
}

#[cfg(target_os = "windows")]
fn export_windows(busid: &str, force: bool) -> Result<Vec<Device>> {
    let devices = list_devices();
    let dev = devices
        .iter()
        .find(|d| d.busid == busid)
        .ok_or_else(|| anyhow!("Device {busid} not found"))?;
    if dev.exported {
        return Ok(devices);
    }
    ensure_usbipd()?;
    let mut command = Command::new(usbipd_exe());
    command.arg("bind").arg("--busid").arg(busid);
    if force {
        command.arg("--force");
    }
    let output = command.output()?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
    .trim()
    .to_string();
    if !output.status.success() {
        bail!(
            "usbipd bind failed: {}",
            if text.is_empty() {
                "the device may be in use or not bindable".to_string()
            } else {
                text
            }
        );
    }
    let reboot_warning = text.to_ascii_lowercase().contains("reboot");
    thread::sleep(Duration::from_millis(500));
    invalidate_device_cache();
    let mut after = list_devices();
    if reboot_warning {
        if let Some(device) = after.iter_mut().find(|device| device.busid == busid) {
            device.warning =
                "usbipd reports that a Windows reboot may be required before the change takes effect"
                    .into();
        }
    }
    Ok(after)
}

pub fn unexport_device(busid: &str) -> Result<Vec<Device>> {
    #[cfg(target_os = "linux")]
    {
        unexport_linux(busid)
    }
    #[cfg(target_os = "windows")]
    {
        unexport_windows(busid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = busid;
        bail!("Device export is not supported on this platform")
    }
}

#[cfg(target_os = "linux")]
fn unexport_linux(busid: &str) -> Result<Vec<Device>> {
    let devices = list_devices();
    let dev = devices
        .iter()
        .find(|d| d.busid == busid)
        .ok_or_else(|| anyhow!("Device {} not found", busid))?;
    if !dev.exported {
        return Ok(devices);
    }
    let (mut code, mut output) = run_usbip(&["unbind", "-b", busid]);
    if code != 0 {
        let busid_arg = format!("--busid={}", busid);
        let (c2, o2) = run_usbip(&["unbind", &busid_arg]);
        code = c2;
        output = o2;
    }
    if code != 0 {
        bail!("usbip unbind failed (device may be in use): {}", output);
    }
    Ok(list_devices())
}

#[cfg(target_os = "windows")]
fn unexport_windows(busid: &str) -> Result<Vec<Device>> {
    let devices = list_devices();
    let dev = devices
        .iter()
        .find(|d| d.busid == busid)
        .ok_or_else(|| anyhow!("Device {busid} not found"))?;
    if !dev.exported {
        return Ok(devices);
    }
    ensure_usbipd()?;
    let output = Command::new(usbipd_exe())
        .arg("unbind")
        .arg("--busid")
        .arg(busid)
        .output()?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
    .trim()
    .to_string();
    if !output.status.success() {
        bail!(
            "usbipd unbind failed (device may be in use): {}",
            if text.is_empty() { "no output".to_string() } else { text }
        );
    }
    let reboot_warning = text.to_ascii_lowercase().contains("reboot");
    invalidate_device_cache();
    let mut after = list_devices();
    if reboot_warning {
        if let Some(device) = after.iter_mut().find(|device| device.busid == busid) {
            device.warning =
                "usbipd reports that a Windows reboot may be required to finish restoring the device driver"
                    .into();
        }
    }
    Ok(after)
}

/// Local IPv4 addresses and their netmasks, excluding loopback.
pub fn local_subnets() -> Vec<(std::net::Ipv4Addr, std::net::Ipv4Addr)> {
    let mut result = Vec::new();
    if let Ok(interfaces) = if_addrs::get_if_addrs() {
        for iface in interfaces {
            if iface.is_loopback() {
                continue;
            }
            if let if_addrs::IfAddr::V4(v4) = iface.addr {
                if !v4.netmask.is_unspecified() {
                    result.push((v4.ip, v4.netmask));
                }
            }
        }
    }
    result.sort();
    result.dedup();
    result
}

/// Debug services listening on the access side that can be shared at the
/// protocol level (HDC/ADB) instead of exporting the USB device.
pub fn services() -> Vec<Service> {
    let mut services = Vec::new();
    if port_open(8710) {
        services.push(Service {
            id: "hdc".to_string(),
            name: "HDC Server".to_string(),
            port: 8710,
            description: "OpenHarmony HDC server (OHOS_HDC_SERVER_PORT)".to_string(),
        });
    }
    if port_open(5037) {
        services.push(Service {
            id: "adb".to_string(),
            name: "ADB Server".to_string(),
            port: 5037,
            description: "Android Debug Bridge server (ANDROID_ADB_SERVER_PORT)".to_string(),
        });
    }
    services
}

fn port_open(port: u16) -> bool {
    TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(),
        Duration::from_millis(200),
    )
    .is_ok()
}

pub fn local_addresses() -> Vec<String> {
    let mut result = Vec::new();
    if let Ok(interfaces) = if_addrs::get_if_addrs() {
        for iface in interfaces {
            let loopback = iface.is_loopback();
            if let if_addrs::IfAddr::V4(v4) = iface.addr {
                if !loopback {
                    result.push(v4.ip.to_string());
                }
            }
        }
    }
    result.sort();
    result.dedup();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_usbipd_list_connected_and_states() {
        let output = "\r\nConnected:\r\nBUSID  VID:PID    DEVICE                                                        STATE\r\n1-3    046d:c077  Logitech USB Optical Mouse                                     Not shared\r\n1-5    8087:0029  Intel(R) Wireless Bluetooth(R)                                Shared\r\n1-8    18d1:d00d  Android                                                        Attached
1-9    1234:5678  Allowed Device                                                 Allowed\r\n\r\nPersisted:\r\nGUID                                  DEVICE\r\n";
        let devices = parse_usbipd_list(output);
        assert_eq!(devices.len(), 4);
        assert_eq!(devices[0].busid, "1-3");
        assert_eq!(devices[0].vid, "046d");
        assert_eq!(devices[0].pid, "c077");
        assert_eq!(devices[0].product, "Logitech USB Optical Mouse");
        assert!(!devices[0].exported);
        assert!(devices[1].exported);
        assert!(devices[2].exported);
        assert_eq!(devices[2].product, "Android");
        assert!(!devices[3].exported);
        assert_eq!(devices[3].product, "Allowed Device");
    }

    #[test]
    fn parse_usbipd_list_ignores_malformed_rows() {
        let output = "Connected:\nBUSID  VID:PID  DEVICE  STATE\nbad line\n1-2  1234  Device  Shared\n";
        assert!(parse_usbipd_list(output).is_empty());
    }
}
