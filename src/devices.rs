use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use std::{fs, net::TcpStream, path::Path, process::Command, thread, time::Duration};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Holder {
    pub pid: u32,
    pub cmd: String,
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
}

const SYSFS: &str = "/sys/bus/usb/devices";
const CLASS_NAMES: &[(&str, &str)] = &[
    ("00", "composite"), ("01", "audio"), ("02", "comm"), ("03", "hid"),
    ("05", "physical"), ("06", "image"), ("07", "printer"), ("08", "storage"),
    ("09", "hub"), ("0a", "cdc-data"), ("0b", "smartcard"), ("0e", "video"),
    ("10", "audio-video"), ("ef", "miscellaneous"), ("fe", "application-specific"),
    ("ff", "vendor-specific"),
];

fn read_prop(busid: &str, name: &str) -> String {
    fs::read_to_string(Path::new(SYSFS).join(busid).join(name))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn driver_of(busid: &str) -> String {
    fs::read_link(Path::new(SYSFS).join(busid).join("driver"))
        .map(|p| p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default())
        .unwrap_or_default()
}

fn class_name(code: &str) -> String {
    CLASS_NAMES
        .iter()
        .find(|(k, _)| *k == code.to_lowercase())
        .map(|(_, v)| v.to_string())
        .unwrap_or_else(|| if code.is_empty() { "-".into() } else { code.to_string() })
}

pub fn list_devices() -> Vec<Device> {
    if !cfg!(target_os = "linux") || !Path::new(SYSFS).exists() {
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
        });
    }
    devices.sort_by(|a, b| a.busid.cmp(&b.busid));
    devices
}

pub fn device_holders(busid: &str) -> Vec<Holder> {
    if !cfg!(target_os = "linux") {
        return Vec::new();
    }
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
    fs::read_to_string("/proc/modules")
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

#[cfg(unix)]
extern "C" {
    #[link_name = "geteuid"]
    fn libc_geteuid() -> u32;
}

pub fn ensure_usbipd() -> Result<()> {
    if usbipd_running() {
        return Ok(());
    }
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
    if !cfg!(target_os = "linux") {
        bail!("Device export is only supported on Linux");
    }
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
    let (mut code, mut output) = run_usbip(&["bind", "-b", busid]);
    if code != 0 {
        let busid_arg = format!("--busid={}", busid);
        let (c2, o2) = run_usbip(&["bind", &busid_arg]);
        code = c2;
        output = o2;
    }
    if code != 0 {
        bail!("usbip bind failed: {}", output);
    }
    thread::sleep(Duration::from_millis(1500));
    let after = list_devices();
    if !after.iter().any(|d| d.busid == busid && d.exported) {
        bail!("Device re-enumerated after export (usually a local holder such as hdc/adb). Stop the holder and retry.");
    }
    Ok(after)
}

pub fn unexport_device(busid: &str) -> Result<Vec<Device>> {
    if !cfg!(target_os = "linux") {
        bail!("Device export is only supported on Linux");
    }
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
