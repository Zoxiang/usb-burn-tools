use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::{fs, path::PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    #[serde(default)]
    pub role: String,
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    #[serde(default)]
    pub access_address: String,
    #[serde(default)]
    pub signal_url: String,
    #[serde(default)]
    pub public_endpoint: String,
    #[serde(default = "default_usbip_exe")]
    pub usbip_exe: String,
    #[serde(default = "default_tunnel_port")]
    pub tunnel_port: u16,
    #[serde(default = "default_control_port")]
    pub control_port: u16,
}

fn default_listen_port() -> u16 { 9443 }
fn default_tunnel_port() -> u16 { 3240 }
fn default_control_port() -> u16 { 8322 }
fn default_usbip_exe() -> String {
    if cfg!(windows) { "usbip.exe".to_string() } else { "usbip".to_string() }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            role: String::new(),
            listen_port: default_listen_port(),
            access_address: String::new(),
            signal_url: String::new(),
            public_endpoint: String::new(),
            usbip_exe: default_usbip_exe(),
            tunnel_port: default_tunnel_port(),
            control_port: default_control_port(),
        }
    }
}

fn home_dir() -> PathBuf {
    std::env::var("HOME").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("."))
}

fn base_dir() -> PathBuf {
    if cfg!(windows) {
        std::env::var("APPDATA").map(PathBuf::from).unwrap_or_else(|_| home_dir().join("AppData/Roaming"))
    } else {
        std::env::var("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|_| home_dir().join(".config"))
    }
}

pub fn path() -> PathBuf {
    config_path()
}

fn config_path() -> PathBuf {
    if let Ok(path) = std::env::var("USB_BURN_CONFIG") {
        return PathBuf::from(path);
    }
    base_dir().join("zusb-bridge").join("config.json")
}

fn legacy_config_path() -> PathBuf {
    base_dir().join("usb-burn-tools").join("rust.json")
}

pub fn load() -> Config {
    fs::read_to_string(config_path())
        .or_else(|_| fs::read_to_string(legacy_config_path()))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save(cfg: &Config) -> Result<()> {
    let path = config_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, serde_json::to_string_pretty(cfg)?)?;
    Ok(())
}
