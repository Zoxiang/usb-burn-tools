use crate::{
    config::Config,
    devices::Device,
    state::{AppState, LogEntry, Status},
    update::UpdateCheck,
};
use anyhow::{anyhow, Result};
use eframe::egui;
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    net::TcpStream,
    sync::{mpsc, Arc, Mutex as StdMutex},
    time::Duration,
};
use tokio::sync::Mutex;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Access,
    Use,
    Logs,
    Settings,
    Update,
}

enum Action {
    RefreshCode,
    RefreshDevices,
    StartAccess,
    StopAccess,
    Share {
        busid: String,
        shared: bool,
        force: bool,
    },
    Pair {
        address: String,
        code: String,
        signal_url: String,
    },
    TestAccess {
        address: String,
    },
    Attach(String),
    Detach(String),
    StartService(String),
    StopService(String),
    Ports,
    SaveConfig(Config),
    CheckUpdate,
    InstallUpdate,
}

enum UiEvent {
    Status(Box<Status>),
    Logs(Vec<LogEntry>),
    ActionResult {
        label: String,
        result: Result<Value, String>,
    },
    Offline,
}

pub fn run(cfg: Config, port: u16) -> Result<()> {
    if http_json(port, "GET", "/api/status", None, 1).is_err() {
        let shared = Arc::new(Mutex::new(AppState::new(cfg.clone())));
        let server_shared = shared.clone();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("failed to build the control API runtime");
            if let Err(error) = runtime.block_on(crate::http::serve(server_shared, port, false)) {
                eprintln!("[gui] control API error: {error}");
            }
        });
        for _ in 0..50 {
            if http_json(port, "GET", "/api/status", None, 1).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1000.0, 680.0])
            .with_min_inner_size([820.0, 520.0]),
        ..Default::default()
    };
    eframe::run_native(
        "zusb-bridge",
        options,
        Box::new(|cc| Ok(Box::new(GuiApp::new(cc, port, cfg)))),
    )
    .map_err(|error| anyhow!("{error}"))
}

struct GuiApp {
    port: u16,
    sender: mpsc::Sender<UiEvent>,
    receiver: StdMutex<mpsc::Receiver<UiEvent>>,
    status: Option<Status>,
    devices: Vec<Device>,
    logs: Vec<LogEntry>,
    config: Config,
    update: Option<UpdateCheck>,
    tab: Tab,
    busy: Option<String>,
    notice: Option<String>,
    error: Option<String>,
    force: bool,
    access_address: String,
    pair_code: String,
    signal_url: String,
    detach_port: String,
    ports_output: String,
}

impl GuiApp {
    fn new(cc: &eframe::CreationContext<'_>, port: u16, cfg: Config) -> Self {
        install_fonts(&cc.egui_ctx);
        let (sender, receiver) = mpsc::channel();
        let status = fetch_status(port);
        let devices = fetch_devices(port);
        let logs = fetch_logs(port);
        let config = fetch_config(port).unwrap_or(cfg);
        let tab = if config.role == "use" {
            Tab::Use
        } else {
            Tab::Access
        };
        let signal_url = config.signal_url.clone();
        let access_address = config.access_address.clone();
        let poll_sender = sender.clone();
        std::thread::spawn(move || poller(port, poll_sender));

        Self {
            port,
            sender,
            receiver: StdMutex::new(receiver),
            status,
            devices,
            logs,
            config,
            update: None,
            tab,
            busy: None,
            notice: None,
            error: None,
            force: false,
            access_address,
            pair_code: String::new(),
            signal_url,
            detach_port: String::new(),
            ports_output: String::new(),
        }
    }

    fn spawn_action(&mut self, label: &str, action: Action) {
        if self.busy.is_some() {
            return;
        }
        let label = label.to_string();
        self.busy = Some(label.clone());
        self.notice = None;
        self.error = None;
        let sender = self.sender.clone();
        let port = self.port;
        std::thread::spawn(move || {
            let result = perform_action(port, action);
            let _ = sender.send(UiEvent::ActionResult { label, result });
        });
    }

    fn drain_events(&mut self) {
        let receiver = self.receiver.lock().unwrap();
        for event in receiver.try_iter() {
            match event {
                UiEvent::Status(status) => {
                    if matches!(self.error.as_deref(), Some("无法连接本地控制 API")) {
                        self.error = None;
                    }
                    self.devices = status.access_devices.clone();
                    self.status = Some(*status);
                }
                UiEvent::Logs(logs) => self.logs = logs,
                UiEvent::ActionResult { label, result } => {
                    self.busy = None;
                    match result {
                        Ok(value) => {
                            if let Some(update) = value
                                .get("update")
                                .cloned()
                                .and_then(|value| serde_json::from_value::<UpdateCheck>(value).ok())
                            {
                                self.update = Some(update);
                            }
                            if let Some(devices) = value
                                .get("devices")
                                .cloned()
                                .and_then(|value| serde_json::from_value::<Vec<Device>>(value).ok())
                            {
                                self.devices = devices;
                            }
                            if let Some(config) = value
                                .get("config")
                                .cloned()
                                .and_then(|value| serde_json::from_value::<Config>(value).ok())
                            {
                                self.config = config;
                            }
                            if let Some(output) = value.get("output").and_then(|value| value.as_str()) {
                                self.ports_output = output.to_string();
                            }
                            if let Some(port) = value.get("localPort").and_then(|value| value.as_u64()) {
                                let id = value.get("id").and_then(|value| value.as_str()).unwrap_or("");
                                self.notice = Some(match id {
                                    "hdc" => format!(
                                        "HDC 服务已启动: 127.0.0.1:{port}，设置 OHOS_HDC_SERVER_PORT={port}"
                                    ),
                                    "adb" => format!(
                                        "ADB 服务已启动: 127.0.0.1:{port}，设置 ANDROID_ADB_SERVER_PORT={port}"
                                    ),
                                    _ => format!("服务已启动: 127.0.0.1:{port}"),
                                });
                                continue;
                            }
                            if value.get("restartRequired").and_then(|value| value.as_bool()) == Some(true) {
                                self.notice = Some("更新已安装，请重启程序".to_string());
                                continue;
                            }
                            self.notice = Some(
                                value
                                    .get("address")
                                    .and_then(|value| value.as_str())
                                    .map(|address| format!("接入端可达: {address}"))
                                    .unwrap_or(label),
                            );
                        }
                        Err(error) => self.error = Some(error),
                    }
                }
                UiEvent::Offline => {
                    self.error = Some("无法连接本地控制 API".to_string());
                }
            }
        }
    }

    fn draw(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("header").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("zusb-bridge");
                ui.label("原生界面");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if let Some(busy) = &self.busy {
                        ui.spinner();
                        ui.label(busy);
                    } else if let Some(status) = &self.status {
                        let (text, color) = if status.access_running {
                            ("接入端运行中", egui::Color32::GREEN)
                        } else if status.use_paired {
                            ("已连接", egui::Color32::GREEN)
                        } else {
                            ("未启动", egui::Color32::GRAY)
                        };
                        ui.colored_label(color, text);
                    }
                });
            });
            ui.horizontal(|ui| {
                for (tab, label) in [
                    (Tab::Access, "接入端"),
                    (Tab::Use, "使用端"),
                    (Tab::Logs, "日志"),
                    (Tab::Settings, "设置"),
                    (Tab::Update, "更新"),
                ] {
                    if ui.selectable_label(self.tab == tab, label).clicked() {
                        self.tab = tab;
                    }
                }
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            if let Some(error) = &self.error {
                ui.colored_label(egui::Color32::RED, error);
            }
            if let Some(notice) = &self.notice {
                ui.colored_label(egui::Color32::GREEN, notice);
            }
            ui.separator();
            match self.tab {
                Tab::Access => self.access_view(ui),
                Tab::Use => self.use_view(ui),
                Tab::Logs => self.logs_view(ui),
                Tab::Settings => self.settings_view(ui),
                Tab::Update => self.update_view(ui),
            }
        });
    }

    fn access_view(&mut self, ui: &mut egui::Ui) {
        let status = self.status.clone();
        let running = status.as_ref().map(|status| status.access_running).unwrap_or(false);
        if !running {
            if ui.button("启动接入端").clicked() {
                self.spawn_action("启动接入端", Action::StartAccess);
            }
        } else if let Some(status) = status {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label("配对码:");
                    ui.monospace(status.pairing_code.as_str());
                    if ui.small_button("复制").clicked() {
                        ui.ctx().copy_text(status.pairing_code.clone());
                    }
                    if ui.small_button("刷新").clicked() {
                        self.spawn_action("刷新配对码", Action::RefreshCode);
                    }
                });
                ui.label(format!("监听: wss://0.0.0.0:{}/ws", status.listen_port));
                ui.label(format!(
                    "地址: {}",
                    status
                        .addresses
                        .iter()
                        .map(|ip| format!("{ip}:{}", status.listen_port))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
                if !status.signal_url.is_empty() {
                    ui.label(format!(
                        "Cloudflare 信令: {} ({})",
                        status.signal_state, status.signal_endpoint
                    ));
                }
            });
        }

        ui.horizontal(|ui| {
            if ui.button("刷新设备").clicked() {
                self.spawn_action("刷新设备", Action::RefreshDevices);
            }
            ui.checkbox(&mut self.force, "强制共享（设备被占用时）");
        });

        let mut toggles = Vec::new();
        egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
            egui::Grid::new("access-devices")
                .striped(true)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label("共享");
                    ui.label("设备");
                    ui.label("BusId");
                    ui.label("VID:PID");
                    ui.label("状态");
                    ui.end_row();
                    for device in &self.devices {
                        let mut checked = device.exported;
                        if ui.checkbox(&mut checked, "").changed() {
                            toggles.push((device.busid.clone(), checked));
                        }
                        ui.label(if device.product.is_empty() {
                            device.vendor.as_str()
                        } else {
                            device.product.as_str()
                        });
                        ui.monospace(device.busid.as_str());
                        ui.monospace(format!("{}:{}", device.vid, device.pid));
                        ui.label(if device.exported { "已共享" } else { "未共享" });
                        ui.end_row();
                    }
                });
        });
        for (busid, shared) in toggles {
            self.spawn_action(
                if shared { "共享设备" } else { "取消共享" },
                Action::Share {
                    busid,
                    shared,
                    force: self.force,
                },
            );
        }

        if running && ui.button("停止接入端").clicked() {
            self.spawn_action("停止接入端", Action::StopAccess);
        }
    }

    fn use_view(&mut self, ui: &mut egui::Ui) {
        ui.label("接入端地址（IP:端口）");
        ui.add(
            egui::TextEdit::singleline(&mut self.access_address).desired_width(360.0),
        );
        ui.label("Cloudflare 信令 URL（可选）");
        ui.add(egui::TextEdit::singleline(&mut self.signal_url).desired_width(360.0));
        ui.label("配对码（8 位）");
        ui.add(egui::TextEdit::singleline(&mut self.pair_code).desired_width(160.0));
        ui.horizontal(|ui| {
            if ui.button("配对").clicked() {
                self.spawn_action(
                    "配对",
                    Action::Pair {
                        address: self.access_address.clone(),
                        code: self.pair_code.clone(),
                        signal_url: self.signal_url.clone(),
                    },
                );
            }
            if ui.button("测试连接").clicked() {
                self.spawn_action(
                    "测试连接",
                    Action::TestAccess {
                        address: self.access_address.clone(),
                    },
                );
            }
        });

        let paired = self.status.as_ref().map(|status| status.use_paired).unwrap_or(false);
        if paired {
            let devices = self
                .status
                .as_ref()
                .map(|status| status.use_devices.clone())
                .unwrap_or_default();
            ui.separator();
            ui.heading("共享设备");
            let mut attach = None;
            egui::ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                egui::Grid::new("use-devices")
                    .striped(true)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("设备");
                        ui.label("BusId");
                        ui.label("VID:PID");
                        ui.label("操作");
                        ui.end_row();
                        for device in &devices {
                            ui.label(if device.product.is_empty() {
                                device.vendor.as_str()
                            } else {
                                device.product.as_str()
                            });
                            ui.monospace(device.busid.as_str());
                            ui.monospace(format!("{}:{}", device.vid, device.pid));
                            if ui.small_button("连接").clicked() {
                                attach = Some(device.busid.clone());
                            }
                            ui.end_row();
                        }
                    });
            });
            if let Some(busid) = attach {
                self.spawn_action("连接设备", Action::Attach(busid));
            }
            ui.separator();
            ui.horizontal(|ui| {
                ui.label("已连接端口:");
                ui.add(egui::TextEdit::singleline(&mut self.detach_port).desired_width(80.0));
                if ui.button("断开").clicked() {
                    self.spawn_action("断开端口", Action::Detach(self.detach_port.clone()));
                }
                if ui.button("刷新端口").clicked() {
                    self.spawn_action("刷新端口", Action::Ports);
                }
            });
            if !self.ports_output.is_empty() {
                ui.add(
                    egui::TextEdit::multiline(&mut self.ports_output)
                        .desired_width(f32::INFINITY)
                        .desired_rows(6)
                        .font(egui::TextStyle::Monospace)
                        .interactive(false),
                );
            }

            let services = self
                .status
                .as_ref()
                .map(|status| status.use_services.clone())
                .unwrap_or_default();
            let tunnels = self
                .status
                .as_ref()
                .map(|status| status.service_tunnels.clone())
                .unwrap_or_default();
            if !services.is_empty() {
                ui.separator();
                ui.heading("调试服务");
                let mut service_action = None;
                for service in &services {
                    let running = tunnels.iter().find(|tunnel| tunnel.id == service.id);
                    ui.horizontal(|ui| {
                        ui.label(format!("{} ({})", service.name, service.port));
                        if let Some(tunnel) = running {
                            ui.label(format!("本地 127.0.0.1:{}", tunnel.local_port));
                            if ui.small_button("停止").clicked() {
                                service_action = Some(Action::StopService(service.id.clone()));
                            }
                        } else if ui.small_button("启动").clicked() {
                            service_action = Some(Action::StartService(service.id.clone()));
                        }
                    });
                    if let Some(tunnel) = running {
                        ui.label(format!(
                            "设置 {}={}",
                            if service.id == "hdc" {
                                "OHOS_HDC_SERVER_PORT"
                            } else {
                                "ANDROID_ADB_SERVER_PORT"
                            },
                            tunnel.local_port
                        ));
                    }
                }
                if let Some(action) = service_action {
                    self.spawn_action("服务操作", action);
                }
            }
        }
    }

    fn logs_view(&mut self, ui: &mut egui::Ui) {
        let mut text = String::new();
        for log in &self.logs {
            text.push_str(&format!("[{}] [{}] {}\n", log.ts, log.level, log.message));
        }
        ui.add(
            egui::TextEdit::multiline(&mut text)
                .desired_width(f32::INFINITY)
                .desired_rows(24)
                .font(egui::TextStyle::Monospace)
                .interactive(false),
        );
    }

    fn settings_view(&mut self, ui: &mut egui::Ui) {
        egui::Grid::new("settings")
            .num_columns(2)
            .spacing([12.0, 8.0])
            .show(ui, |ui| {
                ui.label("角色");
                let role_label = match self.config.role.as_str() {
                    "access" => "设备接入端",
                    "use" => "设备使用端",
                    _ => "未选择",
                };
                egui::ComboBox::from_id_salt("role")
                    .selected_text(role_label)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.config.role, String::new(), "未选择");
                        ui.selectable_value(
                            &mut self.config.role,
                            "access".to_string(),
                            "设备接入端",
                        );
                        ui.selectable_value(&mut self.config.role, "use".to_string(), "设备使用端");
                    });
                ui.end_row();

                ui.label("监听端口");
                ui.add(egui::DragValue::new(&mut self.config.listen_port).range(1..=65535));
                ui.end_row();
                ui.label("接入端地址");
                ui.add(
                    egui::TextEdit::singleline(&mut self.config.access_address)
                        .desired_width(320.0),
                );
                ui.end_row();
                ui.label("Cloudflare 信令 URL");
                ui.add(
                    egui::TextEdit::singleline(&mut self.config.signal_url).desired_width(320.0),
                );
                ui.end_row();
                ui.label("对外发布地址");
                ui.add(
                    egui::TextEdit::singleline(&mut self.config.public_endpoint)
                        .desired_width(320.0),
                );
                ui.end_row();
                ui.label("usbip 路径");
                ui.add(
                    egui::TextEdit::singleline(&mut self.config.usbip_exe).desired_width(320.0),
                );
                ui.end_row();
                ui.label("隧道端口");
                ui.add(egui::DragValue::new(&mut self.config.tunnel_port).range(1..=65535));
                ui.end_row();
                ui.label("控制 API 端口");
                ui.add(egui::DragValue::new(&mut self.config.control_port).range(1..=65535));
                ui.end_row();
            });
        if ui.button("保存设置").clicked() {
            self.spawn_action("保存设置", Action::SaveConfig(self.config.clone()));
        }
        ui.label("控制 API 端口修改后需要重启程序。");
    }

    fn update_view(&mut self, ui: &mut egui::Ui) {
        ui.label(format!("当前版本: {}", env!("CARGO_PKG_VERSION")));
        if ui.button("检查更新").clicked() {
            self.spawn_action("检查更新", Action::CheckUpdate);
        }
        let update = self.update.clone();
        if let Some(update) = update {
            ui.label(format!("最新版本: {}", update.latest));
            ui.label(format!("发布页: {}", update.release_url));
            if update.update_available {
                ui.colored_label(egui::Color32::YELLOW, "有新版本可用");
                let mut notes = update.release_notes;
                ui.add(
                    egui::TextEdit::multiline(&mut notes)
                        .desired_width(f32::INFINITY)
                        .desired_rows(12)
                        .font(egui::TextStyle::Monospace)
                        .interactive(false),
                );
                if update.checksum_url.is_some() {
                    if ui.button("更新到最新版本").clicked() {
                        self.spawn_action("更新", Action::InstallUpdate);
                    }
                } else {
                    ui.colored_label(
                        egui::Color32::YELLOW,
                        "该版本未提供 SHA256SUMS，请手动下载。",
                    );
                }
            } else {
                ui.label("已是最新版本。");
            }
        } else {
            ui.label("点击“检查更新”获取 GitHub 最新版本。");
        }
    }
}

impl eframe::App for GuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
        self.draw(ctx);
        ctx.request_repaint_after(Duration::from_millis(500));
    }
}

fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    for path in [
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\simsun.ttc",
    ] {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("cjk".to_string(), Arc::new(egui::FontData::from_owned(bytes)));
            if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
                family.insert(0, "cjk".to_string());
            }
            if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
                family.insert(0, "cjk".to_string());
            }
            break;
        }
    }
    ctx.set_fonts(fonts);
}

fn fetch_status(port: u16) -> Option<Status> {
    http_json(port, "GET", "/api/status", None, 5)
        .ok()
        .and_then(|value| serde_json::from_value(value["status"].clone()).ok())
}

fn fetch_devices(port: u16) -> Vec<Device> {
    http_json(port, "GET", "/api/devices", None, 5)
        .ok()
        .and_then(|value| serde_json::from_value(value["devices"].clone()).ok())
        .unwrap_or_default()
}

fn fetch_logs(port: u16) -> Vec<LogEntry> {
    http_json(port, "GET", "/api/logs", None, 5)
        .ok()
        .and_then(|value| serde_json::from_value(value["logs"].clone()).ok())
        .unwrap_or_default()
}

fn fetch_config(port: u16) -> Option<Config> {
    http_json(port, "GET", "/api/config", None, 5)
        .ok()
        .and_then(|value| serde_json::from_value(value["config"].clone()).ok())
}

fn poller(port: u16, sender: mpsc::Sender<UiEvent>) {
    let mut offline = false;
    loop {
        let online = match http_json(port, "GET", "/api/status", None, 5) {
            Ok(value) => {
                if let Ok(status) = serde_json::from_value::<Status>(value["status"].clone()) {
                    let _ = sender.send(UiEvent::Status(Box::new(status)));
                }
                true
            }
            Err(_) => {
                if !offline {
                    let _ = sender.send(UiEvent::Offline);
                    offline = true;
                }
                false
            }
        };
        if online {
            if let Ok(value) = http_json(port, "GET", "/api/logs", None, 5) {
                if let Ok(logs) = serde_json::from_value::<Vec<LogEntry>>(value["logs"].clone()) {
                    let _ = sender.send(UiEvent::Logs(logs));
                }
            }
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn perform_action(port: u16, action: Action) -> Result<Value, String> {
    match action {
        Action::RefreshCode => http_json(port, "POST", "/api/access/refresh-code", None, 120),
        Action::RefreshDevices => http_json(port, "GET", "/api/devices", None, 15),
        Action::StartAccess => http_json(port, "POST", "/api/access/start", None, 120),
        Action::StopAccess => http_json(port, "POST", "/api/access/stop", None, 30),
        Action::Share {
            busid,
            shared,
            force,
        } => http_json(
            port,
            "POST",
            "/api/access/share",
            Some(&json!({ "busid": busid, "shared": shared, "force": force })),
            120,
        ),
        Action::Pair {
            address,
            code,
            signal_url,
        } => http_json(
            port,
            "POST",
            "/api/use/pair",
            Some(&json!({ "address": address, "code": code, "signalUrl": signal_url })),
            180,
        ),
        Action::TestAccess { address } => http_json(
            port,
            "POST",
            "/api/use/test",
            Some(&json!({ "address": address })),
            60,
        ),
        Action::Attach(busid) => http_json(
            port,
            "POST",
            "/api/use/attach",
            Some(&json!({ "busid": busid })),
            60,
        ),
        Action::Detach(port_id) => http_json(
            port,
            "POST",
            "/api/use/detach",
            Some(&json!({ "port": port_id })),
            60,
        ),
        Action::Ports => http_json(port, "POST", "/api/use/ports", None, 30),
        Action::StartService(id) => http_json(
            port,
            "POST",
            "/api/use/service/start",
            Some(&json!({ "id": id })),
            60,
        ),
        Action::StopService(id) => http_json(
            port,
            "POST",
            "/api/use/service/stop",
            Some(&json!({ "id": id })),
            30,
        ),
        Action::SaveConfig(config) => {
            let value = serde_json::to_value(config).map_err(|error| error.to_string())?;
            http_json(port, "POST", "/api/config", Some(&value), 30)
        }
        Action::CheckUpdate => http_json(port, "GET", "/api/update/check", None, 60),
        Action::InstallUpdate => http_json(port, "POST", "/api/update", None, 300),
    }
}

fn http_json(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&Value>,
    timeout: u64,
) -> Result<Value, String> {
    let address = format!("127.0.0.1:{port}");
    let mut stream =
        TcpStream::connect(address.as_str()).map_err(|error| format!("连接本地控制 API 失败: {error}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(timeout)))
        .ok();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .ok();

    let body = body.map(|value| value.to_string()).unwrap_or_default();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|error| error.to_string())?;
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .map_err(|error| error.to_string())?;
    let header_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("本地控制 API 返回了无效响应")?;
    let headers = String::from_utf8_lossy(&response[..header_end]).to_ascii_lowercase();
    let body_bytes = &response[header_end + 4..];
    let body = if headers.contains("transfer-encoding: chunked") {
        let decoded = decode_chunked(body_bytes)?;
        String::from_utf8_lossy(&decoded).into_owned()
    } else {
        String::from_utf8_lossy(body_bytes).into_owned()
    };
    let value: Value = serde_json::from_str(&body)
        .map_err(|error| format!("解析本地控制 API 响应失败: {error}"))?;
    if value.get("ok").and_then(|value| value.as_bool()) == Some(false) {
        return Err(value
            .get("error")
            .and_then(|value| value.as_str())
            .unwrap_or("请求失败")
            .to_string());
    }
    Ok(value)
}

fn decode_chunked(mut rest: &[u8]) -> Result<Vec<u8>, String> {
    let mut output = Vec::new();
    loop {
        let position = rest
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or("invalid chunked response")?;
        let size_line = std::str::from_utf8(&rest[..position]).map_err(|error| error.to_string())?;
        let size = usize::from_str_radix(
            size_line.trim().split(';').next().unwrap_or("0"),
            16,
        )
        .map_err(|error| error.to_string())?;
        rest = &rest[position + 2..];
        if size == 0 {
            break;
        }
        if rest.len() < size {
            return Err("truncated chunked response".to_string());
        }
        output.extend_from_slice(&rest[..size]);
        rest = &rest[size..];
        if rest.starts_with(b"\r\n") {
            rest = &rest[2..];
        }
    }
    Ok(output)
}
