use crate::state::{AppState, Status};
use axum::{
    extract::State,
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
use std::{process::Command, sync::Arc};
use tokio::sync::Mutex;

type Shared = Arc<Mutex<AppState>>;

fn ok(value: Value) -> Response {
    (StatusCode::OK, Json(value)).into_response()
}

fn err(error: anyhow::Error) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "ok": false, "error": error.to_string() })),
    )
        .into_response()
}

fn status_value(status: &Status) -> Value {
    serde_json::to_value(status).unwrap_or(Value::Null)
}

async fn index() -> Html<&'static str> {
    Html(include_str!("../web/index.html"))
}
async fn style() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("../web/style.css"),
    )
        .into_response()
}
async fn app_js() -> Response {
    (
        [(header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
        include_str!("../web/app.js"),
    )
        .into_response()
}
async fn api_js() -> Response {
    (
        [(header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
        include_str!("../web/api.js"),
    )
        .into_response()
}

async fn api_config_get(State(state): State<Shared>) -> Response {
    let state = state.lock().await;
    ok(json!({ "ok": true, "config": state.cfg }))
}

async fn api_config_post(State(state): State<Shared>, Json(body): Json<Value>) -> Response {
    let mut state = state.lock().await;
    let old_signal_url = state.cfg.signal_url.clone();
    let old_public_endpoint = state.cfg.public_endpoint.clone();
    if let Some(v) = body.get("role").and_then(|v| v.as_str()) {
        state.cfg.role = v.to_string();
    }
    if let Some(v) = body.get("listenPort").and_then(|v| v.as_u64()) {
        state.cfg.listen_port = v as u16;
    }
    if let Some(v) = body.get("accessAddress").and_then(|v| v.as_str()) {
        state.cfg.access_address = v.to_string();
    }
    if let Some(v) = body.get("signalUrl").and_then(|v| v.as_str()) {
        state.cfg.signal_url = v.to_string();
    }
    if let Some(v) = body.get("publicEndpoint").and_then(|v| v.as_str()) {
        state.cfg.public_endpoint = v.to_string();
    }
    if let Some(v) = body.get("usbipExe").and_then(|v| v.as_str()) {
        state.cfg.usbip_exe = v.to_string();
    }
    if let Some(v) = body.get("tunnelPort").and_then(|v| v.as_u64()) {
        state.cfg.tunnel_port = v as u16;
    }
    if let Some(v) = body.get("controlPort").and_then(|v| v.as_u64()) {
        state.cfg.control_port = v as u16;
    }
    if let Err(error) = crate::config::save(&state.cfg) {
        return err(error);
    }
    let signal_changed = state.cfg.signal_url != old_signal_url
        || state.cfg.public_endpoint != old_public_endpoint;
    if signal_changed && state.access.is_some() {
        if let Some(signal) = state.signal.take() {
            signal.close().await;
        }
        if let Err(error) = state.publish_signal().await {
            return err(anyhow::anyhow!(
                "Settings saved, but Cloudflare signaling registration failed: {error}"
            ));
        }
    }
    ok(json!({ "ok": true, "config": state.cfg }))
}

async fn api_status(State(state): State<Shared>) -> Response {
    let state = state.lock().await;
    ok(json!({ "ok": true, "status": state.status() }))
}

async fn api_devices(State(state): State<Shared>) -> Response {
    let mut state = state.lock().await;
    match state.list_access_devices().await {
        Ok(devices) => ok(json!({ "ok": true, "devices": devices })),
        Err(error) => err(error),
    }
}

async fn api_logs(State(state): State<Shared>) -> Response {
    let state = state.lock().await;
    let logs: Vec<_> = state.logs.iter().cloned().collect();
    ok(json!({ "ok": true, "logs": logs }))
}

async fn api_access_start(State(state): State<Shared>) -> Response {
    let mut state = state.lock().await;
    match state.start_access().await {
        Ok(status) => {
            let mut value = status_value(&status);
            value["ok"] = json!(true);
            ok(value)
        }
        Err(error) => err(error),
    }
}

async fn api_access_refresh_code(State(state): State<Shared>) -> Response {
    let mut state = state.lock().await;
    match state.refresh_code().await {
        Ok(code) => ok(json!({ "ok": true, "code": code })),
        Err(error) => err(error),
    }
}

async fn api_access_share(State(state): State<Shared>, Json(body): Json<Value>) -> Response {
    let busid = body.get("busid").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let shared = body.get("shared").and_then(|v| v.as_bool()).unwrap_or(false);
    let force = body.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
    let mut state = state.lock().await;
    match state.set_shared(&busid, shared, force).await {
        Ok(devices) => ok(json!({ "ok": true, "devices": devices })),
        Err(error) => err(error),
    }
}

async fn api_access_stop(State(state): State<Shared>) -> Response {
    let mut state = state.lock().await;
    state.stop().await;
    ok(json!({ "ok": true }))
}

async fn api_use_pair(State(state): State<Shared>, Json(body): Json<Value>) -> Response {
    let address = body.get("address").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let code = body.get("code").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let signal_url = body
        .get("signalUrl")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let mut state = state.lock().await;
    let result = if signal_url.is_empty() {
        state.pair(&address, &code).await
    } else {
        state.pair_signal(&signal_url, &code).await
    };
    match result {
        Ok(paired) => ok(json!({
            "ok": true,
            "devices": paired.devices,
            "services": paired.services,
        })),
        Err(error) => err(error),
    }
}

async fn api_use_test(State(state): State<Shared>, Json(body): Json<Value>) -> Response {
    let address = body.get("address").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let state = state.lock().await;
    match state.test_access(&address).await {
        Ok(address) => ok(json!({ "ok": true, "address": address })),
        Err(error) => err(error),
    }
}

async fn api_use_service_start(State(state): State<Shared>, Json(body): Json<Value>) -> Response {
    let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let mut state = state.lock().await;
    match state.start_service(&id).await {
        Ok(local_port) => ok(json!({ "ok": true, "id": id, "localPort": local_port })),
        Err(error) => err(error),
    }
}

async fn api_use_service_stop(State(state): State<Shared>, Json(body): Json<Value>) -> Response {
    let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let mut state = state.lock().await;
    state.stop_service(&id);
    ok(json!({ "ok": true }))
}

async fn api_use_attach(State(state): State<Shared>, Json(body): Json<Value>) -> Response {
    let busid = body.get("busid").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let mut state = state.lock().await;
    match state.attach(&busid).await {
        Ok(()) => ok(json!({ "ok": true })),
        Err(error) => err(error),
    }
}

async fn api_use_detach(State(state): State<Shared>, Json(body): Json<Value>) -> Response {
    let port = body.get("port").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let mut state = state.lock().await;
    match state.detach(&port).await {
        Ok(output) => ok(json!({ "ok": true, "output": output })),
        Err(error) => err(error),
    }
}

async fn api_use_ports(State(state): State<Shared>) -> Response {
    let state = state.lock().await;
    match state.ports() {
        Ok(output) => ok(json!({ "ok": true, "output": output })),
        Err(error) => err(error),
    }
}

async fn api_version() -> Response {
    ok(json!({ "ok": true, "version": env!("CARGO_PKG_VERSION") }))
}

async fn api_update_check() -> Response {
    match crate::update::check().await {
        Ok(update) => ok(json!({ "ok": true, "update": update })),
        Err(error) => err(error),
    }
}

async fn api_update_install() -> Response {
    let update = match crate::update::check().await {
        Ok(update) => update,
        Err(error) => return err(error),
    };
    if !update.update_available {
        return ok(json!({
            "ok": true,
            "updateAvailable": false,
            "current": update.current,
            "latest": update.latest,
        }));
    }
    match crate::update::install(&update).await {
        Ok(installed) => ok(json!({
            "ok": true,
            "updateAvailable": true,
            "current": update.current,
            "latest": update.latest,
            "installed": installed,
            "restartRequired": true,
        })),
        Err(error) => err(error),
    }
}

async fn api_doctor(State(state): State<Shared>) -> Response {
    let state = state.lock().await;
    ok(json!({ "ok": true, "checks": state.doctor() }))
}

async fn api_stop(State(state): State<Shared>) -> Response {
    let mut state = state.lock().await;
    state.stop().await;
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        std::process::exit(0);
    });
    ok(json!({ "ok": true }))
}

fn open_browser(url: &str) {
    #[cfg(target_os = "windows")]
    let _ = Command::new("cmd").args(["/C", "start", url]).spawn();
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = Command::new("xdg-open").arg(url).spawn();
}

pub async fn serve(state: Shared, port: u16, open: bool) -> anyhow::Result<()> {
    let app = Router::new()
        .route("/", get(index))
        .route("/index.html", get(index))
        .route("/style.css", get(style))
        .route("/app.js", get(app_js))
        .route("/api.js", get(api_js))
        .route("/api/config", get(api_config_get).post(api_config_post))
        .route("/api/status", get(api_status))
        .route("/api/devices", get(api_devices))
        .route("/api/access/devices", get(api_devices))
        .route("/api/logs", get(api_logs))
        .route("/api/access/start", post(api_access_start))
        .route("/api/access/refresh-code", post(api_access_refresh_code))
        .route("/api/access/share", post(api_access_share))
        .route("/api/access/stop", post(api_access_stop))
        .route("/api/use/pair", post(api_use_pair))
        .route("/api/use/test", post(api_use_test))
        .route("/api/use/service/start", post(api_use_service_start))
        .route("/api/use/service/stop", post(api_use_service_stop))
        .route("/api/use/attach", post(api_use_attach))
        .route("/api/use/detach", post(api_use_detach))
        .route("/api/use/ports", post(api_use_ports))
        .route("/api/version", get(api_version))
        .route("/api/update/check", get(api_update_check))
        .route("/api/update", post(api_update_install))
        .route("/api/doctor", post(api_doctor))
        .route("/api/stop", post(api_stop))
        .with_state(state);

    let addr = format!("127.0.0.1:{port}");
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    if open {
        open_browser(&format!("http://{addr}"));
    }
    axum::serve(listener, app).await?;
    Ok(())
}
