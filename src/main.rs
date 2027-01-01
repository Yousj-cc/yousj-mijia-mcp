//! Yousj Mijia MCP server.
//!
//! Tools-only MCP server over stdio, built on the official rmcp SDK.
//! Login is by QR code scanned with the Mi Home app; the resulting
//! session is cached on disk (mode 0600) so later starts skip the scan.
//! Cameras are excluded from list_devices: the cloud cannot reach into
//! the home LAN for live video.
//!
//! Protocol notes (reverse-engineered, no official Xiaomi docs): see
//! auth.rs / crypto.rs / gate.rs / spec.rs and the notes/ directory.
//! stdout carries the MCP protocol, so any logging goes to stderr.

mod auth;
mod crypto;
mod gate;
mod spec;

use auth::{AuthClient, AuthError, Session};
use gate::{CloudGate, DeviceListCache};
use rmcp::handler::server::wrapper::Parameters;
use rmcp::transport::stdio;
use rmcp::{schemars, tool, tool_router, ServiceExt};
use spec::SpecClient;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::OnceLock;
use tokio::sync::Mutex;

const REGION: &str = "cn";

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct DeviceParams {
    /// Mi Home device id, as returned by list_devices.
    device_id: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct BrightnessParams {
    /// Mi Home device id, as returned by list_devices.
    device_id: String,
    /// Brightness level, 1 to 100.
    brightness: u8,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct ColorTempParams {
    /// Mi Home device id, as returned by list_devices.
    device_id: String,
    /// Color temperature in kelvin. The valid range depends on the lamp model.
    kelvin: u32,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct GetPropertyParams {
    /// Mi Home device id, as returned by list_devices.
    device_id: String,
    /// MIoT service instance id.
    siid: u32,
    /// MIoT property instance id within the service.
    piid: u32,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct SetPropertyParams {
    /// Mi Home device id, as returned by list_devices.
    device_id: String,
    /// MIoT service instance id.
    siid: u32,
    /// MIoT property instance id within the service.
    piid: u32,
    /// New property value as a JSON string, e.g. "true", "50" or "\"auto\"".
    value_json: String,
}

#[derive(Clone)]
struct LampServer;

#[tool_router(server_handler)]
impl LampServer {
    #[tool(description = "Start QR-code login; scan the returned QR code with the Mi Home app to confirm")]
    async fn login_qr(&self) -> String {
        match mi_login_qr().await {
            Ok(result) => result,
            Err(error) => error,
        }
    }

    #[tool(description = "List Mi Home devices on the account (cameras excluded)")]
    async fn list_devices(&self) -> String {
        match mi_list_devices().await {
            Ok(devices) => devices,
            Err(error) => error,
        }
    }

    #[tool(description = "Turn a lamp on by device_id")]
    async fn lamp_on(&self, Parameters(params): Parameters<DeviceParams>) -> String {
        match mi_set_power(&params.device_id, true).await {
            Ok(result) => result,
            Err(error) => error,
        }
    }

    #[tool(description = "Turn a lamp off by device_id")]
    async fn lamp_off(&self, Parameters(params): Parameters<DeviceParams>) -> String {
        match mi_set_power(&params.device_id, false).await {
            Ok(result) => result,
            Err(error) => error,
        }
    }

    #[tool(description = "Set lamp brightness by device_id, 1 to 100")]
    async fn lamp_brightness(
        &self,
        Parameters(params): Parameters<BrightnessParams>,
    ) -> String {
        if !(1..=100).contains(&params.brightness) {
            return format!(
                "brightness must be between 1 and 100, got {}",
                params.brightness
            );
        }
        match mi_set_brightness(&params.device_id, params.brightness).await {
            Ok(result) => result,
            Err(error) => error,
        }
    }

    #[tool(description = "Set lamp color temperature by device_id, in kelvin")]
    async fn lamp_color_temp(
        &self,
        Parameters(params): Parameters<ColorTempParams>,
    ) -> String {
        match mi_set_color_temp(&params.device_id, params.kelvin).await {
            Ok(result) => result,
            Err(error) => error,
        }
    }

    #[tool(description = "Read a MIoT property by device_id, siid and piid")]
    async fn get_property(
        &self,
        Parameters(params): Parameters<GetPropertyParams>,
    ) -> String {
        match mi_get_property(&params.device_id, params.siid, params.piid).await {
            Ok(result) => result,
            Err(error) => error,
        }
    }

    #[tool(description = "Write a MIoT property by device_id, siid and piid; value_json is a JSON string")]
    async fn set_property(
        &self,
        Parameters(params): Parameters<SetPropertyParams>,
    ) -> String {
        match mi_set_property(
            &params.device_id,
            params.siid,
            params.piid,
            &params.value_json,
        )
        .await
        {
            Ok(result) => result,
            Err(error) => error,
        }
    }
}

// ---------------------------------------------------------------------------
// Application state
// ---------------------------------------------------------------------------

struct App {
    /// QR login client; its cookie jar must survive begin -> wait.
    login_auth: Mutex<AuthClient>,
    /// Cloud API client (connection pool reuse; api_call takes &self).
    api_auth: AuthClient,
    session: Mutex<Option<Session>>,
    /// Whether the one silent passToken refresh for this process ran.
    refresh_attempted: Mutex<bool>,
    gate: CloudGate,
    device_cache: DeviceListCache,
    spec: Mutex<SpecClient>,
    /// did -> model, filled by list_devices for lamp spec resolution.
    device_models: Mutex<HashMap<String, String>>,
    state_dir: PathBuf,
}

fn state_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("YOUSJ_MIJIA_HOME") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".yousj-mijia")
}

fn load_session(dir: &PathBuf) -> Option<Session> {
    let text = std::fs::read_to_string(dir.join("session.json")).ok()?;
    serde_json::from_str(&text).ok()
}

fn save_session(dir: &PathBuf, session: &Session) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let path = dir.join("session.json");
    let tmp = dir.join("session.json.tmp");
    let text = serde_json::to_string(session).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, text).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, &path).map_err(|e| format!("rename session: {e}"))?;
    Ok(())
}

fn app_state() -> &'static App {
    static APP: OnceLock<App> = OnceLock::new();
    APP.get_or_init(|| {
        let dir = state_dir();
        let session = load_session(&dir);
        let device_id = session.as_ref().map(|s| s.device_id.clone());
        let login_auth = AuthClient::new(device_id.clone())
            .expect("build login http client");
        let api_auth =
            AuthClient::new(device_id).expect("build api http client");
        App {
            login_auth: Mutex::new(login_auth),
            api_auth,
            session: Mutex::new(session),
            refresh_attempted: Mutex::new(false),
            gate: CloudGate::default(),
            device_cache: DeviceListCache::default(),
            spec: Mutex::new(SpecClient::new(dir.join("spec_cache"))),
            device_models: Mutex::new(HashMap::new()),
            state_dir: dir,
        }
    })
}

async fn current_session() -> Result<Session, String> {
    let app = app_state();
    // One silent refresh per process: cached session + passToken ->
    // fresh session via serviceLogin (three-cookie subset). On failure
    // keep the old cache and wait for an explicit scan instruction;
    // never auto-generate a QR code here.
    {
        let mut attempted = app.refresh_attempted.lock().await;
        if !*attempted {
            *attempted = true;
            let cached = app.session.lock().await.clone();
            if let Some(cached) = cached {
                if let Some(pass_token) = cached.pass_token.clone().filter(|t| !t.is_empty()) {
                    let mut auth = app.login_auth.lock().await;
                    match auth
                        .session_from_pass_token(&pass_token, &cached.user_id)
                        .await
                    {
                        Ok(fresh) => {
                            if let Err(e) = save_session(&app.state_dir, &fresh) {
                                eprintln!("yousj-mijia: save refreshed session failed: {e}");
                            }
                            *app.session.lock().await = Some(fresh);
                            eprintln!("yousj-mijia: session silently refreshed");
                        }
                        Err(e) => {
                            eprintln!(
                                "yousj-mijia: silent refresh failed, keeping cache: {e}"
                            );
                        }
                    }
                }
            }
        }
    }
    app.session
        .lock()
        .await
        .clone()
        .ok_or_else(|| "未登录：先调用 login_qr，用米家 App 扫码确认".to_string())
}

/// One cloud API call through the gate. `wait_second` becomes a hard
/// cooldown inside the gate and an error here; never auto-retried.
async fn cloud_call(path: &str, data: serde_json::Value) -> Result<serde_json::Value, String> {
    let app = app_state();
    let session = current_session().await?;
    let data_json = data.to_string();
    let _permit = app.gate.acquire().await;
    let result = app
        .api_auth
        .api_call(&session, REGION, path, &data_json)
        .await;
    match &result {
        Err(AuthError::RateLimited { wait_second }) => {
            app.gate.note_finished(Some(*wait_second));
        }
        _ => app.gate.note_finished(None),
    }
    result.map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Protocol implementation
// ---------------------------------------------------------------------------

async fn mi_login_qr() -> Result<String, String> {
    let app = app_state();
    let qr = {
        let mut auth = app.login_auth.lock().await;
        auth.begin_qr_login().await.map_err(|e| e.to_string())?
    };
    let login_url = qr.login_url.clone();
    let timeout_secs = qr.timeout_secs;
    // Wait for the scan in the background so this tool returns the QR
    // immediately; on success the session is cached for every later call.
    tokio::spawn(async move {
        let app = app_state();
        let mut auth = app.login_auth.lock().await;
        match auth.wait_qr_login(&qr).await {
            Ok(session) => {
                if let Err(e) = save_session(&app.state_dir, &session) {
                    eprintln!("yousj-mijia: save session failed: {e}");
                }
                *app.session.lock().await = Some(session);
                *app.refresh_attempted.lock().await = false;
                eprintln!("yousj-mijia: qr login ok, session cached");
            }
            Err(e) => {
                eprintln!("yousj-mijia: qr login failed: {e}");
            }
        }
    });
    Ok(format!(
        "请用米家 App 扫描二维码确认登录（{timeout_secs} 秒内有效）。\n\
         把下面这个链接生成二维码后扫一扫，或在能打开米家扫码的设备上打开：\n{login_url}\n\
         扫码确认后 session 会自动缓存，之后直接调用 list_devices 即可，不用再扫。"
    ))
}

fn is_camera(device: &serde_json::Value) -> bool {
    let model = device
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let name = device.get("name").and_then(|v| v.as_str()).unwrap_or("");
    model.contains("camera")
        || name.contains("摄像机")
        || name.contains("摄像头")
}

/// Fetch (or reuse cached) raw device_list value and refresh did->model.
async fn fetch_device_list() -> Result<serde_json::Value, String> {
    let app = app_state();
    if let Some(cached) = app.device_cache.get_fresh() {
        remember_models(&cached).await;
        return Ok(cached);
    }
    let value = cloud_call(
        "/home/device_list",
        serde_json::json!({"getVirtualModel": false, "getHuamiDevices": 0}),
    )
    .await?;
    app.device_cache.put(value.clone());
    remember_models(&value).await;
    Ok(value)
}

async fn remember_models(value: &serde_json::Value) {
    let mut models = app_state().device_models.lock().await;
    if let Some(list) = value
        .get("result")
        .and_then(|r| r.get("list"))
        .and_then(|v| v.as_array())
    {
        for device in list {
            if let (Some(did), Some(model)) = (
                device.get("did").and_then(|v| v.as_str()),
                device.get("model").and_then(|v| v.as_str()),
            ) {
                models.insert(did.to_string(), model.to_string());
            }
        }
    }
}

/// did -> room name, from /homeroom/gethome (homelist + share_home_list,
/// each home's roomlist carries name + dids).
fn parse_room_map(value: &serde_json::Value) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let result = match value.get("result") {
        Some(r) => r,
        None => return map,
    };
    for homes_key in ["homelist", "share_home_list"] {
        if let Some(homes) = result.get(homes_key).and_then(|v| v.as_array()) {
            for home in homes {
                if let Some(rooms) = home.get("roomlist").and_then(|v| v.as_array()) {
                    for room in rooms {
                        if let (Some(name), Some(dids)) = (
                            room.get("name").and_then(|v| v.as_str()),
                            room.get("dids").and_then(|v| v.as_array()),
                        ) {
                            for did in dids.iter().filter_map(|d| d.as_str()) {
                                map.insert(did.to_string(), name.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    map
}

async fn fetch_room_map() -> HashMap<String, String> {
    // Room names are decoration: never fail the device list over them.
    match cloud_call(
        "/homeroom/gethome",
        serde_json::json!({"fg": true, "fetch_share": true, "fetch_share_dev": true, "limit": 300, "app_ver": 7}),
    )
    .await
    {
        Ok(value) => parse_room_map(&value),
        Err(e) => {
            eprintln!("yousj-mijia: room lookup failed, listing without rooms: {e}");
            HashMap::new()
        }
    }
}

/// did -> {power, brightness, color_temp} for online lights, one batched
/// prop/get. Any failure degrades to an empty map (fields become null).
async fn fetch_light_states(
    list: &[serde_json::Value],
) -> HashMap<String, serde_json::Value> {
    let mut params: Vec<serde_json::Value> = Vec::new();
    // (did, siid, piid) -> field name
    let mut fields: HashMap<(String, u64, u64), &'static str> = HashMap::new();
    for device in list {
        let online = device.get("isOnline").and_then(|v| v.as_bool()).unwrap_or(false);
        let model = device.get("model").and_then(|v| v.as_str()).unwrap_or("");
        let did = match device.get("did").and_then(|v| v.as_str()) {
            Some(d) => d,
            None => continue,
        };
        if !online || !(model.contains("light") || model.contains("lamp")) {
            continue;
        }
        let props = match app_state().spec.lock().await.lamp_props(model).await {
            Ok(p) => p,
            Err(_) => continue,
        };
        for (prop, field) in [
            (props.on.clone(), "power"),
            (props.brightness.clone(), "brightness"),
            (props.color_temperature.clone(), "color_temp"),
        ] {
            if let Some(prop) = prop {
                params.push(serde_json::json!({
                    "did": did, "siid": prop.siid, "piid": prop.piid
                }));
                fields.insert(
                    (did.to_string(), prop.siid as u64, prop.piid as u64),
                    field,
                );
            }
        }
    }
    if params.is_empty() {
        return HashMap::new();
    }
    let resp = match cloud_call(
        "/miotspec/prop/get",
        serde_json::json!({"params": params}),
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            eprintln!("yousj-mijia: light state lookup failed: {e}");
            return HashMap::new();
        }
    };
    let mut states: HashMap<String, serde_json::Value> = HashMap::new();
    if let Some(items) = resp.get("result").and_then(|v| v.as_array()) {
        for item in items {
            if item.get("code").and_then(|v| v.as_i64()) != Some(0) {
                continue;
            }
            let did = item.get("did").and_then(|v| v.as_str()).unwrap_or("");
            let siid = item.get("siid").and_then(|v| v.as_u64()).unwrap_or(0);
            let piid = item.get("piid").and_then(|v| v.as_u64()).unwrap_or(0);
            if let Some(field) = fields.get(&(did.to_string(), siid, piid)) {
                let entry = states
                    .entry(did.to_string())
                    .or_insert_with(|| serde_json::json!({}));
                entry[field] = item.get("value").cloned().unwrap_or(serde_json::Value::Null);
            }
        }
    }
    states
}

async fn mi_list_devices() -> Result<String, String> {
    let value = fetch_device_list().await?;
    let rooms = fetch_room_map().await;
    let list = value
        .get("result")
        .and_then(|r| r.get("list"))
        .and_then(|v| v.as_array())
        .ok_or_else(|| format!("device_list 响应里没有 result.list: {value}"))?;
    let states = fetch_light_states(list).await;
    let devices: Vec<serde_json::Value> = list
        .iter()
        .filter(|device| !is_camera(device))
        .map(|device| {
            serde_json::json!({
                "name": device.get("name"),
                "device_id": device.get("did"),
                "model": device.get("model"),
                "online": device.get("isOnline"),
                "room": device
                    .get("did")
                    .and_then(|v| v.as_str())
                    .and_then(|did| rooms.get(did)),
                "power": device
                    .get("did")
                    .and_then(|v| v.as_str())
                    .and_then(|did| states.get(did))
                    .and_then(|st| st.get("power")),
                "brightness": device
                    .get("did")
                    .and_then(|v| v.as_str())
                    .and_then(|did| states.get(did))
                    .and_then(|st| st.get("brightness")),
                "color_temp": device
                    .get("did")
                    .and_then(|v| v.as_str())
                    .and_then(|did| states.get(did))
                    .and_then(|st| st.get("color_temp")),
            })
        })
        .collect();
    Ok(serde_json::to_string_pretty(&devices).unwrap_or_else(|_| "[]".to_string()))
}

async fn model_of(device_id: &str) -> Result<String, String> {
    if let Some(model) = app_state().device_models.lock().await.get(device_id) {
        return Ok(model.clone());
    }
    // Not seen yet: one (cached) device_list pass, then look again.
    let _ = fetch_device_list().await?;
    app_state()
        .device_models
        .lock()
        .await
        .get(device_id)
        .cloned()
        .ok_or_else(|| {
            format!("找不到 device_id={device_id} 对应的型号，先调用 list_devices 确认")
        })
}

async fn set_prop(
    device_id: &str,
    siid: u32,
    piid: u32,
    value: serde_json::Value,
) -> Result<String, String> {
    let resp = cloud_call(
        "/miotspec/prop/set",
        serde_json::json!({"params": [{
            "did": device_id, "siid": siid, "piid": piid, "value": value
        }]}),
    )
    .await?;
    check_prop_result(&resp, "set")
}

async fn get_prop(device_id: &str, siid: u32, piid: u32) -> Result<String, String> {
    let resp = cloud_call(
        "/miotspec/prop/get",
        serde_json::json!({"params": [{
            "did": device_id, "siid": siid, "piid": piid
        }]}),
    )
    .await?;
    check_prop_result(&resp, "get")
}

/// prop/get and prop/set answer with result: [{did, siid, piid, code, value?}].
fn check_prop_result(resp: &serde_json::Value, op: &str) -> Result<String, String> {
    if let Some(items) = resp.get("result").and_then(|v| v.as_array()) {
        if let Some(first) = items.first() {
            let code = first.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
            if code == 0 {
                return Ok(first.to_string());
            }
            return Err(format!("prop/{op} 设备返回 code={code}: {first}"));
        }
    }
    Err(format!("prop/{op} 响应异常: {resp}"))
}

async fn lamp_prop(
    device_id: &str,
    pick: fn(&spec::LampProps) -> Option<spec::PropRef>,
    what: &str,
) -> Result<spec::PropRef, String> {
    let model = model_of(device_id).await?;
    let props = app_state()
        .spec
        .lock()
        .await
        .lamp_props(&model)
        .await
        .map_err(|e| format!("解析 {model} 的 MIoT spec 失败: {e}"))?;
    let prop = pick(&props)
        .ok_or_else(|| format!("型号 {model} 的 spec 里没有 {what} 属性"))?;
    if !prop.writable() {
        return Err(format!(
            "型号 {model} 的 {what} 属性（siid={} piid={}）在 spec 里不可写",
            prop.siid, prop.piid
        ));
    }
    Ok(prop)
}

async fn mi_set_power(device_id: &str, on: bool) -> Result<String, String> {
    let prop = lamp_prop(device_id, |p| p.on.clone(), "on").await?;
    set_prop(device_id, prop.siid, prop.piid, serde_json::json!(on)).await
}

async fn mi_set_brightness(device_id: &str, brightness: u8) -> Result<String, String> {
    let prop = lamp_prop(device_id, |p| p.brightness.clone(), "brightness").await?;
    set_prop(
        device_id,
        prop.siid,
        prop.piid,
        serde_json::json!(brightness),
    )
    .await
}

async fn mi_set_color_temp(device_id: &str, kelvin: u32) -> Result<String, String> {
    let prop = lamp_prop(device_id, |p| p.color_temperature.clone(), "color-temperature")
        .await?;
    if let Some((min, max, _step)) = prop.value_range {
        if (kelvin as f64) < min || (kelvin as f64) > max {
            return Err(format!(
                "色温 {kelvin}K 超出该型号范围 {min:.0}-{max:.0}K"
            ));
        }
    }
    set_prop(device_id, prop.siid, prop.piid, serde_json::json!(kelvin)).await
}

async fn mi_get_property(
    device_id: &str,
    siid: u32,
    piid: u32,
) -> Result<String, String> {
    get_prop(device_id, siid, piid).await
}

async fn mi_set_property(
    device_id: &str,
    siid: u32,
    piid: u32,
    value_json: &str,
) -> Result<String, String> {
    let value: serde_json::Value = serde_json::from_str(value_json)
        .map_err(|e| format!("value_json 不是合法 JSON: {e}"))?;
    set_prop(device_id, siid, piid, value).await
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Warm the state (loads any cached session) without touching the
    // cloud: startup stays instant, first tool call does the work.
    let _ = app_state();
    let service = LampServer.serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod room_tests {
    use super::*;

    #[test]
    fn parse_room_map_covers_homelist_and_share() {
        let value = serde_json::json!({
            "result": {
                "homelist": [{"roomlist": [
                    {"name": "阳台房", "dids": ["1", "2"]},
                    {"name": "客厅", "dids": ["3"]}
                ]}],
                "share_home_list": [{"roomlist": [
                    {"name": "次卧", "dids": ["4"]}
                ]}]
            }
        });
        let map = parse_room_map(&value);
        assert_eq!(map.get("1").map(|s| s.as_str()), Some("阳台房"));
        assert_eq!(map.get("3").map(|s| s.as_str()), Some("客厅"));
        assert_eq!(map.get("4").map(|s| s.as_str()), Some("次卧"));
        assert_eq!(map.len(), 4);
    }
}
