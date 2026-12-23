//! Web management plane (M7): HTTP/REST API plus an embedded management frontend.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! Exposes AP/radio/station/security/firmware views and the management event
//! stream, running alongside the CAPWAP UDP control channel. Store models keep
//! their own (MAC-as-`[u8;6]`) types; handlers map results to lightweight
//! `serde` DTOs here so no `Serialize` derive leaks into the data layer.

mod dot1x_certs;

use std::{
    collections::HashMap,
    ffi::CStr,
    fs,
    net::SocketAddr,
    path::{Path as FsPath, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, Context, Result};
use axum::{
    extract::{DefaultBodyLimit, Extension, Form, Multipart, Path, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    serve::Listener,
    Json, Router,
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{server::TlsStream, TlsAcceptor};

use crate::capability::planner::{plan_fleet, FleetMember, FleetMode, SsidIntent};
use crate::capability::tier::{Scope, SsidSecurity, Tier, TriState};
use crate::capability::{FeatureRegistry, ReasonCode};
use crate::config::{
    Akm, Cipher, ConfigUpdateCmd, ConfigUpdateRegistry, Pmf, RadiusPolicy, RadiusSource,
    SecurityPolicy,
};
use crate::device::{self, DeviceStore};
use crate::firmware::{FirmwarePolicy, FirmwareStore, UpgradeCmd, UpgradeRegistry};
use crate::fleet::{effective_client_range, ClientGroup, FleetClientRange, ProductCapsStore};
use crate::logx;
use crate::radio::{H3cRadioHeader, RadioStore, RadioWlan};
use crate::roaming::{RoamingPolicy, RoamingPolicyStore};
use crate::security::certs::CertStore;
use crate::security::creds::{Dot1xConfig, Dot1xStore, EapKind, Provider, SsidOverride};
use crate::security::shares::ShareStore;
use crate::security::ProfileStore;
use crate::settings::{ListenAddr, WebSettings};
use crate::station::StationStore;
use crate::vendor::h3c::ConfigUpdateElem;
use crate::vendor::profile::VendorProfile;
use crate::wcfg::{ApOverride, Band, GlobalRadio, GlobalWlan, WifiVlan, WirelessConfigStore};
use crate::wtpcmd::{WtpCmd, WtpCmdRegistry};

/// Shared store handles handed to every handler via axum state.
#[derive(Clone)]
pub struct AppData {
    pub devices: Arc<DeviceStore>,
    pub radios: Arc<RadioStore>,
    pub stations: Arc<StationStore>,
    pub profiles: Arc<ProfileStore>,
    /// 802.1X authenticator configuration and built-in EAP credentials.
    pub dot1x: Arc<Dot1xStore>,
    /// 802.1X certificate authority and issued certificates.
    pub certs: Arc<CertStore>,
    /// Certificate distribution links.
    pub shares: Arc<ShareStore>,
    pub fw: Arc<FirmwareStore>,
    pub fw_policy: Arc<FirmwarePolicy>,
    pub upgrade: Arc<UpgradeRegistry>,
    pub cfg_update: Arc<ConfigUpdateRegistry>,
    pub wtp_cmd: Arc<WtpCmdRegistry>,
    pub wcfg: Arc<WirelessConfigStore>,
    /// Product capability registry, read by the security recommender.
    pub caps: Arc<ProductCapsStore>,
    /// AP-side 11k/v/r feature registry, read by the roaming planner.
    pub features: Arc<FeatureRegistry>,
    /// Global roaming policy (DB-backed, pushed to live APs on save).
    pub roaming_policy: Arc<RoamingPolicyStore>,
}

impl AppData {
    pub fn new(
        devices: Arc<DeviceStore>,
        radios: Arc<RadioStore>,
        stations: Arc<StationStore>,
        profiles: Arc<ProfileStore>,
        dot1x: Arc<Dot1xStore>,
        certs: Arc<CertStore>,
        shares: Arc<ShareStore>,
        fw: Arc<FirmwareStore>,
        fw_policy: Arc<FirmwarePolicy>,
        upgrade: Arc<UpgradeRegistry>,
        cfg_update: Arc<ConfigUpdateRegistry>,
        wtp_cmd: Arc<WtpCmdRegistry>,
        wcfg: Arc<WirelessConfigStore>,
        caps: Arc<ProductCapsStore>,
        features: Arc<FeatureRegistry>,
        roaming_policy: Arc<RoamingPolicyStore>,
    ) -> Self {
        AppData {
            devices,
            radios,
            stations,
            profiles,
            dot1x,
            certs,
            shares,
            fw,
            fw_policy,
            upgrade,
            cfg_update,
            wtp_cmd,
            wcfg,
            caps,
            features,
            roaming_policy,
        }
    }
}

/// Error wrapper that renders failures as text responses (default 500).
struct ApiError {
    status: StatusCode,
    msg: String,
}

impl ApiError {
    fn not_found(msg: impl Into<String>) -> Self {
        ApiError {
            status: StatusCode::NOT_FOUND,
            msg: msg.into(),
        }
    }

    fn bad_request(msg: impl Into<String>) -> Self {
        ApiError {
            status: StatusCode::BAD_REQUEST,
            msg: msg.into(),
        }
    }

    fn forbidden(msg: impl Into<String>) -> Self {
        ApiError {
            status: StatusCode::FORBIDDEN,
            msg: msg.into(),
        }
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            msg: e.to_string(),
        }
    }
}

impl From<axum::extract::multipart::MultipartError> for ApiError {
    fn from(e: axum::extract::multipart::MultipartError) -> Self {
        ApiError {
            status: StatusCode::BAD_REQUEST,
            msg: e.to_string(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        (self.status, self.msg).into_response()
    }
}

/// Build the routed axum service.
fn router(state: Arc<AppData>) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/session", get(session_info))
        .route("/api/devices", get(list_devices))
        .route("/api/devices/{mac}", get(get_device).put(update_device))
        .route("/api/devices/{mac}/approve", post(approve_device))
        .route("/api/radios", get(list_radios))
        .route(
            "/api/devices/{mac}/wlans",
            get(list_device_wlans).post(set_device_wlan),
        )
        .route(
            "/api/devices/{mac}/radios/{radio_id}",
            get(get_radio_h3c_header).put(set_radio_h3c_header),
        )
        .route("/api/stations", get(list_stations))
        .route("/api/profiles", get(list_profiles).post(create_profile))
        .route("/api/dot1x", get(get_dot1x).put(set_dot1x))
        .route(
            "/api/dot1x/users",
            get(list_eap_users).post(upsert_eap_user),
        )
        .route(
            "/api/dot1x/users/{username}",
            axum::routing::delete(delete_eap_user),
        )
        .route(
            "/api/dot1x/ssids/{ssid}",
            axum::routing::delete(delete_dot1x_ssid),
        )
        .route(
            "/api/dot1x/ssids",
            get(list_dot1x_ssids).post(upsert_dot1x_ssid),
        )
        // AP images are multi-megabyte; axum's 2 MiB default body limit rejects
        // them before the multipart parser sees a single field.
        .route(
            "/api/firmware",
            get(list_firmware)
                .post(upload_firmware)
                .layer(DefaultBodyLimit::max(128 * 1024 * 1024)),
        )
        .route("/api/devices/{mac}/upgrade", post(trigger_upgrade))
        .route("/api/system", get(get_system).put(set_system))
        .route(
            "/api/devices/{mac}/config-update",
            post(trigger_config_update),
        )
        .route("/api/devices/{mac}/reset", post(reset_device))
        .route("/api/devices/{mac}/disable", post(disable_device))
        .route(
            "/api/devices/{mac}/stations/{smac}/disconnect",
            post(disconnect_station),
        )
        .route("/api/wcfg", get(get_wcfg))
        .route(
            "/api/wcfg/global/radio/{band}",
            get(get_global_radio).put(set_global_radio),
        )
        .route(
            "/api/wcfg/global/wlan",
            get(list_global_wlans).post(set_global_wlan),
        )
        .route(
            "/api/wcfg/global/wlan/{band}/{wlan_id}",
            axum::routing::delete(delete_global_wlan),
        )
        .route(
            "/api/wcfg/override/{mac}/{band}",
            get(get_override).put(set_override).delete(clear_override),
        )
        .route("/api/wcfg/vlan", get(list_wifi_vlans).post(add_wifi_vlan))
        .route(
            "/api/wcfg/vlan/{vlan_id}",
            axum::routing::put(update_wifi_vlan).delete(delete_wifi_vlan),
        )
        .route("/api/wcfg/commit", post(commit_wcfg))
        .route("/api/wcfg/security/recommend", get(recommend_security))
        .route("/api/roaming/plan", get(roaming_plan))
        .route(
            "/api/roaming/policy",
            get(roaming_policy_get).put(roaming_policy_put),
        )
        .route("/api/events", get(list_events))
        .merge(dot1x_certs::admin_routes())
        .merge(dot1x_certs::public_routes())
        .with_state(state)
        .layer(middleware::from_fn(default_scheme))
}

const INDEX_HTML: &str = include_str!("static/index.html");

/// Protect every route with a session cookie when credentials are configured.
fn with_auth(app: Router, settings: &WebSettings) -> Router {
    let app = match &settings.auth {
        Some(auth) => {
            let state = Arc::new(AuthState::new(
                &auth.user,
                &auth.password,
                Duration::from_secs(settings.session_ttl_minutes * 60),
            ));
            app.route("/login", get(login_page))
                .route("/api/login", post(login_submit))
                .route("/api/logout", post(logout))
                .layer(Extension(state.clone()))
                .layer(middleware::from_fn_with_state(state, require_session))
        }
        None => app,
    };
    app.layer(middleware::from_fn(no_store))
        .layer(middleware::from_fn(default_scheme))
}

/// External scheme of the request. The public HTTPS listener derives it from
/// the connection; only the loopback listener honours `X-Forwarded-Proto`,
/// which is where a same-host TLS terminator sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scheme {
    Http,
    Https,
}

impl Scheme {
    fn external(self, headers: &HeaderMap) -> &'static str {
        match self {
            Scheme::Https => "https",
            Scheme::Http => {
                let https = headers
                    .get("x-forwarded-proto")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.eq_ignore_ascii_case("https"));
                if https {
                    "https"
                } else {
                    "http"
                }
            }
        }
    }

    fn secure(self, headers: &HeaderMap) -> bool {
        self.external(headers) == "https"
    }
}

async fn default_scheme(mut req: Request, next: Next) -> Response {
    if req.extensions().get::<Scheme>().is_none() {
        req.extensions_mut().insert(Scheme::Http);
    }
    next.run(req).await
}

/// Management responses carry sessions and key material; keep them out of
/// browser and proxy caches.
async fn no_store(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

const SESSION_COOKIE: &str = "miniac_session";
const LOGIN_MAX_FAILURES: u32 = 5;
const LOGIN_LOCKOUT: Duration = Duration::from_secs(60);

/// In-memory session table with absolute expiry. Sessions are intentionally not
/// persisted: restarting the AC logs every browser out. Consecutive failures
/// lock the single admin account briefly; that also lets an attacker on the
/// management network lock the operator out, an accepted trade-off for a
/// single-account controller.
struct AuthState {
    user: String,
    password: String,
    ttl: Duration,
    sessions: Mutex<HashMap<String, Instant>>,
    failures: Mutex<Failures>,
}

#[derive(Default)]
struct Failures {
    count: u32,
    locked_until: Option<Instant>,
}

impl AuthState {
    fn new(user: &str, password: &str, ttl: Duration) -> Self {
        AuthState {
            user: user.to_string(),
            password: password.to_string(),
            ttl,
            sessions: Mutex::new(HashMap::new()),
            failures: Mutex::new(Failures::default()),
        }
    }

    fn check(&self, user: &str, password: &str) -> bool {
        constant_time_eq(user.as_bytes(), self.user.as_bytes())
            & constant_time_eq(password.as_bytes(), self.password.as_bytes())
    }

    /// True while the failure lockout is active; also clears it once expired.
    fn locked(&self) -> bool {
        let mut f = self.failures.lock().unwrap();
        match f.locked_until {
            Some(until) if until > Instant::now() => true,
            Some(_) => {
                f.locked_until = None;
                f.count = 0;
                false
            }
            None => false,
        }
    }

    fn record_failure(&self) {
        let mut f = self.failures.lock().unwrap();
        f.count = f.count.saturating_add(1);
        if f.count >= LOGIN_MAX_FAILURES {
            f.locked_until = Some(Instant::now() + LOGIN_LOCKOUT);
        }
    }

    fn record_success(&self) {
        let mut f = self.failures.lock().unwrap();
        f.count = 0;
        f.locked_until = None;
    }

    /// Mint a token and drop sessions that already expired.
    fn create(&self) -> String {
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        let token = base64_encode(&bytes);
        let now = Instant::now();
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|_, expires| *expires > now);
        sessions.insert(token.clone(), now + self.ttl);
        token
    }

    fn valid(&self, token: &str) -> bool {
        let now = Instant::now();
        let mut sessions = self.sessions.lock().unwrap();
        match sessions.get(token).copied() {
            Some(expires) if expires > now => true,
            Some(_) => {
                sessions.remove(token);
                false
            }
            None => false,
        }
    }

    fn remove(&self, token: &str) {
        self.sessions.lock().unwrap().remove(token);
    }

    fn cookie(&self, token: &str, secure: bool) -> String {
        format!(
            "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{}",
            self.ttl.as_secs(),
            if secure { "; Secure" } else { "" }
        )
    }

    fn clear_cookie(&self, secure: bool) -> String {
        format!(
            "{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{}",
            if secure { "; Secure" } else { "" }
        )
    }
}

/// Authenticate the request cookie; public endpoints are the login page, the
/// login submission itself, and the share links handed to end users.
async fn require_session(State(auth): State<Arc<AuthState>>, req: Request, next: Next) -> Response {
    let path = req.uri().path();
    if path == "/login" || path == "/api/login" || path.starts_with("/api/share/") {
        return next.run(req).await;
    }
    let authorized = session_token(req.headers())
        .map(|token| auth.valid(token))
        .unwrap_or(false);
    if authorized {
        return next.run(req).await;
    }
    if path.starts_with("/api/") {
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "authentication required" })),
        )
            .into_response()
    } else {
        Redirect::to("/login").into_response()
    }
}

/// Report whether a login is required so the UI can hide account controls when
/// authentication is disabled.
async fn session_info(auth: Option<Extension<Arc<AuthState>>>) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "auth_enabled": auth.is_some() }))
}

fn session_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .filter_map(|part| part.trim().split_once('='))
        .find(|(name, _)| *name == SESSION_COOKIE)
        .map(|(_, value)| value)
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

const LOGIN_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>miniac login</title>
<style>
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; display: grid; place-items: center;
       background: #111418; color: #e6e9ef;
       font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
form { width: min(340px, calc(100vw - 48px)); padding: 28px; border-radius: 12px;
       background: #1a1f26; border: 1px solid #2a313b;
       box-shadow: 0 18px 50px rgba(0,0,0,.45); }
h1 { margin: 0 0 4px; font-size: 20px; }
p.sub { margin: 0 0 20px; color: #8b95a5; font-size: 13px; }
label { display: block; margin-bottom: 6px; color: #aab3c0; font-size: 12px; }
input { width: 100%; margin-bottom: 14px; padding: 10px 12px; border-radius: 8px;
        border: 1px solid #333c48; background: #11161c; color: inherit; font: inherit; }
input:focus { outline: 2px solid #3b82f6; outline-offset: 1px; }
button { width: 100%; padding: 10px 12px; border: 0; border-radius: 8px;
         background: #2563eb; color: #fff; font: inherit; font-weight: 600; cursor: pointer; }
button:hover { background: #1d4ed8; }
p.error { margin: 0 0 14px; padding: 8px 10px; border-radius: 8px;
          background: #3a1518; color: #fca5a5; font-size: 13px; }
</style>
</head>
<body>
<form method="post" action="/api/login" autocomplete="on">
<h1>miniac</h1>
<p class="sub">CAPWAP access controller</p>
<!--error-->
<label for="username">Username</label>
<input id="username" name="username" autocomplete="username" required autofocus>
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="submit">Sign in</button>
</form>
</body>
</html>
"#;

fn login_html(message: Option<&str>) -> String {
    LOGIN_HTML.replace(
        "<!--error-->",
        &message
            .map(|m| format!(r#"<p class="error">{m}</p>"#))
            .unwrap_or_default(),
    )
}

async fn login_page() -> Html<String> {
    Html(login_html(None))
}

async fn login_submit(
    Extension(auth): Extension<Arc<AuthState>>,
    Extension(scheme): Extension<Scheme>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    if auth.locked() {
        logx::admin("web login rejected while locked out".to_string());
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Html(login_html(Some(
                "Too many failed attempts. Try again later.",
            ))),
        )
            .into_response();
    }
    if !auth.check(&form.username, &form.password) {
        auth.record_failure();
        logx::admin("web login failed".to_string());
        return (
            StatusCode::UNAUTHORIZED,
            Html(login_html(Some("Invalid username or password."))),
        )
            .into_response();
    }
    auth.record_success();
    let token = auth.create();
    let mut res = Redirect::to("/").into_response();
    if let Ok(value) = HeaderValue::from_str(&auth.cookie(&token, scheme.secure(&headers))) {
        res.headers_mut().append(header::SET_COOKIE, value);
    }
    logx::admin(format!("web login succeeded for {}", form.username));
    res
}

async fn logout(
    Extension(auth): Extension<Arc<AuthState>>,
    Extension(scheme): Extension<Scheme>,
    headers: HeaderMap,
) -> Response {
    if let Some(token) = session_token(&headers) {
        auth.remove(token);
    }
    let mut res = Redirect::to("/login").into_response();
    if let Ok(value) = HeaderValue::from_str(&auth.clear_cookie(scheme.secure(&headers))) {
        res.headers_mut().append(header::SET_COOKIE, value);
    }
    res
}

/// Compare without early exit so the check does not leak the matching prefix.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Minimal standard base64 encoder for the credential token.
fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let n = ((chunk[0] as u32) << 16) | ((b1 as u32) << 8) | b2 as u32;
        out.push(ALPHABET[(n >> 18 & 63) as usize] as char);
        out.push(ALPHABET[(n >> 12 & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6 & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

async fn index() -> impl IntoResponse {
    Html(INDEX_HTML)
}

// --- DTOs: JSON-facing views mapped from store models ---

#[derive(Serialize)]
struct DeviceDto {
    mac: String,
    name: String,
    description: String,
    vendor: Option<String>,
    model: Option<String>,
    hw_version: Option<String>,
    sw_version: Option<String>,
    ip_addr: Option<String>,
    state: String,
    first_seen: u64,
    last_seen: u64,
    joined_at: Option<u64>,
    approved: bool,
    /// Whether the WTP currently has a live CAPWAP session, derived from the
    /// last control packet rather than the persisted lifecycle state.
    online: bool,
    /// Last known AP LED state; `null` when the WTP never reported one (the
    /// TP-Link form reports it in every Echo Request).
    led_on: Option<bool>,
    /// Whether the detected vendor profile has an LED control carrier.
    led_supported: bool,
    /// Radio modes the product can express, as bitmasks over the normalized
    /// `vendor::mode` values (bit N = mode N). The UI greys out modes a band
    /// cannot run; uncatalogued products advertise every band mode.
    mode_mask_24: u16,
    mode_mask_5: u16,
}

impl DeviceDto {
    fn new(d: &device::Device, online: bool) -> Self {
        DeviceDto {
            mac: device::mac_to_str(d.mac),
            name: d.name.clone(),
            description: d.description.clone(),
            vendor: d.vendor.clone(),
            model: d.model.clone(),
            hw_version: d.hw_version.clone(),
            sw_version: d.sw_version.clone(),
            ip_addr: d.ip_addr.clone(),
            state: d.state.clone(),
            first_seen: d.first_seen,
            last_seen: d.last_seen,
            joined_at: d.joined_at,
            approved: d.approved,
            online,
            led_on: d.led_on,
            led_supported: d
                .vendor
                .as_deref()
                .and_then(VendorProfile::for_vendor_name)
                .map(|p| p.supports_led())
                .unwrap_or(true),
            mode_mask_24: crate::vendor::mode::device_mask(
                d.vendor.as_deref().unwrap_or(""),
                d.model.as_deref().unwrap_or(""),
                1,
            ),
            mode_mask_5: crate::vendor::mode::device_mask(
                d.vendor.as_deref().unwrap_or(""),
                d.model.as_deref().unwrap_or(""),
                2,
            ),
        }
    }
}

#[derive(Serialize)]
struct RadioDto {
    mac: String,
    radio_id: u8,
    band: Option<String>,
    admin_state: u8,
    op_state: u8,
    channel: Option<u32>,
    tx_power: Option<i32>,
    last_seen: u64,
}

impl From<&crate::radio::Radio> for RadioDto {
    fn from(r: &crate::radio::Radio) -> Self {
        RadioDto {
            mac: device::mac_to_str(r.mac),
            radio_id: r.radio_id,
            band: r.band.clone(),
            admin_state: r.admin_state,
            op_state: r.op_state,
            channel: r.channel,
            tx_power: r.tx_power,
            last_seen: r.last_seen,
        }
    }
}

#[derive(Serialize)]
struct StationDto {
    wmac: String,
    mac: String,
    radio_id: u8,
    wlan_id: u8,
    state: String,
    ip_addr: Option<String>,
    ssid: Option<String>,
    rssi: Option<i32>,
    associated_at: Option<u64>,
    last_seen: u64,
}

impl From<&crate::station::Station> for StationDto {
    fn from(s: &crate::station::Station) -> Self {
        StationDto {
            wmac: device::mac_to_str(s.wmac),
            mac: device::mac_to_str(s.mac),
            radio_id: s.radio_id,
            wlan_id: s.wlan_id,
            state: s.state.clone(),
            ip_addr: s.ip_addr.clone(),
            ssid: s.ssid.clone(),
            rssi: s.rssi,
            associated_at: s.associated_at,
            last_seen: s.last_seen,
        }
    }
}

#[derive(Serialize)]
struct ProfileDto {
    id: i64,
    name: String,
    method: String,
    cipher: String,
    caps: u16,
}

impl From<&crate::security::SecurityProfile> for ProfileDto {
    fn from(p: &crate::security::SecurityProfile) -> Self {
        ProfileDto {
            id: p.id,
            name: p.name.clone(),
            method: p.method.clone(),
            cipher: p.cipher.clone(),
            caps: p.caps,
        }
    }
}

#[derive(Serialize)]
struct EventDto {
    seq: u64,
    ts_unix: u64,
    category: &'static str,
    level: &'static str,
    message: String,
}

impl From<logx::MgmtEvent> for EventDto {
    fn from(e: logx::MgmtEvent) -> Self {
        EventDto {
            seq: e.seq,
            ts_unix: e.ts_unix,
            category: e.category,
            level: e.level,
            message: e.message,
        }
    }
}

#[derive(Serialize)]
struct FirmwareImageDto {
    id: i64,
    vendor: String,
    model: String,
    hw_version: String,
    version: String,
    file_name: String,
    size: u64,
    hash: String,
    stored_path: String,
    uploaded_at: u64,
    kind: String,
    base_version: String,
    inner_version: String,
    models: Vec<String>,
}

impl From<&crate::firmware::FirmwareImage> for FirmwareImageDto {
    fn from(i: &crate::firmware::FirmwareImage) -> Self {
        let hash: String = i.hash.iter().map(|b| format!("{:02x}", b)).collect();
        FirmwareImageDto {
            id: i.id,
            vendor: i.vendor.clone(),
            model: i.model.clone(),
            hw_version: i.hw_version.clone(),
            version: i.version.clone(),
            file_name: i.file_name.clone(),
            size: i.size,
            hash,
            stored_path: i.stored_path.clone(),
            uploaded_at: i.uploaded_at,
            kind: i.kind.as_str().to_string(),
            base_version: i.base_version.clone(),
            inner_version: i.inner_version.clone(),
            models: i.models.clone(),
        }
    }
}

#[derive(Deserialize)]
struct UpgradeReq {
    image_id: i64,
}

// --- Handlers ---

async fn list_devices(State(st): State<Arc<AppData>>) -> Result<Json<Vec<DeviceDto>>, ApiError> {
    let mut out: Vec<DeviceDto> = st
        .devices
        .list()?
        .iter()
        .map(|d| DeviceDto::new(d, st.devices.is_online(d.mac)))
        .collect();
    out.sort_by(|a, b| a.mac.cmp(&b.mac));
    Ok(Json(out))
}

async fn get_device(
    State(st): State<Arc<AppData>>,
    Path(mac): Path<String>,
) -> Result<Json<DeviceDto>, ApiError> {
    let mac = device::mac_from_str(&mac).map_err(ApiError::from)?;
    match st.devices.get(mac)? {
        Some(d) => Ok(Json(DeviceDto::new(&d, st.devices.is_online(mac)))),
        None => Err(ApiError::not_found("device not found")),
    }
}

#[derive(Deserialize)]
struct DeviceMeta {
    name: Option<String>,
    description: Option<String>,
}

async fn update_device(
    State(st): State<Arc<AppData>>,
    Path(mac): Path<String>,
    Json(meta): Json<DeviceMeta>,
) -> Result<Json<DeviceDto>, ApiError> {
    let mac = device::mac_from_str(&mac).map_err(ApiError::from)?;
    let name = meta.name.unwrap_or_default();
    let description = meta.description.unwrap_or_default();
    st.devices.set_metadata(mac, &name, &description)?;
    match st.devices.get(mac)? {
        Some(d) => Ok(Json(DeviceDto::new(&d, st.devices.is_online(mac)))),
        None => Err(ApiError::not_found("device not found")),
    }
}

/// Approve a pending WTP so it becomes managed.
async fn approve_device(
    State(st): State<Arc<AppData>>,
    Path(mac): Path<String>,
) -> Result<Json<DeviceDto>, ApiError> {
    let mac = device::mac_from_str(&mac).map_err(ApiError::from)?;
    st.devices.approve(mac)?;
    match st.devices.get(mac)? {
        Some(d) => Ok(Json(DeviceDto::new(&d, st.devices.is_online(mac)))),
        None => Err(ApiError::not_found("device not found")),
    }
}

#[derive(Deserialize)]
struct RadioFilter {
    mac: Option<String>,
}

async fn list_radios(
    State(st): State<Arc<AppData>>,
    Query(q): Query<RadioFilter>,
) -> Result<Json<Vec<RadioDto>>, ApiError> {
    let out = match q.mac {
        Some(m) => {
            let mac = device::mac_from_str(&m).map_err(ApiError::from)?;
            st.radios
                .list_by_device(mac)?
                .iter()
                .map(RadioDto::from)
                .collect::<Vec<_>>()
        }
        None => st
            .radios
            .list_all()?
            .iter()
            .map(RadioDto::from)
            .collect::<Vec<_>>(),
    };
    Ok(Json(out))
}

#[derive(Serialize)]
struct RadioWlanDto {
    mac: String,
    radio_id: u8,
    wlan_id: u8,
    ssid: String,
    security: SecurityDto,
    wlan_enable: bool,
    isolate: bool,
    broadcast: bool,
    client_count: u32,
    vlan_id: u32,
    rekey_period: u32,
    /// Compatibility caveats; empty unless the set involved a trade-off.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
}

/// API view of a WLAN security policy, keeping the two dimensions apart.
#[derive(Serialize)]
struct SecurityDto {
    akm: String,
    cipher: String,
    pmf: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    psk: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    radius: Option<RadiusDto>,
}

/// API view of an enterprise RADIUS endpoint. The shared secret is never
/// returned; a configured secret is reported as the mask so the UI can show
/// "unchanged" without exposing it.
#[derive(Serialize)]
struct RadiusDto {
    source: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    auth_server: String,
    auth_port: u16,
    #[serde(skip_serializing_if = "String::is_empty")]
    acct_server: String,
    acct_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret: Option<String>,
}

impl From<&RadiusPolicy> for RadiusDto {
    fn from(r: &RadiusPolicy) -> Self {
        RadiusDto {
            source: r.source.as_str().into(),
            auth_server: r.auth_server.clone(),
            auth_port: r.auth_port,
            acct_server: r.acct_server.clone(),
            acct_port: r.acct_port,
            secret: r.secret.as_ref().map(|_| SECRET_MASK.to_string()),
        }
    }
}

impl From<&SecurityPolicy> for SecurityDto {
    fn from(p: &SecurityPolicy) -> Self {
        SecurityDto {
            akm: p.akm.as_str().into(),
            cipher: p.cipher.as_str().into(),
            pmf: p.pmf.as_str().into(),
            psk: p.psk.clone(),
            radius: p.radius.as_ref().map(RadiusDto::from),
        }
    }
}

fn serde_default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct RadiusReq {
    /// "builtin" (the AC's own authenticator) or "external".
    source: Option<String>,
    auth_server: Option<String>,
    auth_port: Option<u16>,
    acct_server: Option<String>,
    acct_port: Option<u16>,
    /// `"********"` or omitted keeps the stored secret; an empty string clears
    /// it. Never echoed by a GET.
    secret: Option<String>,
}

#[derive(Deserialize)]
struct RadioWlanReq {
    radio_id: u8,
    wlan_id: Option<u8>,
    ssid: String,
    /// Key-management ("open" | "psk" | "psk-sae" | "sae" | "dot1x" |
    /// "ft-dot1x") and cipher ("tkip" | "ccmp" | "tkip+ccmp"); pmf defaults to
    /// disabled.
    akm: String,
    cipher: Option<String>,
    pmf: Option<String>,
    psk: Option<String>,
    /// RADIUS endpoint for an enterprise akm.
    radius: Option<RadiusReq>,
    /// H3C 0xfde8 record fields; optional with DB-matching defaults
    /// (record up, SSID visible).
    #[serde(default = "serde_default_true")]
    wlan_enable: bool,
    #[serde(default)]
    isolate: bool,
    #[serde(default = "serde_default_true")]
    broadcast: bool,
    #[serde(default)]
    client_count: u32,
    #[serde(default)]
    vlan_id: u32,
    #[serde(default)]
    rekey_period: u32,
}

/// List the per-radio WLAN configurations pushed to a WTP.
async fn list_device_wlans(
    State(st): State<Arc<AppData>>,
    Path(mac): Path<String>,
) -> Result<Json<Vec<RadioWlanDto>>, ApiError> {
    let mac = device::mac_from_str(&mac).map_err(ApiError::from)?;
    let wlans = st.radios.list_wlans(mac)?;
    Ok(Json(
        wlans
            .iter()
            .map(|w| RadioWlanDto {
                mac: device::mac_to_str(w.mac),
                radio_id: w.radio_id,
                wlan_id: w.wlan_id,
                ssid: w.ssid.clone(),
                security: (&w.security).into(),
                wlan_enable: w.wlan_enable,
                isolate: w.isolate,
                broadcast: w.broadcast,
                client_count: w.client_count,
                vlan_id: w.vlan_id,
                rekey_period: w.rekey_period,
                warnings: Vec::new(),
            })
            .collect(),
    ))
}

/// Set (insert or overwrite) a per-radio WLAN configuration for a WTP. The new
/// value takes effect on the WTP's next Configure-phase push. Compatibility
/// caveats are returned in `warnings`.
async fn set_device_wlan(
    State(st): State<Arc<AppData>>,
    Path(mac): Path<String>,
    Json(req): Json<RadioWlanReq>,
) -> Result<Json<RadioWlanDto>, ApiError> {
    let mac = device::mac_from_str(&mac).map_err(ApiError::from)?;
    let device = st.devices.get(mac)?;
    let max_slot = device
        .as_ref()
        .map(|d| max_wlan_slots(d.vendor.as_deref()))
        .unwrap_or(16);
    let wlan_id = req.wlan_id.unwrap_or(1);
    if !(1..=max_slot).contains(&wlan_id) {
        return Err(ApiError::bad_request(format!(
            "wlan_id must be within 1..={max_slot} for this device"
        )));
    }
    let existing = st.radios.get_wlan(mac, req.radio_id, wlan_id)?;
    let existing_radius = existing.as_ref().and_then(|w| w.security.radius.as_ref());
    let security = parse_security_policy(
        &req.akm,
        req.cipher.as_deref(),
        req.pmf.as_deref(),
        req.psk.as_deref(),
        req.radius.as_ref(),
        existing_radius,
    )?;
    if security.akm.is_enterprise() {
        if security
            .radius
            .as_ref()
            .is_some_and(|r| r.source == RadiusSource::Builtin)
        {
            builtin_radius_ready(&st)?;
        }
        match &device {
            Some(d) if device_enterprise_ok(&st, d) => {}
            Some(d) => {
                return Err(ApiError {
                    status: StatusCode::CONFLICT,
                    msg: format!(
                        "802.1X is not supported by {} {}",
                        d.vendor.as_deref().unwrap_or("unknown"),
                        d.model.as_deref().unwrap_or("?")
                    ),
                })
            }
            None => return Err(ApiError::not_found("device not found")),
        }
    }
    let mut warnings = policy_warnings(&st, &security);
    let (client_count, limit_warning) =
        clamp_client_limit(device_client_range(&st, mac)?, req.client_count);
    warnings.extend(limit_warning);
    let w = RadioWlan {
        mac,
        radio_id: req.radio_id,
        wlan_id,
        ssid: req.ssid.clone(),
        security: security.clone(),
        wlan_enable: req.wlan_enable,
        isolate: req.isolate,
        broadcast: req.broadcast,
        client_count,
        vlan_id: req.vlan_id,
        rekey_period: req.rekey_period,
    };
    st.radios.set_wlan(&w)?;
    logx::admin(format!(
        "WLAN config set for {} radio {}: ssid={}, akm={}, cipher={}, pmf={}, broadcast={}",
        device::mac_to_str(mac),
        req.radio_id,
        req.ssid,
        security.akm.as_str(),
        security.cipher.as_str(),
        security.pmf.as_str(),
        req.broadcast
    ));
    Ok(Json(RadioWlanDto {
        mac: device::mac_to_str(mac),
        radio_id: req.radio_id,
        wlan_id,
        ssid: req.ssid,
        security: (&security).into(),
        wlan_enable: req.wlan_enable,
        isolate: req.isolate,
        broadcast: req.broadcast,
        client_count,
        vlan_id: req.vlan_id,
        rekey_period: req.rekey_period,
        warnings,
    }))
}

#[derive(Serialize)]
struct H3cRadioHeaderDto {
    radio_id: u8,
    enable: bool,
    power: u32,
    mode: u32,
    bandwidth: u32,
    channel: u32,
}

impl From<H3cRadioHeader> for H3cRadioHeaderDto {
    fn from(h: H3cRadioHeader) -> Self {
        H3cRadioHeaderDto {
            radio_id: h.radio_id,
            enable: h.enable,
            power: h.power,
            mode: h.mode,
            bandwidth: h.bandwidth,
            channel: h.channel,
        }
    }
}

/// H3C band-header config body; absent fields keep the stored value.
#[derive(Deserialize)]
struct H3cRadioHeaderPatch {
    enable: Option<bool>,
    power: Option<u32>,
    mode: Option<u32>,
    bandwidth: Option<u32>,
    channel: Option<u32>,
}

/// Read a radio's H3C 0xfde8 band-header config (defaults when never stored).
async fn get_radio_h3c_header(
    State(st): State<Arc<AppData>>,
    Path((mac, radio_id)): Path<(String, u8)>,
) -> Result<Json<H3cRadioHeaderDto>, ApiError> {
    let mac = device::mac_from_str(&mac).map_err(ApiError::from)?;
    let h = st.radios.h3c_header(mac, radio_id)?;
    Ok(Json(h.into()))
}

/// Update a radio's H3C 0xfde8 band-header config (enable/power/mode/channel).
async fn set_radio_h3c_header(
    State(st): State<Arc<AppData>>,
    Path((mac, radio_id)): Path<(String, u8)>,
    Json(p): Json<H3cRadioHeaderPatch>,
) -> Result<Json<H3cRadioHeaderDto>, ApiError> {
    let mac = device::mac_from_str(&mac).map_err(ApiError::from)?;
    let mut h = st.radios.h3c_header(mac, radio_id)?;
    if let Some(v) = p.enable {
        h.enable = v;
    }
    if let Some(v) = p.power {
        h.power = v;
    }
    if let Some(v) = p.mode {
        h.mode = v;
    }
    if let Some(v) = p.bandwidth {
        h.bandwidth = v;
    }
    if let Some(v) = p.channel {
        h.channel = v;
    }
    st.radios.set_h3c_header(mac, &h)?;
    logx::admin(format!(
        "H3C radio header set for {} radio {}: enable={}, power={}, mode={}, bandwidth={}, channel={}",
        device::mac_to_str(mac),
        h.radio_id,
        h.enable,
        h.power,
        h.mode,
        h.bandwidth,
        h.channel
    ));
    Ok(Json(h.into()))
}

#[derive(Deserialize)]
struct StationFilter {
    mac: Option<String>,
}

async fn list_stations(
    State(st): State<Arc<AppData>>,
    Query(q): Query<StationFilter>,
) -> Result<Json<Vec<StationDto>>, ApiError> {
    let out = match q.mac {
        Some(m) => {
            let mac = device::mac_from_str(&m).map_err(ApiError::from)?;
            st.stations
                .list_by_wtp(mac)?
                .iter()
                .map(StationDto::from)
                .collect::<Vec<_>>()
        }
        None => st
            .stations
            .list_all()?
            .iter()
            .map(StationDto::from)
            .collect::<Vec<_>>(),
    };
    Ok(Json(out))
}

async fn list_profiles(State(st): State<Arc<AppData>>) -> Result<Json<Vec<ProfileDto>>, ApiError> {
    Ok(Json(
        st.profiles.list()?.iter().map(ProfileDto::from).collect(),
    ))
}

#[derive(Deserialize)]
struct ProfileCreate {
    name: String,
    method: String,
    cipher: String,
    caps: Option<u16>,
}

async fn create_profile(
    State(st): State<Arc<AppData>>,
    Json(p): Json<ProfileCreate>,
) -> Result<Json<ProfileDto>, ApiError> {
    st.profiles
        .upsert(&p.name, &p.method, &p.cipher, p.caps.unwrap_or(0))?;
    match st.profiles.get(&p.name)? {
        Some(prof) => Ok(Json((&prof).into())),
        None => Err(ApiError::not_found("profile create failed")),
    }
}

/// Placeholder returned instead of long-lived secrets. A PUT carrying it keeps
/// the stored value, so a form round-trip never pushes the secret through the
/// browser again.
const SECRET_MASK: &str = "********";

fn masked(value: &str) -> String {
    if value.is_empty() {
        String::new()
    } else {
        SECRET_MASK.to_string()
    }
}

#[derive(Serialize)]
struct Dot1xDto {
    enabled: bool,
    listen_port: u16,
    server_ip: String,
    shared_secret: String,
    provider: &'static str,
    method: &'static str,
    upstream_addr: String,
    upstream_secret: String,
    p12_password: String,
}

impl From<&Dot1xConfig> for Dot1xDto {
    fn from(c: &Dot1xConfig) -> Self {
        Dot1xDto {
            enabled: c.enabled,
            listen_port: c.listen_port,
            server_ip: c.server_ip.clone(),
            shared_secret: masked(&c.shared_secret),
            provider: c.provider.as_str(),
            method: c.method.as_str(),
            upstream_addr: c.upstream_addr.clone(),
            upstream_secret: masked(&c.upstream_secret),
            p12_password: masked(&c.p12_password),
        }
    }
}

#[derive(Deserialize)]
struct Dot1xReq {
    enabled: bool,
    listen_port: Option<u16>,
    server_ip: Option<String>,
    shared_secret: Option<String>,
    provider: Option<String>,
    method: Option<String>,
    upstream_addr: Option<String>,
    upstream_secret: Option<String>,
    /// Blank resets to the default import password.
    p12_password: Option<String>,
}

async fn get_dot1x(State(st): State<Arc<AppData>>) -> Result<Json<Dot1xDto>, ApiError> {
    Ok(Json(Dot1xDto::from(&st.dot1x.config()?)))
}

async fn set_dot1x(
    State(st): State<Arc<AppData>>,
    Json(req): Json<Dot1xReq>,
) -> Result<Json<Dot1xDto>, ApiError> {
    let previous = st.dot1x.config()?;
    let mut cfg = previous.clone();
    cfg.enabled = req.enabled;
    if let Some(v) = req.listen_port {
        cfg.listen_port = v;
    }
    if let Some(v) = req.server_ip {
        cfg.server_ip = v;
    }
    if let Some(v) = req.shared_secret {
        if v != SECRET_MASK {
            cfg.shared_secret = v;
        }
    }
    if let Some(v) = req.provider {
        cfg.provider = Provider::parse(&v)
            .ok_or_else(|| ApiError::bad_request("provider must be builtin or external"))?;
    }
    if let Some(v) = req.method {
        cfg.method = EapKind::parse(&v)
            .ok_or_else(|| ApiError::bad_request("method must be peap, ttls or tls"))?;
    }
    if let Some(v) = req.upstream_addr {
        cfg.upstream_addr = v;
    }
    if let Some(v) = req.upstream_secret {
        if v != SECRET_MASK {
            cfg.upstream_secret = v;
        }
    }
    if let Some(v) = req.p12_password {
        let v = v.trim().to_string();
        if v != SECRET_MASK {
            if v.chars().count() > 64 {
                return Err(ApiError::bad_request("p12_password is too long"));
            }
            cfg.p12_password = v;
        }
    }
    if cfg.listen_port == 0 {
        return Err(ApiError::bad_request("listen_port must be in 1..=65535"));
    }
    let server_ip = cfg.server_ip.trim();
    if !server_ip.is_empty() && server_ip.parse::<std::net::IpAddr>().is_err() {
        return Err(ApiError::bad_request(
            "server_ip must be an IPv4 or IPv6 address",
        ));
    }
    if cfg.enabled && cfg.shared_secret.is_empty() {
        return Err(ApiError::bad_request(
            "shared_secret is required when 802.1X is enabled",
        ));
    }
    if matches!(cfg.provider, Provider::External) {
        if cfg
            .upstream_addr
            .trim()
            .parse::<std::net::SocketAddr>()
            .is_err()
        {
            return Err(ApiError::bad_request(
                "upstream_addr must be an IP:port address",
            ));
        }
        if cfg.upstream_secret.is_empty() {
            return Err(ApiError::bad_request(
                "upstream_secret is required for the external provider",
            ));
        }
    }
    st.dot1x.set_config(&cfg)?;
    // A built-in enterprise SSID embeds the shared secret and listen port at
    // push time; a change makes every such WLAN stale.
    if cfg.enabled != previous.enabled
        || cfg.shared_secret != previous.shared_secret
        || cfg.listen_port != previous.listen_port
        || cfg.server_ip != previous.server_ip
    {
        match st.wcfg.mark_builtin_radius_pending() {
            Ok(0) => {}
            Ok(n) => logx::system(format!(
                "built-in RADIUS change queued {n} WTP(s) for a configuration push"
            )),
            Err(e) => logx::system(format!(
                "built-in RADIUS change: failed to queue a configuration push: {e}"
            )),
        }
    }
    logx::system(format!(
        "802.1X {} (provider {}, method {})",
        if cfg.enabled { "enabled" } else { "disabled" },
        cfg.provider.as_str(),
        cfg.method.as_str()
    ));
    Ok(Json(Dot1xDto::from(&st.dot1x.config()?)))
}

#[derive(Serialize)]
struct EapUserDto {
    username: String,
    allow_tls: bool,
    enabled: bool,
    note: String,
    has_password: bool,
}

#[derive(Deserialize)]
struct EapUserReq {
    username: String,
    password: Option<String>,
    allow_tls: Option<bool>,
    enabled: Option<bool>,
    note: Option<String>,
}

async fn list_eap_users(State(st): State<Arc<AppData>>) -> Result<Json<Vec<EapUserDto>>, ApiError> {
    let users = st.dot1x.list_users()?;
    Ok(Json(
        users
            .into_iter()
            .map(|u| EapUserDto {
                username: u.username,
                allow_tls: u.allow_tls,
                enabled: u.enabled,
                note: u.note,
                has_password: u.nt_hash.is_some(),
            })
            .collect(),
    ))
}

async fn upsert_eap_user(
    State(st): State<Arc<AppData>>,
    Json(req): Json<EapUserReq>,
) -> Result<Json<Vec<EapUserDto>>, ApiError> {
    if req.username.trim().is_empty() {
        return Err(ApiError::bad_request("username is required"));
    }
    st.dot1x.upsert_user(
        req.username.trim(),
        req.password.as_deref(),
        req.allow_tls.unwrap_or(false),
        req.enabled.unwrap_or(true),
        req.note.as_deref().unwrap_or(""),
    )?;
    list_eap_users(State(st)).await
}

async fn delete_eap_user(
    State(st): State<Arc<AppData>>,
    Path(username): Path<String>,
) -> Result<Json<Vec<EapUserDto>>, ApiError> {
    st.dot1x.delete_user(&username)?;
    list_eap_users(State(st)).await
}

#[derive(Serialize)]
struct Dot1xSsidDto {
    ssid: String,
    provider: Option<String>,
    method: Option<String>,
    upstream_addr: Option<String>,
    upstream_secret: Option<String>,
}

impl From<SsidOverride> for Dot1xSsidDto {
    fn from(o: SsidOverride) -> Self {
        Dot1xSsidDto {
            ssid: o.ssid,
            provider: o.provider,
            method: o.method,
            upstream_addr: o.upstream_addr,
            upstream_secret: o.upstream_secret.as_deref().map(masked),
        }
    }
}

async fn list_dot1x_ssids(
    State(st): State<Arc<AppData>>,
) -> Result<Json<Vec<Dot1xSsidDto>>, ApiError> {
    Ok(Json(
        st.dot1x
            .list_ssids()?
            .into_iter()
            .map(Dot1xSsidDto::from)
            .collect(),
    ))
}

#[derive(Deserialize)]
struct Dot1xSsidReq {
    ssid: String,
    provider: Option<String>,
    method: Option<String>,
    upstream_addr: Option<String>,
    upstream_secret: Option<String>,
}

async fn upsert_dot1x_ssid(
    State(st): State<Arc<AppData>>,
    Json(req): Json<Dot1xSsidReq>,
) -> Result<Json<Vec<Dot1xSsidDto>>, ApiError> {
    if req.ssid.trim().is_empty() {
        return Err(ApiError::bad_request("ssid is required"));
    }
    let ssid = req.ssid.trim().to_string();
    // A round-tripped form sends the mask back; keep the stored secret then.
    let upstream_secret = if req.upstream_secret.as_deref() == Some(SECRET_MASK) {
        st.dot1x
            .ssid_override(&ssid)?
            .and_then(|o| o.upstream_secret)
    } else {
        req.upstream_secret
    };
    st.dot1x.upsert_ssid(&SsidOverride {
        ssid,
        provider: req.provider,
        method: req.method,
        upstream_addr: req.upstream_addr,
        upstream_secret,
    })?;
    list_dot1x_ssids(State(st)).await
}

async fn delete_dot1x_ssid(
    State(st): State<Arc<AppData>>,
    Path(ssid): Path<String>,
) -> Result<Json<Vec<Dot1xSsidDto>>, ApiError> {
    st.dot1x.delete_ssid(&ssid)?;
    list_dot1x_ssids(State(st)).await
}

#[derive(Deserialize)]
struct EventsQuery {
    /// Return events with `seq > since` (default 0 = full buffer). Non-destructive.
    since: Option<u64>,
}

async fn list_events(Query(q): Query<EventsQuery>) -> Result<Json<Vec<EventDto>>, ApiError> {
    let since = q.since.unwrap_or(0);
    Ok(Json(
        logx::snapshot(since)
            .into_iter()
            .map(EventDto::from)
            .collect(),
    ))
}

async fn list_firmware(
    State(st): State<Arc<AppData>>,
) -> Result<Json<Vec<FirmwareImageDto>>, ApiError> {
    Ok(Json(
        st.fw
            .list_images()?
            .iter()
            .map(FirmwareImageDto::from)
            .collect(),
    ))
}

async fn upload_firmware(
    State(st): State<Arc<AppData>>,
    mut multipart: Multipart,
) -> Result<Json<FirmwareImageDto>, ApiError> {
    let mut vendor = String::new();
    let mut model = String::new();
    let mut hw_version = String::new();
    let mut file_name: Option<String> = None;
    let mut file_bytes: Option<Vec<u8>> = None;

    while let Some(field) = multipart.next_field().await.map_err(ApiError::from)? {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "vendor" => vendor = field.text().await.map_err(ApiError::from)?,
            "model" => model = field.text().await.map_err(ApiError::from)?,
            "hw_version" => hw_version = field.text().await.map_err(ApiError::from)?,
            "file" => {
                file_name = field.file_name().map(|s| s.to_string());
                file_bytes = Some(field.bytes().await.map_err(ApiError::from)?.to_vec());
            }
            _ => {}
        }
    }

    let file_name = file_name.filter(|f| !f.is_empty());
    let file_bytes = file_bytes.unwrap_or_default();
    let file_name = file_name.ok_or_else(|| ApiError::bad_request("missing firmware file"))?;
    if file_bytes.is_empty() {
        return Err(ApiError::bad_request("empty firmware file"));
    }

    // Vendor / model / hardware are optional: the image format supplies them,
    // and a non-empty field only overrides what was detected.
    fn given(s: &str) -> Option<&str> {
        let s = s.trim();
        (!s.is_empty()).then_some(s)
    }
    if crate::firmware::detect_image(&file_name, &file_bytes).is_none()
        && (given(&vendor).is_none() || given(&model).is_none())
    {
        return Err(ApiError::bad_request(format!(
            "unrecognized firmware '{file_name}': supported formats are {}; \
             fill vendor and model to store it explicitly",
            crate::firmware::SUPPORTED_FORMATS
        )));
    }

    let img = st.fw.save_upload(
        &file_name,
        &file_bytes,
        given(&vendor),
        given(&model),
        given(&hw_version),
    )?;
    let version = if img.version.is_empty() {
        "-"
    } else {
        img.version.as_str()
    };
    logx::firmware(format!(
        "firmware uploaded: {} ({:.1} KiB, {} {} {})",
        img.stored_path,
        img.size as f64 / 1024.0,
        img.vendor,
        img.model,
        version,
    ));
    Ok(Json((&img).into()))
}

#[derive(Serialize)]
struct SystemDto {
    update_firmware_on_startup: bool,
}

#[derive(Deserialize)]
struct SystemReq {
    update_firmware_on_startup: bool,
}

async fn get_system(State(st): State<Arc<AppData>>) -> Json<SystemDto> {
    Json(SystemDto {
        update_firmware_on_startup: st.fw_policy.update_on_join(),
    })
}

async fn set_system(
    State(st): State<Arc<AppData>>,
    Json(req): Json<SystemReq>,
) -> Result<Json<SystemDto>, ApiError> {
    st.fw_policy
        .set_update_on_join(req.update_firmware_on_startup)?;
    logx::system(format!(
        "startup firmware update {}",
        if req.update_firmware_on_startup {
            "enabled"
        } else {
            "disabled"
        }
    ));
    Ok(Json(SystemDto {
        update_firmware_on_startup: st.fw_policy.update_on_join(),
    }))
}

async fn trigger_upgrade(
    State(st): State<Arc<AppData>>,
    Path(mac): Path<String>,
    Json(req): Json<UpgradeReq>,
) -> Result<Json<FirmwareImageDto>, ApiError> {
    let mac = device::mac_from_str(&mac).map_err(ApiError::from)?;
    let img = match st.fw.get_image(req.image_id)? {
        Some(i) => i,
        None => return Err(ApiError::not_found("image not found")),
    };
    let device = st.devices.get(mac)?;
    if img.is_patch() {
        let vendor = device
            .as_ref()
            .and_then(|d| d.vendor.clone())
            .unwrap_or_default();
        if !vendor.is_empty() && !vendor.eq_ignore_ascii_case("huawei") {
            return Err(ApiError::bad_request(
                "patch firmware can only be applied to a Huawei WTP",
            ));
        }
        let sw = device
            .as_ref()
            .and_then(|d| d.sw_version.clone())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ApiError::bad_request(format!(
                    "cannot verify patch {} baseline: WTP {} software version is unknown",
                    img.version,
                    device::mac_to_str(mac)
                ))
            })?;
        if !crate::firmware::patch_base_matches(&img, &sw) {
            return Err(ApiError::bad_request(format!(
                "patch {} applies to baseline {}, but WTP {} runs {}",
                img.version,
                if img.base_version.is_empty() {
                    img.inner_version.as_str()
                } else {
                    img.base_version.as_str()
                },
                device::mac_to_str(mac),
                sw
            )));
        }
    }
    let bytes = st.fw.load_image_bytes(req.image_id)?.unwrap_or_default();
    let name = format!(
        "{}/{}/{}/{}",
        img.vendor, img.model, img.hw_version, img.file_name
    );

    let _record = st.fw.record_start(&mac, &name, img.size as u32, &img.hash);
    if !st.upgrade.trigger(
        mac,
        UpgradeCmd::Start {
            image: bytes,
            name: img.file_name.clone(),
            version: img.version.clone(),
            kind: img.kind,
            base_version: img.base_version.clone(),
        },
    ) {
        // No live session: with startup updates disabled an offline WTP cannot
        // be upgraded at all, so fail instead of queueing silently.
        if !st.fw_policy.update_on_join() {
            return Err(ApiError::bad_request(format!(
                "WTP {} is offline and startup firmware update is disabled",
                device::mac_to_str(mac)
            )));
        }
        // No live session: queue the image so the WTP is told about it on its
        // next join (H3C/Ruijie in the Join Response, Huawei when it enters Run).
        // Either side identifies the supported vendors: the device may not have
        // joined yet (no vendor recorded) while the selected image's vendor is
        // known.
        let vendor = st
            .devices
            .get(mac)?
            .and_then(|d| d.vendor)
            .unwrap_or_else(|| img.vendor.clone());
        let supported = matches!(
            vendor.to_ascii_lowercase().as_str(),
            "h3c" | "ruijie" | "huawei"
        );
        if !supported {
            return Err(ApiError::not_found(format!(
                "WTP {} is not in a live session",
                device::mac_to_str(mac)
            )));
        }
        st.upgrade.queue_pending(mac, img.id);
        logx::firmware(format!(
            "firmware {} queued for WTP {} (announced when the WTP next joins)",
            name,
            device::mac_to_str(mac)
        ));
        return Ok(Json((&img).into()));
    }
    logx::firmware(format!(
        "firmware {} queued for WTP {}",
        name,
        device::mac_to_str(mac)
    ));
    Ok(Json((&img).into()))
}

/// Request body for a management-plane Configuration Update push: the list of
/// H3C config-update elements to place in a Configuration Update Request (mtype
/// 7). Only the element types the AX60 request parser recognizes are exposed;
/// WLAN runtime config uses the opaque 0xfdf1 batch blob (not yet decoded) and
/// firmware image signalling rides the Image Data exchange instead.
#[derive(Deserialize)]
struct ConfigUpdateReq {
    elements: Vec<ConfigUpdateElemReq>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ConfigUpdateElemReq {
    KeepAlive { value: u32 },
    ApName { name: String },
    Led { value: u32 },
    Telnet { value: u32 },
    Roaming { value: u32 },
    Channel { radio: u8, channel: u8 },
    Power { radio: u8, power: u32 },
    AcAddressChange { ip: String },
}

impl ConfigUpdateElemReq {
    fn into_elem(self) -> Result<ConfigUpdateElem, ApiError> {
        Ok(match self {
            ConfigUpdateElemReq::KeepAlive { value } => ConfigUpdateElem::KeepAlive(value),
            ConfigUpdateElemReq::ApName { name } => ConfigUpdateElem::ApName(name.into_bytes()),
            ConfigUpdateElemReq::Led { value } => ConfigUpdateElem::Led(value),
            ConfigUpdateElemReq::Telnet { value } => ConfigUpdateElem::Telnet(value),
            ConfigUpdateElemReq::Roaming { value } => ConfigUpdateElem::Roaming(value),
            ConfigUpdateElemReq::Channel { radio, channel } => {
                ConfigUpdateElem::Channel { radio, channel }
            }
            ConfigUpdateElemReq::Power { radio, power } => ConfigUpdateElem::Power { radio, power },
            ConfigUpdateElemReq::AcAddressChange { ip } => {
                ConfigUpdateElem::AcAddressChange(ip.parse().map_err(|_| ApiError {
                    status: StatusCode::BAD_REQUEST,
                    msg: format!("invalid AC address: {ip}"),
                })?)
            }
        })
    }
}

#[derive(Serialize)]
struct ConfigUpdateAck {
    queued: bool,
}

/// Queue a Configuration Update Request for a WTP's live CAPWAP session. The
/// session sends it and matches the WTP's Configuration Update Response (mtype
/// 8), whose Result Code (tag 33) confirms or rejects the push.
async fn trigger_config_update(
    State(st): State<Arc<AppData>>,
    Path(mac): Path<String>,
    Json(req): Json<ConfigUpdateReq>,
) -> Result<Json<ConfigUpdateAck>, ApiError> {
    let mac = device::mac_from_str(&mac).map_err(ApiError::from)?;
    if req.elements.is_empty() {
        return Err(ApiError {
            status: StatusCode::BAD_REQUEST,
            msg: "elements must not be empty".into(),
        });
    }
    let mut elems = Vec::with_capacity(req.elements.len());
    let led = req.elements.iter().find_map(|e| match e {
        ConfigUpdateElemReq::Led { value } => Some(*value != 0),
        _ => None,
    });
    for e in req.elements {
        elems.push(e.into_elem()?);
    }
    // Reject LED control for a vendor profile without a carrier (Huawei) so
    // the capability is disabled at the API boundary, not only logged later.
    if led.is_some() {
        if let Some(d) = st.devices.get(mac)? {
            if let Some(profile) = d.vendor.as_deref().and_then(VendorProfile::for_vendor_name) {
                if !profile.supports_led() {
                    return Err(ApiError::bad_request(format!(
                        "LED control is not supported by {}",
                        d.vendor.as_deref().unwrap_or("this device")
                    )));
                }
            }
        }
    }
    // The LED state is also a per-device setting: remember the requested value
    // so it is shown in the UI and re-applied when the WTP next enters Run,
    // whether or not it currently has a live session.
    if let Some(on) = led {
        st.devices.set_led_on(mac, on)?;
    }
    let led_only = matches!(elems.as_slice(), [ConfigUpdateElem::Led(_)]);
    if !st.cfg_update.trigger(mac, ConfigUpdateCmd::Push { elems }) {
        if led_only {
            // Nothing to send right now; the setting is stored above and takes
            // effect at the WTP's next join.
            return Ok(Json(ConfigUpdateAck { queued: false }));
        }
        return Err(ApiError::not_found(format!(
            "WTP {} is not in a live session",
            device::mac_to_str(mac)
        )));
    }
    logx::device(format!(
        "configuration update queued for WTP {}",
        device::mac_to_str(mac)
    ));
    Ok(Json(ConfigUpdateAck { queued: true }))
}

// --- G1/G3: AP lifecycle (reset / disable) and client eviction ---

#[derive(Serialize)]
struct WtpCmdAck {
    queued: bool,
}

/// Error for a WTP whose live CAPWAP session is absent.
fn not_live(mac: &device::Mac) -> ApiError {
    ApiError::not_found(format!(
        "WTP {} is not in a live session",
        device::mac_to_str(*mac)
    ))
}

/// Restart a WTP (Reset Request, mtype 17); it reboots on its current image.
async fn reset_device(
    State(st): State<Arc<AppData>>,
    Path(mac): Path<String>,
) -> Result<Json<WtpCmdAck>, ApiError> {
    let mac = device::mac_from_str(&mac).map_err(ApiError::from)?;
    if !st.wtp_cmd.trigger(mac, WtpCmd::Reset) {
        return Err(not_live(&mac));
    }
    logx::device(format!("reset queued for WTP {}", device::mac_to_str(mac)));
    Ok(Json(WtpCmdAck { queued: true }))
}

/// Disable a WTP: restore factory defaults (Clear Configuration Request, mtype
/// 23) and, once acknowledged, restart it (Reset Request, mtype 17).
async fn disable_device(
    State(st): State<Arc<AppData>>,
    Path(mac): Path<String>,
) -> Result<Json<WtpCmdAck>, ApiError> {
    let mac = device::mac_from_str(&mac).map_err(ApiError::from)?;
    if !st.wtp_cmd.trigger(mac, WtpCmd::Disable) {
        return Err(not_live(&mac));
    }
    logx::device(format!(
        "disable queued for WTP {} (clear configuration, then reset)",
        device::mac_to_str(mac)
    ));
    Ok(Json(WtpCmdAck { queued: true }))
}

#[derive(Serialize)]
struct DisconnectAck {
    queued: bool,
    client: String,
}

/// Evict one station from a WTP by MAC (Release Client by AC Request, mtype
/// 139). The station must belong to the named AP; the AC does not remove the
/// local record — it disappears when the WTP reports the de-association.
async fn disconnect_station(
    State(st): State<Arc<AppData>>,
    Path((mac, smac)): Path<(String, String)>,
) -> Result<Json<DisconnectAck>, ApiError> {
    let wmac = device::mac_from_str(&mac).map_err(ApiError::from)?;
    let smac = device::mac_from_str(&smac).map_err(ApiError::from)?;
    if st.stations.get(wmac, smac)?.is_none() {
        return Err(ApiError::not_found(format!(
            "station {} is not associated with AP {}",
            device::mac_to_str(smac),
            device::mac_to_str(wmac)
        )));
    }
    if !st.wtp_cmd.trigger(wmac, WtpCmd::ReleaseClient(smac)) {
        return Err(not_live(&wmac));
    }
    logx::device(format!(
        "client {} release queued for WTP {}",
        device::mac_to_str(smac),
        device::mac_to_str(wmac)
    ));
    Ok(Json(DisconnectAck {
        queued: true,
        client: device::mac_to_str(smac),
    }))
}

// --- D1: global wireless config, per-AP overrides and commit ---

/// Shared WLAN security/PSK validation. The key-management and cipher
/// dimensions are parsed separately (they are orthogonal); a secured network
/// requires an 8..63 char passphrase, an open one ignores any supplied key.
fn parse_security_policy(
    akm: &str,
    cipher: Option<&str>,
    pmf: Option<&str>,
    psk: Option<&str>,
    radius: Option<&RadiusReq>,
    existing: Option<&RadiusPolicy>,
) -> Result<SecurityPolicy, ApiError> {
    let akm = Akm::from_str(akm).ok_or_else(|| ApiError {
        status: StatusCode::BAD_REQUEST,
        msg: format!("invalid akm '{akm}' (open|psk|psk-sae|sae|dot1x|ft-dot1x)"),
    })?;
    if akm == Akm::FtDot1x {
        return Err(ApiError::bad_request(
            "ft-dot1x is not supported yet (needs an AP-side PMK relay)",
        ));
    }
    if akm.is_enterprise() && radius.is_none() {
        return Err(ApiError::bad_request(
            "an 802.1X akm requires a radius object",
        ));
    }
    if !akm.is_enterprise() && radius.is_some() {
        return Err(ApiError::bad_request(
            "radius applies only to an 802.1X akm",
        ));
    }
    let cipher = match cipher {
        Some(c) => Cipher::from_str(c).ok_or_else(|| ApiError {
            status: StatusCode::BAD_REQUEST,
            msg: format!("invalid cipher '{c}' (tkip|ccmp|tkip+ccmp)"),
        })?,
        None => Cipher::default(),
    };
    let pmf = match pmf {
        Some(p) => Pmf::from_str(p).ok_or_else(|| ApiError {
            status: StatusCode::BAD_REQUEST,
            msg: format!("invalid pmf '{p}' (disabled|capable|required)"),
        })?,
        None => Pmf::default(),
    };
    let psk = if akm.requires_psk() {
        let len = psk.map(str::len).unwrap_or(0);
        if !(8..=63).contains(&len) {
            return Err(ApiError {
                status: StatusCode::BAD_REQUEST,
                msg: "psk must be 8..63 characters for a PSK network".into(),
            });
        }
        psk.map(str::to_string)
    } else {
        None
    };
    let radius = match (akm.is_enterprise(), radius) {
        (false, _) => None,
        (true, Some(req)) => Some(parse_radius_policy(req, existing)?),
        (true, None) => unreachable!("checked above"),
    };
    let policy = SecurityPolicy {
        akm,
        cipher,
        psk,
        pmf,
        radius,
    };
    policy
        .validate()
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(policy)
}

/// Build an enterprise RADIUS policy from a request, inheriting the stored
/// secret when the client sends the mask or omits the field.
fn parse_radius_policy(
    req: &RadiusReq,
    existing: Option<&RadiusPolicy>,
) -> Result<RadiusPolicy, ApiError> {
    let source = match req.source.as_deref() {
        Some(s) => RadiusSource::from_str(s).ok_or_else(|| {
            ApiError::bad_request(format!("invalid radius source '{s}' (builtin|external)"))
        })?,
        None => existing.map(|r| r.source).unwrap_or_default(),
    };
    // The built-in source resolves from dot1x_config at push time, so any
    // stored endpoint or secret is meaningless.
    if source == RadiusSource::Builtin {
        return Ok(RadiusPolicy {
            source,
            auth_server: String::new(),
            auth_port: existing.map(|r| r.auth_port).unwrap_or(1812),
            acct_server: String::new(),
            acct_port: 0,
            secret: None,
        });
    }
    let auth_server = req
        .auth_server
        .clone()
        .or_else(|| existing.map(|r| r.auth_server.clone()))
        .unwrap_or_default()
        .trim()
        .to_string();
    let auth_port = req
        .auth_port
        .or_else(|| existing.map(|r| r.auth_port))
        .unwrap_or(1812);
    let acct_server = req
        .acct_server
        .clone()
        .or_else(|| existing.map(|r| r.acct_server.clone()))
        .unwrap_or_default()
        .trim()
        .to_string();
    let acct_port = req
        .acct_port
        .or_else(|| existing.map(|r| r.acct_port))
        .unwrap_or(0);
    let secret = match req.secret.as_deref() {
        Some(SECRET_MASK) | None => existing.and_then(|r| r.secret.clone()),
        Some("") => None,
        Some(v) => Some(v.to_string()),
    };
    Ok(RadiusPolicy {
        source,
        auth_server,
        auth_port,
        acct_server,
        acct_port,
        secret,
    })
}

/// Effective AP-side-plus-AC capability for one managed device.
fn device_caps(st: &AppData, d: &crate::device::Device) -> crate::capability::DeviceCaps {
    st.features.caps_for(
        d.vendor.as_deref().unwrap_or(""),
        d.model.as_deref().unwrap_or(""),
        d.sw_version.as_deref().unwrap_or(""),
    )
}

fn device_enterprise_ok(st: &AppData, d: &crate::device::Device) -> bool {
    device_caps(st, d)
        .effective(crate::capability::features::Feature::AkmEap)
        .satisfied()
}

/// Maximum WLAN slots per radio for a vendor family. TP-Link smart-roam
/// firmware carries eight slots; the other supported families accept sixteen.
fn max_wlan_slots(vendor: Option<&str>) -> u8 {
    let vendor: String = vendor
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect();
    if vendor == "tplink" {
        8
    } else {
        16
    }
}

/// Refuse an enterprise WLAN when any AP in its deployment scope cannot
/// express 802.1X. An uncharacterized AP fails closed. The message names the
/// offending models so the operator can scope the SSID around them.
fn enterprise_scope_gate(st: &AppData, scope: &Scope) -> Result<(), ApiError> {
    let mut unsupported: Vec<String> = Vec::new();
    for d in st.devices.list()?.into_iter().filter(|d| d.approved) {
        if let Scope::Tier(t) = scope {
            if !crate::capability::tier::evaluate(*t, &device_caps(st, &d)).met {
                continue;
            }
        }
        if !device_enterprise_ok(st, &d) {
            unsupported.push(format!(
                "{} {}",
                d.vendor.as_deref().unwrap_or("unknown"),
                d.model.as_deref().unwrap_or("?")
            ));
        }
    }
    unsupported.sort();
    unsupported.dedup();
    if unsupported.is_empty() {
        Ok(())
    } else {
        Err(ApiError {
            status: StatusCode::CONFLICT,
            msg: format!(
                "802.1X is not supported by AP(s) in this scope: {}",
                unsupported.join(", ")
            ),
        })
    }
}

/// A built-in RADIUS enterprise WLAN needs the AC's authenticator running with
/// a shared secret; fail at save time rather than pushing an unusable SSID.
fn builtin_radius_ready(st: &AppData) -> Result<(), ApiError> {
    let cfg = st.dot1x.config()?;
    if !cfg.enabled {
        return Err(ApiError::bad_request(
            "enable the 802.1X service before creating a built-in RADIUS SSID",
        ));
    }
    if cfg.shared_secret.is_empty() {
        return Err(ApiError::bad_request(
            "the 802.1X service has no shared secret; set one first",
        ));
    }
    Ok(())
}

/// Set-time compatibility caveats for a chosen policy: the floor and
/// client-group check plus every characterized product the push may target.
fn policy_warnings(st: &AppData, policy: &SecurityPolicy) -> Vec<String> {
    match st.caps.list() {
        Ok(caps) => crate::fleet::assess_choice(policy, ClientGroup::Wpa2Plus, &caps).messages,
        Err(_) => Vec::new(),
    }
}

/// The vendor profiles of the APs in the fleet, used by the recommender.
fn fleet_profiles(st: &AppData) -> Vec<VendorProfile> {
    let mut out = Vec::new();
    if let Ok(devices) = st.devices.list() {
        for d in devices {
            if !d.approved {
                continue;
            }
            let profile = match d.vendor.as_deref() {
                Some(v) if v.eq_ignore_ascii_case("h3c") => Some(VendorProfile::H3c),
                Some(v) if v.eq_ignore_ascii_case("huawei") => Some(VendorProfile::Huawei),
                Some(v)
                    if v.eq_ignore_ascii_case("tp-link") || v.eq_ignore_ascii_case("tplink") =>
                {
                    Some(VendorProfile::TpLink)
                }
                Some(v) if v.eq_ignore_ascii_case("ruijie") => Some(VendorProfile::Ruijie),
                _ => None,
            };
            if let Some(p) = profile {
                if !out.contains(&p) {
                    out.push(p);
                }
            }
        }
    }
    out
}

#[derive(Serialize)]
struct GlobalRadioDto {
    band: u8,
    enable: bool,
    channel_mode: u8,
    channel: u32,
    power: u32,
    mode: u32,
    bandwidth: u32,
}

impl From<GlobalRadio> for GlobalRadioDto {
    fn from(g: GlobalRadio) -> Self {
        GlobalRadioDto {
            band: g.band,
            enable: g.enable,
            // The DB stores a single IEEE channel (0 = auto); the UI still works
            // in mode+channel terms, so derive the mode for display.
            channel_mode: u8::from(g.channel != 0),
            channel: g.channel,
            power: g.power,
            mode: g.mode,
            bandwidth: g.bandwidth,
        }
    }
}

#[derive(Serialize)]
struct GlobalWlanDto {
    band: u8,
    wlan_id: u8,
    ssid: String,
    security: SecurityDto,
    wlan_enable: bool,
    isolate: bool,
    broadcast: bool,
    client_count: u32,
    vlan_id: u32,
    rekey_period: u32,
    /// Deployment scope: "all" or the tier id.
    scope: String,
    /// Tier id when `scope` names a tier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scope_tier: Option<String>,
    /// Compatibility caveats; empty unless the set involved a trade-off.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
}

impl GlobalWlanDto {
    fn new(w: &GlobalWlan, warnings: Vec<String>) -> Self {
        GlobalWlanDto {
            band: w.band,
            wlan_id: w.wlan_id,
            ssid: w.ssid.clone(),
            security: (&w.security).into(),
            wlan_enable: w.wlan_enable,
            isolate: w.isolate,
            broadcast: w.broadcast,
            client_count: w.client_count,
            vlan_id: w.vlan_id,
            rekey_period: w.rekey_period,
            scope: w.scope.as_str().to_string(),
            scope_tier: match w.scope {
                Scope::All => None,
                Scope::Tier(t) => Some(t.as_str().to_string()),
            },
            warnings,
        }
    }
}

impl From<GlobalWlan> for GlobalWlanDto {
    fn from(w: GlobalWlan) -> Self {
        GlobalWlanDto::new(&w, Vec::new())
    }
}

#[derive(Serialize)]
struct WifiVlanDto {
    vlan_id: u16,
    name: String,
}

impl From<WifiVlan> for WifiVlanDto {
    fn from(v: WifiVlan) -> Self {
        WifiVlanDto {
            vlan_id: v.vlan_id,
            name: v.name,
        }
    }
}

#[derive(Serialize)]
struct ApOverrideDto {
    mac: String,
    band: u8,
    channel: Option<u32>,
    power: Option<u32>,
    mode: Option<u32>,
    bandwidth: Option<u32>,
}

impl From<ApOverride> for ApOverrideDto {
    fn from(o: ApOverride) -> Self {
        ApOverrideDto {
            mac: device::mac_to_str(o.mac),
            band: o.band,
            channel: o.channel,
            power: o.power,
            mode: o.mode,
            bandwidth: o.bandwidth,
        }
    }
}

#[derive(Serialize)]
struct WcfgDto {
    global_radios: Vec<GlobalRadioDto>,
    global_wlans: Vec<GlobalWlanDto>,
    vlans: Vec<WifiVlanDto>,
    overrides: Vec<ApOverrideDto>,
    pending: Vec<String>,
    /// Per-SSID client limit the current approved fleet can express; absent
    /// when no product has a characterized range.
    #[serde(skip_serializing_if = "Option::is_none")]
    client_limit: Option<ClientLimitDto>,
}

/// Effective per-SSID client range across the fleet, for the UI to render
/// (rather than hard-code) and for save-time clamping to cite.
#[derive(Serialize)]
struct ClientLimitDto {
    /// 0 means "no limit" is accepted; an explicit limit must be at least this.
    min: u32,
    max: u32,
    /// Product that raised the lower bound (why 0 may be unavailable).
    min_source: String,
    /// Product that lowered the upper bound.
    source: String,
}

fn wcfg_dto(st: &AppData) -> Result<WcfgDto, ApiError> {
    let mut global_wlans = Vec::new();
    for b in Band::ALL {
        for w in st.wcfg.list_global_wlans(b.radio_id())? {
            global_wlans.push(GlobalWlanDto::from(w));
        }
    }
    let client_limit = fleet_client_range(st)?.map(|f| ClientLimitDto {
        min: f.range.min,
        max: f.range.max,
        min_source: f.min_source,
        source: f.max_source,
    });
    Ok(WcfgDto {
        global_radios: st
            .wcfg
            .list_global_radios()?
            .into_iter()
            .map(GlobalRadioDto::from)
            .collect(),
        global_wlans,
        vlans: st.wcfg.list_vlans()?.into_iter().map(Into::into).collect(),
        overrides: st
            .wcfg
            .list_overrides()?
            .into_iter()
            .map(ApOverrideDto::from)
            .collect(),
        pending: st
            .wcfg
            .list_pending()?
            .iter()
            .map(|m| device::mac_to_str(*m))
            .collect(),
        client_limit,
    })
}

/// Capability-registry key for a device: vendor (registry token), model,
/// firmware version. `None` when the vendor is still unknown.
fn caps_key(d: &device::Device) -> Option<(String, String, String)> {
    Some((
        d.vendor.clone()?,
        d.model.clone().unwrap_or_default(),
        d.sw_version.clone().unwrap_or_default(),
    ))
}

/// Effective client range across the approved fleet (the global SSID template
/// is pushed to all of them).
fn fleet_client_range(st: &AppData) -> Result<Option<FleetClientRange>, ApiError> {
    let devices = st.devices.list()?;
    let keys: Vec<_> = devices
        .iter()
        .filter(|d| d.approved)
        .filter_map(caps_key)
        .collect();
    Ok(effective_client_range(&st.caps, &keys)?)
}

/// Effective client range for a single AP (a per-device WLAN edit).
fn device_client_range(
    st: &AppData,
    mac: device::Mac,
) -> Result<Option<FleetClientRange>, ApiError> {
    let Some(d) = st.devices.get(mac)? else {
        return Ok(None);
    };
    let keys: Vec<_> = caps_key(&d).into_iter().collect();
    Ok(effective_client_range(&st.caps, &keys)?)
}

/// Fold a requested client limit (0 = no limit) into what the target products
/// can express, returning the effective value plus a caveat when it changed.
fn clamp_client_limit(range: Option<FleetClientRange>, requested: u32) -> (u32, Option<String>) {
    let Some(f) = range else {
        return (requested, None);
    };
    let (min, max) = (f.range.min, f.range.max);
    let value = f.range.clamp(requested);
    let warning = (value != requested).then(|| {
        if requested == 0 {
            format!(
                "{} cannot express 'no limit'; the client limit becomes {value} (allowed range {min}-{max})",
                f.min_source
            )
        } else if requested > max {
            format!(
                "{} accepts {min}-{max} clients per SSID; {requested} is clamped to {value}",
                f.max_source
            )
        } else {
            format!(
                "{} accepts {min}-{max} clients per SSID; {requested} is clamped to {value}",
                f.min_source
            )
        }
    });
    (value, warning)
}

/// Materialize the global template into every approved WTP's per-AP rows and
/// mark them pending (an AC-wide edit applies to all managed APs).
fn propagate_global(st: &AppData) -> Result<(), ApiError> {
    let mut macs: Vec<crate::device::Mac> = Vec::new();
    let mut caps: HashMap<crate::device::Mac, crate::capability::DeviceCaps> = HashMap::new();
    for d in st.devices.list()?.into_iter().filter(|d| d.approved) {
        macs.push(d.mac);
        caps.insert(
            d.mac,
            st.features.caps_for(
                d.vendor.as_deref().unwrap_or(""),
                d.model.as_deref().unwrap_or(""),
                d.sw_version.as_deref().unwrap_or(""),
            ),
        );
    }
    st.wcfg.materialize_all_with(&st.radios, &macs, |g, m| {
        caps.get(&m).map(|c| g.applies_to(c)).unwrap_or(true)
    })?;
    Ok(())
}

/// The full wireless configuration: global templates, per-AP overrides and the
/// pending-sync set.
async fn get_wcfg(State(st): State<Arc<AppData>>) -> Result<Json<WcfgDto>, ApiError> {
    Ok(Json(wcfg_dto(&st)?))
}

#[derive(Deserialize)]
struct GlobalRadioReq {
    enable: Option<bool>,
    channel_mode: Option<u8>,
    channel: Option<u32>,
    power: Option<u32>,
    mode: Option<u32>,
    bandwidth: Option<u32>,
}

async fn get_global_radio(
    State(st): State<Arc<AppData>>,
    Path(band): Path<u8>,
) -> Result<Json<GlobalRadioDto>, ApiError> {
    Ok(Json(st.wcfg.get_global_radio(band)?.into()))
}

/// Patch a band's global radio template (absent fields keep their value). The
/// change is materialized into every approved WTP and marked pending.
async fn set_global_radio(
    State(st): State<Arc<AppData>>,
    Path(band): Path<u8>,
    Json(req): Json<GlobalRadioReq>,
) -> Result<Json<GlobalRadioDto>, ApiError> {
    let mut g = st.wcfg.get_global_radio(band)?;
    if let Some(v) = req.enable {
        g.enable = v;
    }
    // Fold the UI's mode+channel into the single stored IEEE channel: mode 0
    // means auto (channel 0); mode 1 takes the requested channel (or keeps the
    // stored one). A bare `channel` is applied directly (0 = auto).
    if let Some(v) = req.channel_mode {
        g.channel = if v == 0 {
            0
        } else {
            req.channel.unwrap_or(g.channel)
        };
    } else if let Some(v) = req.channel {
        g.channel = v;
    }
    if let Some(v) = req.power {
        g.power = v;
    }
    if let Some(v) = req.mode {
        g.mode = v;
    }
    if let Some(v) = req.bandwidth {
        g.bandwidth = v;
    }
    st.wcfg.set_global_radio(&g)?;
    propagate_global(&st)?;
    logx::admin(format!(
        "global radio set for band {band}: enable={}, channel_mode={}, channel={}, power={}, mode={}, bandwidth={}",
        g.enable,
        u8::from(g.channel != 0),
        g.channel,
        g.power,
        g.mode,
        g.bandwidth
    ));
    Ok(Json(g.into()))
}

#[derive(Deserialize)]
struct GlobalWlanReq {
    band: u8,
    wlan_id: Option<u8>,
    ssid: String,
    /// Key-management and cipher dimensions, kept separate; pmf defaults to
    /// disabled.
    akm: String,
    cipher: Option<String>,
    pmf: Option<String>,
    psk: Option<String>,
    /// RADIUS endpoint for an enterprise akm.
    radius: Option<RadiusReq>,
    #[serde(default = "serde_default_true")]
    wlan_enable: bool,
    #[serde(default)]
    isolate: bool,
    #[serde(default = "serde_default_true")]
    broadcast: bool,
    #[serde(default)]
    client_count: u32,
    #[serde(default)]
    vlan_id: u32,
    #[serde(default)]
    rekey_period: u32,
    /// "all" (default) or a tier id / the literal "tier" with `scope_tier`.
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    scope_tier: Option<String>,
}

/// Parse the requested deployment scope. `scope_tier` supplies the tier when
/// `scope` is the literal "tier".
fn parse_scope(scope: Option<&str>, tier: Option<&str>) -> Result<Scope, ApiError> {
    match scope.unwrap_or("all").trim() {
        "" | "all" => Ok(Scope::All),
        "tier" => {
            let t = tier
                .and_then(Tier::from_str)
                .ok_or_else(|| ApiError::bad_request("scope=tier requires a valid scope_tier"))?;
            Ok(Scope::Tier(t))
        }
        other => Scope::from_str(other)
            .ok_or_else(|| ApiError::bad_request(format!("invalid scope '{other}'"))),
    }
}

async fn list_global_wlans(
    State(st): State<Arc<AppData>>,
) -> Result<Json<Vec<GlobalWlanDto>>, ApiError> {
    let mut out = Vec::new();
    for b in Band::ALL {
        for w in st.wcfg.list_global_wlans(b.radio_id())? {
            out.push(GlobalWlanDto::from(w));
        }
    }
    Ok(Json(out))
}

/// Insert or overwrite a global SSID template for a band. Materialized into
/// every approved WTP and marked pending. Compatibility caveats are returned in
/// `warnings`.
async fn set_global_wlan(
    State(st): State<Arc<AppData>>,
    Json(req): Json<GlobalWlanReq>,
) -> Result<Json<GlobalWlanDto>, ApiError> {
    let wlan_id = req.wlan_id.unwrap_or(1);
    let max_slot = st
        .devices
        .list()?
        .into_iter()
        .map(|d| max_wlan_slots(d.vendor.as_deref()))
        .min()
        .unwrap_or(16);
    if !(1..=max_slot).contains(&wlan_id) {
        return Err(ApiError::bad_request(format!(
            "wlan_id must be within 1..={max_slot} for the managed fleet"
        )));
    }
    let existing = st.wcfg.get_global_wlan(req.band, wlan_id)?;
    // An edit that omits both scope fields keeps the stored scope instead of
    // silently resetting a tier-scoped SSID to all APs.
    let scope = match (req.scope.as_deref(), req.scope_tier.as_deref()) {
        (None, None) => existing.as_ref().map(|w| w.scope).unwrap_or(Scope::All),
        _ => parse_scope(req.scope.as_deref(), req.scope_tier.as_deref())?,
    };
    let existing_radius = existing.as_ref().and_then(|w| w.security.radius.as_ref());
    let security = parse_security_policy(
        &req.akm,
        req.cipher.as_deref(),
        req.pmf.as_deref(),
        req.psk.as_deref(),
        req.radius.as_ref(),
        existing_radius,
    )?;
    if security.akm.is_enterprise() {
        if security
            .radius
            .as_ref()
            .is_some_and(|r| r.source == RadiusSource::Builtin)
        {
            builtin_radius_ready(&st)?;
        }
        enterprise_scope_gate(&st, &scope)?;
    }
    let mut warnings = policy_warnings(&st, &security);
    let (client_count, limit_warning) =
        clamp_client_limit(fleet_client_range(&st)?, req.client_count);
    warnings.extend(limit_warning);
    // Only defined VLANs may be referenced; 0 means untagged.
    if req.vlan_id != 0 {
        let defined = u16::try_from(req.vlan_id)
            .ok()
            .filter(|id| *id <= 4094)
            .map(|id| st.wcfg.vlan_exists(id))
            .transpose()?
            .unwrap_or(false);
        if !defined {
            return Err(ApiError::bad_request(format!(
                "VLAN {} is not defined",
                req.vlan_id
            )));
        }
    }
    let w = GlobalWlan {
        band: req.band,
        wlan_id,
        ssid: req.ssid,
        security: security.clone(),
        wlan_enable: req.wlan_enable,
        isolate: req.isolate,
        broadcast: req.broadcast,
        client_count,
        vlan_id: req.vlan_id,
        rekey_period: req.rekey_period,
        scope,
    };
    st.wcfg.set_global_wlan(&w)?;
    propagate_global(&st)?;
    logx::admin(format!(
        "global WLAN set for band {} wlan {}: ssid={}, akm={}, cipher={}, pmf={}",
        w.band,
        w.wlan_id,
        w.ssid,
        security.akm.as_str(),
        security.cipher.as_str(),
        security.pmf.as_str()
    ));
    Ok(Json(GlobalWlanDto::new(&w, warnings)))
}

/// Recommended WLAN security for the fleet's APs and target client group.
#[derive(Serialize)]
struct SecurityRecommendDto {
    akm: String,
    cipher: String,
    pmf: String,
    group: String,
    /// A separate legacy SSID when WPA1 clients must be kept working.
    #[serde(skip_serializing_if = "Option::is_none")]
    legacy_akm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    legacy_cipher: Option<String>,
    level: &'static str,
    messages: Vec<String>,
}

#[derive(Deserialize)]
struct RecommendQuery {
    group: Option<String>,
}

/// Recommend the strongest policy that the fleet can express while still
/// serving the target client group, never below WPA-PSK+AES.
async fn recommend_security(
    State(st): State<Arc<AppData>>,
    Query(q): Query<RecommendQuery>,
) -> Result<Json<SecurityRecommendDto>, ApiError> {
    let group = match q.group.as_deref() {
        Some(g) => ClientGroup::from_str(g).ok_or_else(|| ApiError {
            status: StatusCode::BAD_REQUEST,
            msg: format!("invalid client group '{g}' (legacy|wpa2+|wpa3)"),
        })?,
        None => ClientGroup::default(),
    };
    let profiles = fleet_profiles(&st);
    let rec = crate::fleet::recommend(&st.caps, &profiles, group)?;
    Ok(Json(SecurityRecommendDto {
        akm: rec.policy.akm.as_str().into(),
        cipher: rec.policy.cipher.as_str().into(),
        pmf: rec.policy.pmf.as_str().into(),
        group: group.as_str().into(),
        legacy_akm: rec.legacy.as_ref().map(|p| p.akm.as_str().to_string()),
        legacy_cipher: rec.legacy.as_ref().map(|p| p.cipher.as_str().to_string()),
        level: match rec.assessment.level {
            crate::fleet::Level::Ok => "ok",
            crate::fleet::Level::Warn => "warn",
            crate::fleet::Level::Error => "error",
        },
        messages: rec.assessment.messages,
    }))
}

#[derive(Deserialize)]
struct RoamingPlanQuery {
    ssid: Option<String>,
    tier: Option<String>,
    mode: Option<String>,
    security: Option<String>,
    pmf: Option<String>,
    ft: Option<String>,
    scope: Option<String>,
    scope_tier: Option<String>,
}

#[derive(Serialize)]
struct RoamingReasonDto {
    code: &'static str,
    /// Feature token the reason points at, when there is one. The frontend
    /// localizes these instead of parsing the English `message`.
    #[serde(skip_serializing_if = "Option::is_none")]
    feature: Option<&'static str>,
    message: String,
}

impl From<&ReasonCode> for RoamingReasonDto {
    fn from(r: &ReasonCode) -> Self {
        let feature = match r {
            ReasonCode::TierNotMet(f)
            | ReasonCode::DegradedBy(f)
            | ReasonCode::AcNotImplemented(f)
            | ReasonCode::NoAcChannel(f)
            | ReasonCode::MissingAkm(f)
            | ReasonCode::RequiresDataPlane(f)
            | ReasonCode::FirmwareConflict(f) => Some(f.as_str()),
            _ => None,
        };
        RoamingReasonDto {
            code: r.code(),
            feature,
            message: r.message(),
        }
    }
}

#[derive(Serialize)]
struct RoamingFeatureDto {
    feature: &'static str,
    level: &'static str,
}

#[derive(Serialize)]
struct RoamingMemberDto {
    mac: String,
    vendor: String,
    model: String,
    version: String,
    eligible: bool,
    included: bool,
    degraded_by: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trigger: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ft: Option<&'static str>,
    reasons: Vec<RoamingReasonDto>,
    effective: Vec<RoamingFeatureDto>,
}

#[derive(Serialize)]
struct RoamingExcludedDto {
    mac: String,
    reasons: Vec<RoamingReasonDto>,
}

#[derive(Serialize)]
struct RoamingSsidDto {
    ssid: String,
    tier: &'static str,
    included: Vec<String>,
    excluded: Vec<RoamingExcludedDto>,
}

#[derive(Serialize)]
struct RoamingPlanDto {
    tier: &'static str,
    mode: &'static str,
    members: Vec<RoamingMemberDto>,
    ssid: RoamingSsidDto,
    warnings: Vec<String>,
}

fn parse_or<T>(
    value: Option<&str>,
    default: T,
    what: &str,
    parse: impl Fn(&str) -> Option<T>,
) -> Result<T, ApiError> {
    match value {
        None => Ok(default),
        Some(v) => parse(v).ok_or_else(|| ApiError::bad_request(format!("invalid {what} '{v}'"))),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoamingPolicyDto {
    pub dot11k: bool,
    pub dot11v: bool,
    pub dot11r: bool,
    pub band_steer: bool,
    pub rssi_steer: bool,
    pub rssi: i32,
    pub kick_rssi: i32,
    #[serde(default)]
    pub rate_steer: bool,
    #[serde(default = "crate::roaming::default_rate_threshold")]
    pub rate: u8,
    #[serde(default = "crate::roaming::default_kick_rate_threshold")]
    pub kick_rate: u8,
    pub period: u32,
    pub tier: String,
    pub mode: String,
}

impl From<RoamingPolicy> for RoamingPolicyDto {
    fn from(p: RoamingPolicy) -> Self {
        Self {
            dot11k: p.dot11k,
            dot11v: p.dot11v,
            dot11r: p.dot11r,
            band_steer: p.band_steer,
            rssi_steer: p.rssi_steer,
            rssi: p.rssi,
            kick_rssi: p.kick_rssi,
            rate_steer: p.rate_steer,
            rate: p.rate,
            kick_rate: p.kick_rate,
            period: p.period,
            tier: p.tier,
            mode: p.mode,
        }
    }
}

impl From<RoamingPolicyDto> for RoamingPolicy {
    fn from(p: RoamingPolicyDto) -> Self {
        Self {
            dot11k: p.dot11k,
            dot11v: p.dot11v,
            dot11r: p.dot11r,
            band_steer: p.band_steer,
            rssi_steer: p.rssi_steer,
            rssi: p.rssi,
            kick_rssi: p.kick_rssi,
            rate_steer: p.rate_steer,
            rate: p.rate,
            kick_rate: p.kick_rate,
            period: p.period,
            tier: p.tier,
            mode: p.mode,
        }
    }
}

#[derive(Debug, Serialize)]
struct RoamingPolicySaveDto {
    policy: RoamingPolicyDto,
    /// Approved APs with a live session that received the push.
    pushed: usize,
    /// Approved APs that are not connected; they get the policy on next join.
    offline: usize,
    /// Approved APs whose vendor has no roaming wire path.
    unsupported: usize,
}

async fn roaming_policy_get(State(st): State<Arc<AppData>>) -> Json<RoamingPolicyDto> {
    Json(st.roaming_policy.get().into())
}

async fn roaming_policy_put(
    State(st): State<Arc<AppData>>,
    Json(body): Json<RoamingPolicyDto>,
) -> Result<Json<RoamingPolicySaveDto>, ApiError> {
    let policy: RoamingPolicy = body.into();
    if let Err(e) = policy.validate() {
        return Err(ApiError::bad_request(e.to_string()));
    }
    st.roaming_policy.set(policy.clone())?;

    let mut pushed = 0;
    let mut offline = 0;
    let mut unsupported = 0;
    for d in st.devices.list()?.into_iter().filter(|d| d.approved) {
        let profile = d.vendor.as_deref().and_then(VendorProfile::for_vendor_name);
        // H3C, TP-Link and Huawei have a roaming wire path; the CAPWAP side
        // sends nothing for other profiles (and for unknown vendors), so
        // reporting them as pushed would be wrong.
        if !matches!(
            profile,
            Some(VendorProfile::H3c) | Some(VendorProfile::TpLink) | Some(VendorProfile::Huawei)
        ) {
            unsupported += 1;
            continue;
        }
        if st.cfg_update.trigger(
            d.mac,
            ConfigUpdateCmd::Roaming {
                policy: policy.clone(),
            },
        ) {
            pushed += 1;
        } else {
            offline += 1;
        }
    }
    logx::system(format!(
        "roaming policy updated: dot11k={} dot11v={} dot11r={} band_steer={} rssi_steer={} rssi={} kick={} rate_steer={} rate={} kick_rate={} period={}",
        policy.dot11k,
        policy.dot11v,
        policy.dot11r,
        policy.band_steer,
        policy.rssi_steer,
        policy.rssi,
        policy.kick_rssi,
        policy.rate_steer,
        policy.rate,
        policy.kick_rate,
        policy.period
    ));
    Ok(Json(RoamingPolicySaveDto {
        policy: policy.into(),
        pushed,
        offline,
        unsupported,
    }))
}

/// Dry-run roaming plan: classify every approved AP against a tier and SSID
/// intent. No configuration is written and no wire action is sent.
async fn roaming_plan(
    State(st): State<Arc<AppData>>,
    Query(q): Query<RoamingPlanQuery>,
) -> Result<Json<RoamingPlanDto>, ApiError> {
    let tier = parse_or(
        q.tier.as_deref(),
        Tier::T1Responsive,
        "tier",
        Tier::from_str,
    )?;
    let mode = parse_or(
        q.mode.as_deref(),
        FleetMode::BestEffort,
        "mode",
        FleetMode::from_str,
    )?;
    let security = parse_or(
        q.security.as_deref(),
        SsidSecurity::Psk,
        "security",
        SsidSecurity::from_str,
    )?;
    let pmf = parse_or(q.pmf.as_deref(), Pmf::Capable, "pmf", Pmf::from_str)?;
    let ft = parse_or(q.ft.as_deref(), TriState::Auto, "ft", TriState::from_str)?;
    let scope = parse_scope(q.scope.as_deref(), q.scope_tier.as_deref())?;
    let intent = SsidIntent {
        ssid: q.ssid.unwrap_or_else(|| "miniac".into()),
        tier,
        security,
        pmf,
        ft,
        scope,
    };
    let members: Vec<FleetMember> = st
        .devices
        .list()?
        .into_iter()
        .filter(|d| d.approved)
        .map(|d| FleetMember {
            mac: d.mac,
            vendor: d.vendor.unwrap_or_default(),
            model: d.model.unwrap_or_default(),
            version: d.sw_version.unwrap_or_default(),
        })
        .collect();
    let plan = plan_fleet(&st.features, &intent, mode, &members);

    Ok(Json(RoamingPlanDto {
        tier: plan.tier.as_str(),
        mode: plan.mode.as_str(),
        members: plan
            .members
            .into_iter()
            .map(|p| RoamingMemberDto {
                mac: device::mac_to_str(p.mac),
                vendor: p.vendor,
                model: p.model,
                version: p.version,
                eligible: p.eligible,
                included: p.included,
                degraded_by: p.degraded_by.iter().map(|f| f.as_str()).collect(),
                trigger: p.trigger.map(|f| f.as_str()),
                ft: p.ft.map(|f| f.as_str()),
                reasons: p.reasons.iter().map(RoamingReasonDto::from).collect(),
                effective: p
                    .effective
                    .iter()
                    .map(|(f, l)| RoamingFeatureDto {
                        feature: f.as_str(),
                        level: l.as_str(),
                    })
                    .collect(),
            })
            .collect(),
        ssid: RoamingSsidDto {
            ssid: plan.ssid.ssid,
            tier: plan.ssid.tier.as_str(),
            included: plan
                .ssid
                .included
                .iter()
                .map(|m| device::mac_to_str(*m))
                .collect(),
            excluded: plan
                .ssid
                .excluded
                .into_iter()
                .map(|(m, reasons)| RoamingExcludedDto {
                    mac: device::mac_to_str(m),
                    reasons: reasons.iter().map(RoamingReasonDto::from).collect(),
                })
                .collect(),
        },
        warnings: plan.warnings,
    }))
}

async fn delete_global_wlan(
    State(st): State<Arc<AppData>>,
    Path((band, wlan_id)): Path<(u8, u8)>,
) -> Result<Json<WcfgDto>, ApiError> {
    st.wcfg.delete_global_wlan(band, wlan_id)?;
    propagate_global(&st)?;
    logx::admin(format!("global WLAN removed: band {band} wlan {wlan_id}"));
    Ok(Json(wcfg_dto(&st)?))
}

#[derive(Deserialize)]
struct WifiVlanReq {
    vlan_id: u16,
    #[serde(default)]
    name: String,
}

fn vlan_validate(req: &WifiVlanReq) -> Result<String, ApiError> {
    if req.vlan_id == 0 || req.vlan_id > 4094 {
        return Err(ApiError::bad_request("VLAN id must be within 1-4094"));
    }
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError::bad_request("VLAN name cannot be empty"));
    }
    Ok(name.to_string())
}

async fn list_wifi_vlans(
    State(st): State<Arc<AppData>>,
) -> Result<Json<Vec<WifiVlanDto>>, ApiError> {
    Ok(Json(
        st.wcfg.list_vlans()?.into_iter().map(Into::into).collect(),
    ))
}

async fn add_wifi_vlan(
    State(st): State<Arc<AppData>>,
    Json(req): Json<WifiVlanReq>,
) -> Result<Json<WcfgDto>, ApiError> {
    let name = vlan_validate(&req)?;
    if st.wcfg.vlan_exists(req.vlan_id)? {
        return Err(ApiError::bad_request(format!(
            "VLAN {} is already defined",
            req.vlan_id
        )));
    }
    st.wcfg.set_vlan(
        None,
        &WifiVlan {
            vlan_id: req.vlan_id,
            name: name.clone(),
        },
    )?;
    logx::admin(format!("WiFi VLAN added: id {}", req.vlan_id));
    Ok(Json(wcfg_dto(&st)?))
}

/// Rename a VLAN or re-key its id. A re-key moves every SSID referencing it,
/// so the change is propagated to the APs as pending configuration.
async fn update_wifi_vlan(
    State(st): State<Arc<AppData>>,
    Path(vlan_id): Path<u16>,
    Json(req): Json<WifiVlanReq>,
) -> Result<Json<WcfgDto>, ApiError> {
    if !st.wcfg.vlan_exists(vlan_id)? {
        return Err(ApiError::not_found(format!(
            "VLAN {vlan_id} is not defined"
        )));
    }
    let name = vlan_validate(&req)?;
    if req.vlan_id != vlan_id && st.wcfg.vlan_exists(req.vlan_id)? {
        return Err(ApiError::bad_request(format!(
            "VLAN {} is already defined",
            req.vlan_id
        )));
    }
    st.wcfg.set_vlan(
        Some(vlan_id),
        &WifiVlan {
            vlan_id: req.vlan_id,
            name,
        },
    )?;
    if req.vlan_id != vlan_id {
        propagate_global(&st)?;
    }
    logx::admin(format!(
        "WiFi VLAN updated: id {vlan_id} -> {}",
        req.vlan_id
    ));
    Ok(Json(wcfg_dto(&st)?))
}

async fn delete_wifi_vlan(
    State(st): State<Arc<AppData>>,
    Path(vlan_id): Path<u16>,
) -> Result<Json<WcfgDto>, ApiError> {
    if !st.wcfg.vlan_exists(vlan_id)? {
        return Err(ApiError::not_found(format!(
            "VLAN {vlan_id} is not defined"
        )));
    }
    let used = st
        .wcfg
        .list_global_wlans(Band::Ghz24.radio_id())?
        .into_iter()
        .chain(st.wcfg.list_global_wlans(Band::Ghz5.radio_id())?)
        .filter(|w| w.vlan_id == u32::from(vlan_id))
        .count();
    if used > 0 {
        return Err(ApiError::bad_request(format!(
            "VLAN {vlan_id} is still used by {used} SSID(s)"
        )));
    }
    st.wcfg.delete_vlan(vlan_id)?;
    logx::admin(format!("WiFi VLAN removed: id {vlan_id}"));
    Ok(Json(wcfg_dto(&st)?))
}

#[derive(Deserialize)]
struct OverrideReq {
    channel: Option<u32>,
    power: Option<u32>,
    mode: Option<u32>,
    bandwidth: Option<u32>,
}

async fn get_override(
    State(st): State<Arc<AppData>>,
    Path((mac, band)): Path<(String, u8)>,
) -> Result<Json<Option<ApOverrideDto>>, ApiError> {
    let mac = device::mac_from_str(&mac).map_err(ApiError::from)?;
    Ok(Json(
        st.wcfg.get_override(mac, band)?.map(ApOverrideDto::from),
    ))
}

/// Set a per-AP override (absent fields inherit the global value). The AP's
/// rows are re-materialized and it is marked pending.
async fn set_override(
    State(st): State<Arc<AppData>>,
    Path((mac, band)): Path<(String, u8)>,
    Json(req): Json<OverrideReq>,
) -> Result<Json<ApOverrideDto>, ApiError> {
    let mac = device::mac_from_str(&mac).map_err(ApiError::from)?;
    let o = ApOverride {
        mac,
        band,
        channel: req.channel,
        power: req.power,
        mode: req.mode,
        bandwidth: req.bandwidth,
    };
    st.wcfg.set_override(&o)?;
    st.wcfg.materialize(&st.radios, mac)?;
    st.wcfg.mark_pending(mac)?;
    logx::admin(format!(
        "override set for {} band {band}: channel={:?}, power={:?}, mode={:?}, bandwidth={:?}",
        device::mac_to_str(mac),
        o.channel,
        o.power,
        o.mode,
        o.bandwidth
    ));
    Ok(Json(o.into()))
}

/// Clear a per-AP override (back to the global template); re-materialize and
/// mark pending.
async fn clear_override(
    State(st): State<Arc<AppData>>,
    Path((mac, band)): Path<(String, u8)>,
) -> Result<Json<WcfgDto>, ApiError> {
    let mac = device::mac_from_str(&mac).map_err(ApiError::from)?;
    st.wcfg.clear_override(mac, band)?;
    st.wcfg.materialize(&st.radios, mac)?;
    st.wcfg.mark_pending(mac)?;
    logx::admin(format!(
        "override cleared for {} band {band}",
        device::mac_to_str(mac)
    ));
    Ok(Json(wcfg_dto(&st)?))
}

#[derive(Deserialize, Default)]
struct CommitReq {
    #[serde(default)]
    macs: Vec<String>,
}

#[derive(Serialize)]
struct CommitResult {
    pushed: Vec<String>,
    /// APs with a pending change but no live session; they keep the materialized
    /// config and pick it up at their next Configure push.
    offline: Vec<String>,
}

/// Commit the pending configuration: for each target WTP push a Configuration
/// Update Request carrying the effective channel/power per band. Mode and
/// bandwidth have no confirmed runtime element (0xfde8 is Configure-stage only),
/// so they reach the WTP at its next Configure push. The pending entry clears
/// when the WTP acknowledges (CONFIG_UPDATE_RESP, main.rs).
async fn commit_wcfg(
    State(st): State<Arc<AppData>>,
    Json(req): Json<CommitReq>,
) -> Result<Json<CommitResult>, ApiError> {
    let targets: Vec<crate::device::Mac> = if req.macs.is_empty() {
        st.wcfg.list_pending()?
    } else {
        req.macs
            .iter()
            .map(|m| device::mac_from_str(m))
            .collect::<Result<Vec<_>, _>>()
            .map_err(ApiError::from)?
    };
    if targets.is_empty() {
        return Err(ApiError {
            status: StatusCode::BAD_REQUEST,
            msg: "no pending WTPs to commit".into(),
        });
    }
    let mut pushed = Vec::new();
    let mut offline = Vec::new();
    for mac in targets {
        let mut elems = Vec::new();
        for b in Band::ALL {
            let h = st.wcfg.effective_radio(mac, b.radio_id())?;
            elems.push(ConfigUpdateElem::Channel {
                radio: b.radio_id(),
                channel: h.channel as u8,
            });
            elems.push(ConfigUpdateElem::Power {
                radio: b.radio_id(),
                power: h.power,
            });
        }
        let name = device::mac_to_str(mac);
        if st.cfg_update.trigger(mac, ConfigUpdateCmd::Push { elems }) {
            pushed.push(name);
        } else {
            offline.push(name);
        }
    }
    logx::device(format!(
        "wireless config commit: pushed {:?}, offline {:?}",
        pushed, offline
    ));
    Ok(Json(CommitResult { pushed, offline }))
}

/// Serve the management plane. Plaintext HTTP is loopback-only; HTTPS starts
/// when configured and is the only listener allowed off-box. A missing
/// certificate/key pair is generated (self-signed) and persisted, so the same
/// identity is reused on the next start.
pub async fn serve(state: Arc<AppData>, settings: WebSettings) -> Result<()> {
    settings.validate()?;
    let app = with_auth(router(state), &settings);
    if settings.auth.is_some() {
        logx::admin(format!(
            "web authentication enabled (session cookie, {} min lifetime)",
            settings.session_ttl_minutes
        ));
    }
    let http = TcpListener::bind(settings.http.socket_addr())
        .await
        .with_context(|| format!("bind web http on {}", settings.http))?;
    logx::admin(format!(
        "web management plane listening on http://{}",
        settings.http
    ));
    let http_app = app.clone().layer(Extension(Scheme::Http));
    let Some(https) = settings.https else {
        axum::serve(http, http_app).await?;
        return Ok(());
    };

    let (certs, key, fingerprint) = load_or_create_identity(&settings, https)?;
    let tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| anyhow!("invalid TLS certificate/key: {e}"))?;
    let listener = TcpListener::bind(https.socket_addr())
        .await
        .with_context(|| format!("bind web https on {https}"))?;
    logx::admin(format!(
        "web management plane listening on https://{https} (cert sha256 {fingerprint})"
    ));
    let tls_listener = TlsListener {
        inner: listener,
        acceptor: TlsAcceptor::from(Arc::new(tls)),
    };
    // HTTP is loopback-only (enforced by validate); HTTPS is the public listener.
    let https_app = app.layer(Extension(Scheme::Https));
    tokio::try_join!(
        async {
            axum::serve(http, http_app)
                .await
                .map_err(anyhow::Error::from)
        },
        async {
            axum::serve(tls_listener, https_app)
                .await
                .map_err(anyhow::Error::from)
        },
    )?;
    Ok(())
}

/// A TCP listener that completes the TLS handshake before yielding a connection.
struct TlsListener {
    inner: TcpListener,
    acceptor: TlsAcceptor,
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (tcp, addr) = match self.inner.accept().await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!("web TLS accept: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            match self.acceptor.accept(tcp).await {
                Ok(tls) => return (tls, addr),
                Err(e) => {
                    // Typically a client that speaks plain HTTP to the TLS port
                    // or drops mid-handshake; keep serving others.
                    tracing::debug!("web TLS handshake from {addr} failed: {e}");
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// Load the configured certificate/key, or create a persistent self-signed pair
/// when neither file exists. Returns the chain, key, and leaf SHA-256 fingerprint.
fn load_or_create_identity(
    settings: &WebSettings,
    bind: ListenAddr,
) -> Result<(
    Vec<rustls::pki_types::CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
    String,
)> {
    let cert_path = settings
        .https_cert
        .clone()
        .unwrap_or_else(|| PathBuf::from("certs/web/cert.pem"));
    let key_path = settings
        .https_key
        .clone()
        .unwrap_or_else(|| PathBuf::from("certs/web/key.pem"));

    match (cert_path.is_file(), key_path.is_file()) {
        (true, true) => {
            tracing::info!("[*] web TLS: using {}", cert_path.display());
        }
        (false, false) => {
            generate_self_signed(&cert_path, &key_path, bind)?;
            tracing::info!(
                "[*] web TLS: generated self-signed certificate {}",
                cert_path.display()
            );
        }
        _ => bail!(
            "TLS certificate/key must both exist: {} and {}",
            cert_path.display(),
            key_path.display()
        ),
    }

    let certs = load_pem_certs(&cert_path)?;
    let fingerprint = fingerprint(certs[0].as_ref());
    let key = load_pem_key(&key_path)?;
    if self_signed_marker(&cert_path).exists() {
        tracing::warn!(
            "[!] web TLS uses a self-signed certificate (sha256 {fingerprint}); fine for home \
             use, configure [web] https_cert/https_key from a CA for office deployments"
        );
        logx::system(format!(
            "web TLS self-signed certificate in use ({fingerprint}); install a CA-issued pair \
             for office deployments, then remove {}",
            self_signed_marker(&cert_path).display()
        ));
    }
    Ok((certs, key, fingerprint))
}

/// Sidecar written next to an auto-generated pair. Its presence is the only
/// signal needed on later starts; delete it after installing a CA-issued pair.
fn self_signed_marker(cert_path: &FsPath) -> PathBuf {
    let mut path = cert_path.as_os_str().to_owned();
    path.push(".self-signed");
    PathBuf::from(path)
}

fn load_pem_certs(path: &FsPath) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let data = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let blocks = pem::parse_many(&data).with_context(|| format!("parse PEM {}", path.display()))?;
    let mut out = Vec::new();
    for block in blocks {
        if block.tag() == "CERTIFICATE" {
            out.push(rustls::pki_types::CertificateDer::from(
                block.into_contents(),
            ));
        }
    }
    if out.is_empty() {
        bail!("no CERTIFICATE block in {}", path.display());
    }
    Ok(out)
}

fn load_pem_key(path: &FsPath) -> Result<rustls::pki_types::PrivateKeyDer<'static>> {
    use rustls::pki_types::{
        PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    };
    let data = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let blocks = pem::parse_many(&data).with_context(|| format!("parse PEM {}", path.display()))?;
    for block in blocks {
        let tag = block.tag().to_string();
        let der = block.into_contents();
        match tag.as_str() {
            "PRIVATE KEY" => return Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))),
            "RSA PRIVATE KEY" => return Ok(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der))),
            "EC PRIVATE KEY" => return Ok(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der))),
            _ => {}
        }
    }
    bail!("no private key block in {}", path.display())
}

/// Create a self-signed certificate covering loopback, the bind address and the
/// host name, and write certificate and key as PEM.
fn generate_self_signed(cert_path: &FsPath, key_path: &FsPath, bind: ListenAddr) -> Result<()> {
    let mut sans = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    if !bind.addr.is_unspecified() {
        let addr = bind.addr.to_string();
        if !sans.contains(&addr) {
            sans.push(addr);
        }
    }
    if let Some(name) = hostname() {
        if !sans.contains(&name) {
            sans.push(name);
        }
    }
    // An unspecified bind still needs an IP SAN for the address clients use.
    if let Some(ip) = primary_ipv4() {
        let addr = ip.to_string();
        if !sans.contains(&addr) {
            sans.push(addr);
        }
    }
    let key = rcgen::KeyPair::generate()?;
    let mut params = rcgen::CertificateParams::new(sans)?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "miniac");
    let cert = params.self_signed(&key)?;

    for path in [cert_path, key_path] {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        }
    }
    fs::write(cert_path, cert.pem()).with_context(|| format!("write {}", cert_path.display()))?;
    fs::write(key_path, key.serialize_pem())
        .with_context(|| format!("write {}", key_path.display()))?;
    fs::write(self_signed_marker(cert_path), b"").with_context(|| "write self-signed marker")?;
    Ok(())
}

/// Best-effort primary IPv4 for the certificate SAN. `connect` on a UDP socket
/// sends nothing; it only asks the routing table which source address it would
/// use, so this works without network access.
fn primary_ipv4() -> Option<std::net::IpAddr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:9").ok()?;
    sock.local_addr().ok().map(|addr| addr.ip())
}

fn hostname() -> Option<String> {
    let mut buf = [0 as libc::c_char; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr(), buf.len()) };
    if rc != 0 {
        return None;
    }
    let name = unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    (!name.is_empty()).then_some(name)
}

/// Colon-separated uppercase hex SHA-256 of a DER certificate.
fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::WebAuth;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn test_state() -> Arc<AppData> {
        test_state_with_certs(CertStore::default_dir())
    }

    fn test_state_with_certs(cert_dir: PathBuf) -> Arc<AppData> {
        let db = Arc::new(crate::db::Db::open_in_memory().unwrap());
        Arc::new(AppData::new(
            Arc::new(DeviceStore::new(db.clone())),
            Arc::new(RadioStore::new(db.clone())),
            Arc::new(StationStore::new(db.clone())),
            Arc::new(ProfileStore::new(db.clone())),
            Arc::new(Dot1xStore::new(db.clone())),
            Arc::new(CertStore::new(db.clone(), cert_dir)),
            Arc::new(ShareStore::new(db.clone())),
            Arc::new(FirmwareStore::new(db.clone())),
            Arc::new(FirmwarePolicy::new(db.clone()).unwrap()),
            Arc::new(UpgradeRegistry::new()),
            Arc::new(ConfigUpdateRegistry::new()),
            Arc::new(WtpCmdRegistry::new()),
            Arc::new(WirelessConfigStore::new(db.clone())),
            Arc::new(ProductCapsStore::new(db.clone())),
            Arc::new(FeatureRegistry::from_db(&db).unwrap()),
            Arc::new(
                crate::roaming::RoamingPolicyStore::new(
                    db.clone(),
                    crate::roaming::RoamingPolicy::default(),
                )
                .unwrap(),
            ),
        ))
    }

    fn auth_settings() -> WebSettings {
        WebSettings {
            http: ListenAddr {
                addr: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                port: 8246,
            },
            https: None,
            https_cert: None,
            https_key: None,
            auth: Some(WebAuth {
                user: "admin".into(),
                password: "s3cret".into(),
            }),
            session_ttl_minutes: 30,
        }
    }

    async fn post_login(app: &Router, user: &str, password: &str) -> Response {
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/login")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!("username={user}&password={password}")))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    fn cookie_pair(resp: &Response) -> String {
        resp.headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn session_cookie_guards_routes_and_logout_revokes() {
        let app = with_auth(router(test_state()), &auth_settings());

        let login = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login.status(), StatusCode::OK);

        let page = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(page.status(), StatusCode::SEE_OTHER);
        assert_eq!(page.headers().get(header::LOCATION).unwrap(), "/login");

        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/devices")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let bad = post_login(&app, "admin", "nope").await;
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);

        let ok = post_login(&app, "admin", "s3cret").await;
        assert_eq!(ok.status(), StatusCode::SEE_OTHER);
        let set_cookie = ok
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        assert!(set_cookie.contains("Max-Age=1800"));
        assert!(!set_cookie.contains("Secure"));
        let pair = set_cookie.split(';').next().unwrap().to_string();

        let authed = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/devices")
                    .header(header::COOKIE, pair.clone())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authed.status(), StatusCode::OK);

        let out = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/logout")
                    .header(header::COOKIE, pair.clone())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(out.status(), StatusCode::SEE_OTHER);

        let after = app
            .oneshot(
                Request::builder()
                    .uri("/api/devices")
                    .header(header::COOKIE, pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(after.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn https_listener_marks_session_cookie_secure() {
        let app = with_auth(router(test_state()), &auth_settings()).layer(Extension(Scheme::Https));
        let ok = post_login(&app, "admin", "s3cret").await;
        assert_eq!(ok.status(), StatusCode::SEE_OTHER);
        let cookie = ok
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(cookie.contains("; Secure"));
    }

    #[tokio::test]
    async fn login_locks_out_after_repeated_failures() {
        let app = with_auth(router(test_state()), &auth_settings());
        for _ in 0..LOGIN_MAX_FAILURES {
            assert_eq!(
                post_login(&app, "admin", "wrong").await.status(),
                StatusCode::UNAUTHORIZED
            );
        }
        // The lockout applies before the password is checked.
        assert_eq!(
            post_login(&app, "admin", "s3cret").await.status(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[tokio::test]
    async fn api_responses_are_not_cacheable() {
        let app = with_auth(router(test_state()), &auth_settings());
        let login = post_login(&app, "admin", "s3cret").await;
        let cookie = cookie_pair(&login);
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/api/devices")
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
    }

    #[tokio::test]
    async fn dot1x_secrets_are_write_only() {
        let state = test_state();
        let app = with_auth(router(state.clone()), &auth_settings());
        let login = post_login(&app, "admin", "s3cret").await;
        let cookie = cookie_pair(&login);

        let body = r#"{"enabled":false,"shared_secret":"radius-secret","upstream_secret":"upstream-secret","p12_password":"import-pass"}"#;
        let put = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/dot1x")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put.status(), StatusCode::OK);
        let body = put.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["shared_secret"], SECRET_MASK);
        assert_eq!(json["upstream_secret"], SECRET_MASK);
        assert_eq!(json["p12_password"], SECRET_MASK);

        // Round-tripping the mask keeps the stored secrets.
        let body = r#"{"enabled":false,"shared_secret":"********","upstream_secret":"********","p12_password":"********"}"#;
        let put = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/dot1x")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put.status(), StatusCode::OK);
        let cfg = state.dot1x.config().unwrap();
        assert_eq!(cfg.shared_secret, "radius-secret");
        assert_eq!(cfg.upstream_secret, "upstream-secret");
        assert_eq!(cfg.p12_password, "import-pass");
    }

    #[tokio::test]
    async fn ssid_override_secret_is_write_only() {
        let state = test_state();
        let app = with_auth(router(state.clone()), &auth_settings());
        let login = post_login(&app, "admin", "s3cret").await;
        let cookie = cookie_pair(&login);

        let body = r#"{"ssid":"corp","provider":"external","method":"peap","upstream_addr":"10.0.0.9:1812","upstream_secret":"ssid-secret"}"#;
        let put = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/dot1x/ssids")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put.status(), StatusCode::OK);
        let bytes = put.into_body().collect().await.unwrap().to_bytes();
        let list: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(list[0]["upstream_secret"], SECRET_MASK);

        // Round-tripping the mask keeps the stored secret.
        let body = r#"{"ssid":"corp","provider":"external","method":"peap","upstream_addr":"10.0.0.9:1812","upstream_secret":"********"}"#;
        let put = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/dot1x/ssids")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put.status(), StatusCode::OK);
        let row = state.dot1x.ssid_override("corp").unwrap().unwrap();
        assert_eq!(row.upstream_secret.as_deref(), Some("ssid-secret"));
    }

    #[tokio::test]
    async fn share_links_bypass_session_auth() {
        let app = with_auth(router(test_state()), &auth_settings());
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/share/unknown-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        // Reaching the handler proves the share routes are public; the token
        // itself is unknown, so the handler answers 404 instead of 401.
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn share_meta_hides_p12_password_until_unlock() {
        let dir = std::env::temp_dir().join(format!(
            "miniac-share-meta-{}-{}",
            std::process::id(),
            line!()
        ));
        let state = test_state_with_certs(dir.clone());
        let issued = state
            .certs
            .issue_client("alice@example.com", "", 30, "")
            .unwrap();
        let created = state
            .shares
            .create(
                &issued.record.serial,
                crate::security::shares::ShareMode::Remote,
                600,
                5,
            )
            .unwrap();
        let token = created.token.clone();
        let pin = created.pin.clone().unwrap();
        let app = router(state);

        // The CA is public material but still requires a live share token.
        let ca = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/share/{token}/ca"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ca.status(), StatusCode::OK);
        let ca = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/share/unknown-token/ca")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ca.status(), StatusCode::NOT_FOUND);

        let meta = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/share/{token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = meta.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(json["p12_password"].is_null());

        let unlock = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/share/{token}/unlock"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(r#"{{"pin":"{pin}"}}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unlock.status(), StatusCode::OK);
        let cookie = unlock
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let body = unlock.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(json["p12_password"].is_string());

        let meta = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/share/{token}"))
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = meta.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(json["p12_password"].is_string());

        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn expired_session_is_pruned() {
        let auth = AuthState::new("admin", "s3cret", Duration::from_secs(60));
        let token = auth.create();
        assert!(auth.valid(&token));

        auth.sessions
            .lock()
            .unwrap()
            .insert(token.clone(), Instant::now() - Duration::from_secs(1));
        assert!(!auth.valid(&token));
        assert!(auth.sessions.lock().unwrap().get(&token).is_none());
    }

    #[test]
    fn base64_encoder_matches_known_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"admin:s3cret"), "YWRtaW46czNjcmV0");
    }

    #[test]
    fn self_signed_identity_is_reused() {
        let dir =
            std::env::temp_dir().join(format!("miniac-tls-{}-{}", std::process::id(), line!()));
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        let loopback = ListenAddr {
            addr: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            port: 8443,
        };
        let settings = WebSettings {
            http: ListenAddr {
                addr: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                port: 8246,
            },
            https: Some(loopback),
            https_cert: Some(cert.clone()),
            https_key: Some(key.clone()),
            auth: None,
            session_ttl_minutes: 480,
        };
        let (_, _, first_fp) = load_or_create_identity(&settings, loopback).unwrap();
        let first = fs::read(&cert).unwrap();
        let (_, _, second_fp) = load_or_create_identity(&settings, loopback).unwrap();
        assert_eq!(first_fp, second_fp);
        assert_eq!(first, fs::read(&cert).unwrap());
        assert!(key.is_file());
        fs::remove_dir_all(dir).ok();
    }

    /// POST helper returning the response for a request with no body.
    async fn post_empty(state: Arc<AppData>, uri: &str) -> StatusCode {
        router(state)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn wtp_lifecycle_and_disconnect_endpoints() {
        use tokio::sync::mpsc;

        let state = test_state();
        let wmac = [1, 2, 3, 4, 5, 6];
        let smac = [9, 8, 7, 6, 5, 4];
        let wmac_s = device::mac_to_str(wmac);
        let smac_s = device::mac_to_str(smac);

        // Without a live session the lifecycle endpoints report 404.
        assert_eq!(
            post_empty(state.clone(), &format!("/api/devices/{wmac_s}/reset")).await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            post_empty(state.clone(), &format!("/api/devices/{wmac_s}/disable")).await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            post_empty(
                state.clone(),
                &format!("/api/devices/{wmac_s}/stations/{smac_s}/disconnect")
            )
            .await,
            StatusCode::NOT_FOUND
        );

        // Register a live session and an associated station.
        let (tx, mut rx) = mpsc::channel(8);
        state.wtp_cmd.register(wmac, tx);
        state
            .stations
            .upsert(wmac, smac, 1, 1, "associated", None, None, None)
            .unwrap();

        assert_eq!(
            post_empty(state.clone(), &format!("/api/devices/{wmac_s}/reset")).await,
            StatusCode::OK
        );
        assert_eq!(rx.recv().await, Some(WtpCmd::Reset));

        assert_eq!(
            post_empty(
                state.clone(),
                &format!("/api/devices/{wmac_s}/stations/{smac_s}/disconnect")
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(rx.recv().await, Some(WtpCmd::ReleaseClient(smac)));
    }

    #[tokio::test]
    async fn device_list_and_metadata_update() {
        let state = test_state();
        state
            .devices
            .register(
                [1, 2, 3, 4, 5, 6],
                Some("10.0.0.9"),
                Some("v1"),
                None,
                None,
                "discovery",
            )
            .unwrap();
        let app = router(state.clone());

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/devices")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let devs: Vec<serde_json::Value> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0]["mac"], "01:02:03:04:05:06");

        let body = serde_json::json!({"name":"Hall-AP","description":"lobby"}).to_string();
        let res = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/devices/01:02:03:04:05:06")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let d = state.devices.get([1, 2, 3, 4, 5, 6]).unwrap().unwrap();
        assert_eq!(d.name, "Hall-AP");
        assert_eq!(d.description, "lobby");
    }

    #[tokio::test]
    async fn radio_wlan_set_and_list() {
        let state = test_state();
        let mac = device::mac_to_str([1, 2, 3, 4, 5, 6]);
        let body = serde_json::json!({
            "radio_id": 1,
            "ssid": "minimac",
            "akm": "psk-sae",
            "cipher": "ccmp",
            "pmf": "capable",
            "psk": "person0finterest"
        })
        .to_string();
        let app = router(state.clone());
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/devices/{mac}/wlans"))
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let wlans = state.radios.list_wlans([1, 2, 3, 4, 5, 6]).unwrap();
        assert_eq!(wlans.len(), 1);
        assert_eq!(wlans[0].ssid, "minimac");
        assert_eq!(wlans[0].security.akm, Akm::PskSae);
        assert_eq!(wlans[0].security.cipher, Cipher::Ccmp);
        assert_eq!(wlans[0].security.pmf, Pmf::Capable);
        assert_eq!(wlans[0].security.psk.as_deref(), Some("person0finterest"));
        // Omitted record fields fall back to the DB defaults: record up,
        // SSID visible, no isolation/limit/vlan/rekey.
        assert_eq!(wlans[0].wlan_enable, true);
        assert_eq!(wlans[0].isolate, false);
        assert_eq!(wlans[0].broadcast, true);
        assert_eq!(wlans[0].client_count, 0);
        assert_eq!(wlans[0].vlan_id, 0);
        assert_eq!(wlans[0].rekey_period, 0);
        // Invalid key-management is rejected.
        let bad = serde_json::json!({
            "radio_id": 2,
            "ssid": "x",
            "akm": "wep-64",
            "psk": "person0finterest"
        })
        .to_string();
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/devices/{mac}/wlans"))
                    .header("content-type", "application/json")
                    .body(Body::from(bad))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn config_update_queues_into_live_session() {
        let state = test_state();
        let mac = [1, 2, 3, 4, 5, 6];
        let macs = device::mac_to_str(mac);
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        state.cfg_update.register(mac, tx);
        state
            .devices
            .register(mac, Some("10.0.0.1"), None, None, None, "Run")
            .unwrap();

        let body = serde_json::json!({
            "elements": [
                { "type": "led", "value": 1 },
                { "type": "telnet", "value": 0 },
                { "type": "ap_name", "name": "WTP-1" },
                { "type": "channel", "radio": 1, "channel": 36 }
            ]
        })
        .to_string();
        let app = router(state.clone());
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/devices/{macs}/config-update"))
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        match rx.recv().await {
            Some(ConfigUpdateCmd::Push { elems }) => assert_eq!(
                elems,
                vec![
                    ConfigUpdateElem::Led(1),
                    ConfigUpdateElem::Telnet(0),
                    ConfigUpdateElem::ApName(b"WTP-1".to_vec()),
                    ConfigUpdateElem::Channel {
                        radio: 1,
                        channel: 36
                    },
                ]
            ),
            _ => panic!("expected a queued Push command"),
        }
        // The LED value is also remembered as the device's setting.
        assert_eq!(state.devices.get(mac).unwrap().unwrap().led_on, Some(true));

        // A WTP with no live session still remembers an LED setting, applied on
        // its next join; any other push needs the live session.
        let offline = device::mac_from_str("0a:0b:0c:0d:0e:0f").unwrap();
        state
            .devices
            .register(offline, None, None, None, None, "unknown")
            .unwrap();
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/devices/0a:0b:0c:0d:0e:0f/config-update")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({ "elements": [{ "type": "led", "value": 0 }] })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            state.devices.get(offline).unwrap().unwrap().led_on,
            Some(false)
        );
    }

    async fn put_json(
        app: &Router,
        uri: &str,
        body: serde_json::Value,
    ) -> axum::response::Response {
        app.clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn roaming_policy_round_trips_and_validates() {
        let state = test_state();
        let mac = [1, 2, 3, 4, 5, 7];
        state
            .devices
            .register(
                mac,
                Some("10.0.0.10"),
                None,
                Some("acme"),
                Some("ap-basic"),
                "discovery",
            )
            .unwrap();
        state.devices.approve(mac).unwrap();
        let app = router(state.clone());

        // GET returns the built-in defaults (11r off).
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/roaming/policy")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let p: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["dot11k"], true);
        assert_eq!(p["dot11r"], false);

        // kick_rssi above rssi is rejected before anything is stored.
        let res = put_json(
            &app,
            "/api/roaming/policy",
            serde_json::json!({
                "dot11k": true, "dot11v": true, "dot11r": true,
                "band_steer": false, "rssi_steer": false,
                "rssi": -80, "kick_rssi": -70, "period": 1200,
                "tier": "T2", "mode": "best_effort"
            }),
        )
        .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(state.roaming_policy.get().dot11r, false);

        // A valid policy is stored in memory + DB; the approved AP has no live
        // session, so it is counted offline.
        let res = put_json(
            &app,
            "/api/roaming/policy",
            serde_json::json!({
                "dot11k": true, "dot11v": true, "dot11r": true,
                "band_steer": true, "rssi_steer": true,
                "rssi": -70, "kick_rssi": -80, "period": 600,
                "rate_steer": true, "rate": 30, "kick_rate": 12,
                "tier": "T2", "mode": "strict"
            }),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let saved: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(saved["pushed"], 0);
        // Unknown vendors have no roaming wire path, so the AP is unsupported
        // rather than offline.
        assert_eq!(saved["offline"], 0);
        assert_eq!(saved["unsupported"], 1);
        let got = state.roaming_policy.get();
        assert!(got.dot11r && got.band_steer && got.rssi_steer);
        assert_eq!((got.rssi, got.kick_rssi, got.period), (-70, -80, 600));
        assert!(got.rate_steer);
        assert_eq!((got.rate, got.kick_rate), (30, 12));
    }

    #[tokio::test]
    async fn roaming_plan_reports_per_ap_verdicts() {
        let state = test_state();
        let mac = [1, 2, 3, 4, 5, 6];
        state
            .devices
            .register(
                mac,
                Some("10.0.0.9"),
                None,
                Some("acme"),
                Some("ap-basic"),
                "discovery",
            )
            .unwrap();
        state.devices.approve(mac).unwrap();
        let app = router(state);

        let res = app
            .oneshot(
                Request::builder()
                    .uri("/api/roaming/plan?tier=t1_responsive&mode=best_effort&scope=all")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let plan: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(plan["tier"], "t1_responsive");
        assert_eq!(plan["members"][0]["mac"], "01:02:03:04:05:06");
        // An uncharacterized AP is not proven FIT-usable, so T1 is not met;
        // BestEffort still keeps it in the single SSID.
        assert_eq!(plan["members"][0]["eligible"], false);
        assert!(plan["members"][0].get("trigger").is_none());
        assert_eq!(plan["members"][0]["reasons"][0]["code"], "tier_not_met");
        assert_eq!(plan["ssid"]["included"][0], "01:02:03:04:05:06");
        assert!(plan["ssid"]["excluded"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn enterprise_wlan_is_gated_by_radius_readiness_and_capability() {
        let state = test_state();
        let mac = [1, 2, 3, 4, 5, 6];
        state
            .devices
            .register(mac, Some("10.0.0.9"), None, None, None, "discovery")
            .unwrap();
        state.devices.approve(mac).unwrap();
        let app = router(state.clone());
        let post = |body: serde_json::Value| {
            app.clone().oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/wcfg/global/wlan")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
        };
        let enterprise = |radius: serde_json::Value| {
            serde_json::json!({
                "band": 1, "wlan_id": 4, "ssid": "corp",
                "akm": "dot1x", "cipher": "ccmp", "pmf": "capable", "radius": radius
            })
        };

        // Built-in RADIUS with the 802.1X service disabled is refused early.
        let res = post(enterprise(serde_json::json!({ "source": "builtin" })))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        let mut cfg = state.dot1x.config().unwrap();
        cfg.enabled = true;
        cfg.shared_secret = "radius-secret".into();
        state.dot1x.set_config(&cfg).unwrap();

        // The approved AP is uncharacterized, so 802.1X fails closed.
        let res = post(enterprise(serde_json::json!({ "source": "builtin" })))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CONFLICT);
        assert!(state.wcfg.get_global_wlan(1, 4).unwrap().is_none());

        // Non-enterprise SSIDs are unaffected.
        let res = post(serde_json::json!({
            "band": 1, "wlan_id": 1, "ssid": "corp", "akm": "psk",
            "cipher": "ccmp", "psk": "passphrase0"
        }))
        .await
        .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn huawei_enterprise_wlan_is_allowed_and_led_is_disabled() {
        let state = test_state();
        let mac = [1, 2, 3, 4, 5, 6];
        let macs = device::mac_to_str(mac);
        state
            .devices
            .register(
                mac,
                Some("10.0.0.9"),
                Some("V600R025C00SPC100"),
                Some("huawei"),
                Some("AirEngine 5773"),
                "discovery",
            )
            .unwrap();
        state.devices.approve(mac).unwrap();
        let mut cfg = state.dot1x.config().unwrap();
        cfg.enabled = true;
        cfg.shared_secret = "radius-secret".into();
        state.dot1x.set_config(&cfg).unwrap();

        let app = router(state.clone());
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/wcfg/global/wlan")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "band": 1, "wlan_id": 4, "ssid": "corp",
                            "akm": "dot1x", "cipher": "ccmp", "pmf": "capable",
                            "radius": { "source": "builtin" }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Huawei has no LED carrier: the API refuses instead of storing a
        // setting that would never be pushed.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/devices/{macs}/config-update"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({ "elements": [{ "type": "led", "value": 1 }] })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(state.devices.get(mac).unwrap().unwrap().led_on, None);

        // The device DTO advertises the missing carrier to the UI.
        let res = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/devices/{macs}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        let dto: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(dto["led_supported"], false);
    }

    #[tokio::test]
    async fn wcfg_global_override_and_commit() {
        let state = test_state();
        let mac = [1, 2, 3, 4, 5, 6];
        let s = device::mac_to_str(mac);
        state
            .devices
            .register(mac, Some("10.0.0.9"), None, None, None, "discovery")
            .unwrap();
        state.devices.approve(mac).unwrap();
        let app = router(state.clone());

        // Global 2.4G radio: manual channel 6, power 2.
        let res = put_json(
            &app,
            "/api/wcfg/global/radio/1",
            serde_json::json!({
                "channel_mode": 1, "channel": 6, "power": 2
            }),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);

        // Global 2.4G SSID, materialized into the approved AP.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/wcfg/global/wlan")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "band": 1, "wlan_id": 1, "ssid": "corp",
                            "akm": "psk", "cipher": "ccmp", "psk": "passphrase0"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let wlans = state.radios.list_wlans(mac).unwrap();
        // 2.4G: the posted "corp"; 5G: the initialization-default SSID.
        assert_eq!(wlans.len(), 2);
        assert_eq!(wlans[0].ssid, "corp");
        assert_eq!(wlans[0].radio_id, 1);
        assert_eq!(wlans.iter().filter(|w| w.radio_id == 2).count(), 1);
        assert!(state.wcfg.is_pending(mac).unwrap());

        // Per-AP power override wins over the global value.
        let res = put_json(
            &app,
            &format!("/api/wcfg/override/{s}/1"),
            serde_json::json!({ "channel": null, "power": 9, "mode": null }),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        let e = state.wcfg.effective_radio(mac, 1).unwrap();
        assert_eq!(e.power, 9);
        assert_eq!(e.channel, 6); // channel still inherited from the global

        // The full config view reports the override and the pending entry.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/wcfg")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["global_radios"].as_array().unwrap().len(), 2);
        // One seeded SSID per band plus the posted 2.4G one.
        assert_eq!(v["global_wlans"].as_array().unwrap().len(), 2);
        assert_eq!(v["overrides"].as_array().unwrap().len(), 1);
        assert_eq!(v["overrides"][0]["power"], 9);
        assert_eq!(v["pending"].as_array().unwrap().len(), 1);

        // Commit defaults to the pending set; no live session -> offline only.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/wcfg/commit")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let r: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(r["pushed"].as_array().unwrap().is_empty());
        assert_eq!(r["offline"].as_array().unwrap().len(), 1);

        // Clearing the override returns to the global template.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/wcfg/override/{s}/1"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(state.wcfg.get_override(mac, 1).unwrap().is_none());
        assert_eq!(state.wcfg.effective_radio(mac, 1).unwrap().power, 2);
    }
}
