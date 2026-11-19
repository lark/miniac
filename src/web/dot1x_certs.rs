//! 802.1X certificate administration and distribution API.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! Admin routes mint, list, revoke and download certificates and create share
//! links. Public routes let an end user (not logged in) fetch a bundle with the
//! share token, optionally unlocking it with a six-digit PIN first. The UI is
//! not wired to these endpoints yet.

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};

use super::{ApiError, AppData, Scheme};
use crate::logx;
use crate::security::certs::{CertRecord, Download, MAX_CERT_DAYS};
use crate::security::shares::{ShareMode, ShareRecord, Unlock};

/// Cookie carrying the short-lived download session opened by a PIN.
const SHARE_COOKIE: &str = "miniac_share";

pub fn admin_routes() -> Router<Arc<AppData>> {
    Router::new()
        .route("/api/dot1x/certs", get(list).post(issue))
        .route("/api/dot1x/certs/ca", get(download_ca))
        .route("/api/dot1x/certs/server", post(issue_server))
        .route("/api/dot1x/certs/{serial}", get(detail))
        .route("/api/dot1x/certs/{serial}/revoke", post(revoke))
        .route("/api/dot1x/certs/{serial}/cert", get(download_cert))
        .route("/api/dot1x/certs/{serial}/key", get(download_key))
        .route("/api/dot1x/certs/{serial}/bundle", get(download_bundle))
        .route("/api/dot1x/certs/{serial}/shares", post(create_share))
        .route("/api/dot1x/shares", get(list_shares))
        .route("/api/dot1x/shares/{id}", delete(revoke_share))
}

/// Public share endpoints: no admin session, only the URL token.
pub fn public_routes() -> Router<Arc<AppData>> {
    Router::new()
        .route("/api/share/{token}", get(share_meta))
        .route("/api/share/{token}/unlock", post(share_unlock))
        .route("/api/share/{token}/bundle", get(share_bundle))
        .route("/api/share/{token}/ca", get(share_ca))
}

// --- DTOs -------------------------------------------------------------------

#[derive(Serialize)]
pub struct CertDto {
    pub serial: String,
    pub username: String,
    pub email: String,
    pub kind: &'static str,
    pub note: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub fingerprint: String,
    pub revoked_at: Option<i64>,
}

impl From<CertRecord> for CertDto {
    fn from(r: CertRecord) -> Self {
        CertDto {
            serial: r.serial,
            username: r.username,
            email: r.email,
            kind: r.kind.as_str(),
            note: r.note,
            created_at: r.created_at,
            expires_at: r.expires_at,
            fingerprint: r.fingerprint,
            revoked_at: r.revoked_at,
        }
    }
}

#[derive(Deserialize)]
pub struct IssueCertReq {
    pub username: String,
    /// Optional e-mail address (also placed in the certificate SAN).
    pub email: Option<String>,
    /// Validity in days; defaults to one year.
    pub days: Option<u32>,
    pub note: Option<String>,
}

#[derive(Deserialize)]
pub struct IssueServerReq {
    /// Server name placed in the CN/SAN; defaults to `miniac-eap`.
    pub hostname: Option<String>,
    pub days: Option<u32>,
    pub note: Option<String>,
}

#[derive(Serialize)]
pub struct ShareDto {
    pub id: String,
    pub serial: String,
    pub username: String,
    pub mode: &'static str,
    pub has_pin: bool,
    pub attempts: u32,
    pub max_attempts: u32,
    pub expires_at: i64,
    pub created_at: i64,
    pub revoked: bool,
    pub downloads: u32,
    pub last_download_at: Option<i64>,
}

impl From<ShareRecord> for ShareDto {
    fn from(r: ShareRecord) -> Self {
        ShareDto {
            id: r.id,
            serial: r.serial,
            username: r.username,
            mode: r.mode.as_str(),
            has_pin: r.has_pin,
            attempts: r.attempts,
            max_attempts: r.max_attempts,
            expires_at: r.expires_at,
            created_at: r.created_at,
            revoked: r.revoked,
            downloads: r.downloads,
            last_download_at: r.last_download_at,
        }
    }
}

#[derive(Deserialize)]
pub struct CreateShareReq {
    /// `present` (no PIN, short-lived) or `remote` (PIN + attempts).
    pub mode: Option<String>,
    pub ttl_seconds: Option<i64>,
    pub max_attempts: Option<u32>,
}

#[derive(Serialize)]
pub struct CreatedShareDto {
    pub share: ShareDto,
    /// Absolute download URL, built from the request host.
    pub url: String,
    pub path: String,
    /// Six-digit PIN, returned once for remote shares.
    pub pin: Option<String>,
}

#[derive(Serialize)]
pub struct ShareMetaDto {
    pub name: String,
    pub mode: &'static str,
    pub needs_pin: bool,
    pub attempts_left: u32,
    pub expires_at: i64,
    /// Import password for the PKCS#12 file. It is workspace-wide, so a link
    /// without a PIN reveals it to anyone holding the URL; present-mode links
    /// are handed over in person, which is the same trust level.
    pub p12_password: Option<String>,
}

// --- Admin handlers ---------------------------------------------------------

async fn list(State(st): State<Arc<AppData>>) -> Result<Json<Vec<CertDto>>, ApiError> {
    let certs = st.certs.list()?;
    Ok(Json(certs.into_iter().map(CertDto::from).collect()))
}

async fn detail(
    State(st): State<Arc<AppData>>,
    Path(serial): Path<String>,
) -> Result<Json<CertDto>, ApiError> {
    let cert = st
        .certs
        .get(&serial)?
        .ok_or_else(|| ApiError::not_found("certificate not found"))?;
    Ok(Json(CertDto::from(cert.record)))
}

async fn issue(
    State(st): State<Arc<AppData>>,
    Json(req): Json<IssueCertReq>,
) -> Result<Json<CertDto>, ApiError> {
    let issued = st.certs.issue_client(
        &req.username,
        req.email.as_deref().unwrap_or(""),
        valid_days(req.days)?,
        req.note.as_deref().unwrap_or(""),
    )?;
    Ok(Json(CertDto::from(issued.record)))
}

async fn issue_server(
    State(st): State<Arc<AppData>>,
    Json(req): Json<IssueServerReq>,
) -> Result<Json<CertDto>, ApiError> {
    let issued = st.certs.issue_server(
        req.hostname.as_deref().unwrap_or(""),
        valid_days(req.days)?,
        req.note.as_deref().unwrap_or(""),
    )?;
    Ok(Json(CertDto::from(issued.record)))
}

fn valid_days(days: Option<u32>) -> Result<u32, ApiError> {
    let days = days.unwrap_or(365);
    if days == 0 || days > MAX_CERT_DAYS {
        return Err(ApiError::bad_request(format!(
            "certificate validity must be between 1 and {MAX_CERT_DAYS} days"
        )));
    }
    Ok(days)
}

async fn revoke(
    State(st): State<Arc<AppData>>,
    Path(serial): Path<String>,
) -> Result<StatusCode, ApiError> {
    if !st.certs.revoke(&serial)? {
        return Err(ApiError::not_found(
            "certificate not found or already revoked",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn download_cert(
    State(st): State<Arc<AppData>>,
    Path(serial): Path<String>,
) -> Result<Response, ApiError> {
    Ok(attachment(
        st.certs.download(&serial, Download::Certificate)?,
        "application/x-pem-file",
    ))
}

async fn download_key(
    State(st): State<Arc<AppData>>,
    Path(serial): Path<String>,
) -> Result<Response, ApiError> {
    let pem = st.certs.download(&serial, Download::Key)?;
    logx::admin(format!("private key downloaded for certificate {serial}"));
    Ok(attachment(pem, "application/x-pem-file"))
}

async fn download_bundle(
    State(st): State<Arc<AppData>>,
    Path(serial): Path<String>,
) -> Result<Response, ApiError> {
    let file = st.certs.bundle(&serial)?;
    logx::admin(format!(
        "PKCS#12 bundle downloaded for certificate {serial}"
    ));
    Ok(attachment(file, "application/x-pkcs12"))
}

async fn download_ca(State(st): State<Arc<AppData>>) -> Result<Response, ApiError> {
    Ok(attachment(
        st.certs.download_ca()?,
        "application/x-pem-file",
    ))
}

async fn create_share(
    State(st): State<Arc<AppData>>,
    Path(serial): Path<String>,
    Extension(scheme): Extension<Scheme>,
    headers: HeaderMap,
    Json(req): Json<CreateShareReq>,
) -> Result<Json<CreatedShareDto>, ApiError> {
    if st.certs.get(&serial)?.is_none() {
        return Err(ApiError::not_found("certificate not found"));
    }
    let mode = ShareMode::parse(req.mode.as_deref().unwrap_or("present"))
        .ok_or_else(|| ApiError::bad_request("mode must be present or remote"))?;
    let created = st.shares.create(
        &serial,
        mode,
        req.ttl_seconds.unwrap_or(match mode {
            ShareMode::Present => 600,
            ShareMode::Remote => crate::security::shares::DEFAULT_TTL,
        }),
        req.max_attempts
            .unwrap_or(crate::security::shares::DEFAULT_MAX_ATTEMPTS),
    )?;
    let path = format!("/api/share/{}", created.token);
    let base = request_base(&headers, scheme);
    Ok(Json(CreatedShareDto {
        share: ShareDto::from(created.record),
        url: format!("{base}{path}"),
        path,
        pin: created.pin,
    }))
}

async fn list_shares(State(st): State<Arc<AppData>>) -> Result<Json<Vec<ShareDto>>, ApiError> {
    let shares = st.shares.list()?;
    Ok(Json(shares.into_iter().map(ShareDto::from).collect()))
}

async fn revoke_share(
    State(st): State<Arc<AppData>>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    if !st.shares.revoke(&id)? {
        return Err(ApiError::not_found("share not found or already revoked"));
    }
    Ok(StatusCode::NO_CONTENT)
}

// --- Public handlers --------------------------------------------------------

async fn share_meta(
    State(st): State<Arc<AppData>>,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ShareMetaDto>, ApiError> {
    let record = live_share(&st, &token)?;
    let unlocked = if !record.has_pin {
        true
    } else {
        match share_session(&headers) {
            Some(session) => st.shares.check_session(&token, &session)?.is_some(),
            None => false,
        }
    };
    Ok(Json(ShareMetaDto {
        name: record.username,
        mode: record.mode.as_str(),
        needs_pin: record.has_pin,
        attempts_left: record.max_attempts.saturating_sub(record.attempts),
        expires_at: record.expires_at,
        p12_password: if unlocked {
            Some(st.certs.p12_password()?)
        } else {
            None
        },
    }))
}

#[derive(Deserialize)]
pub struct UnlockReq {
    pub pin: Option<String>,
}

async fn share_unlock(
    State(st): State<Arc<AppData>>,
    Path(token): Path<String>,
    Extension(scheme): Extension<Scheme>,
    headers: HeaderMap,
    Json(req): Json<UnlockReq>,
) -> Result<Response, ApiError> {
    live_share(&st, &token)?;
    match st.shares.unlock(&token, req.pin.as_deref().unwrap_or(""))? {
        Unlock::Session(session) => {
            // The session cookie unlocks both the bundle and the import
            // password; returning it here saves a second meta round-trip.
            let mut resp = Json(serde_json::json!({
                "ok": true,
                "p12_password": st.certs.p12_password()?,
            }))
            .into_response();
            let cookie =
                format!(
                "{SHARE_COOKIE}={session}; Path=/api/share; HttpOnly; SameSite=Lax; Max-Age={}{}",
                crate::security::shares::SESSION_TTL,
                if scheme.secure(&headers) { "; Secure" } else { "" }
            );
            if let Ok(value) = HeaderValue::from_str(&cookie) {
                resp.headers_mut().insert(header::SET_COOKIE, value);
            }
            Ok(resp)
        }
        Unlock::WrongPin { attempts_left } => Err(ApiError::forbidden(format!(
            "wrong PIN, {attempts_left} attempt(s) left"
        ))),
        Unlock::Locked => Err(ApiError::forbidden("share locked")),
        Unlock::Expired | Unlock::NotFound => Err(ApiError::not_found("share not found")),
    }
}

async fn share_bundle(
    State(st): State<Arc<AppData>>,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let record = live_share(&st, &token)?;
    if record.has_pin {
        let session = share_session(&headers).ok_or_else(|| ApiError::forbidden("PIN required"))?;
        if st.shares.check_session(&token, &session)?.is_none() {
            return Err(ApiError::forbidden("PIN required"));
        }
    }
    // A present-mode link is one-shot: claim it atomically before building the
    // bundle so two concurrent requests cannot both receive it.
    if record.mode == ShareMode::Present && !st.shares.revoke(&record.id)? {
        return Err(ApiError::not_found("share not found"));
    }
    let file = st.certs.bundle(&record.serial)?;
    st.shares.record_download(&record.id)?;
    logx::system(format!(
        "share {}: bundle downloaded for certificate {}",
        record.id, record.serial
    ));
    Ok(attachment(file, "application/x-pkcs12"))
}

async fn share_ca(
    State(st): State<Arc<AppData>>,
    Path(token): Path<String>,
) -> Result<Response, ApiError> {
    // The CA is public material, but the token must still name a live share.
    live_share(&st, &token)?;
    Ok(attachment(
        st.certs.download_ca()?,
        "application/x-pem-file",
    ))
}

// --- Helpers ----------------------------------------------------------------

fn live_share(st: &AppData, token: &str) -> Result<ShareRecord, ApiError> {
    let record = st
        .shares
        .find_by_token(token)?
        .ok_or_else(|| ApiError::not_found("share not found"))?;
    if record.revoked || record.expires_at <= crate::security::certs::unix_now() {
        return Err(ApiError::not_found("share not found"));
    }
    Ok(record)
}

fn share_session(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';').find_map(|part| {
        part.trim()
            .strip_prefix(&format!("{SHARE_COOKIE}="))
            .map(str::to_string)
    })
}

fn request_base(headers: &HeaderMap, scheme: Scheme) -> String {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    format!("{}://{host}", scheme.external(headers))
}

/// PEM/PKCS#12 download with an attachment file name.
fn attachment((name, body): (String, Vec<u8>), mime: &'static str) -> Response {
    let mut resp = ([(header::CONTENT_TYPE, mime)], body).into_response();
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        resp.headers_mut()
            .insert(header::CONTENT_DISPOSITION, value);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_base_follows_the_listener_scheme() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("ac.example:8443"));

        assert_eq!(
            request_base(&headers, Scheme::Https),
            "https://ac.example:8443"
        );
        assert_eq!(
            request_base(&headers, Scheme::Http),
            "http://ac.example:8443"
        );

        // The loopback listener may sit behind a same-host TLS terminator.
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        assert_eq!(
            request_base(&headers, Scheme::Http),
            "https://ac.example:8443"
        );

        // A public TLS listener never downgrades on a spoofed header.
        headers.insert("x-forwarded-proto", HeaderValue::from_static("http"));
        assert_eq!(
            request_base(&headers, Scheme::Https),
            "https://ac.example:8443"
        );
    }
}
