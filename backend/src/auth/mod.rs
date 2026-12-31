//! Sign-in with Linux accounts and per-session administrative access, as in Cockpit.
//!
//! The privileged helper authenticates through PAM. Every signed-in account has
//! limited, read-only access. A member of an administrator group (`sudo` on
//! Debian) can turn on administrative access by entering the password again;
//! the helper then issues an administrator token that this process keeps in
//! memory only. Root operations need that token, and the helper checks it.
pub mod totp;
use crate::error::ApiJson;
use crate::{
    app::AppState,
    database::now,
    error::{ApiError, ApiResult},
    helper,
};
use axum::{
    Json,
    extract::{FromRequestParts, State},
    http::{HeaderMap, StatusCode, request::Parts},
    response::{IntoResponse, Response},
};
use linuxpilot_shared::sync::LockExt;
use linuxpilot_shared::{
    AuthenticationResult, HelperRequest, HelperResponse, valid_login_password, valid_name,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

pub const SESSION_SECONDS: i64 = 12 * 60 * 60;
/// How long the API trusts an administrator token before asking the helper again.
const ADMIN_REVALIDATION: Duration = Duration::from_secs(30);
/// Available to every signed-in Linux account: information that a local
/// account can read anyway.
pub const LIMITED_PERMISSIONS: &[&str] = &[
    "system.read",
    "processes.read",
    "users.read",
    "groups.read",
    "services.read",
    "network.read",
    "storage.read",
    "packages.read",
    "ssh.read",
    "scheduler.read",
    "security.read",
];
/// Added while administrative access is on.
pub const ADMINISTRATIVE_PERMISSIONS: &[&str] = &[
    "logs.read",
    "files.read",
    "files.write",
    "permissions.read",
    "permissions.manage",
    "docker.read",
    "docker.manage",
    "scheduler.manage",
    "storage.manage",
    "terminal.access",
    "audit.read",
    "settings.manage",
    "processes.manage",
    "services.manage",
    "packages.manage",
    "firewall.manage",
    "ssh.manage",
    "network.manage",
    "users.create",
    "users.modify",
    "users.delete",
    "groups.manage",
];

/// Administrative state of one browser session, kept in memory only.
pub struct AdminSession {
    pub token: String,
    pub validated: Instant,
}
impl Drop for AdminSession {
    fn drop(&mut self) {
        linuxpilot_shared::secret::zeroize_string(&mut self.token);
    }
}

pub fn random_token() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("the operating system random number generator failed");
    hex::encode(b)
}
pub fn digest(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}
pub fn constant_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}
fn session_cookie(token: &str, max_age: i64, secure: bool) -> String {
    format!(
        "linuxpilot_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{}",
        if secure { "; Secure" } else { "" }
    )
}
fn authentication_failed() -> ApiError {
    ApiError(
        StatusCode::UNAUTHORIZED,
        "authentication_failed",
        "Wrong user name or password".into(),
    )
}
pub fn administrative_access_required() -> ApiError {
    ApiError(
        StatusCode::FORBIDDEN,
        "administrative_access_required",
        "Turn on administrative access to do this".into(),
    )
}

#[derive(Clone, Serialize)]
pub struct Auth {
    /// The Linux account name.
    pub username: String,
    pub uid: u32,
    /// Member of an administrator group when it signed in.
    pub can_administer: bool,
    /// Administrative access is on for this session.
    pub administrator: bool,
    pub permissions: Vec<String>,
    pub csrf: String,
    #[serde(skip)]
    pub session_hash: String,
    #[serde(skip)]
    admin_token: Option<String>,
}
impl Auth {
    pub fn require(&self, p: &str) -> ApiResult<()> {
        if self.permissions.iter().any(|v| v == p) {
            Ok(())
        } else if ADMINISTRATIVE_PERMISSIONS.contains(&p) {
            Err(administrative_access_required())
        } else {
            Err(ApiError::forbidden())
        }
    }
    /// The helper-issued token for root operations.
    pub fn admin_token(&self) -> ApiResult<String> {
        self.admin_token
            .clone()
            .ok_or_else(administrative_access_required)
    }
}
/// End this process's record of a session's administrative access.
pub fn forget_admin(s: &AppState, session_hash: &str) -> Option<String> {
    s.admin_sessions
        .lock_unpoisoned()
        .remove(session_hash)
        .map(|a| a.token.clone())
}
/// Revoke every web session and helper administrative token for `username`
/// (used when locking or deleting a Linux account).
pub async fn revoke_user_sessions(s: &AppState, username: &str) {
    let hashes: Vec<String> =
        sqlx::query_scalar("SELECT token_hash FROM sessions WHERE username=?")
            .bind(username)
            .fetch_all(&s.db)
            .await
            .unwrap_or_default();
    for hash in hashes {
        if let Some(tok) = forget_admin(s, &hash) {
            let _ = helper::call(s, HelperRequest::Revoke { token: tok }).await;
        }
    }
    let _ = sqlx::query("DELETE FROM sessions WHERE username=?")
        .bind(username)
        .execute(&s.db)
        .await;
}
/// Remove all sessions, in-memory admin tokens, and TOTP enrollment/recovery
/// records for a deleted Linux account so a future account with the same name
/// never inherits stale sessions or 2FA secrets.
pub async fn purge_deleted_user(s: &AppState, username: &str) {
    revoke_user_sessions(s, username).await;
    let _ = sqlx::query("DELETE FROM user_totp WHERE username=?")
        .bind(username)
        .execute(&s.db)
        .await;
}
/// Forget and revoke administrative access; the helper call is best effort.
pub async fn revoke_admin(s: &AppState, session_hash: &str) {
    if let Some(token) = forget_admin(s, session_hash) {
        let _ = helper::call(s, HelperRequest::Revoke { token }).await;
    }
}
/// The session's administrator token, revalidated with the helper at most
/// every 30 seconds so that removal from `sudo` ends access promptly.
async fn live_admin_token(s: &AppState, session_hash: &str) -> Option<String> {
    let (token, fresh) = {
        let sessions = s.admin_sessions.lock_unpoisoned();
        let admin = sessions.get(session_hash)?;
        (
            admin.token.clone(),
            admin.validated.elapsed() < ADMIN_REVALIDATION,
        )
    };
    if fresh {
        return Some(token);
    }
    match helper::call(
        s,
        HelperRequest::Validate {
            token: token.clone(),
        },
    )
    .await
    {
        Ok(_) => {
            let mut sessions = s.admin_sessions.lock_unpoisoned();
            if let Some(admin) = sessions.get_mut(session_hash)
                && bool::from(admin.token.as_bytes().ct_eq(token.as_bytes()))
            {
                admin.validated = Instant::now();
                Some(token)
            } else {
                None
            }
        }
        Err(_) => {
            let mut sessions = s.admin_sessions.lock_unpoisoned();
            let same = sessions
                .get(session_hash)
                .is_some_and(|a| bool::from(a.token.as_bytes().ct_eq(token.as_bytes())));
            if same {
                sessions.remove(session_hash);
            }
            None
        }
    }
}
pub async fn from_headers(s: &AppState, headers: &HeaderMap) -> ApiResult<Auth> {
    let token = headers
        .get_all("cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|c| c.split(';'))
        .map(str::trim)
        .filter_map(|c| c.strip_prefix("linuxpilot_session="))
        .find(|t| t.len() == 64)
        .ok_or_else(ApiError::unauthenticated)?;
    from_hash(s, &digest(token)).await
}
pub async fn from_hash(s: &AppState, hash: &str) -> ApiResult<Auth> {
    let row = sqlx::query(
        "SELECT username,uid,can_administer,csrf FROM sessions WHERE token_hash=? AND expires_at>?",
    )
    .bind(hash)
    .bind(now())
    .fetch_optional(&s.db)
    .await?
    .ok_or_else(ApiError::unauthenticated)?;
    let admin_token = live_admin_token(s, hash).await;
    let mut permissions: Vec<String> = LIMITED_PERMISSIONS.iter().map(|p| p.to_string()).collect();
    if admin_token.is_some() {
        permissions.extend(ADMINISTRATIVE_PERMISSIONS.iter().map(|p| p.to_string()));
    }
    Ok(Auth {
        username: row.get("username"),
        uid: row.get::<i64, _>("uid") as u32,
        can_administer: row.get::<i64, _>("can_administer") != 0,
        administrator: admin_token.is_some(),
        permissions,
        csrf: row.get("csrf"),
        session_hash: hash.into(),
        admin_token,
    })
}
impl FromRequestParts<AppState> for Auth {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> ApiResult<Self> {
        from_headers(state, &parts.headers).await
    }
}
fn authentication_result(response: HelperResponse) -> ApiResult<AuthenticationResult> {
    response
        .data
        .and_then(|d| serde_json::from_value(d).ok())
        .ok_or_else(|| {
            ApiError(
                StatusCode::BAD_GATEWAY,
                "helper_protocol",
                "Invalid helper response".into(),
            )
        })
}
async fn primary_admin_group(s: &AppState) -> String {
    helper::admin_groups(s)
        .await
        .into_iter()
        .next()
        .unwrap_or_else(|| "sudo".into())
}
pub async fn status(State(s): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    let (helper_available, admin_group) =
        tokio::join!(helper::available(&s), primary_admin_group(&s));
    Ok(Json(json!({
        "authentication": "linux",
        "helper_available": helper_available,
        "admin_group": admin_group,
    })))
}
pub async fn me(State(s): State<AppState>, auth: Auth) -> Json<serde_json::Value> {
    let admin_group = primary_admin_group(&s).await;
    let mut val = serde_json::to_value(&auth).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert("admin_group".into(), json!(admin_group));
    }
    Json(val)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    pub username: String,
    pub password: String,
    /// Turn on administrative access immediately (Cockpit remembers this choice).
    #[serde(default)]
    pub administrative: bool,
    /// Optional 6-digit TOTP authenticator code or `XXXX-XXXX` recovery code.
    #[serde(default)]
    pub totp_code: Option<String>,
}
async fn consume_recovery_code(
    db: &sqlx::SqlitePool,
    username: &str,
    code: &str,
) -> ApiResult<bool> {
    let normalized = totp::normalize_recovery_code(code);
    if normalized.len() != 8 {
        return Ok(false);
    }
    let candidate_hash = digest(&normalized);
    let rows = sqlx::query(
        "SELECT id, code_hash FROM user_recovery_codes WHERE username=? AND used_at IS NULL",
    )
    .bind(username)
    .fetch_all(db)
    .await?;
    for row in rows {
        let id: i64 = row.get("id");
        let stored_hash: String = row.get("code_hash");
        if constant_eq(&stored_hash, &candidate_hash) {
            let res = sqlx::query(
                "UPDATE user_recovery_codes SET used_at=? WHERE id=? AND used_at IS NULL",
            )
            .bind(now())
            .bind(id)
            .execute(db)
            .await?;
            return Ok(res.rows_affected() == 1);
        }
    }
    Ok(false)
}
async fn verify_second_factor(
    db: &sqlx::SqlitePool,
    username: &str,
    secret_b32: &str,
    last_used_step: Option<i64>,
    code: &str,
) -> ApiResult<bool> {
    let ts = now().max(0) as u64;
    if let Some(matched_step) = totp::verify_totp(secret_b32, code, ts, last_used_step) {
        let res = sqlx::query(
            "UPDATE user_totp SET last_used_step=? WHERE username=? AND (last_used_step IS NULL OR last_used_step < ?)",
        )
        .bind(matched_step)
        .bind(username)
        .bind(matched_step)
        .execute(db)
        .await?;
        return Ok(res.rows_affected() == 1);
    }
    consume_recovery_code(db, username, code).await
}
async fn replace_recovery_codes(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    username: &str,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query("DELETE FROM user_recovery_codes WHERE username=?")
        .bind(username)
        .execute(&mut **tx)
        .await?;
    let codes = totp::generate_recovery_codes();
    let ts = now();
    for code in &codes {
        let hash = digest(&totp::normalize_recovery_code(code));
        sqlx::query(
            "INSERT INTO user_recovery_codes(username, code_hash, created_at) VALUES(?,?,?)",
        )
        .bind(username)
        .bind(hash)
        .bind(ts)
        .execute(&mut **tx)
        .await?;
    }
    Ok(codes)
}
pub async fn login(
    State(s): State<AppState>,
    ApiJson(c): ApiJson<Credentials>,
) -> ApiResult<Response> {
    if !valid_name(&c.username) || !valid_login_password(&c.password) {
        s.audit(None, "auth.login", "", "denied").await?;
        return Err(authentication_failed());
    }
    let username = c.username;
    let response = helper::call(
        &s,
        HelperRequest::Authenticate {
            username: username.clone(),
            password: c.password,
            elevate: c.administrative,
        },
    )
    .await;
    let response = match response {
        Ok(r) => r,
        Err(e) => {
            s.audit(None, "auth.login", &username, e.1).await?;
            return Err(e);
        }
    };
    let result = authentication_result(response)?;
    if result.identity.username != username {
        if let Some(tok) = result.admin_token {
            let _ = helper::call(&s, HelperRequest::Revoke { token: tok }).await;
        }
        return Err(authentication_failed());
    }

    let totp_row =
        sqlx::query("SELECT secret_b32, enabled, last_used_step FROM user_totp WHERE username=?")
            .bind(&username)
            .fetch_optional(&s.db)
            .await?;
    let used_2fa = if let Some(row) = totp_row.filter(|r| r.get::<i64, _>("enabled") != 0) {
        let revoke_admin_token = |tok: Option<String>| {
            let s = s.clone();
            async move {
                if let Some(token) = tok {
                    let _ = helper::call(&s, HelperRequest::Revoke { token }).await;
                }
            }
        };
        let Some(raw_code) = c
            .totp_code
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        else {
            revoke_admin_token(result.admin_token).await;
            s.audit(Some(&username), "auth.login", "", "totp_required")
                .await?;
            let mut resp = ApiError(
                StatusCode::UNAUTHORIZED,
                "totp_required",
                "Enter the 6-digit authenticator code or a recovery code".into(),
            )
            .into_response();
            resp.extensions_mut().insert(crate::app::RefundAuthLimit);
            return Ok(resp);
        };
        let secret_b32: String = row.get("secret_b32");
        let last_used_step: Option<i64> = row.get("last_used_step");
        if !verify_second_factor(&s.db, &username, &secret_b32, last_used_step, raw_code).await? {
            revoke_admin_token(result.admin_token).await;
            s.audit(Some(&username), "auth.login", "", "invalid_totp")
                .await?;
            return Err(ApiError(
                StatusCode::UNAUTHORIZED,
                "invalid_totp",
                "Invalid verification or recovery code".into(),
            ));
        }
        true
    } else {
        false
    };

    let outcome = match (result.admin_token.is_some(), used_2fa) {
        (true, true) => "success_administrative_2fa",
        (false, true) => "success_2fa",
        (true, false) => "success_administrative",
        (false, false) => "success",
    };
    s.audit(Some(&username), "auth.login", "", outcome).await?;
    let token = random_token();
    let csrf = random_token();
    let hash = digest(&token);
    sqlx::query("INSERT INTO sessions(token_hash,username,uid,can_administer,csrf,created_at,expires_at) VALUES(?,?,?,?,?,?,?)")
        .bind(&hash)
        .bind(&result.identity.username)
        .bind(i64::from(result.identity.uid))
        .bind(result.identity.can_administer)
        .bind(&csrf)
        .bind(now())
        .bind(now() + SESSION_SECONDS)
        .execute(&s.db)
        .await?;
    let administrator = result.admin_token.is_some();
    if let Some(admin_token) = result.admin_token {
        s.admin_sessions.lock_unpoisoned().insert(
            hash,
            AdminSession {
                token: admin_token,
                validated: Instant::now(),
            },
        );
    }
    let mut response = Json(json!({"csrf":csrf,"administrator":administrator})).into_response();
    response.headers_mut().insert(
        "set-cookie",
        session_cookie(&token, SESSION_SECONDS, s.config.secure_cookies)
            .parse()
            .unwrap(),
    );
    Ok(response)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Elevation {
    pub password: String,
}
/// Turn on administrative access (Cockpit's "Limited access" switch).
pub async fn enable_administrative(
    State(s): State<AppState>,
    auth: Auth,
    ApiJson(body): ApiJson<Elevation>,
) -> ApiResult<Json<serde_json::Value>> {
    if auth.administrator {
        return Ok(Json(json!({"administrator":true})));
    }
    if !valid_login_password(&body.password) {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "authentication_failed",
            "Wrong password".into(),
        ));
    }
    // The helper decides from live group membership, so an account that was
    // added to `sudo` after signing in can turn administrative access on.
    let response = helper::call(
        &s,
        HelperRequest::Elevate {
            username: auth.username.clone(),
            password: body.password,
        },
    )
    .await;
    let response = match response {
        Ok(r) => r,
        Err(mut e) => {
            if e.1 == "not_administrator" {
                sqlx::query("UPDATE sessions SET can_administer=0 WHERE token_hash=?")
                    .bind(&auth.session_hash)
                    .execute(&s.db)
                    .await?;
            }
            if e.1 == "authentication_failed" {
                e.2 = "Wrong password".into();
            }
            s.audit(Some(&auth.username), "auth.administrative", "on", e.1)
                .await?;
            return Err(e);
        }
    };
    let result = authentication_result(response)?;
    let token = result
        .admin_token
        .filter(|_| result.identity.username == auth.username)
        .ok_or_else(administrative_access_required)?;
    sqlx::query("UPDATE sessions SET can_administer=1 WHERE token_hash=?")
        .bind(&auth.session_hash)
        .execute(&s.db)
        .await?;
    s.admin_sessions.lock_unpoisoned().insert(
        auth.session_hash.clone(),
        AdminSession {
            token,
            validated: Instant::now(),
        },
    );
    s.audit(Some(&auth.username), "auth.administrative", "on", "success")
        .await?;
    Ok(Json(json!({"administrator":true})))
}
/// Return to limited access.
pub async fn disable_administrative(
    State(s): State<AppState>,
    auth: Auth,
) -> ApiResult<Json<serde_json::Value>> {
    revoke_admin(&s, &auth.session_hash).await;
    s.audit(
        Some(&auth.username),
        "auth.administrative",
        "off",
        "success",
    )
    .await?;
    Ok(Json(json!({"administrator":false})))
}
pub async fn logout(State(s): State<AppState>, auth: Auth) -> ApiResult<Response> {
    revoke_admin(&s, &auth.session_hash).await;
    sqlx::query("DELETE FROM sessions WHERE token_hash=?")
        .bind(&auth.session_hash)
        .execute(&s.db)
        .await?;
    s.audit(Some(&auth.username), "auth.logout", "", "success")
        .await?;
    let mut r = Json(json!({"ok":true})).into_response();
    r.headers_mut().insert(
        "set-cookie",
        session_cookie("", 0, s.config.secure_cookies)
            .parse()
            .unwrap(),
    );
    Ok(r)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TotpSetupBody {
    pub password: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TotpCodeBody {
    pub code: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TotpDisableBody {
    pub password: String,
    pub code: String,
}
pub async fn totp_status(
    State(s): State<AppState>,
    auth: Auth,
) -> ApiResult<Json<serde_json::Value>> {
    let row = sqlx::query("SELECT enabled, verified_at FROM user_totp WHERE username=?")
        .bind(&auth.username)
        .fetch_optional(&s.db)
        .await?;
    let enabled = row
        .as_ref()
        .is_some_and(|r| r.get::<i64, _>("enabled") != 0);
    let pending = row
        .as_ref()
        .is_some_and(|r| r.get::<i64, _>("enabled") == 0);
    let verified_at: Option<i64> = row.and_then(|r| r.get("verified_at"));
    let remaining: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM user_recovery_codes WHERE username=? AND used_at IS NULL",
    )
    .bind(&auth.username)
    .fetch_one(&s.db)
    .await?;
    Ok(Json(json!({
        "enabled": enabled,
        "pending": pending,
        "recovery_codes_remaining": remaining,
        "verified_at": verified_at,
    })))
}
pub async fn totp_setup(
    State(s): State<AppState>,
    auth: Auth,
    ApiJson(body): ApiJson<TotpSetupBody>,
) -> ApiResult<Json<serde_json::Value>> {
    let existing = sqlx::query_scalar::<_, i64>("SELECT enabled FROM user_totp WHERE username=?")
        .bind(&auth.username)
        .fetch_optional(&s.db)
        .await?;
    if existing == Some(1) {
        return Err(ApiError::bad(
            "Two-factor authentication is already enabled for this account",
        ));
    }
    if !valid_login_password(&body.password) {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "authentication_failed",
            "Wrong password".into(),
        ));
    }
    let response = helper::call(
        &s,
        HelperRequest::Authenticate {
            username: auth.username.clone(),
            password: body.password,
            elevate: false,
        },
    )
    .await;
    let response = match response {
        Ok(r) => r,
        Err(mut e) => {
            if e.1 == "authentication_failed" {
                e.2 = "Wrong password".into();
            }
            s.audit(Some(&auth.username), "auth.2fa.setup", "", e.1)
                .await?;
            return Err(e);
        }
    };
    let result = authentication_result(response)?;
    if result.identity.username != auth.username {
        return Err(authentication_failed());
    }
    let secret = totp::generate_secret();
    let uri = totp::otpauth_uri(&auth.username, &secret);
    let res = sqlx::query(
        "INSERT INTO user_totp(username, secret_b32, enabled, created_at, verified_at, last_used_step)
         VALUES(?,?,0,?,NULL,NULL)
         ON CONFLICT(username) DO UPDATE SET secret_b32=excluded.secret_b32, enabled=0, created_at=excluded.created_at, verified_at=NULL, last_used_step=NULL
         WHERE user_totp.enabled = 0",
    )
    .bind(&auth.username)
    .bind(&secret)
    .bind(now())
    .execute(&s.db)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::bad(
            "Two-factor authentication is already enabled for this account",
        ));
    }
    Ok(Json(json!({
        "secret": secret,
        "otpauth_uri": uri,
    })))
}
pub async fn totp_confirm(
    State(s): State<AppState>,
    auth: Auth,
    ApiJson(body): ApiJson<TotpCodeBody>,
) -> ApiResult<Json<serde_json::Value>> {
    let row = sqlx::query("SELECT secret_b32, enabled FROM user_totp WHERE username=?")
        .bind(&auth.username)
        .fetch_optional(&s.db)
        .await?
        .ok_or_else(|| ApiError::bad("Start two-factor setup before confirming a code"))?;
    if row.get::<i64, _>("enabled") != 0 {
        return Err(ApiError::bad(
            "Two-factor authentication is already enabled for this account",
        ));
    }
    let secret_b32: String = row.get("secret_b32");
    let ts = now();
    let Some(step) = totp::verify_totp(&secret_b32, &body.code, ts.max(0) as u64, None) else {
        return Err(ApiError::bad(
            "Invalid authenticator code; check your device clock and try again",
        ));
    };
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let updated = sqlx::query(
        "UPDATE user_totp SET enabled=1, verified_at=?, last_used_step=? WHERE username=? AND enabled=0 AND secret_b32=?",
    )
    .bind(ts)
    .bind(step)
    .bind(&auth.username)
    .bind(&secret_b32)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        return Err(ApiError::bad(
            "Two-factor setup state changed; restart setup or refresh status",
        ));
    }
    let recovery_codes = replace_recovery_codes(&mut tx, &auth.username).await?;
    tx.commit().await?;
    s.audit(Some(&auth.username), "auth.2fa.enable", "", "success")
        .await?;
    Ok(Json(json!({
        "enabled": true,
        "recovery_codes": recovery_codes,
    })))
}
pub async fn totp_disable(
    State(s): State<AppState>,
    auth: Auth,
    ApiJson(body): ApiJson<TotpDisableBody>,
) -> ApiResult<Json<serde_json::Value>> {
    let row =
        sqlx::query("SELECT secret_b32, enabled, last_used_step FROM user_totp WHERE username=?")
            .bind(&auth.username)
            .fetch_optional(&s.db)
            .await?
            .filter(|r| r.get::<i64, _>("enabled") != 0)
            .ok_or_else(|| ApiError::bad("Two-factor authentication is not enabled"))?;
    if !valid_login_password(&body.password) {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "authentication_failed",
            "Wrong password".into(),
        ));
    }
    let response = helper::call(
        &s,
        HelperRequest::Authenticate {
            username: auth.username.clone(),
            password: body.password,
            elevate: false,
        },
    )
    .await;
    let response = match response {
        Ok(r) => r,
        Err(mut e) => {
            if e.1 == "authentication_failed" {
                e.2 = "Wrong password".into();
            }
            s.audit(Some(&auth.username), "auth.2fa.disable", "", e.1)
                .await?;
            return Err(e);
        }
    };
    let result = authentication_result(response)?;
    if result.identity.username != auth.username {
        return Err(authentication_failed());
    }
    let secret_b32: String = row.get("secret_b32");
    let last_used_step: Option<i64> = row.get("last_used_step");
    if !verify_second_factor(
        &s.db,
        &auth.username,
        &secret_b32,
        last_used_step,
        &body.code,
    )
    .await?
    {
        s.audit(Some(&auth.username), "auth.2fa.disable", "", "invalid_totp")
            .await?;
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "invalid_totp",
            "Invalid verification or recovery code".into(),
        ));
    }
    sqlx::query("DELETE FROM user_totp WHERE username=?")
        .bind(&auth.username)
        .execute(&s.db)
        .await?;
    s.audit(Some(&auth.username), "auth.2fa.disable", "", "success")
        .await?;
    Ok(Json(json!({ "enabled": false })))
}
pub async fn totp_regenerate_recovery(
    State(s): State<AppState>,
    auth: Auth,
    ApiJson(body): ApiJson<TotpCodeBody>,
) -> ApiResult<Json<serde_json::Value>> {
    let row =
        sqlx::query("SELECT secret_b32, enabled, last_used_step FROM user_totp WHERE username=?")
            .bind(&auth.username)
            .fetch_optional(&s.db)
            .await?
            .filter(|r| r.get::<i64, _>("enabled") != 0)
            .ok_or_else(|| ApiError::bad("Two-factor authentication is not enabled"))?;
    let secret_b32: String = row.get("secret_b32");
    let last_used_step: Option<i64> = row.get("last_used_step");
    let Some(step) =
        totp::verify_totp(&secret_b32, &body.code, now().max(0) as u64, last_used_step)
    else {
        return Err(ApiError::bad(
            "Enter a valid current 6-digit authenticator code to regenerate recovery codes",
        ));
    };
    let mut tx = s.db.begin_with("BEGIN IMMEDIATE").await?;
    let updated = sqlx::query(
        "UPDATE user_totp SET last_used_step=? WHERE username=? AND (last_used_step IS NULL OR last_used_step < ?)",
    )
    .bind(step)
    .bind(&auth.username)
    .bind(step)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        return Err(ApiError::bad(
            "Code was already used; wait for the next 30-second code",
        ));
    }
    let recovery_codes = replace_recovery_codes(&mut tx, &auth.username).await?;
    tx.commit().await?;
    s.audit(
        Some(&auth.username),
        "auth.2fa.recovery_regen",
        "",
        "success",
    )
    .await?;
    Ok(Json(json!({ "recovery_codes": recovery_codes })))
}
