use crate::{
    auth,
    config::Config,
    database,
    error::ApiError,
    modules::monitoring::{Metrics, Process},
};
use axum::{
    Router,
    extract::{ConnectInfo, Request, State},
    http::{Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use sqlx::SqlitePool;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, atomic::AtomicU64},
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, RwLock, broadcast};
use tower_http::services::{ServeDir, ServeFile};
#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub config: Arc<Config>,
    /// Session-token digest -> administrative state. Memory only: an API
    /// restart returns every session to limited access.
    pub admin_sessions: Arc<std::sync::Mutex<HashMap<String, auth::AdminSession>>>,
    pub metrics: Arc<RwLock<Option<Metrics>>>,
    pub processes: Arc<RwLock<Vec<Process>>>,
    pub metrics_tx: broadcast::Sender<Metrics>,
    pub sample_seconds: Arc<AtomicU64>,
    pub retention_days: Arc<AtomicU64>,
    pub files: Arc<cap_std::fs::Dir>,
    limits: Arc<Mutex<HashMap<String, (Instant, u32)>>>,
    pub privileged_lock: Arc<Mutex<()>>,
    pub websocket_slots: Arc<tokio::sync::Semaphore>,
    pub log_websocket_slots: Arc<tokio::sync::Semaphore>,
    pub job_websocket_slots: Arc<tokio::sync::Semaphore>,
    pub jobs_tx: broadcast::Sender<crate::api::JobSnapshot>,
    pub audit_sink: Arc<database::AuditSink>,
    pub job_tx: tokio::sync::mpsc::Sender<crate::api::QueuedJob>,
}
impl AppState {
    pub async fn audit(
        &self,
        actor: Option<&str>,
        action: &str,
        target: &str,
        outcome: &str,
    ) -> Result<(), sqlx::Error> {
        database::audit_with_sink(
            &self.db,
            Some(&self.audit_sink),
            actor,
            action,
            target,
            outcome,
        )
        .await
        .map(|_| ())
    }
    pub async fn publish_job(&self, job_id: &str) {
        if let Ok(Some(snapshot)) = crate::api::load_job_snapshot(&self.db, job_id).await {
            let _ = self.jobs_tx.send(snapshot);
        }
    }
    pub async fn initialize(config: Config) -> anyhow::Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(&config.data_dir)?;
        std::fs::set_permissions(&config.data_dir, std::fs::Permissions::from_mode(0o700))?;
        std::fs::create_dir_all(&config.file_root)?;
        let db = database::open(&config.data_dir.join("linuxpilot.db")).await?;
        std::fs::set_permissions(
            config.data_dir.join("linuxpilot.db"),
            std::fs::Permissions::from_mode(0o600),
        )?;
        // Removed with application accounts; delete a leftover from 0.1.
        let _ = std::fs::remove_file(config.data_dir.join("setup-token"));
        let sample: u64 = sqlx::query_scalar::<_, String>(
            "SELECT value FROM settings WHERE key='sample_seconds'",
        )
        .fetch_optional(&db)
        .await?
        .and_then(|v| v.parse().ok())
        .filter(|v| (2..=60).contains(v))
        .unwrap_or(config.sample_seconds);
        let retention: u64 = sqlx::query_scalar::<_, String>(
            "SELECT value FROM settings WHERE key='retention_days'",
        )
        .fetch_optional(&db)
        .await?
        .and_then(|v| v.parse().ok())
        .filter(|v| (1..=30).contains(v))
        .unwrap_or(config.retention_days);
        let files =
            cap_std::fs::Dir::open_ambient_dir(&config.file_root, cap_std::ambient_authority())?;
        let _ = sqlx::query(
            "UPDATE operation_jobs SET status='failed',code='interrupted',message='Server restarted before job completed',finished_at=? WHERE status IN ('queued','running') AND transaction_id IS NULL",
        )
        .bind(database::now())
        .execute(&db)
        .await;
        let (job_tx, job_rx) = tokio::sync::mpsc::channel(32);
        let audit_sink = Arc::new(database::AuditSink::new(
            config.audit_sink_path.clone(),
            config.audit_syslog,
        ));
        let state = Self {
            db,
            config: Arc::new(config),
            admin_sessions: Arc::new(std::sync::Mutex::new(HashMap::new())),
            metrics: Arc::new(RwLock::new(None)),
            processes: Arc::new(RwLock::new(Vec::new())),
            metrics_tx: broadcast::channel(16).0,
            sample_seconds: Arc::new(AtomicU64::new(sample)),
            retention_days: Arc::new(AtomicU64::new(retention)),
            files: Arc::new(files),
            limits: Arc::new(Mutex::new(HashMap::new())),
            privileged_lock: Arc::new(Mutex::new(())),
            websocket_slots: Arc::new(tokio::sync::Semaphore::new(32)),
            log_websocket_slots: Arc::new(tokio::sync::Semaphore::new(16)),
            job_websocket_slots: Arc::new(tokio::sync::Semaphore::new(16)),
            jobs_tx: broadcast::channel(64).0,
            audit_sink,
            job_tx,
        };
        tokio::spawn(crate::api::run_job_worker(state.clone(), job_rx));
        // Package transactions keep running while the API restarts.
        crate::transactions::resume(&state).await;
        Ok(state)
    }
}
/// Private response extension used by `auth::login` to signal that a valid
/// password triggered a 2FA challenge (`totp_required`) and should not consume
/// an extra slot in the password brute-force rate-limit bucket.
#[derive(Clone, Copy)]
pub struct RefundAuthLimit;

const SPA_ROUTES: &[&str] = &[
    "/monitoring",
    "/processes",
    "/users",
    "/groups",
    "/permissions",
    "/files",
    "/services",
    "/logs",
    "/packages",
    "/firewall",
    "/ssh",
    "/docker",
    "/scheduler",
    "/network",
    "/storage",
    "/terminal",
    "/security",
    "/settings",
];

fn apply_security_headers(response: &mut Response, path: &str, secure_cookies: bool) {
    let h = response.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    h.insert(header::X_FRAME_OPTIONS, "DENY".parse().unwrap());
    h.insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
            .parse()
            .unwrap(),
    );
    h.insert(
        "permissions-policy",
        "camera=(), microphone=(), geolocation=()".parse().unwrap(),
    );
    if path.starts_with("/api/") || path == "/healthz" {
        h.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    }
    if secure_cookies {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            "max-age=31536000".parse().unwrap(),
        );
    }
}

pub fn router(s: AppState) -> Router {
    let api = Router::new()
        .route("/auth/status", get(auth::status))
        .route("/auth/login", post(auth::login))
        .route("/auth/me", get(auth::me))
        .route(
            "/auth/administrative",
            post(auth::enable_administrative).delete(auth::disable_administrative),
        )
        .route("/auth/logout", post(auth::logout))
        .route("/auth/2fa", get(auth::totp_status))
        .route("/auth/2fa/setup", post(auth::totp_setup))
        .route("/auth/2fa/confirm", post(auth::totp_confirm))
        .route("/auth/2fa/disable", post(auth::totp_disable))
        .route(
            "/auth/2fa/recovery-codes",
            post(auth::totp_regenerate_recovery),
        )
        .route("/system", get(crate::api::system))
        .route("/metrics", get(crate::api::metrics))
        .route("/metrics/history", get(crate::api::history))
        .route("/processes", get(crate::api::processes))
        .route("/users", get(crate::api::users))
        .route("/users/{username}/ssh-keys", get(crate::api::user_ssh_keys))
        .route("/groups", get(crate::api::groups))
        .route("/services", get(crate::api::services))
        .route("/services/{name}", get(crate::api::service_detail))
        .route("/logs", get(crate::api::logs))
        .route("/network", get(crate::api::network))
        .route("/network/profiles", get(crate::api::network_profiles))
        .route(
            "/network/profiles/preview",
            post(crate::api::network_profile_preview),
        )
        .route("/firewall", get(crate::api::firewall))
        .route("/storage", get(crate::api::storage))
        .route("/packages", get(crate::api::packages))
        .route("/packages/updates", get(crate::api::package_updates))
        .route("/packages/holds", get(crate::api::package_holds))
        .route(
            "/packages/unattended-upgrades",
            get(crate::api::unattended_upgrades),
        )
        .route("/packages/sources", get(crate::api::package_sources))
        .route("/packages/preview", post(crate::api::package_preview))
        .route("/packages/{name}", get(crate::api::package_detail))
        .route("/ssh", get(crate::api::ssh))
        .route("/docker", get(crate::api::docker))
        .route("/docker/containers/{id}/logs", get(crate::api::docker_logs))
        .route("/scheduler", get(crate::api::scheduler))
        .route("/terminal/status", get(crate::api::terminal_status))
        .route("/security/overview", get(crate::api::security))
        .route("/files", get(crate::modules::filesystem::list))
        .route(
            "/files/content",
            get(crate::modules::filesystem::read).put(crate::modules::filesystem::write),
        )
        .route("/files/directory", post(crate::modules::filesystem::mkdir))
        .route(
            "/files/rename",
            post(crate::modules::filesystem::rename_entry),
        )
        .route("/files/copy", post(crate::modules::filesystem::copy_entry))
        .route(
            "/files/delete",
            post(crate::modules::filesystem::delete_entry),
        )
        .route("/files/download", get(crate::modules::filesystem::download))
        .route("/files/upload", post(crate::modules::filesystem::upload))
        .route("/files/acl", get(crate::modules::filesystem::acl))
        .route(
            "/files/revisions",
            get(crate::modules::filesystem::revisions),
        )
        .route(
            "/files/revisions/{id}",
            get(crate::modules::filesystem::revision_detail),
        )
        .route(
            "/files/revisions/{id}/restore",
            post(crate::modules::filesystem::restore_revision),
        )
        .route("/operations", post(crate::api::operate))
        .route("/operations/async", post(crate::api::operate_async))
        .route("/capabilities", get(crate::api::capabilities))
        .route("/openapi.json", get(crate::api::openapi_spec))
        .route(
            "/settings",
            get(crate::api::settings).put(crate::api::update_settings),
        )
        .route("/settings/export", get(crate::api::export_settings))
        .route(
            "/settings/validate",
            post(crate::api::validate_settings_backup),
        )
        .route(
            "/settings/restore",
            post(crate::api::restore_settings_backup),
        )
        .route(
            "/sessions",
            get(crate::api::sessions).delete(crate::api::revoke_sessions),
        )
        .route("/audit", get(crate::api::audit_log))
        .route("/audit/verify", get(crate::api::audit_verify))
        .route("/audit/export", get(crate::api::audit_export))
        .route("/jobs", get(crate::api::jobs))
        .route("/jobs/{id}", get(crate::api::job_detail))
        .route("/ws/metrics", get(crate::websocket::metrics))
        .route("/ws/logs", get(crate::websocket::logs))
        .route("/ws/jobs", get(crate::websocket::jobs))
        .route("/ws/terminal", get(crate::websocket::terminal))
        .fallback(|| async {
            ApiError(
                StatusCode::NOT_FOUND,
                "not_found",
                "Unknown API endpoint".into(),
            )
        });
    let index_html = s.config.web_dir.join("index.html");
    let web = ServeDir::new(&s.config.web_dir).not_found_service(ServeFile::new(&index_html));
    let mut app = Router::new()
        .route("/healthz", get(crate::api::healthz))
        .nest("/api/v1", api);
    for route in SPA_ROUTES {
        app = app
            .route_service(route, ServeFile::new(&index_html))
            .route_service(&format!("{route}/"), ServeFile::new(&index_html));
    }
    app.fallback_service(web)
        .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024))
        .layer(middleware::from_fn_with_state(s.clone(), guard))
        .with_state(s)
}
async fn charge_rate_limit(
    limits: &Mutex<HashMap<String, (Instant, u32)>>,
    key: String,
    max_requests: u32,
) -> Result<Instant, (u64, &'static str)> {
    let mut map = limits.lock().await;
    if map.len() >= 10000 {
        map.retain(|_, (t, _)| t.elapsed() < Duration::from_secs(60));
    }
    if map.len() >= 10000 && !map.contains_key(&key) {
        return Err((60u64, "Try again later"));
    }
    let item = map.entry(key).or_insert((Instant::now(), 0));
    if item.0.elapsed() >= Duration::from_secs(60) {
        *item = (Instant::now(), 0);
    }
    let window_start = item.0;
    item.1 += 1;
    if item.1 > max_requests {
        let remaining = 60u64.saturating_sub(item.0.elapsed().as_secs()).max(1);
        Err((remaining, "Too many requests; try again in a minute"))
    } else {
        Ok(window_start)
    }
}

fn rate_limit_response(retry_after: u64, msg: &str) -> Response {
    let mut r = ApiError(StatusCode::TOO_MANY_REQUESTS, "rate_limited", msg.into()).into_response();
    r.headers_mut().insert(
        header::RETRY_AFTER,
        retry_after.to_string().parse().unwrap(),
    );
    r
}

async fn guard(State(s): State<AppState>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_owned();
    let mut auth_limit_refund: Option<(String, String, Instant)> = None;
    let mut response = if path.starts_with("/api/") {
        let peer_ip = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip());
        let xff_parts: Option<Vec<&str>> = req
            .headers()
            .get_all("x-forwarded-for")
            .iter()
            .map(|v| v.to_str().ok())
            .collect();
        let xff_joined = xff_parts
            .filter(|parts| !parts.is_empty())
            .map(|parts| parts.join(", "));
        let ip = s.config.resolve_client_ip(peer_ip, xff_joined.as_deref());
        let login = path == "/api/v1/auth/login";
        let state_changing = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);

        // Reject cross-origin and unauthenticated/missing-CSRF state-changing
        // requests BEFORE charging strict auth/totp rate-limit buckets so an
        // untrusted origin or unauthenticated caller cannot lock out valid users.
        let mut pre_error: Option<Response> = None;
        if state_changing {
            if req.headers().get("origin").and_then(|v| v.to_str().ok())
                != Some(&s.config.public_origin)
            {
                pre_error = Some(
                    ApiError(
                        StatusCode::FORBIDDEN,
                        "invalid_origin",
                        "Request origin is not permitted".into(),
                    )
                    .into_response(),
                );
            } else if !login {
                match auth::from_headers(&s, req.headers()).await {
                    Ok(a)
                        if auth::constant_eq(
                            req.headers()
                                .get("x-csrf-token")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or(""),
                            &a.csrf,
                        ) => {}
                    Ok(_) => {
                        pre_error = Some(
                            ApiError(
                                StatusCode::FORBIDDEN,
                                "invalid_csrf",
                                "CSRF token is missing or invalid".into(),
                            )
                            .into_response(),
                        );
                    }
                    Err(e) => {
                        pre_error = Some(e.into_response());
                    }
                }
            }
        }

        if let Some(err_resp) = pre_error {
            // Still bound abuse with the general per-IP bucket without touching auth/totp.
            if let Err((retry_after, msg)) =
                charge_rate_limit(&s.limits, format!("api:{ip}"), 600).await
            {
                rate_limit_response(retry_after, msg)
            } else {
                err_resp
            }
        } else {
            // All endpoints taking a Linux password share the strict brute-force budget.
            let password_attempt = login
                || (req.method() == Method::POST
                    && matches!(
                        path.as_str(),
                        "/api/v1/auth/administrative"
                            | "/api/v1/auth/2fa/setup"
                            | "/api/v1/auth/2fa/disable"
                    ));
            // 6-digit TOTP verification endpoints get their own strict OTP budget.
            let totp_attempt = req.method() == Method::POST
                && matches!(
                    path.as_str(),
                    "/api/v1/auth/2fa/confirm" | "/api/v1/auth/2fa/recovery-codes"
                );
            let (bucket, max_requests) = if password_attempt {
                ("auth", 8u32)
            } else if totp_attempt {
                ("totp", 10u32)
            } else {
                ("api", 600u32)
            };
            let key = format!("{bucket}:{ip}");
            match charge_rate_limit(&s.limits, key.clone(), max_requests).await {
                Err((retry_after, msg)) => rate_limit_response(retry_after, msg),
                Ok(window_start) => {
                    if login {
                        auth_limit_refund =
                            Some((key, format!("totp_challenge:{ip}"), window_start));
                    }
                    next.run(req).await
                }
            }
        }
    } else {
        next.run(req).await
    };
    if let Some((auth_key, challenge_key, window_start)) = auth_limit_refund
        && response.extensions().get::<RefundAuthLimit>().is_some()
    {
        // Cap refunds via a dedicated challenge bucket (max 8/min) and only
        // refund within the exact window that was charged, preventing unlimited
        // PAM probes or cross-window slot corruption.
        if charge_rate_limit(&s.limits, challenge_key, 8).await.is_ok() {
            let mut limits = s.limits.lock().await;
            if let Some(item) = limits.get_mut(&auth_key)
                && item.0 == window_start
            {
                item.1 = item.1.saturating_sub(1);
            }
        }
    }
    apply_security_headers(&mut response, &path, s.config.secure_cookies);
    response
}
