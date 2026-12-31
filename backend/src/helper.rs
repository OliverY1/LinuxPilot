//! Client for the privileged helper's Unix socket.
use crate::{
    app::AppState,
    error::{ApiError, ApiResult},
};
use axum::http::StatusCode;
use linuxpilot_shared::{HelperRequest, HelperResponse, codes};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

const DEADLINE: std::time::Duration = std::time::Duration::from_secs(35);

fn unavailable() -> ApiError {
    ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "helper_unavailable",
        "The LinuxPilot helper service is not running. Start linuxpilot-helper.service on the server."
            .into(),
    )
}
/// Map helper refusal codes to HTTP responses. The helper's message is shown as is.
fn refusal(response: HelperResponse) -> ApiError {
    let (status, code) = match response.code.as_str() {
        codes::AUTHENTICATION_FAILED => (StatusCode::UNAUTHORIZED, "authentication_failed"),
        codes::TOO_MANY_ATTEMPTS => (StatusCode::TOO_MANY_REQUESTS, "too_many_attempts"),
        codes::PASSWORD_EXPIRED => (StatusCode::FORBIDDEN, "password_expired"),
        codes::NOT_ADMINISTRATOR => (StatusCode::FORBIDDEN, "not_administrator"),
        codes::ADMIN_SESSION_INVALID => (StatusCode::FORBIDDEN, "admin_session_invalid"),
        codes::FILE_EXISTS => (StatusCode::CONFLICT, "file_exists"),
        codes::DIRECTORY_NOT_EMPTY => (StatusCode::CONFLICT, "directory_not_empty"),
        codes::EDIT_CONFLICT => (StatusCode::CONFLICT, "edit_conflict"),
        codes::NOT_FOUND => (StatusCode::NOT_FOUND, "not_found"),
        codes::PERMISSION_DENIED => (StatusCode::FORBIDDEN, "permission_denied"),
        codes::BAD_REQUEST => (StatusCode::BAD_REQUEST, "bad_request"),
        "account_unavailable" => (StatusCode::FORBIDDEN, "account_unavailable"),
        "authentication_unsupported" => (StatusCode::FORBIDDEN, "authentication_unsupported"),
        "authentication_error" => (StatusCode::SERVICE_UNAVAILABLE, "authentication_error"),
        _ => (StatusCode::FORBIDDEN, "helper_denied"),
    };
    ApiError(status, code, response.message)
}
/// Whether a root-owned helper is listening (used by the sign-in page).
pub async fn available(s: &AppState) -> bool {
    match tokio::net::UnixStream::connect(&s.config.helper_socket).await {
        Ok(socket) => socket.peer_cred().is_ok_and(|c| c.uid() == 0),
        Err(_) => false,
    }
}
/// Fallback OS administrator group when the helper cannot be reached (`sudo` on
/// Debian/Ubuntu/Raspbian, `wheel` on RHEL/Fedora/openSUSE/Arch when present).
pub fn fallback_admin_groups() -> Vec<String> {
    let os_rel = std::fs::read_to_string("/etc/os-release")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let is_debian =
        os_rel.contains("debian") || os_rel.contains("ubuntu") || os_rel.contains("raspbian");
    let groups_raw = std::fs::read_to_string("/etc/group").unwrap_or_default();
    let has_group = |want: &str| {
        groups_raw
            .lines()
            .any(|l| l.split(':').next() == Some(want))
    };
    if is_debian && has_group("sudo") {
        vec!["sudo".into()]
    } else if has_group("wheel") {
        vec!["wheel".into()]
    } else {
        vec!["sudo".into()]
    }
}
/// The helper's administrator groups, or the host's default (`sudo` / `wheel`)
/// when the helper is unreachable.
pub async fn admin_groups(s: &AppState) -> Vec<String> {
    call(s, HelperRequest::Status)
        .await
        .ok()
        .and_then(|r| r.data)
        .and_then(|d| serde_json::from_value::<Vec<String>>(d["admin_groups"].clone()).ok())
        .filter(|g| !g.is_empty())
        .unwrap_or_else(fallback_admin_groups)
}
/// Whether the helper policy allows package transactions. False when the
/// helper cannot be reached.
pub async fn package_management(s: &AppState) -> bool {
    call(s, HelperRequest::Status)
        .await
        .ok()
        .and_then(|r| r.data)
        .and_then(|d| d["package_management"].as_bool())
        .unwrap_or(false)
}
/// Send one request and return the helper's successful response.
pub async fn call(s: &AppState, request: HelperRequest) -> ApiResult<HelperResponse> {
    let exchange = async {
        let mut socket = tokio::net::UnixStream::connect(&s.config.helper_socket)
            .await
            .map_err(|_| unavailable())?;
        let helper_closed = || {
            ApiError(
                StatusCode::BAD_GATEWAY,
                "helper_closed",
                "The helper closed the connection without answering; see its journal".into(),
            )
        };
        // Never send passwords or tokens to a socket that an unprivileged process owns.
        if socket.peer_cred().map_err(|_| helper_closed())?.uid() != 0 {
            return Err(ApiError::forbidden());
        }
        let mut data =
            serde_json::to_vec(&request).map_err(|_| ApiError::bad("Invalid request"))?;
        data.push(b'\n');
        let written = socket.write_all(&data).await;
        linuxpilot_shared::secret::zeroize_bytes(&mut data);
        written.map_err(|_| helper_closed())?;
        let mut line = String::new();
        BufReader::new(socket)
            .take(8 * 1024 * 1024)
            .read_line(&mut line)
            .await
            .map_err(|_| helper_closed())?;
        if line.is_empty() {
            return Err(helper_closed());
        }
        let response: HelperResponse = serde_json::from_str(&line).map_err(|_| {
            ApiError(
                StatusCode::BAD_GATEWAY,
                "helper_protocol",
                "Invalid helper response".into(),
            )
        })?;
        if response.ok {
            Ok(response)
        } else {
            Err(refusal(response))
        }
    };
    tokio::time::timeout(DEADLINE, exchange)
        .await
        .unwrap_or_else(|_| {
            Err(ApiError(
                StatusCode::GATEWAY_TIMEOUT,
                "helper_timeout",
                "Privileged operation timed out; inspect the audit log before retrying".into(),
            ))
        })
}
