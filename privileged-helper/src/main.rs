mod authorization;
mod docker;
mod firewall;
mod network;
mod network_profiles;
mod nss;
mod operations;
mod packages;
mod pam;
mod recursive_perms;
mod rollback;
mod scheduler;
mod sessions;
mod ssh;
mod storage;
mod terminal;
mod userfs;
use authorization::Policy;
use linuxpilot_shared::sync::LockExt;
use linuxpilot_shared::{
    AuthenticationResult, HelperRequest, HelperResponse, Identity, Operation, codes,
    valid_admin_token, valid_login_password,
};
use std::{
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
/// Unsuccessful sign-ins of accounts that may not sign in take as long as a
/// PAM failure (pam_unix delays failures by about two seconds), so responses
/// do not reveal which accounts exist or are eligible.
const DENIAL_DELAY: Duration = if cfg!(test) {
    Duration::from_millis(5)
} else {
    Duration::from_secs(2)
};
const MAX_CONNECTIONS: usize = 16;

pub struct State {
    sessions: Mutex<sessions::AdminSessions>,
    throttle: Mutex<sessions::Throttle>,
    /// Root operations run one at a time.
    mutations: tokio::sync::Mutex<()>,
    /// Concurrent interactive terminal sessions are strictly bounded.
    terminals: Arc<tokio::sync::Semaphore>,
}
impl Default for State {
    fn default() -> Self {
        Self {
            sessions: Mutex::new(sessions::AdminSessions::default()),
            throttle: Mutex::new(sessions::Throttle::default()),
            mutations: tokio::sync::Mutex::new(()),
            terminals: Arc::new(tokio::sync::Semaphore::new(terminal::MAX_TERMINAL_SESSIONS)),
        }
    }
}
fn denied(code: &str, message: impl Into<String>) -> HelperResponse {
    HelperResponse {
        ok: false,
        code: code.into(),
        message: message.into(),
        data: None,
    }
}
fn completed(data: Option<serde_json::Value>) -> HelperResponse {
    HelperResponse {
        ok: true,
        code: "completed".into(),
        message: "Operation completed".into(),
        data,
    }
}
fn authentication_failed() -> HelperResponse {
    denied(codes::AUTHENTICATION_FAILED, "Wrong user name or password")
}
/// PAM authentication of an account that is allowed to sign in.
async fn authenticate(
    policy: &Policy,
    state: &State,
    username: &str,
    password: &str,
) -> Result<Identity, HelperResponse> {
    if !valid_login_password(password) {
        tokio::time::sleep(DENIAL_DELAY).await;
        return Err(authentication_failed());
    }
    if !state.throttle.lock_unpoisoned().allowed(username) {
        return Err(denied(
            codes::TOO_MANY_ATTEMPTS,
            "Too many failed sign-in attempts for this account. Try again in a few minutes.",
        ));
    }
    let identity = match nss::login_identity(policy, username) {
        Ok(Some(identity)) => identity,
        Ok(None) => {
            // Like sshd's "Invalid user": the browser gets the same answer as for
            // a wrong password, the journal says why.
            tracing::warn!(
                user = ?username,
                "sign-in refused: no such account, or root, a system account or no login shell"
            );
            state.throttle.lock_unpoisoned().failed(username);
            tokio::time::sleep(DENIAL_DELAY).await;
            return Err(authentication_failed());
        }
        Err(e) => {
            tracing::error!(error = %e, "account lookup failed");
            return Err(denied("authentication_error", "Account lookup failed"));
        }
    };
    let outcome = pam::authenticate(username, password).await.map_err(|e| {
        tracing::error!(error = %e, "PAM worker failed");
        denied("authentication_error", "Authentication service failed")
    })?;
    match outcome {
        pam::Outcome::Success => {
            state.throttle.lock_unpoisoned().succeeded(username);
            Ok(identity)
        }
        pam::Outcome::Denied => {
            state.throttle.lock_unpoisoned().failed(username);
            Err(authentication_failed())
        }
        pam::Outcome::PasswordExpired => Err(denied(
            codes::PASSWORD_EXPIRED,
            "The password has expired. Change it over SSH or on the console, then sign in again.",
        )),
        pam::Outcome::AccountUnavailable => Err(denied(
            "account_unavailable",
            "This account is locked, expired or not permitted by PAM account policy.",
        )),
        pam::Outcome::UnsupportedConversation => Err(denied(
            "authentication_unsupported",
            "PAM asked for more than a password (for example a one-time code). LinuxPilot supports password authentication only.",
        )),
        pam::Outcome::Error => Err(denied(
            "authentication_error",
            "Authentication service failed; see the system journal",
        )),
    }
}
fn issue_token(state: &State, identity: &Identity) -> Result<String, HelperResponse> {
    state
        .sessions
        .lock_unpoisoned()
        .issue(&identity.username, identity.uid)
        .map_err(|e| {
            tracing::error!(error = %e, "administrator token generation failed");
            denied(
                "authentication_error",
                "Could not create administrative session",
            )
        })
}
fn auth_response(identity: Identity, admin_token: Option<String>) -> HelperResponse {
    completed(
        serde_json::to_value(AuthenticationResult {
            identity,
            admin_token,
        })
        .ok(),
    )
}
/// Resolve a live administrator token to the account it was issued to. The
/// account must still be able to sign in and still be an administrator now:
/// removing someone from `sudo` ends their administrative access immediately.
fn administrator(
    policy: &Policy,
    state: &State,
    token: &str,
) -> Result<(String, u32), HelperResponse> {
    let invalid = || {
        denied(
            codes::ADMIN_SESSION_INVALID,
            "Administrative access has ended. Turn it on again to continue.",
        )
    };
    if !valid_admin_token(token) {
        return Err(invalid());
    }
    let grant = state
        .sessions
        .lock_unpoisoned()
        .get(token)
        .ok_or_else(invalid)?;
    match nss::login_identity(policy, &grant.username) {
        Ok(Some(identity)) if identity.uid == grant.uid && identity.can_administer => {
            Ok((identity.username, identity.uid))
        }
        Ok(_) => {
            state
                .sessions
                .lock_unpoisoned()
                .revoke_user(&grant.username);
            Err(invalid())
        }
        Err(e) => {
            tracing::error!(error = %e, "account lookup failed");
            Err(invalid())
        }
    }
}
async fn dispatch(policy: &Policy, state: &State, request: HelperRequest) -> HelperResponse {
    match request {
        HelperRequest::Authenticate {
            username,
            mut password,
            elevate,
        } => {
            let auth = authenticate(policy, state, &username, &password).await;
            linuxpilot_shared::secret::zeroize_string(&mut password);
            let identity = match auth {
                Ok(identity) => identity,
                Err(response) => {
                    tracing::warn!(user = ?username, code = %response.code, "sign-in denied");
                    return response;
                }
            };
            let token = if elevate && identity.can_administer {
                match issue_token(state, &identity) {
                    Ok(token) => Some(token),
                    Err(response) => return response,
                }
            } else {
                None
            };
            tracing::info!(user = %identity.username, administrative = token.is_some(), "signed in");
            auth_response(identity, token)
        }
        HelperRequest::Elevate {
            username,
            mut password,
        } => {
            let auth = authenticate(policy, state, &username, &password).await;
            linuxpilot_shared::secret::zeroize_string(&mut password);
            let identity = match auth {
                Ok(identity) => identity,
                Err(response) => {
                    tracing::warn!(user = ?username, code = %response.code, "administrative access denied");
                    return response;
                }
            };
            if !identity.can_administer {
                tracing::warn!(user = ?username, "administrative access denied: not an administrator");
                return denied(
                    codes::NOT_ADMINISTRATOR,
                    "This account is not a server administrator",
                );
            }
            match issue_token(state, &identity) {
                Ok(token) => {
                    tracing::info!(user = %identity.username, "administrative access turned on");
                    auth_response(identity, Some(token))
                }
                Err(response) => response,
            }
        }
        HelperRequest::Validate { token } => match administrator(policy, state, &token) {
            Ok(_) => completed(None),
            Err(response) => response,
        },
        HelperRequest::Status => completed(Some(serde_json::json!({
            "admin_groups": policy.admin_groups,
            "allow_root_login": policy.allow_root_login,
            "allow_root_terminal": policy.allow_root_terminal,
            "package_management": policy.package_management,
            "firewall_management": policy.firewall_management,
            "ssh_management": policy.ssh_management,
            "network_management": policy.network_management,
            "docker_management": policy.docker_management,
            "scheduler_management": policy.scheduler_management,
            "storage_management": policy.storage_management,
            "terminal_enabled": policy.terminal_enabled,
            "terminal_idle_seconds": policy.terminal_idle_seconds,
            "protected_packages": policy.protected_packages,
        }))),
        HelperRequest::Revoke { token } => {
            state.sessions.lock_unpoisoned().revoke(&token);
            completed(None)
        }
        HelperRequest::PackageTransaction { id, release } => {
            match packages::status(&id, release).await {
                Ok(status) => completed(serde_json::to_value(status).ok()),
                Err(e) => denied(codes::OPERATION_REJECTED, e.to_string()),
            }
        }
        HelperRequest::FirewallStatus => match firewall::status(policy).await {
            Ok(data) => completed(Some(data)),
            Err(e) => denied(codes::OPERATION_REJECTED, e.to_string()),
        },
        HelperRequest::SshStatus => match ssh::status(policy).await {
            Ok(data) => completed(Some(data)),
            Err(e) => denied(codes::OPERATION_REJECTED, e.to_string()),
        },
        HelperRequest::DockerStatus => match docker::status(policy).await {
            Ok(data) => completed(Some(data)),
            Err(e) => denied(codes::OPERATION_REJECTED, e.to_string()),
        },
        HelperRequest::SchedulerStatus => match scheduler::status(policy).await {
            Ok(data) => completed(Some(data)),
            Err(e) => denied(codes::OPERATION_REJECTED, e.to_string()),
        },
        HelperRequest::StorageStatus => match storage::status(policy).await {
            Ok(data) => completed(Some(data)),
            Err(e) => denied(codes::OPERATION_REJECTED, e.to_string()),
        },
        HelperRequest::NetworkStatus => match network::status(policy).await {
            Ok(data) => completed(Some(data)),
            Err(e) => denied(codes::OPERATION_REJECTED, e.to_string()),
        },
        HelperRequest::NetworkProfiles => match network_profiles::status(policy).await {
            Ok(data) => completed(Some(data)),
            Err(e) => denied(codes::OPERATION_REJECTED, e.to_string()),
        },
        HelperRequest::NetworkProfilePreview {
            profile,
            delete,
            backend,
        } => match network_profiles::preview(&profile, delete, backend).await {
            Ok(data) => completed(Some(data)),
            Err(e) => denied(codes::OPERATION_REJECTED, e.to_string()),
        },
        HelperRequest::UserFs { token, action } => {
            let (username, uid) = match administrator(policy, state, &token) {
                Ok(v) => v,
                Err(response) => return response,
            };
            userfs::execute(&username, uid, action).await
        }
        HelperRequest::RootFs { token, action } => {
            let (username, uid) = match administrator(policy, state, &token) {
                Ok(v) => v,
                Err(response) => return response,
            };
            if !policy.allow_root_login || uid != 0 || username != "root" {
                return denied(
                    codes::OPERATION_REJECTED,
                    "System root filesystem access is only available when signed in as root",
                );
            }
            userfs::execute_root(action).await
        }
        HelperRequest::TerminalOpen { .. } => denied(
            codes::BAD_REQUEST,
            "Terminal must be opened on a dedicated stream",
        ),
        HelperRequest::Operate { token, operation } => {
            let (actor, _) = match administrator(policy, state, &token) {
                Ok(actor) => actor,
                Err(response) => return response,
            };
            let permission = operation.permission();
            let target = operation.target();
            let removes_admin = match &operation {
                Operation::SetAdministrator {
                    username,
                    enabled: false,
                } => Some(username.clone()),
                _ => None,
            };
            let _serialized = state.mutations.lock().await;
            let response = match operations::execute(operation, policy, &actor).await {
                Ok(data) => {
                    if let Some(user) = removes_admin {
                        state.sessions.lock_unpoisoned().revoke_user(&user);
                    }
                    completed(data)
                }
                Err(e) => denied(codes::OPERATION_REJECTED, e.to_string()),
            };
            tracing::info!(
                actor = %actor,
                operation = permission,
                target = %target,
                ok = response.ok,
                "privileged operation"
            );
            response
        }
    }
}
pub async fn handle_connection(
    mut stream: tokio::net::UnixStream,
    policy: &Policy,
    state: &State,
) -> anyhow::Result<()> {
    let peer = stream.peer_cred()?;
    if peer.uid() != policy.api_uid {
        tracing::warn!(uid = peer.uid(), "IPC peer denied");
        return Ok(());
    }
    let mut line = String::new();
    let read = tokio::time::timeout(
        Duration::from_secs(10),
        BufReader::new(&mut stream)
            .take(2 * 1024 * 1024 + 1)
            .read_line(&mut line),
    )
    .await;
    if !matches!(read, Ok(Ok(n)) if n > 0 && n <= 2 * 1024 * 1024) || !line.ends_with('\n') {
        return Ok(());
    }
    let parsed = serde_json::from_str::<HelperRequest>(&line);
    // Volatile-overwrite the raw request immediately: it may contain a password.
    linuxpilot_shared::secret::zeroize_string(&mut line);
    let request = match parsed {
        Ok(v) => v,
        Err(_) => return Ok(()),
    };
    if let HelperRequest::TerminalOpen { token, cols, rows } = request {
        terminal::serve(stream, policy, state, &token, cols, rows).await;
        return Ok(());
    }
    let response = dispatch(policy, state, request).await;
    let mut response = serde_json::to_vec(&response)?;
    response.push(b'\n');
    let _ = tokio::time::timeout(Duration::from_secs(10), stream.write_all(&response)).await;
    Ok(())
}
fn api_primary_gid(api_uid: u32) -> Option<u32> {
    // SAFETY: getpwuid_r with a sufficiently large caller buffer.
    let mut buf = vec![0u8; 16384];
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let rc = unsafe {
        libc::getpwuid_r(
            api_uid,
            &mut pwd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut result,
        )
    };
    (rc == 0 && !result.is_null()).then_some(pwd.pw_gid)
}
async fn bind_socket(policy: &Policy) -> anyhow::Result<tokio::net::UnixListener> {
    let socket = &policy.socket;
    let dir = socket
        .parent()
        .ok_or_else(|| anyhow::anyhow!("Socket path has no directory"))?;
    if std::fs::symlink_metadata(dir).is_err() {
        std::fs::create_dir_all(dir)?;
        // Traversable so the API can reach the socket; the socket mode guards access.
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
    }
    let m = std::fs::symlink_metadata(dir)?;
    anyhow::ensure!(
        m.is_dir() && m.uid() == 0 && m.permissions().mode() & 0o022 == 0,
        "Unsafe socket directory"
    );
    if let Ok(m) = std::fs::symlink_metadata(socket) {
        anyhow::ensure!(
            m.file_type().is_socket() && m.uid() == 0,
            "Unsafe existing socket"
        );
        anyhow::ensure!(
            tokio::net::UnixStream::connect(socket).await.is_err(),
            "Helper already running"
        );
        std::fs::remove_file(socket)?;
    }
    let listener = tokio::net::UnixListener::bind(socket)?;
    // Only the API account's group may connect; SO_PEERCRED then pins the uid.
    let gid = api_primary_gid(policy.api_uid).unwrap_or_else(|| unsafe { libc::getegid() });
    let path = std::ffi::CString::new(socket.as_os_str().as_encoded_bytes())?;
    anyhow::ensure!(
        unsafe { libc::chown(path.as_ptr(), 0, gid) } == 0,
        "Cannot assign socket group"
    );
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}
fn print_helper_usage() {
    println!(
        "linuxpilot-helper {} — privileged helper daemon for LinuxPilot\n\n\
         Usage:\n  \
           linuxpilot-helper [POLICY_FILE]          Run the privileged helper daemon (requires root)\n  \
           linuxpilot-helper --check-policy [FILE]  Validate helper.toml and exit\n  \
           linuxpilot-helper --version | -V         Print version and exit\n  \
           linuxpilot-helper --help | -h            Print this help message and exit",
        env!("CARGO_PKG_VERSION")
    );
}
fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if matches!(args.get(1).map(String::as_str), Some("--help" | "-h")) {
        print_helper_usage();
        return Ok(());
    }
    if matches!(args.get(1).map(String::as_str), Some("--version" | "-V")) {
        println!("linuxpilot-helper {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.get(1).map(String::as_str) == Some("--check-policy") {
        if matches!(args.get(2).map(String::as_str), Some("--help" | "-h")) {
            print_helper_usage();
            return Ok(());
        }
        anyhow::ensure!(
            args.len() <= 3,
            "Usage: linuxpilot-helper --check-policy [FILE]"
        );
        if let Some(arg) = args.get(2)
            && arg.starts_with('-')
        {
            anyhow::bail!("Unknown flag '{arg}'. Usage: linuxpilot-helper --check-policy [FILE]");
        }
        let policy_path = args
            .get(2)
            .cloned()
            .unwrap_or_else(|| "/etc/linuxpilot/helper.toml".into());
        let policy = Policy::load(Path::new(&policy_path))?;
        if policy.legacy_grants.is_some() {
            eprintln!(
                "Warning: `grants` in {policy_path} are obsolete and ignored: administrative access now follows membership of {:?}",
                policy.admin_groups
            );
        }
        println!(
            "Policy OK: {} (api_uid={}, socket={})",
            policy_path,
            policy.api_uid,
            policy.socket.display()
        );
        return Ok(());
    }
    if let Some(code) = pam::worker(&args) {
        std::process::exit(code);
    }
    if let Some(result) = operations::signal_worker(&args) {
        return result;
    }
    if let Some(result) = userfs::worker(&args) {
        return result;
    }
    if args.get(1).map(String::as_str) != Some("--rollback") {
        if let Some(arg) = args.get(1)
            && arg.starts_with('-')
        {
            anyhow::bail!("Unknown option '{arg}'. Run `linuxpilot-helper --help` for usage.");
        }
        anyhow::ensure!(
            args.len() <= 2,
            "Unexpected extra arguments. Run `linuxpilot-helper --help` for usage."
        );
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async_main(args))
}
async fn shutdown_signal() {
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM signal handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = sigterm.recv() => {}
    }
}
async fn async_main(args: Vec<String>) -> anyhow::Result<()> {
    if let Some(result) = rollback::worker(&args).await {
        return result;
    }
    anyhow::ensure!(unsafe { libc::geteuid() } == 0, "Helper requires root");
    unsafe {
        libc::umask(0o077);
    }
    tracing_subscriber::fmt()
        .with_env_filter("linuxpilot_helper=info")
        .init();
    let policy_path = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| "/etc/linuxpilot/helper.toml".into());
    let policy = Policy::load(Path::new(&policy_path))?;
    if policy.legacy_grants.is_some() {
        tracing::warn!(
            "`grants` in {policy_path} are obsolete and ignored: administrative access now follows membership of {:?}",
            policy.admin_groups
        );
    }
    let listener = bind_socket(&policy).await?;
    let socket = policy.socket.clone();
    tracing::info!(socket = %socket.display(), "LinuxPilot helper listening");
    let _ = linuxpilot_shared::notify::sd_notify("READY=1");
    let state = Arc::new(State::default());
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        let stream = tokio::select! {
            _ = &mut shutdown => {
                let _ = linuxpilot_shared::notify::sd_notify("STOPPING=1");
                tracing::info!("LinuxPilot helper shutting down; waiting for active operations");
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => stream,
                    Err(e) => {
                        tracing::warn!(error = %e, "failed accepting helper socket connection");
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        continue;
                    }
                }
            }
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            tracing::warn!("connection limit reached; dropping connection");
            continue;
        };
        let policy = match Policy::load(Path::new(&policy_path)) {
            Ok(v) if v.socket == socket => v,
            Ok(_) => {
                tracing::error!("socket path changed; restart the helper to apply it");
                continue;
            }
            Err(e) => {
                tracing::error!(%e, "policy invalid; denying requests");
                continue;
            }
        };
        let state = state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_connection(stream, &policy, &state).await;
        });
    }
    // Let any in-flight serialized root mutation finish before exiting.
    let _ = tokio::time::timeout(Duration::from_secs(15), state.mutations.lock()).await;
    state.sessions.lock_unpoisoned().revoke_all();
    drop(listener);
    let _ = std::fs::remove_file(&socket);
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use linuxpilot_shared::ServiceAction;
    use std::os::unix::fs::PermissionsExt;

    async fn round_trip(policy: &Policy, state: &State, payload: &[u8]) -> Option<HelperResponse> {
        let (server, mut client) = tokio::net::UnixStream::pair().unwrap();
        let task = async { handle_connection(server, policy, state).await.unwrap() };
        let exchange = async {
            let _ = client.write_all(payload).await;
            let _ = client.shutdown().await;
            let mut resp = String::new();
            let _ = BufReader::new(&mut client).read_line(&mut resp).await;
            resp
        };
        let ((), resp) = tokio::join!(task, exchange);
        if resp.is_empty() {
            None
        } else {
            Some(serde_json::from_str(&resp).unwrap())
        }
    }
    fn line(request: &HelperRequest) -> Vec<u8> {
        let mut v = serde_json::to_vec(request).unwrap();
        v.push(b'\n');
        v
    }

    #[tokio::test]
    async fn operations_require_a_helper_issued_administrator_token() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("files");
        std::fs::create_dir(&root).unwrap();
        let file = root.join("item.txt");
        std::fs::write(&file, "hello").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let uid = unsafe { libc::geteuid() };
        let policy = authorization::test_policy(uid, root);
        let state = State::default();
        let chmod = |token: String| HelperRequest::Operate {
            token,
            operation: Operation::Chmod {
                path: "item.txt".into(),
                mode: 0o640,
                recursive: false,
            },
        };

        // A token the helper never issued is refused, whatever the API claims.
        let forged = round_trip(&policy, &state, &line(&chmod("f".repeat(64))))
            .await
            .unwrap();
        assert!(!forged.ok);
        assert_eq!(forged.code, codes::ADMIN_SESSION_INVALID);
        let malformed = round_trip(&policy, &state, &line(&chmod("not-hex".into())))
            .await
            .unwrap();
        assert_eq!(malformed.code, codes::ADMIN_SESSION_INVALID);
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600,
            "a refused operation must not touch the file"
        );

        // A token for an account that is not (or no longer) an administrator is
        // revoked on use. The test account is not in `sudo` on CI runners.
        let token = state
            .sessions
            .lock()
            .unwrap()
            .issue("nosuchuser", 4242)
            .unwrap();
        let stale = round_trip(&policy, &state, &line(&chmod(token.clone())))
            .await
            .unwrap();
        assert_eq!(stale.code, codes::ADMIN_SESSION_INVALID);
        assert!(state.sessions.lock().unwrap().get(&token).is_none());

        // Revoking any token succeeds and leaks nothing.
        let revoked = round_trip(
            &policy,
            &state,
            &line(&HelperRequest::Revoke { token: "x".into() }),
        )
        .await
        .unwrap();
        assert!(revoked.ok);
    }

    #[tokio::test]
    async fn sign_in_is_refused_for_ineligible_accounts_without_running_pam() {
        let uid = unsafe { libc::geteuid() };
        let mut policy = authorization::test_policy(uid, "/tmp".into());
        policy.allow_root_login = false;
        let state = State::default();
        for username in ["root", "daemon", "no-such-account-xyz"] {
            let r = round_trip(
                &policy,
                &state,
                &line(&HelperRequest::Authenticate {
                    username: username.into(),
                    password: "irrelevant-password".into(),
                    elevate: true,
                }),
            )
            .await
            .unwrap();
            assert!(!r.ok);
            assert_eq!(r.code, codes::AUTHENTICATION_FAILED, "{username}");
            assert!(r.data.is_none());
        }
        let empty = round_trip(
            &policy,
            &state,
            &line(&HelperRequest::Elevate {
                username: "alice".into(),
                password: String::new(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(empty.code, codes::AUTHENTICATION_FAILED);
    }

    #[tokio::test]
    async fn ipc_enforces_peer_and_bounds() {
        let uid = unsafe { libc::geteuid() };
        let policy = authorization::test_policy(uid, "/tmp".into());
        let state = State::default();
        let request = line(&HelperRequest::Operate {
            token: "a".repeat(64),
            operation: Operation::Service {
                name: "ssh.service".into(),
                action: ServiceAction::Restart,
            },
        });
        // Oversized (> 2 MiB), malformed, or legacy actor-style requests close
        // without a response.
        assert!(
            round_trip(&policy, &state, &vec![b'a'; 2 * 1024 * 1024 + 100])
                .await
                .is_none()
        );
        assert!(round_trip(&policy, &state, b"{not-json}\n").await.is_none());
        assert!(
            round_trip(
                &policy,
                &state,
                br#"{"actor":"x","operation":{"operation":"create_user","username":"x"}}
"#
            )
            .await
            .is_none()
        );
        // Mismatched SO_PEERCRED uid is rejected before reading.
        let wrong_peer = authorization::test_policy(uid.saturating_add(1), "/tmp".into());
        assert!(round_trip(&wrong_peer, &state, &request).await.is_none());
    }

    #[tokio::test]
    async fn terminal_open_enforces_policy_and_admin_token() {
        let uid = unsafe { libc::geteuid() };
        let state = State::default();

        // Disabled by policy.
        let mut disabled = authorization::test_policy(uid, "/tmp".into());
        disabled.terminal_enabled = false;
        let r = round_trip(
            &disabled,
            &state,
            &line(&HelperRequest::TerminalOpen {
                token: "f".repeat(64),
                cols: 80,
                rows: 24,
            }),
        )
        .await
        .unwrap();
        assert!(!r.ok);
        assert_eq!(r.code, codes::OPERATION_REJECTED);

        // Forged admin token is refused even when enabled.
        let enabled = authorization::test_policy(uid, "/tmp".into());
        let r = round_trip(
            &enabled,
            &state,
            &line(&HelperRequest::TerminalOpen {
                token: "f".repeat(64),
                cols: 80,
                rows: 24,
            }),
        )
        .await
        .unwrap();
        assert!(!r.ok);
        assert_eq!(r.code, codes::ADMIN_SESSION_INVALID);

        // Status exposes terminal policy flags.
        let status = round_trip(&enabled, &state, &line(&HelperRequest::Status))
            .await
            .unwrap();
        assert!(status.ok);
        let data = status.data.unwrap();
        assert_eq!(data["terminal_enabled"], true);
        assert_eq!(data["terminal_idle_seconds"], 900);
        assert_eq!(data["allow_root_login"], true);
        assert_eq!(data["allow_root_terminal"], false);
    }

    #[tokio::test]
    async fn network_profile_requests_dispatch_cleanly() {
        let uid = unsafe { libc::geteuid() };
        let policy = authorization::test_policy(uid, "/tmp".into());
        let state = State::default();

        let status = round_trip(&policy, &state, &line(&HelperRequest::NetworkProfiles))
            .await
            .unwrap();
        assert!(status.ok);
        let data = status.data.unwrap();
        assert_eq!(data["helper_available"], true);
        assert!(data["profiles"].is_array());

        let preview = round_trip(
            &policy,
            &state,
            &line(&HelperRequest::NetworkProfilePreview {
                profile: linuxpilot_shared::NetworkProfileSpec {
                    interface: "eth0".into(),
                    dhcp4: true,
                    dhcp6: false,
                    addresses: vec![],
                    gateway4: None,
                    gateway6: None,
                    nameservers: vec![],
                    search_domains: vec![],
                    mtu: None,
                },
                delete: false,
                backend: Some(linuxpilot_shared::PersistentNetworkBackend::Netplan),
            }),
        )
        .await
        .unwrap();
        assert!(preview.ok);
        let pdata = preview.data.unwrap();
        assert_eq!(pdata["backend"], "netplan");
        assert_eq!(pdata["file_path"], "/etc/netplan/99-linuxpilot-eth0.yaml");
        assert_eq!(pdata["helper_available"], true);
    }
}
