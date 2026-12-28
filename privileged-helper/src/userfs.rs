//! User-scoped home-directory filesystem operations.
//!
//! Instead of accessing a user's home directory as root or as the `linuxpilot`
//! service account, the helper spawns a short-lived child process
//! (`linuxpilot-helper --fs-worker <user> <uid> <gid> <home>`) after
//! irrevocably dropping privileges (`setgroups` + `setgid` + `setuid`) in
//! `pre_exec` to the signed-in Linux user identified by the live administrator
//! token. The Linux kernel then enforces real Unix DAC permissions, group
//! memberships and ownership, while `cap_std::fs::Dir` confines every path
//! inside that user's home directory.
use cap_std::fs::{OpenOptions, OpenOptionsExt, PermissionsExt};
use linuxpilot_shared::{
    HelperResponse, UserFsAction, base64_decode, base64_encode, codes, valid_name,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    ffi::{CStr, CString, OsStr},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
};

const MAX_TEXT_BYTES: usize = 1024 * 1024;
const MAX_BINARY_BYTES: usize = 4 * 1024 * 1024;
const MAX_WORKER_RESPONSE: usize = 8 * 1024 * 1024;

fn err_resp(code: &str, message: impl Into<String>) -> HelperResponse {
    HelperResponse {
        ok: false,
        code: code.into(),
        message: message.into(),
        data: None,
    }
}

fn ok_resp(data: serde_json::Value) -> HelperResponse {
    HelperResponse {
        ok: true,
        code: "completed".into(),
        message: "Operation completed".into(),
        data: Some(data),
    }
}

fn map_io_error(err: std::io::Error) -> HelperResponse {
    match err.kind() {
        std::io::ErrorKind::NotFound => err_resp(codes::NOT_FOUND, "File or folder not found"),
        std::io::ErrorKind::PermissionDenied => err_resp(
            codes::PERMISSION_DENIED,
            "Permission denied by the operating system",
        ),
        std::io::ErrorKind::AlreadyExists => err_resp(
            codes::FILE_EXISTS,
            "A file or folder already exists at this path",
        ),
        std::io::ErrorKind::DirectoryNotEmpty => err_resp(
            codes::DIRECTORY_NOT_EMPTY,
            "Directory is not empty; remove its contents first",
        ),
        _ if err.raw_os_error() == Some(libc::ENOTEMPTY) => err_resp(
            codes::DIRECTORY_NOT_EMPTY,
            "Directory is not empty; remove its contents first",
        ),
        _ => err_resp(
            codes::OPERATION_REJECTED,
            format!("Filesystem operation failed: {err}"),
        ),
    }
}

fn validate_rel(path: &str) -> Result<(), HelperResponse> {
    if path.len() > 4096
        || path.contains('\0')
        || Path::new(path)
            .components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(err_resp(
            codes::BAD_REQUEST,
            "Use a relative path within your home directory",
        ));
    }
    Ok(())
}

fn normalize_rel(path: &str) -> Result<String, HelperResponse> {
    validate_rel(path)?;
    let parts: Vec<String> = Path::new(path)
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            Component::CurDir => None,
            _ => None,
        })
        .collect();
    Ok(parts.join("/"))
}

fn rename_noreplace_dir(
    from_parent: &cap_std::fs::Dir,
    from_name: &OsStr,
    to_parent: &cap_std::fs::Dir,
    to_name: &OsStr,
) -> Result<(), HelperResponse> {
    use std::ffi::CString;
    use std::os::fd::{AsFd, AsRawFd};
    use std::os::unix::ffi::OsStrExt;

    let from_c = CString::new(from_name.as_bytes())
        .map_err(|_| err_resp(codes::BAD_REQUEST, "Invalid path"))?;
    let to_c = CString::new(to_name.as_bytes())
        .map_err(|_| err_resp(codes::BAD_REQUEST, "Invalid path"))?;
    let from_fd = from_parent.as_fd().as_raw_fd();
    let to_fd = to_parent.as_fd().as_raw_fd();
    // SAFETY: Both descriptors are valid open directory FDs and names are NUL-terminated.
    let rc = unsafe {
        libc::renameat2(
            from_fd,
            from_c.as_ptr(),
            to_fd,
            to_c.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EEXIST) => {
                return Err(err_resp(codes::FILE_EXISTS, "Destination already exists"));
            }
            Some(libc::ENOSYS | libc::EINVAL) => {
                if to_parent.symlink_metadata(to_name).is_ok() {
                    return Err(err_resp(codes::FILE_EXISTS, "Destination already exists"));
                }
                from_parent
                    .rename(from_name, to_parent, to_name)
                    .map_err(map_io_error)?;
            }
            _ => return Err(map_io_error(err)),
        }
    }
    // SAFETY: Both descriptors are valid open directory FDs.
    unsafe {
        let _ = libc::fsync(to_fd);
        if from_fd != to_fd {
            let _ = libc::fsync(from_fd);
        }
    }
    Ok(())
}

fn rename_noreplace_root(from_path: &Path, to_path: &Path) -> Result<(), HelperResponse> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let from_c = CString::new(from_path.as_os_str().as_bytes())
        .map_err(|_| err_resp(codes::BAD_REQUEST, "Invalid path"))?;
    let to_c = CString::new(to_path.as_os_str().as_bytes())
        .map_err(|_| err_resp(codes::BAD_REQUEST, "Invalid path"))?;
    // SAFETY: Both paths are valid NUL-terminated C strings.
    let rc = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from_c.as_ptr(),
            libc::AT_FDCWD,
            to_c.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EEXIST) => {
                return Err(err_resp(codes::FILE_EXISTS, "Destination already exists"));
            }
            Some(libc::ENOSYS | libc::EINVAL) => {
                if std::fs::symlink_metadata(to_path).is_ok() {
                    return Err(err_resp(codes::FILE_EXISTS, "Destination already exists"));
                }
                std::fs::rename(from_path, to_path).map_err(map_io_error)?;
            }
            _ => return Err(map_io_error(err)),
        }
    }
    if let Some(parent) = to_path.parent()
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    if let (Some(from_parent), Some(to_parent)) = (from_path.parent(), to_path.parent())
        && from_parent != to_parent
        && let Ok(dir) = std::fs::File::open(from_parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn split_parent_and_name<'a>(
    root: &cap_std::fs::Dir,
    rel: &'a str,
) -> Result<(cap_std::fs::Dir, &'a OsStr), HelperResponse> {
    validate_rel(rel)?;
    let path = Path::new(rel);
    let name = path
        .file_name()
        .ok_or_else(|| err_resp(codes::BAD_REQUEST, "A file or folder name is required"))?;
    let parent_rel = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = root.open_dir(parent_rel).map_err(map_io_error)?;
    Ok((parent, name))
}

fn open_regular_bytes(
    dir: &cap_std::fs::Dir,
    name: &OsStr,
    max_bytes: usize,
    nofollow: bool,
) -> Result<Vec<u8>, HelperResponse> {
    let mut flags = libc::O_NONBLOCK;
    if nofollow {
        flags |= libc::O_NOFOLLOW;
    }
    let f = dir
        .open_with(name, OpenOptions::new().read(true).custom_flags(flags))
        .map_err(map_io_error)?;
    let meta = f.metadata().map_err(map_io_error)?;
    if !meta.is_file() {
        return Err(err_resp(
            codes::BAD_REQUEST,
            "Only regular files are supported",
        ));
    }
    let mut data = Vec::new();
    f.take(max_bytes as u64 + 1)
        .read_to_end(&mut data)
        .map_err(map_io_error)?;
    if data.len() > max_bytes {
        return Err(err_resp(
            codes::BAD_REQUEST,
            format!("File exceeds the {} MiB limit", max_bytes / (1024 * 1024)),
        ));
    }
    Ok(data)
}

fn atomic_write_bytes(
    parent: &cap_std::fs::Dir,
    name: &OsStr,
    data: &[u8],
) -> Result<(), HelperResponse> {
    use cap_std::fs::MetadataExt;
    let existing_mode = match parent.symlink_metadata(name) {
        Ok(m) if m.is_symlink() => {
            return Err(err_resp(
                codes::BAD_REQUEST,
                "Refusing to overwrite a symbolic link",
            ));
        }
        Ok(m) if m.is_dir() => {
            return Err(err_resp(codes::BAD_REQUEST, "Cannot overwrite a directory"));
        }
        Ok(m) if m.is_file() => Some(m.mode() & 0o777),
        _ => None,
    };
    let mode = existing_mode.unwrap_or(0o644);
    let suffix = crate::sessions::random_token()
        .map(|t| t[..16].to_string())
        .unwrap_or_else(|_| format!("{:016x}", std::process::id()));
    let temp = format!(".linuxpilot-{suffix}.tmp");
    let mut file = parent
        .open_with(
            &temp,
            OpenOptions::new().write(true).create_new(true).mode(mode),
        )
        .map_err(map_io_error)?;
    let res = (|| -> std::io::Result<()> {
        file.write_all(data)?;
        file.set_permissions(cap_std::fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        parent.rename(&temp, parent, name)?;
        {
            use std::os::fd::{AsFd, AsRawFd};
            // SAFETY: `parent` is a valid open directory file descriptor.
            unsafe {
                let _ = libc::fsync(parent.as_fd().as_raw_fd());
            }
        }
        Ok(())
    })();
    if let Err(err) = res {
        let _ = parent.remove_file(&temp);
        return Err(map_io_error(err));
    }
    Ok(())
}

/// Execute a `UserFsAction` strictly confined to `root`.
pub fn run_action_in_dir(
    root: &cap_std::fs::Dir,
    root_display: &Path,
    action: UserFsAction,
) -> HelperResponse {
    match action {
        UserFsAction::List { path } => {
            if let Err(e) = validate_rel(&path) {
                return e;
            }
            let dir_rel = if path.is_empty() { "." } else { &path };
            let dir = match root.open_dir(dir_rel) {
                Ok(d) => d,
                Err(e) => return map_io_error(e),
            };
            let entries = match dir.entries() {
                Ok(e) => e,
                Err(e) => return map_io_error(e),
            };
            let mut items = Vec::new();
            for entry in entries.take(2001) {
                let Ok(e) = entry else {
                    continue;
                };
                // Skip entries whose metadata cannot be read (e.g. FUSE/GVFS mounts).
                let Ok(m) = e.metadata() else {
                    continue;
                };
                use cap_std::fs::MetadataExt;
                items.push(json!({
                    "name": e.file_name().to_string_lossy(),
                    "directory": m.is_dir(),
                    "symlink": m.is_symlink(),
                    "size": m.len(),
                    "mode": format!("{:04o}", m.mode() & 0o7777),
                    "uid": m.uid(),
                    "gid": m.gid(),
                    "modified": m.mtime(),
                }));
            }
            let truncated = items.len() > 2000;
            items.truncate(2000);
            items.sort_by_key(|v| {
                (
                    v["directory"] != true,
                    v["name"].as_str().unwrap_or("").to_lowercase(),
                )
            });
            ok_resp(json!({
                "path": path,
                "root": root_display,
                "scope": "home",
                "entries": items,
                "truncated": truncated,
            }))
        }
        UserFsAction::Read { path } => {
            let (parent, name) = match split_parent_and_name(root, &path) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let data = match open_regular_bytes(&parent, name, MAX_TEXT_BYTES, false) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let sha256 = sha256_hex(&data);
            let text = match String::from_utf8(data) {
                Ok(t) => t,
                Err(_) => return err_resp(codes::BAD_REQUEST, "This file is not UTF-8 text"),
            };
            ok_resp(json!({"path": path, "content": text, "sha256": sha256}))
        }
        UserFsAction::Write {
            path,
            content,
            expected_sha256,
            create_only,
        } => {
            if content.len() > MAX_TEXT_BYTES {
                return err_resp(codes::BAD_REQUEST, "Maximum file size is 1 MiB");
            }
            let (parent, name) = match split_parent_and_name(root, &path) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if create_only && parent.symlink_metadata(name).is_ok() {
                return err_resp(
                    codes::FILE_EXISTS,
                    "A file or directory already exists at this path",
                );
            }
            if let Some(expected) = expected_sha256 {
                let current = match open_regular_bytes(&parent, name, MAX_TEXT_BYTES, true) {
                    Ok(v) => v,
                    Err(_) => {
                        return err_resp(
                            codes::EDIT_CONFLICT,
                            "The target changed or was removed on disk. Reload before saving.",
                        );
                    }
                };
                if sha256_hex(&current) != expected {
                    return err_resp(
                        codes::EDIT_CONFLICT,
                        "The file was modified on disk since you opened it. Reload before saving.",
                    );
                }
            }
            if let Err(e) = atomic_write_bytes(&parent, name, content.as_bytes()) {
                return e;
            }
            ok_resp(json!({"ok": true, "sha256": sha256_hex(content.as_bytes())}))
        }
        UserFsAction::Mkdir { path } => {
            if let Err(e) = validate_rel(&path) {
                return e;
            }
            if let Err(e) = root.create_dir(&path) {
                return map_io_error(e);
            }
            ok_resp(json!({"ok": true}))
        }
        UserFsAction::Rename { from, to } => {
            let norm_from = match normalize_rel(&from) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let norm_to = match normalize_rel(&to) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if norm_from == norm_to {
                return err_resp(
                    codes::BAD_REQUEST,
                    "Source and destination paths must be distinct",
                );
            }
            let (from_parent, from_name) = match split_parent_and_name(root, &norm_from) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let (to_parent, to_name) = match split_parent_and_name(root, &norm_to) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if let Err(e) = from_parent.symlink_metadata(from_name) {
                return map_io_error(e);
            }
            if let Err(e) = rename_noreplace_dir(&from_parent, from_name, &to_parent, to_name) {
                return e;
            }
            ok_resp(json!({"ok": true}))
        }
        UserFsAction::Copy { from, to } => {
            let norm_from = match normalize_rel(&from) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let norm_to = match normalize_rel(&to) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if norm_from == norm_to {
                return err_resp(
                    codes::BAD_REQUEST,
                    "Source and destination paths must be distinct",
                );
            }
            let (from_parent, from_name) = match split_parent_and_name(root, &norm_from) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let (to_parent, to_name) = match split_parent_and_name(root, &norm_to) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if to_parent.symlink_metadata(to_name).is_ok() {
                return err_resp(codes::FILE_EXISTS, "Destination already exists");
            }
            let data = match open_regular_bytes(&from_parent, from_name, MAX_BINARY_BYTES, true) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if let Err(e) = atomic_write_bytes(&to_parent, to_name, &data) {
                return e;
            }
            ok_resp(json!({"ok": true}))
        }
        UserFsAction::Delete { path } => {
            let (parent, name) = match split_parent_and_name(root, &path) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let meta = match parent.symlink_metadata(name) {
                Ok(m) => m,
                Err(e) => return map_io_error(e),
            };
            let res = if meta.is_dir() {
                parent.remove_dir(name)
            } else {
                parent.remove_file(name)
            };
            if let Err(e) = res {
                return map_io_error(e);
            }
            ok_resp(json!({"ok": true}))
        }
        UserFsAction::Download { path } => {
            let (parent, name) = match split_parent_and_name(root, &path) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let data = match open_regular_bytes(&parent, name, MAX_BINARY_BYTES, true) {
                Ok(v) => v,
                Err(e) => return e,
            };
            ok_resp(json!({
                "name": name.to_string_lossy(),
                "data_b64": base64_encode(&data),
            }))
        }
        UserFsAction::Upload {
            path,
            data_b64,
            overwrite,
        } => {
            let Some(data) = base64_decode(&data_b64) else {
                return err_resp(codes::BAD_REQUEST, "Invalid upload payload");
            };
            if data.len() > MAX_TEXT_BYTES {
                return err_resp(codes::BAD_REQUEST, "Maximum upload size is 1 MiB");
            }
            let (parent, name) = match split_parent_and_name(root, &path) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if !overwrite && parent.symlink_metadata(name).is_ok() {
                return err_resp(
                    codes::FILE_EXISTS,
                    "Destination already exists; confirm overwrite to replace it",
                );
            }
            if let Err(e) = atomic_write_bytes(&parent, name, &data) {
                return e;
            }
            ok_resp(json!({
                "ok": true,
                "size": data.len(),
                "sha256": sha256_hex(&data),
            }))
        }
    }
}

fn lookup_user_home(username: &str, expected_uid: u32) -> anyhow::Result<(u32, u32, PathBuf)> {
    anyhow::ensure!(valid_name(username), "Invalid Linux account name");
    let c_name = CString::new(username)?;
    let mut buf = vec![0u8; 16384];
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let rc = unsafe {
        libc::getpwnam_r(
            c_name.as_ptr(),
            &mut pwd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut result,
        )
    };
    anyhow::ensure!(rc == 0 && !result.is_null(), "Linux account not found");
    anyhow::ensure!(
        pwd.pw_uid == expected_uid && (1000..65534).contains(&pwd.pw_uid),
        "Home file access is only permitted for regular user accounts"
    );
    let home_str = unsafe { CStr::from_ptr(pwd.pw_dir) }.to_str()?;
    let home = PathBuf::from(home_str);
    anyhow::ensure!(
        home.is_absolute() && home != Path::new("/") && home != Path::new("/root"),
        "Account does not have a standard home directory"
    );
    let meta = std::fs::metadata(&home)?;
    anyhow::ensure!(meta.is_dir(), "Home directory does not exist");
    Ok((pwd.pw_uid, pwd.pw_gid, home))
}

fn lookup_user_groups(username: &str, gid: u32) -> Vec<u32> {
    let Ok(c_name) = CString::new(username) else {
        return vec![gid];
    };
    let mut ngroups: libc::c_int = 64;
    let mut groups = vec![0 as libc::gid_t; ngroups as usize];
    // SAFETY: `groups` has capacity `ngroups`.
    let rc = unsafe {
        libc::getgrouplist(
            c_name.as_ptr(),
            gid as libc::gid_t,
            groups.as_mut_ptr(),
            &mut ngroups,
        )
    };
    if rc < 0 && ngroups > 0 && ngroups <= 256 {
        groups.resize(ngroups as usize, 0);
        let rc2 = unsafe {
            libc::getgrouplist(
                c_name.as_ptr(),
                gid as libc::gid_t,
                groups.as_mut_ptr(),
                &mut ngroups,
            )
        };
        if rc2 >= 0 {
            groups.truncate(ngroups as usize);
            return groups;
        }
    } else if rc >= 0 {
        groups.truncate(ngroups as usize);
        return groups;
    }
    vec![gid]
}

/// Spawn a privilege-dropped worker as the authenticated user to run `action`.
pub async fn execute(username: &str, expected_uid: u32, action: UserFsAction) -> HelperResponse {
    let (uid, gid, home) = match lookup_user_home(username, expected_uid) {
        Ok(v) => v,
        Err(e) => return err_resp(codes::OPERATION_REJECTED, e.to_string()),
    };
    let groups = lookup_user_groups(username, gid);
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return err_resp(codes::OPERATION_REJECTED, e.to_string()),
    };
    let payload = match serde_json::to_vec(&action) {
        Ok(v) => v,
        Err(_) => return err_resp(codes::BAD_REQUEST, "Could not encode filesystem request"),
    };
    let mut cmd = Command::new(exe);
    cmd.args([
        "--fs-worker",
        username,
        &uid.to_string(),
        &gid.to_string(),
        &home.to_string_lossy(),
    ])
    .env_clear()
    .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
    .env("LC_ALL", "C")
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);
    // Drop privileges in the single-threaded forked child before execve,
    // avoiding multi-threaded setuid failures under systemd sandboxing.
    if unsafe { libc::geteuid() } == 0 {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.as_std_mut().pre_exec(move || {
                if libc::setgroups(groups.len(), groups.as_ptr()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setgid(gid) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setuid(uid) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return err_resp(
                codes::OPERATION_REJECTED,
                format!("Worker spawn failed: {e}"),
            );
        }
    };
    if let Some(mut stdin) = child.stdin.take()
        && stdin.write_all(&payload).await.is_err()
    {
        return err_resp(
            codes::OPERATION_REJECTED,
            "Failed writing to filesystem worker",
        );
    }
    async fn drain_bounded<R: tokio::io::AsyncRead + Unpin>(
        mut reader: R,
        limit: usize,
    ) -> std::io::Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = reader.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            if out.len() < limit {
                let take = n.min(limit - out.len());
                out.extend_from_slice(&chunk[..take]);
            }
        }
        Ok(out)
    }
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let result = tokio::time::timeout(Duration::from_secs(20), async {
        let (r1, r2) = tokio::join!(
            drain_bounded(stdout, MAX_WORKER_RESPONSE + 1),
            drain_bounded(stderr, 4096)
        );
        let buf = r1?;
        let err_buf = r2?;
        let status = child.wait().await?;
        Ok::<_, anyhow::Error>((buf, err_buf, status))
    })
    .await;
    let Ok(Ok((buf, err_buf, status))) = result else {
        return err_resp(codes::OPERATION_REJECTED, "Filesystem worker timed out");
    };
    if !status.success() || buf.len() > MAX_WORKER_RESPONSE {
        let detail = String::from_utf8_lossy(&err_buf);
        if !detail.trim().is_empty() {
            tracing::warn!(user = username, detail = %detail.trim(), "filesystem worker failed");
        }
        return err_resp(codes::OPERATION_REJECTED, "Filesystem worker failed");
    }
    serde_json::from_slice::<HelperResponse>(&buf)
        .unwrap_or_else(|_| err_resp(codes::OPERATION_REJECTED, "Invalid worker response"))
}

/// Entrypoint for `linuxpilot-helper --fs-worker <user> <uid> <gid> <home>`.
pub fn worker(args: &[String]) -> Option<anyhow::Result<()>> {
    if args.get(1).map(String::as_str) != Some("--fs-worker") {
        return None;
    }
    Some(run_worker(args))
}

fn run_worker(args: &[String]) -> anyhow::Result<()> {
    let username = args
        .get(2)
        .ok_or_else(|| anyhow::anyhow!("Missing username"))?;
    let uid: u32 = args
        .get(3)
        .ok_or_else(|| anyhow::anyhow!("Missing uid"))?
        .parse()?;
    let gid: u32 = args
        .get(4)
        .ok_or_else(|| anyhow::anyhow!("Missing gid"))?
        .parse()?;
    let home = PathBuf::from(
        args.get(5)
            .ok_or_else(|| anyhow::anyhow!("Missing home directory"))?,
    );
    anyhow::ensure!(
        valid_name(username) && (1000..65534).contains(&uid) && gid != 0,
        "Refusing non-regular user identity"
    );
    // SAFETY: privileges were already dropped pre-exec; refuse to ever run as root.
    unsafe {
        anyhow::ensure!(
            libc::geteuid() == uid && libc::getuid() == uid && libc::geteuid() != 0,
            "Filesystem worker must run unprivileged as the target user"
        );
        libc::umask(0o022);
    }
    let mut input = Vec::new();
    std::io::stdin()
        .take(2 * 1024 * 1024)
        .read_to_end(&mut input)?;
    let action: UserFsAction = serde_json::from_slice(&input)?;
    let resp = match cap_std::fs::Dir::open_ambient_dir(&home, cap_std::ambient_authority()) {
        Ok(dir) => run_action_in_dir(&dir, &home, action),
        Err(e) => map_io_error(e),
    };
    let out = serde_json::to_vec(&resp)?;
    std::io::stdout().write_all(&out)?;
    Ok(())
}

const PROTECTED_TOP_LEVEL: &[&str] = &[
    "bin", "boot", "dev", "etc", "home", "lib", "lib32", "lib64", "libx32", "media", "mnt", "opt",
    "proc", "root", "run", "sbin", "srv", "sys", "tmp", "usr", "var",
];

fn resolve_root_path(base: &Path, rel: &str) -> Result<(PathBuf, Vec<String>), HelperResponse> {
    validate_rel(rel)?;
    let parts: Vec<String> = Path::new(rel)
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            Component::CurDir => None,
            _ => None,
        })
        .collect();
    let mut full = base.to_path_buf();
    for part in &parts {
        full.push(part);
    }
    Ok((full, parts))
}

fn is_virtual_fs(parts: &[String]) -> bool {
    matches!(
        parts.first().map(String::as_str),
        Some("proc" | "sys" | "dev")
    )
}

fn target_resolves_to_virtual_fs(base: &Path, target: &Path, parts: &[String]) -> bool {
    if is_virtual_fs(parts) {
        return true;
    }
    let Ok(canon_base) = std::fs::canonicalize(base) else {
        return false;
    };
    let check_path = |p: &Path| -> bool {
        if let Ok(canon) = std::fs::canonicalize(p)
            && let Ok(rel) = canon.strip_prefix(&canon_base)
            && let Some(Component::Normal(first)) = rel.components().next()
        {
            return matches!(first.to_str(), Some("proc" | "sys" | "dev"));
        }
        false
    };
    if let Some(parent) = target.parent()
        && check_path(parent)
    {
        return true;
    }
    check_path(target)
}

fn is_protected_top_level(parts: &[String]) -> bool {
    parts.is_empty() || (parts.len() == 1 && PROTECTED_TOP_LEVEL.contains(&parts[0].as_str()))
}

fn open_root_regular_bytes(
    target: &Path,
    max_bytes: usize,
    nofollow: bool,
) -> Result<Vec<u8>, HelperResponse> {
    use std::os::unix::fs::OpenOptionsExt as UnixOpenOptionsExt;
    let mut flags = libc::O_NONBLOCK;
    if nofollow {
        flags |= libc::O_NOFOLLOW;
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(target)
        .map_err(map_io_error)?;
    let meta = f.metadata().map_err(map_io_error)?;
    if !meta.is_file() {
        return Err(err_resp(
            codes::BAD_REQUEST,
            "Only regular files are supported",
        ));
    }
    let mut data = Vec::new();
    f.take(max_bytes as u64 + 1)
        .read_to_end(&mut data)
        .map_err(map_io_error)?;
    if data.len() > max_bytes {
        return Err(err_resp(
            codes::BAD_REQUEST,
            format!("File exceeds the {} MiB limit", max_bytes / (1024 * 1024)),
        ));
    }
    Ok(data)
}

fn atomic_write_root_bytes(target: &Path, data: &[u8]) -> Result<(), HelperResponse> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{
        MetadataExt as UnixMetadataExt, OpenOptionsExt as UnixOpenOptionsExt,
        PermissionsExt as UnixPermissionsExt,
    };
    let parent = target
        .parent()
        .ok_or_else(|| err_resp(codes::BAD_REQUEST, "A file path is required"))?;
    let existing = match std::fs::symlink_metadata(target) {
        Ok(m) if m.is_symlink() => {
            return Err(err_resp(
                codes::BAD_REQUEST,
                "Refusing to overwrite a symbolic link",
            ));
        }
        Ok(m) if m.is_dir() => {
            return Err(err_resp(codes::BAD_REQUEST, "Cannot overwrite a directory"));
        }
        Ok(m) if m.is_file() => Some((m.mode() & 0o777, m.uid(), m.gid())),
        _ => None,
    };
    let mode = existing.map(|(m, _, _)| m).unwrap_or(0o644);
    let suffix = crate::sessions::random_token()
        .map(|t| t[..16].to_string())
        .unwrap_or_else(|_| format!("{:016x}", std::process::id()));
    let temp = parent.join(format!(".linuxpilot-{suffix}.tmp"));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&temp)
        .map_err(map_io_error)?;
    let res = (|| -> std::io::Result<()> {
        file.write_all(data)?;
        if unsafe { libc::geteuid() } == 0 {
            let (uid, gid) = existing.map(|(_, u, g)| (u, g)).unwrap_or((0, 0));
            // SAFETY: `file` is a valid open file descriptor owned by this process.
            if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        std::fs::rename(&temp, target)?;
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    if let Err(err) = res {
        let _ = std::fs::remove_file(&temp);
        return Err(map_io_error(err));
    }
    Ok(())
}

/// Execute a `UserFsAction` rooted at `base` (in production: `/`) for an
/// authenticated `root` (UID 0) session.
pub fn run_root_action_in_base(base: &Path, action: UserFsAction) -> HelperResponse {
    match action {
        UserFsAction::List { path } => {
            let (dir_path, _) = match resolve_root_path(base, &path) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let entries = match std::fs::read_dir(&dir_path) {
                Ok(e) => e,
                Err(e) => return map_io_error(e),
            };
            let mut items = Vec::new();
            for entry in entries.take(2001) {
                let Ok(e) = entry else {
                    continue;
                };
                // `DirEntry::metadata()` uses lstat on Unix so symlinks are not followed.
                let Ok(m) = e.metadata() else {
                    continue;
                };
                use std::os::unix::fs::MetadataExt as UnixMetadataExt;
                items.push(json!({
                    "name": e.file_name().to_string_lossy(),
                    "directory": m.is_dir(),
                    "symlink": m.is_symlink(),
                    "size": m.len(),
                    "mode": format!("{:04o}", m.mode() & 0o7777),
                    "uid": m.uid(),
                    "gid": m.gid(),
                    "modified": m.mtime(),
                }));
            }
            let truncated = items.len() > 2000;
            items.truncate(2000);
            items.sort_by_key(|v| {
                (
                    v["directory"] != true,
                    v["name"].as_str().unwrap_or("").to_lowercase(),
                )
            });
            ok_resp(json!({
                "path": path,
                "root": base,
                "scope": "root",
                "entries": items,
                "truncated": truncated,
            }))
        }
        UserFsAction::Read { path } => {
            let (target, parts) = match resolve_root_path(base, &path) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if parts.is_empty() {
                return err_resp(codes::BAD_REQUEST, "A file path is required");
            }
            let data = match open_root_regular_bytes(&target, MAX_TEXT_BYTES, false) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let sha256 = sha256_hex(&data);
            let text = match String::from_utf8(data) {
                Ok(t) => t,
                Err(_) => return err_resp(codes::BAD_REQUEST, "This file is not UTF-8 text"),
            };
            ok_resp(json!({"path": path, "content": text, "sha256": sha256}))
        }
        UserFsAction::Write {
            path,
            content,
            expected_sha256,
            create_only,
        } => {
            if content.len() > MAX_TEXT_BYTES {
                return err_resp(codes::BAD_REQUEST, "Maximum file size is 1 MiB");
            }
            let (target, parts) = match resolve_root_path(base, &path) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if parts.is_empty() {
                return err_resp(codes::BAD_REQUEST, "A file path is required");
            }
            if target_resolves_to_virtual_fs(base, &target, &parts) {
                return err_resp(
                    codes::BAD_REQUEST,
                    "Modifying /proc, /sys, or /dev from the file manager is not permitted",
                );
            }
            if create_only && std::fs::symlink_metadata(&target).is_ok() {
                return err_resp(
                    codes::FILE_EXISTS,
                    "A file or directory already exists at this path",
                );
            }
            if let Some(expected) = expected_sha256 {
                let current = match open_root_regular_bytes(&target, MAX_TEXT_BYTES, true) {
                    Ok(v) => v,
                    Err(_) => {
                        return err_resp(
                            codes::EDIT_CONFLICT,
                            "The target changed or was removed on disk. Reload before saving.",
                        );
                    }
                };
                if sha256_hex(&current) != expected {
                    return err_resp(
                        codes::EDIT_CONFLICT,
                        "The file was modified on disk since you opened it. Reload before saving.",
                    );
                }
            }
            if let Err(e) = atomic_write_root_bytes(&target, content.as_bytes()) {
                return e;
            }
            ok_resp(json!({"ok": true, "sha256": sha256_hex(content.as_bytes())}))
        }
        UserFsAction::Mkdir { path } => {
            let (target, parts) = match resolve_root_path(base, &path) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if parts.is_empty() {
                return err_resp(codes::BAD_REQUEST, "A directory path is required");
            }
            if target_resolves_to_virtual_fs(base, &target, &parts) {
                return err_resp(
                    codes::BAD_REQUEST,
                    "Modifying /proc, /sys, or /dev from the file manager is not permitted",
                );
            }
            if let Err(e) = std::fs::create_dir(&target) {
                return map_io_error(e);
            }
            if unsafe { libc::geteuid() } == 0 {
                use std::os::fd::AsRawFd;
                use std::os::unix::fs::OpenOptionsExt as UnixOpenOptionsExt;
                if let Ok(dir_fd) = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                    .open(&target)
                {
                    let fd = dir_fd.as_raw_fd();
                    // SAFETY: `fd` is a freshly created directory opened with O_DIRECTORY|O_NOFOLLOW.
                    unsafe {
                        let _ = libc::fchown(fd, 0, 0);
                        let _ = libc::fchmod(fd, 0o755);
                    }
                }
            }
            ok_resp(json!({"ok": true}))
        }
        UserFsAction::Rename { from, to } => {
            let (from_path, from_parts) = match resolve_root_path(base, &from) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let (to_path, to_parts) = match resolve_root_path(base, &to) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if from_parts == to_parts {
                return err_resp(
                    codes::BAD_REQUEST,
                    "Source and destination paths must be distinct",
                );
            }
            if is_protected_top_level(&from_parts) {
                return err_resp(
                    codes::OPERATION_REJECTED,
                    "Renaming top-level system directories is not permitted",
                );
            }
            if to_parts.is_empty()
                || target_resolves_to_virtual_fs(base, &from_path, &from_parts)
                || target_resolves_to_virtual_fs(base, &to_path, &to_parts)
            {
                return err_resp(
                    codes::BAD_REQUEST,
                    "Modifying /proc, /sys, or /dev from the file manager is not permitted",
                );
            }
            if let Err(e) = std::fs::symlink_metadata(&from_path) {
                return map_io_error(e);
            }
            if let Err(e) = rename_noreplace_root(&from_path, &to_path) {
                return e;
            }
            ok_resp(json!({"ok": true}))
        }
        UserFsAction::Copy { from, to } => {
            let (from_path, from_parts) = match resolve_root_path(base, &from) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let (to_path, to_parts) = match resolve_root_path(base, &to) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if from_parts == to_parts {
                return err_resp(
                    codes::BAD_REQUEST,
                    "Source and destination paths must be distinct",
                );
            }
            if from_parts.is_empty() || to_parts.is_empty() {
                return err_resp(
                    codes::BAD_REQUEST,
                    "Source and destination paths are required",
                );
            }
            if target_resolves_to_virtual_fs(base, &to_path, &to_parts) {
                return err_resp(
                    codes::BAD_REQUEST,
                    "Modifying /proc, /sys, or /dev from the file manager is not permitted",
                );
            }
            if std::fs::symlink_metadata(&to_path).is_ok() {
                return err_resp(codes::FILE_EXISTS, "Destination already exists");
            }
            let data = match open_root_regular_bytes(&from_path, MAX_BINARY_BYTES, true) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if let Err(e) = atomic_write_root_bytes(&to_path, &data) {
                return e;
            }
            ok_resp(json!({"ok": true}))
        }
        UserFsAction::Delete { path } => {
            let (target, parts) = match resolve_root_path(base, &path) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if is_protected_top_level(&parts) {
                return err_resp(
                    codes::OPERATION_REJECTED,
                    "Deleting top-level system directories is not permitted",
                );
            }
            if target_resolves_to_virtual_fs(base, &target, &parts) {
                return err_resp(
                    codes::BAD_REQUEST,
                    "Modifying /proc, /sys, or /dev from the file manager is not permitted",
                );
            }
            let meta = match std::fs::symlink_metadata(&target) {
                Ok(m) => m,
                Err(e) => return map_io_error(e),
            };
            let res = if meta.is_dir() {
                std::fs::remove_dir(&target)
            } else {
                std::fs::remove_file(&target)
            };
            if let Err(e) = res {
                return map_io_error(e);
            }
            ok_resp(json!({"ok": true}))
        }
        UserFsAction::Download { path } => {
            let (target, parts) = match resolve_root_path(base, &path) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let Some(name) = parts.last() else {
                return err_resp(codes::BAD_REQUEST, "A file path is required");
            };
            let data = match open_root_regular_bytes(&target, MAX_BINARY_BYTES, true) {
                Ok(v) => v,
                Err(e) => return e,
            };
            ok_resp(json!({
                "name": name,
                "data_b64": base64_encode(&data),
            }))
        }
        UserFsAction::Upload {
            path,
            data_b64,
            overwrite,
        } => {
            let Some(data) = base64_decode(&data_b64) else {
                return err_resp(codes::BAD_REQUEST, "Invalid upload payload");
            };
            if data.len() > MAX_TEXT_BYTES {
                return err_resp(codes::BAD_REQUEST, "Maximum upload size is 1 MiB");
            }
            let (target, parts) = match resolve_root_path(base, &path) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if parts.is_empty() {
                return err_resp(codes::BAD_REQUEST, "A file path is required");
            }
            if target_resolves_to_virtual_fs(base, &target, &parts) {
                return err_resp(
                    codes::BAD_REQUEST,
                    "Modifying /proc, /sys, or /dev from the file manager is not permitted",
                );
            }
            if !overwrite && std::fs::symlink_metadata(&target).is_ok() {
                return err_resp(
                    codes::FILE_EXISTS,
                    "Destination already exists; confirm overwrite to replace it",
                );
            }
            if let Err(e) = atomic_write_root_bytes(&target, &data) {
                return e;
            }
            ok_resp(json!({
                "ok": true,
                "size": data.len(),
                "sha256": sha256_hex(&data),
            }))
        }
    }
}

/// Run a system-root (`/`) filesystem action on a blocking worker thread.
pub async fn execute_root(action: UserFsAction) -> HelperResponse {
    tokio::task::spawn_blocking(move || run_root_action_in_base(Path::new("/"), action))
        .await
        .unwrap_or_else(|_| err_resp(codes::OPERATION_REJECTED, "Root filesystem worker failed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confined_user_fs_lifecycle_and_traversal_guards_work() {
        let tmp = tempfile::tempdir().unwrap();
        let dir =
            cap_std::fs::Dir::open_ambient_dir(tmp.path(), cap_std::ambient_authority()).unwrap();

        let mk = run_action_in_dir(
            &dir,
            tmp.path(),
            UserFsAction::Mkdir {
                path: "docs".into(),
            },
        );
        assert!(mk.ok);

        let w = run_action_in_dir(
            &dir,
            tmp.path(),
            UserFsAction::Write {
                path: "docs/note.txt".into(),
                content: "hello home".into(),
                expected_sha256: None,
                create_only: true,
            },
        );
        assert!(w.ok);
        let sha = w.data.unwrap()["sha256"].as_str().unwrap().to_string();

        // Duplicate create_only returns file_exists.
        let dup = run_action_in_dir(
            &dir,
            tmp.path(),
            UserFsAction::Write {
                path: "docs/note.txt".into(),
                content: "overwrite".into(),
                expected_sha256: None,
                create_only: true,
            },
        );
        assert!(!dup.ok && dup.code == codes::FILE_EXISTS);

        // Stale SHA-256 returns edit_conflict.
        let stale = run_action_in_dir(
            &dir,
            tmp.path(),
            UserFsAction::Write {
                path: "docs/note.txt".into(),
                content: "updated".into(),
                expected_sha256: Some("0".repeat(64)),
                create_only: false,
            },
        );
        assert!(!stale.ok && stale.code == codes::EDIT_CONFLICT);

        // Matching SHA-256 succeeds.
        let upd = run_action_in_dir(
            &dir,
            tmp.path(),
            UserFsAction::Write {
                path: "docs/note.txt".into(),
                content: "updated".into(),
                expected_sha256: Some(sha),
                create_only: false,
            },
        );
        assert!(upd.ok);

        let listed = run_action_in_dir(&dir, tmp.path(), UserFsAction::List { path: ".".into() });
        assert!(listed.ok);
        assert_eq!(listed.data.as_ref().unwrap()["scope"], "home");
        assert_eq!(listed.data.as_ref().unwrap()["entries"][0]["name"], "docs");

        let listed_empty =
            run_action_in_dir(&dir, tmp.path(), UserFsAction::List { path: "".into() });
        assert!(listed_empty.ok);
        assert_eq!(
            listed_empty.data.as_ref().unwrap()["entries"][0]["name"],
            "docs"
        );

        let dl = run_action_in_dir(
            &dir,
            tmp.path(),
            UserFsAction::Download {
                path: "docs/note.txt".into(),
            },
        );
        assert!(dl.ok);
        assert_eq!(
            base64_decode(dl.data.unwrap()["data_b64"].as_str().unwrap()).unwrap(),
            b"updated"
        );

        // Parent traversal is rejected.
        let esc = run_action_in_dir(
            &dir,
            tmp.path(),
            UserFsAction::Read {
                path: "../etc/passwd".into(),
            },
        );
        assert!(!esc.ok && esc.code == codes::BAD_REQUEST);
    }

    #[test]
    fn root_fs_lifecycle_and_safety_guards_work() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();

        let mk = run_root_action_in_base(base, UserFsAction::Mkdir { path: "etc".into() });
        assert!(mk.ok);

        let w = run_root_action_in_base(
            base,
            UserFsAction::Write {
                path: "etc/test.conf".into(),
                content: "key=value\n".into(),
                expected_sha256: None,
                create_only: true,
            },
        );
        assert!(w.ok);
        let sha = w.data.unwrap()["sha256"].as_str().unwrap().to_string();

        let listed = run_root_action_in_base(base, UserFsAction::List { path: ".".into() });
        assert!(listed.ok);
        let data = listed.data.unwrap();
        assert_eq!(data["scope"], "root");
        assert_eq!(data["entries"][0]["name"], "etc");

        let read = run_root_action_in_base(
            base,
            UserFsAction::Read {
                path: "etc/test.conf".into(),
            },
        );
        assert!(read.ok);
        assert_eq!(read.data.as_ref().unwrap()["content"], "key=value\n");
        assert_eq!(read.data.as_ref().unwrap()["sha256"], sha);

        // Protected top-level FHS directories cannot be deleted or renamed.
        let del_etc = run_root_action_in_base(base, UserFsAction::Delete { path: "etc".into() });
        assert!(!del_etc.ok && del_etc.code == codes::OPERATION_REJECTED);

        let ren_etc = run_root_action_in_base(
            base,
            UserFsAction::Rename {
                from: "etc".into(),
                to: "etc.bak".into(),
            },
        );
        assert!(!ren_etc.ok && ren_etc.code == codes::OPERATION_REJECTED);

        // Virtual kernel filesystems (/proc, /sys, /dev) refuse mutations.
        let proc_write = run_root_action_in_base(
            base,
            UserFsAction::Write {
                path: "proc/sysrq-trigger".into(),
                content: "b".into(),
                expected_sha256: None,
                create_only: false,
            },
        );
        assert!(!proc_write.ok && proc_write.code == codes::BAD_REQUEST);

        // Deleting a regular file inside etc succeeds.
        let del_file = run_root_action_in_base(
            base,
            UserFsAction::Delete {
                path: "etc/test.conf".into(),
            },
        );
        assert!(del_file.ok);

        // Parent traversal is rejected.
        let esc = run_root_action_in_base(
            base,
            UserFsAction::Read {
                path: "../secret".into(),
            },
        );
        assert!(!esc.ok && esc.code == codes::BAD_REQUEST);

        // Symlink overwrite is refused and symlink into virtual fs is rejected.
        std::fs::create_dir_all(base.join("proc")).unwrap();
        std::fs::write(base.join("etc/real.conf"), "keep").unwrap();
        std::os::unix::fs::symlink(base.join("etc/real.conf"), base.join("etc/link.conf")).unwrap();
        let sym_write = run_root_action_in_base(
            base,
            UserFsAction::Write {
                path: "etc/link.conf".into(),
                content: "clobber".into(),
                expected_sha256: None,
                create_only: false,
            },
        );
        assert!(!sym_write.ok && sym_write.code == codes::BAD_REQUEST);

        std::os::unix::fs::symlink(base.join("proc"), base.join("etc/proc-link")).unwrap();
        let virt_write = run_root_action_in_base(
            base,
            UserFsAction::Write {
                path: "etc/proc-link/sysrq".into(),
                content: "b".into(),
                expected_sha256: None,
                create_only: false,
            },
        );
        assert!(!virt_write.ok && virt_write.code == codes::BAD_REQUEST);

        // Normalized self-rename / self-copy and existing-target rename are refused.
        let same_ren = run_root_action_in_base(
            base,
            UserFsAction::Rename {
                from: "./etc/real.conf".into(),
                to: "etc/real.conf".into(),
            },
        );
        assert!(!same_ren.ok && same_ren.code == codes::BAD_REQUEST);
        let same_copy = run_root_action_in_base(
            base,
            UserFsAction::Copy {
                from: "./etc/real.conf".into(),
                to: "etc/real.conf".into(),
            },
        );
        assert!(!same_copy.ok && same_copy.code == codes::BAD_REQUEST);
        std::fs::write(base.join("etc/other.conf"), "other").unwrap();
        let clobber_ren = run_root_action_in_base(
            base,
            UserFsAction::Rename {
                from: "etc/real.conf".into(),
                to: "etc/other.conf".into(),
            },
        );
        assert!(!clobber_ren.ok && clobber_ren.code == codes::FILE_EXISTS);

        // Write with expected_sha256 on a symlink fails with EDIT_CONFLICT without following symlink.
        let expected = sha256_hex(b"keep");
        let sym_hash_write = run_root_action_in_base(
            base,
            UserFsAction::Write {
                path: "etc/link.conf".into(),
                content: "updated".into(),
                expected_sha256: Some(expected),
                create_only: false,
            },
        );
        assert!(!sym_hash_write.ok && sym_hash_write.code == codes::EDIT_CONFLICT);
    }

    #[test]
    fn home_rename_and_write_enforce_normalization_noreplace_and_nofollow() {
        let tmp = tempfile::tempdir().unwrap();
        let dir =
            cap_std::fs::Dir::open_ambient_dir(tmp.path(), cap_std::ambient_authority()).unwrap();
        std::fs::write(tmp.path().join("a.txt"), "alpha").unwrap();
        std::fs::write(tmp.path().join("b.txt"), "beta").unwrap();
        std::os::unix::fs::symlink(tmp.path().join("a.txt"), tmp.path().join("link.txt")).unwrap();

        let same_ren = run_action_in_dir(
            &dir,
            tmp.path(),
            UserFsAction::Rename {
                from: "./a.txt".into(),
                to: "a.txt".into(),
            },
        );
        assert!(!same_ren.ok && same_ren.code == codes::BAD_REQUEST);

        let clobber = run_action_in_dir(
            &dir,
            tmp.path(),
            UserFsAction::Rename {
                from: "a.txt".into(),
                to: "b.txt".into(),
            },
        );
        assert!(!clobber.ok && clobber.code == codes::FILE_EXISTS);
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("b.txt")).unwrap(),
            "beta"
        );

        let sym_write = run_action_in_dir(
            &dir,
            tmp.path(),
            UserFsAction::Write {
                path: "link.txt".into(),
                content: "clobber".into(),
                expected_sha256: Some(sha256_hex(b"alpha")),
                create_only: false,
            },
        );
        assert!(!sym_write.ok && sym_write.code == codes::EDIT_CONFLICT);
    }
}
