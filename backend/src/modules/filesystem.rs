use crate::error::{ApiJson, ApiQuery};
use crate::{
    app::AppState,
    auth::{self, Auth},
    error::{ApiError, ApiResult},
    helper,
};
use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use cap_std::fs::{OpenOptions, OpenOptionsExt};
use linuxpilot_shared::{FileScope, HelperRequest, UserFsAction, base64_decode, base64_encode};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    ffi::{CString, OsStr},
    io::{Read, Write},
    os::{
        fd::{AsFd, AsRawFd},
        unix::ffi::OsStrExt,
    },
    path::{Component, Path},
    process::Stdio,
};
use tokio::{io::AsyncReadExt, process::Command};
const MAX_TEXT_BYTES: usize = 1024 * 1024;
const MAX_BINARY_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_REVISION_BYTES: usize = 1024 * 1024;
pub const MAX_REVISIONS_PER_PATH: usize = 10;
pub const MAX_TOTAL_REVISION_BYTES: usize = 64 * 1024 * 1024;
pub fn validate(path: &str) -> ApiResult<()> {
    if path.len() > 4096
        || path.contains('\0')
        || Path::new(path)
            .components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(ApiError::bad(
            "Use a relative path within the configured file root",
        ));
    }
    Ok(())
}
pub fn normalize_relative_path(path: &str) -> ApiResult<String> {
    if path.is_empty() {
        return Err(ApiError::bad(
            "Use a relative path within the configured file root",
        ));
    }
    validate(path)?;
    let parts: Vec<String> = Path::new(path)
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            Component::CurDir => None,
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        Ok(".".to_string())
    } else {
        Ok(parts.join("/"))
    }
}
pub fn read_revision_candidate(parent: &cap_std::fs::Dir, name: &OsStr) -> Option<Vec<u8>> {
    use cap_std::fs::MetadataExt;
    let file = parent
        .open_with(
            name,
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK),
        )
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file()
        || meta.is_symlink()
        || meta.nlink() != 1
        || meta.len() > MAX_REVISION_BYTES as u64
    {
        return None;
    }
    let mut data = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_REVISION_BYTES as u64 + 1)
        .read_to_end(&mut data)
        .ok()?;
    (data.len() <= MAX_REVISION_BYTES).then_some(data)
}
async fn record_revision(
    db: &sqlx::SqlitePool,
    path: &str,
    actor: &str,
    action: &str,
    bytes: &[u8],
) -> ApiResult<()> {
    let norm_path = normalize_relative_path(path)?;
    let sha256 = sha256_hex(bytes);
    let size = bytes.len() as i64;
    let created_at = crate::database::now();

    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query(
        "INSERT INTO file_revisions(path, sha256, size, actor, action, content, created_at)
         VALUES(?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&norm_path)
    .bind(&sha256)
    .bind(size)
    .bind(actor)
    .bind(action)
    .bind(bytes)
    .bind(created_at)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "DELETE FROM file_revisions
         WHERE path = ?
           AND id NOT IN (
               SELECT id FROM file_revisions
               WHERE path = ?
               ORDER BY id DESC
               LIMIT ?
           )",
    )
    .bind(&norm_path)
    .bind(&norm_path)
    .bind(MAX_REVISIONS_PER_PATH as i64)
    .execute(&mut *tx)
    .await?;

    let mut total: i64 = sqlx::query_scalar("SELECT COALESCE(SUM(size), 0) FROM file_revisions")
        .fetch_one(&mut *tx)
        .await?;
    if total > MAX_TOTAL_REVISION_BYTES as i64 {
        let rows = sqlx::query("SELECT id, size FROM file_revisions ORDER BY id ASC")
            .fetch_all(&mut *tx)
            .await?;
        let mut cutoff_id: Option<i64> = None;
        for row in rows {
            if total <= MAX_TOTAL_REVISION_BYTES as i64 {
                break;
            }
            let row_id: i64 = sqlx::Row::get(&row, "id");
            let row_size: i64 = sqlx::Row::get(&row, "size");
            total -= row_size;
            cutoff_id = Some(row_id);
        }
        if let Some(max_id) = cutoff_id {
            sqlx::query("DELETE FROM file_revisions WHERE id <= ?")
                .bind(max_id)
                .execute(&mut *tx)
                .await?;
        }
    }

    tx.commit().await?;
    Ok(())
}
fn map_revision_meta_rows(rows: Vec<sqlx::sqlite::SqliteRow>) -> Vec<Value> {
    rows.into_iter()
        .map(|row| {
            json!({
                "id": sqlx::Row::get::<i64, _>(&row, "id"),
                "path": sqlx::Row::get::<String, _>(&row, "path"),
                "sha256": sqlx::Row::get::<String, _>(&row, "sha256"),
                "size": sqlx::Row::get::<i64, _>(&row, "size"),
                "actor": sqlx::Row::get::<String, _>(&row, "actor"),
                "action": sqlx::Row::get::<String, _>(&row, "action"),
                "created_at": sqlx::Row::get::<i64, _>(&row, "created_at"),
            })
        })
        .collect()
}
fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn conflict(code: &'static str, message: impl Into<String>) -> ApiError {
    ApiError(StatusCode::CONFLICT, code, message.into())
}
fn split_parent_and_name<'a>(
    s: &AppState,
    rel: &'a str,
) -> ApiResult<(cap_std::fs::Dir, &'a OsStr)> {
    validate(rel)?;
    let path = Path::new(rel);
    let name = path
        .file_name()
        .ok_or_else(|| ApiError::bad("A file or directory name is required"))?;
    let parent = s.files.open_dir(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?;
    Ok((parent, name))
}
fn open_regular_bytes(
    dir: &cap_std::fs::Dir,
    name: &OsStr,
    max_bytes: usize,
    nofollow: bool,
) -> ApiResult<Vec<u8>> {
    // Nonblocking open prevents FIFOs and device nodes from hanging a request.
    let mut flags = libc::O_NONBLOCK;
    if nofollow {
        flags |= libc::O_NOFOLLOW;
    }
    let f = dir.open_with(name, OpenOptions::new().read(true).custom_flags(flags))?;
    if !f.metadata()?.is_file() {
        return Err(ApiError::bad("Only regular files are supported"));
    }
    let mut data = Vec::new();
    f.take(max_bytes as u64 + 1).read_to_end(&mut data)?;
    if data.len() > max_bytes {
        return Err(ApiError::bad(format!(
            "File exceeds the {} MiB limit",
            max_bytes / (1024 * 1024)
        )));
    }
    Ok(data)
}
fn atomic_write_bytes(parent: &cap_std::fs::Dir, name: &OsStr, data: &[u8]) -> std::io::Result<()> {
    atomic_write_with(parent, name, data, |_| Ok(()))
}
/// Writes a new inode next to `name`, lets `prepare` set its metadata, and
/// renames it over `name` within the same directory capability. Replacing a
/// symlink replaces the link itself; it cannot follow it out of the root.
fn atomic_write_with(
    parent: &cap_std::fs::Dir,
    name: &OsStr,
    data: &[u8],
    prepare: impl FnOnce(&cap_std::fs::File) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let temp = format!(".linuxpilot-{}", uuid::Uuid::new_v4());
    let mut file = parent.open_with(
        &temp,
        OpenOptions::new().write(true).create_new(true).mode(0o600),
    )?;
    let result = (|| -> std::io::Result<()> {
        file.write_all(data)?;
        prepare(&file)?;
        file.sync_all()?;
        parent.rename(&temp, parent, name)?;
        parent
            .open_with(
                ".",
                OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECTORY),
            )?
            .sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = parent.remove_file(&temp);
    }
    result
}
const ACCESS_ACL: &std::ffi::CStr = c"system.posix_acl_access";
/// The raw access ACL of an open file, if it has one.
fn read_access_acl(fd: i32) -> Option<Vec<u8>> {
    // SAFETY: a null buffer of size 0 asks for the attribute's size only.
    let size = unsafe { libc::fgetxattr(fd, ACCESS_ACL.as_ptr(), std::ptr::null_mut(), 0) };
    if size <= 0 {
        return None;
    }
    let mut value = vec![0u8; size as usize];
    // SAFETY: the buffer holds `value.len()` bytes.
    let read = unsafe {
        libc::fgetxattr(
            fd,
            ACCESS_ACL.as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    (read > 0).then(|| {
        value.truncate(read as usize);
        value
    })
}
fn os_result(code: i32) -> std::io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}
/// What replacing a regular file must keep: what an administrator set on it
/// with the permission editors.
struct Kept {
    mode: u32,
    uid: u32,
    gid: u32,
    acl: Option<Vec<u8>>,
}
/// Writes `data` to `name`. A new file is written atomically with mode 0600.
/// Symlinks and non-regular files are refused consistently with home/root
/// scopes. An existing regular file keeps its permission bits, owner, group and
/// access ACL: it is replaced atomically when LinuxPilot owns it and can keep
/// its group, and otherwise written in place (refusing hard-linked files),
/// which needs write access to the file itself.
fn write_preserving(parent: &cap_std::fs::Dir, name: &OsStr, data: &[u8]) -> ApiResult<()> {
    use cap_std::fs::MetadataExt;
    let meta = match parent.symlink_metadata(name) {
        Ok(m) if m.is_symlink() => {
            return Err(ApiError::bad("Refusing to overwrite a symbolic link"));
        }
        Ok(m) if m.is_file() => m,
        Ok(_) => return Err(ApiError::bad("Only regular files are supported")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(atomic_write_bytes(parent, name, data)?);
        }
        Err(e) => return Err(e.into()),
    };
    let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
    let acl_read = match parent.open_with(name, OpenOptions::new().read(true).custom_flags(flags)) {
        Ok(f) => Some(read_access_acl(f.as_raw_fd())),
        // If we cannot open the file for reading (e.g. mode 0200), we cannot
        // inspect any extended POSIX ACL; fall back to in-place write so the
        // existing inode and its ACL stay intact instead of being wiped.
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => None,
        Err(_) => Some(None),
    };
    let can_atomic_replace = acl_read.is_some();
    let kept = Kept {
        // Special bits are never carried over to new content.
        mode: meta.mode() & 0o777,
        uid: meta.uid(),
        gid: meta.gid(),
        acl: acl_read.flatten(),
    };
    // SAFETY: geteuid has no preconditions.
    if kept.uid == unsafe { libc::geteuid() } && can_atomic_replace {
        let replaced = atomic_write_with(parent, name, data, |temp| {
            let fd = temp.as_raw_fd();
            // SAFETY: fd is an open file this process owns; -1 keeps the owner.
            os_result(unsafe { libc::fchown(fd, u32::MAX, kept.gid) })?;
            os_result(unsafe { libc::fchmod(fd, kept.mode) })?;
            if let Some(acl) = &kept.acl {
                // SAFETY: the value buffer holds acl.len() bytes.
                os_result(unsafe {
                    libc::fsetxattr(fd, ACCESS_ACL.as_ptr(), acl.as_ptr().cast(), acl.len(), 0)
                })?;
            }
            Ok(())
        });
        match replaced {
            Ok(()) => return Ok(()),
            // Group cannot be kept or parent directory is not writable: write in place instead.
            Err(e) if matches!(e.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)) => {}
            Err(e) => return Err(e.into()),
        }
    }
    if meta.nlink() > 1 {
        return Err(ApiError::bad(
            "Refusing in-place overwrite of a hard-linked file owned by another account",
        ));
    }
    let mut file = parent
        .open_with(name, OpenOptions::new().write(true).custom_flags(flags))
        .map_err(|_| {
            ApiError(
                StatusCode::FORBIDDEN,
                "not_writable",
                "LinuxPilot cannot save this file without changing its owner: it belongs to \
                 another account and does not grant LinuxPilot write access."
                    .into(),
            )
        })?;
    if !file.metadata()?.is_file() {
        return Err(ApiError::bad("Only regular files are supported"));
    }
    file.write_all(data)?;
    file.set_len(data.len() as u64)?;
    file.sync_all()?;
    Ok(())
}
#[derive(Deserialize)]
pub struct PathQuery {
    #[serde(default = "dot")]
    pub path: String,
    #[serde(default)]
    pub scope: FileScope,
}
fn dot() -> String {
    ".".into()
}
async fn call_userfs(s: &AppState, a: &Auth, action: UserFsAction) -> ApiResult<Value> {
    let token = a.admin_token()?;
    let result = helper::call(s, HelperRequest::UserFs { token, action }).await;
    if matches!(&result, Err(e) if e.1 == "admin_session_invalid") {
        auth::forget_admin(s, &a.session_hash);
    }
    Ok(result?.data.unwrap_or_else(|| json!({})))
}
async fn call_rootfs(s: &AppState, a: &Auth, action: UserFsAction) -> ApiResult<Value> {
    if a.uid != 0 || a.username != "root" {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "forbidden",
            "System root filesystem access is only available when signed in as root".into(),
        ));
    }
    let token = a.admin_token()?;
    let result = helper::call(s, HelperRequest::RootFs { token, action }).await;
    if matches!(&result, Err(e) if e.1 == "admin_session_invalid") {
        auth::forget_admin(s, &a.session_hash);
    }
    Ok(result?.data.unwrap_or_else(|| json!({})))
}
async fn call_scoped_helper(
    s: &AppState,
    a: &Auth,
    scope: FileScope,
    action: UserFsAction,
) -> ApiResult<Value> {
    match scope {
        FileScope::Home => call_userfs(s, a, action).await,
        FileScope::Root => call_rootfs(s, a, action).await,
        FileScope::Managed => Err(ApiError::bad(
            "Unexpected helper dispatch for managed scope",
        )),
    }
}
pub async fn list(
    State(s): State<AppState>,
    a: Auth,
    ApiQuery(q): ApiQuery<PathQuery>,
) -> ApiResult<Json<Value>> {
    a.require("files.read")?;
    validate(&q.path)?;
    if matches!(q.scope, FileScope::Home | FileScope::Root) {
        return Ok(Json(
            call_scoped_helper(&s, &a, q.scope, UserFsAction::List { path: q.path }).await?,
        ));
    }
    let dir_rel = if q.path.is_empty() { "." } else { &q.path };
    let dir = s.files.open_dir(dir_rel)?;
    let mut items = Vec::new();
    for entry in dir.entries()?.take(2001) {
        let Ok(e) = entry else {
            continue;
        };
        let Ok(m) = e.metadata() else {
            continue;
        };
        use cap_std::fs::MetadataExt;
        items.push(json!({"name":e.file_name().to_string_lossy(),"directory":m.is_dir(),"symlink":m.is_symlink(),"size":m.len(),"mode":format!("{:04o}",m.mode()&0o7777),"uid":m.uid(),"gid":m.gid(),"modified":m.mtime()}));
    }
    let truncated = items.len() > 2000;
    items.truncate(2000);
    items.sort_by_key(|v| {
        (
            v["directory"] != true,
            v["name"].as_str().unwrap_or("").to_lowercase(),
        )
    });
    Ok(Json(
        json!({"path":q.path,"root":s.config.file_root,"scope":"managed","entries":items,"truncated":truncated}),
    ))
}
pub async fn read(
    State(s): State<AppState>,
    a: Auth,
    ApiQuery(q): ApiQuery<PathQuery>,
) -> ApiResult<Json<Value>> {
    a.require("files.read")?;
    if matches!(q.scope, FileScope::Home | FileScope::Root) {
        validate(&q.path)?;
        return Ok(Json(
            call_scoped_helper(&s, &a, q.scope, UserFsAction::Read { path: q.path }).await?,
        ));
    }
    let (parent, name) = split_parent_and_name(&s, &q.path)?;
    let data = open_regular_bytes(&parent, name, MAX_TEXT_BYTES, false)?;
    let sha256 = sha256_hex(&data);
    let text = String::from_utf8(data).map_err(|_| ApiError::bad("This file is not UTF-8 text"))?;
    Ok(Json(json!({"path":q.path,"content":text,"sha256":sha256})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteFile {
    pub path: String,
    pub content: String,
    pub confirmed: bool,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub create_only: bool,
    #[serde(default)]
    pub scope: FileScope,
}
pub async fn write(
    State(s): State<AppState>,
    a: Auth,
    ApiJson(body): ApiJson<WriteFile>,
) -> ApiResult<Json<Value>> {
    a.require("files.write")?;
    if !body.confirmed || body.content.len() > MAX_TEXT_BYTES {
        return Err(ApiError::bad("Confirm the write; maximum size is 1 MiB"));
    }
    if matches!(body.scope, FileScope::Home | FileScope::Root) {
        validate(&body.path)?;
        let res = call_scoped_helper(
            &s,
            &a,
            body.scope,
            UserFsAction::Write {
                path: body.path.clone(),
                content: body.content,
                expected_sha256: body.expected_sha256,
                create_only: body.create_only,
            },
        )
        .await?;
        s.audit(
            Some(&a.username),
            "files.write",
            &format!("{}:{}", body.scope.as_str(), body.path),
            "success",
        )
        .await?;
        return Ok(Json(res));
    }
    let norm_path = normalize_relative_path(&body.path)?;
    let (parent, name) = split_parent_and_name(&s, &norm_path)?;
    if body.create_only && parent.symlink_metadata(name).is_ok() {
        return Err(conflict(
            "file_exists",
            "A file or directory already exists at this path",
        ));
    }
    if let Some(expected) = &body.expected_sha256 {
        let current = open_regular_bytes(&parent, name, MAX_TEXT_BYTES, true).map_err(|_| {
            conflict(
                "edit_conflict",
                "The target changed or was removed on disk. Reload before saving.",
            )
        })?;
        if sha256_hex(&current) != *expected {
            return Err(conflict(
                "edit_conflict",
                "The file was modified on disk since you opened it. Reload before saving.",
            ));
        }
    }
    let pre_bytes = read_revision_candidate(&parent, name);
    write_preserving(&parent, name, body.content.as_bytes())?;
    if let Some(bytes) = pre_bytes {
        record_revision(&s.db, &norm_path, &a.username, "edit", &bytes).await?;
    }
    s.audit(Some(&a.username), "files.write", &norm_path, "success")
        .await?;
    Ok(Json(
        json!({"ok":true,"sha256":sha256_hex(body.content.as_bytes())}),
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewDirectory {
    pub path: String,
    #[serde(default)]
    pub scope: FileScope,
}
pub async fn mkdir(
    State(s): State<AppState>,
    a: Auth,
    ApiJson(body): ApiJson<NewDirectory>,
) -> ApiResult<Json<Value>> {
    a.require("files.write")?;
    validate(&body.path)?;
    if matches!(body.scope, FileScope::Home | FileScope::Root) {
        let res = call_scoped_helper(
            &s,
            &a,
            body.scope,
            UserFsAction::Mkdir {
                path: body.path.clone(),
            },
        )
        .await?;
        s.audit(
            Some(&a.username),
            "files.mkdir",
            &format!("{}:{}", body.scope.as_str(), body.path),
            "success",
        )
        .await?;
        return Ok(Json(res));
    }
    let norm_path = normalize_relative_path(&body.path)?;
    if norm_path == "." {
        return Err(ApiError::bad("A directory name is required"));
    }
    s.files.create_dir(&norm_path)?;
    s.audit(Some(&a.username), "files.mkdir", &norm_path, "success")
        .await?;
    Ok(Json(json!({"ok":true})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MoveOrCopy {
    pub from: String,
    pub to: String,
    pub confirmed: bool,
    #[serde(default)]
    pub scope: FileScope,
}
fn rename_noreplace(
    from_parent: &cap_std::fs::Dir,
    from_name: &OsStr,
    to_parent: &cap_std::fs::Dir,
    to_name: &OsStr,
) -> ApiResult<()> {
    let from_c = CString::new(from_name.as_bytes()).map_err(|_| ApiError::bad("Invalid path"))?;
    let to_c = CString::new(to_name.as_bytes()).map_err(|_| ApiError::bad("Invalid path"))?;
    // SAFETY: Both descriptors are valid open directory FDs and both names are NUL-terminated.
    let rc = unsafe {
        libc::renameat2(
            from_parent.as_fd().as_raw_fd(),
            from_c.as_ptr(),
            to_parent.as_fd().as_raw_fd(),
            to_c.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::EEXIST) => Err(conflict(
            "file_exists",
            "Destination already exists inside the file root",
        )),
        Some(libc::ENOSYS | libc::EINVAL) => {
            if to_parent.symlink_metadata(to_name).is_ok() {
                return Err(conflict(
                    "file_exists",
                    "Destination already exists inside the file root",
                ));
            }
            from_parent.rename(from_name, to_parent, to_name)?;
            Ok(())
        }
        _ => Err(err.into()),
    }
}
pub async fn rename_entry(
    State(s): State<AppState>,
    a: Auth,
    ApiJson(body): ApiJson<MoveOrCopy>,
) -> ApiResult<Json<Value>> {
    a.require("files.write")?;
    let norm_from = normalize_relative_path(&body.from)?;
    let norm_to = normalize_relative_path(&body.to)?;
    if !body.confirmed || norm_from == norm_to {
        return Err(ApiError::bad(
            "Confirm the rename or move with distinct source and target paths",
        ));
    }
    if matches!(body.scope, FileScope::Home | FileScope::Root) {
        let res = call_scoped_helper(
            &s,
            &a,
            body.scope,
            UserFsAction::Rename {
                from: norm_from.clone(),
                to: norm_to.clone(),
            },
        )
        .await?;
        s.audit(
            Some(&a.username),
            "files.rename",
            &format!("{}:{} -> {}", body.scope.as_str(), norm_from, norm_to),
            "success",
        )
        .await?;
        return Ok(Json(res));
    }
    let (from_parent, from_name) = split_parent_and_name(&s, &norm_from)?;
    let (to_parent, to_name) = split_parent_and_name(&s, &norm_to)?;
    from_parent.symlink_metadata(from_name)?;
    rename_noreplace(&from_parent, from_name, &to_parent, to_name)?;
    s.audit(
        Some(&a.username),
        "files.rename",
        &format!("{norm_from} -> {norm_to}"),
        "success",
    )
    .await?;
    Ok(Json(json!({"ok":true})))
}
pub async fn copy_entry(
    State(s): State<AppState>,
    a: Auth,
    ApiJson(body): ApiJson<MoveOrCopy>,
) -> ApiResult<Json<Value>> {
    a.require("files.write")?;
    let norm_from = normalize_relative_path(&body.from)?;
    let norm_to = normalize_relative_path(&body.to)?;
    if !body.confirmed || norm_from == norm_to {
        return Err(ApiError::bad(
            "Confirm the copy with distinct source and target paths",
        ));
    }
    if matches!(body.scope, FileScope::Home | FileScope::Root) {
        let res = call_scoped_helper(
            &s,
            &a,
            body.scope,
            UserFsAction::Copy {
                from: norm_from.clone(),
                to: norm_to.clone(),
            },
        )
        .await?;
        s.audit(
            Some(&a.username),
            "files.copy",
            &format!("{}:{} -> {}", body.scope.as_str(), norm_from, norm_to),
            "success",
        )
        .await?;
        return Ok(Json(res));
    }
    let (from_parent, from_name) = split_parent_and_name(&s, &norm_from)?;
    let (to_parent, to_name) = split_parent_and_name(&s, &norm_to)?;
    if to_parent.symlink_metadata(to_name).is_ok() {
        return Err(conflict(
            "file_exists",
            "Destination already exists inside the file root",
        ));
    }
    let data = open_regular_bytes(&from_parent, from_name, MAX_BINARY_BYTES, true)?;
    atomic_write_bytes(&to_parent, to_name, &data)?;
    s.audit(
        Some(&a.username),
        "files.copy",
        &format!("{norm_from} -> {norm_to}"),
        "success",
    )
    .await?;
    Ok(Json(json!({"ok":true})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteEntry {
    pub path: String,
    pub confirmed: bool,
    #[serde(default)]
    pub scope: FileScope,
}
pub async fn delete_entry(
    State(s): State<AppState>,
    a: Auth,
    ApiJson(body): ApiJson<DeleteEntry>,
) -> ApiResult<Json<Value>> {
    a.require("files.write")?;
    if !body.confirmed {
        return Err(ApiError::bad("Explicit confirmation is required"));
    }
    if matches!(body.scope, FileScope::Home | FileScope::Root) {
        validate(&body.path)?;
        let res = call_scoped_helper(
            &s,
            &a,
            body.scope,
            UserFsAction::Delete {
                path: body.path.clone(),
            },
        )
        .await?;
        s.audit(
            Some(&a.username),
            "files.delete",
            &format!("{}:{}", body.scope.as_str(), body.path),
            "success",
        )
        .await?;
        return Ok(Json(res));
    }
    let norm_path = normalize_relative_path(&body.path)?;
    let (parent, name) = split_parent_and_name(&s, &norm_path)?;
    let meta = parent.symlink_metadata(name)?;
    if meta.is_dir() {
        parent.remove_dir(name)?;
    } else {
        let pre_bytes = read_revision_candidate(&parent, name);
        parent.remove_file(name)?;
        if let Some(bytes) = pre_bytes {
            record_revision(&s.db, &norm_path, &a.username, "delete", &bytes).await?;
        }
    }
    s.audit(Some(&a.username), "files.delete", &norm_path, "success")
        .await?;
    Ok(Json(json!({"ok":true})))
}
pub async fn download(
    State(s): State<AppState>,
    a: Auth,
    ApiQuery(q): ApiQuery<PathQuery>,
) -> ApiResult<Response> {
    a.require("files.read")?;
    let (raw_name, data) = if matches!(q.scope, FileScope::Home | FileScope::Root) {
        validate(&q.path)?;
        let res =
            call_scoped_helper(&s, &a, q.scope, UserFsAction::Download { path: q.path }).await?;
        let name = res["name"].as_str().unwrap_or("download").to_string();
        let bytes = res["data_b64"]
            .as_str()
            .and_then(base64_decode)
            .ok_or_else(|| ApiError::bad("Invalid file download payload"))?;
        (name, bytes)
    } else {
        let (parent, name) = split_parent_and_name(&s, &q.path)?;
        let bytes = open_regular_bytes(&parent, name, MAX_BINARY_BYTES, true)?;
        (name.to_string_lossy().into_owned(), bytes)
    };
    let safe_name: String = raw_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let filename = if safe_name.is_empty() {
        "download".to_string()
    } else {
        safe_name
    };
    let mut response = data.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        "application/octet-stream".parse().unwrap(),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        format!("attachment; filename=\"{filename}\"")
            .parse()
            .unwrap(),
    );
    Ok(response)
}
#[derive(Deserialize)]
pub struct UploadQuery {
    pub path: String,
    #[serde(default)]
    pub confirmed: bool,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub scope: FileScope,
}
pub async fn upload(
    State(s): State<AppState>,
    a: Auth,
    ApiQuery(q): ApiQuery<UploadQuery>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    a.require("files.write")?;
    if !q.confirmed || body.len() > MAX_TEXT_BYTES {
        return Err(ApiError::bad("Confirm the upload; maximum size is 1 MiB"));
    }
    if matches!(q.scope, FileScope::Home | FileScope::Root) {
        validate(&q.path)?;
        let res = call_scoped_helper(
            &s,
            &a,
            q.scope,
            UserFsAction::Upload {
                path: q.path.clone(),
                data_b64: base64_encode(&body),
                overwrite: q.overwrite,
            },
        )
        .await?;
        s.audit(
            Some(&a.username),
            "files.upload",
            &format!("{}:{}", q.scope.as_str(), q.path),
            "success",
        )
        .await?;
        return Ok(Json(res));
    }
    let norm_path = normalize_relative_path(&q.path)?;
    let (parent, name) = split_parent_and_name(&s, &norm_path)?;
    if !q.overwrite && parent.symlink_metadata(name).is_ok() {
        return Err(conflict(
            "file_exists",
            "Destination already exists; confirm overwrite to replace it",
        ));
    }
    let pre_bytes = if q.overwrite {
        read_revision_candidate(&parent, name)
    } else {
        None
    };
    write_preserving(&parent, name, &body)?;
    if let Some(bytes) = pre_bytes {
        record_revision(&s.db, &norm_path, &a.username, "upload", &bytes).await?;
    }
    s.audit(Some(&a.username), "files.upload", &norm_path, "success")
        .await?;
    Ok(Json(
        json!({"ok":true,"size":body.len(),"sha256":sha256_hex(&body)}),
    ))
}
pub fn parse_getfacl_output(raw: &str) -> Vec<Value> {
    raw.lines()
        .filter_map(|line| {
            // Strip inline `#effective:...` comments so masked ACL entries are preserved.
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                return None;
            }
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() != 3 {
                return None;
            }
            let subject_type = match parts[0] {
                "user" => "user",
                "group" => "group",
                "mask" => "mask",
                "other" => "other",
                _ => return None,
            };
            let subject = if parts[1].is_empty() {
                Value::Null
            } else {
                Value::String(parts[1].to_string())
            };
            let perm = parts[2].as_bytes();
            if perm.len() < 3 {
                return None;
            }
            Some(json!({
                "subject_type": subject_type,
                "subject": subject,
                "read": perm[0] == b'r',
                "write": perm[1] == b'w',
                "execute": perm[2] == b'x',
            }))
        })
        .collect()
}
#[derive(Deserialize)]
pub struct RevisionsQuery {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub dir: Option<String>,
    #[serde(default)]
    pub scope: FileScope,
}
pub async fn revisions(
    State(s): State<AppState>,
    a: Auth,
    ApiQuery(q): ApiQuery<RevisionsQuery>,
) -> ApiResult<Json<Value>> {
    a.require("files.read")?;
    if q.scope != FileScope::Managed {
        return Err(ApiError::bad(
            "File revision history is only available in the managed server directory",
        ));
    }
    let requested_path = match q.path.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        Some(p) => Some(normalize_relative_path(p)?),
        None => None,
    };
    let requested_dir = match q.dir.as_deref().map(str::trim).filter(|d| !d.is_empty()) {
        Some(d) => Some(normalize_relative_path(d)?),
        None => None,
    };

    if let Some(norm_path) = requested_path.as_deref().filter(|p| *p != ".") {
        let rows = sqlx::query(
            "SELECT id, path, sha256, size, actor, action, created_at
             FROM file_revisions
             WHERE path = ?
             ORDER BY id DESC
             LIMIT 50",
        )
        .bind(norm_path)
        .fetch_all(&s.db)
        .await?;
        return Ok(Json(json!({
            "path": norm_path,
            "dir": requested_dir,
            "revisions": map_revision_meta_rows(rows),
        })));
    }

    let norm_dir = requested_dir.unwrap_or_else(|| ".".to_string());
    let rows = if norm_dir == "." {
        sqlx::query(
            "SELECT id, path, sha256, size, actor, action, created_at
             FROM file_revisions
             ORDER BY id DESC
             LIMIT 50",
        )
        .fetch_all(&s.db)
        .await?
    } else {
        sqlx::query(
            "SELECT id, path, sha256, size, actor, action, created_at
             FROM file_revisions
             WHERE substr(path, 1, length(?) + 1) = ? || '/'
             ORDER BY id DESC
             LIMIT 50",
        )
        .bind(&norm_dir)
        .bind(&norm_dir)
        .fetch_all(&s.db)
        .await?
    };
    Ok(Json(json!({
        "path": Value::Null,
        "dir": norm_dir,
        "revisions": map_revision_meta_rows(rows),
    })))
}
pub async fn revision_detail(
    State(s): State<AppState>,
    a: Auth,
    axum::extract::Path(id): axum::extract::Path<i64>,
) -> ApiResult<Json<Value>> {
    a.require("files.read")?;
    let row = sqlx::query(
        "SELECT id, path, sha256, size, actor, action, content, created_at
         FROM file_revisions
         WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&s.db)
    .await?
    .ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            "not_found",
            "File revision not found".into(),
        )
    })?;
    let bytes: Vec<u8> = sqlx::Row::get(&row, "content");
    let (is_utf8, content) = match String::from_utf8(bytes) {
        Ok(text) => (true, Some(text)),
        Err(_) => (false, None),
    };
    Ok(Json(json!({
        "id": sqlx::Row::get::<i64, _>(&row, "id"),
        "path": sqlx::Row::get::<String, _>(&row, "path"),
        "sha256": sqlx::Row::get::<String, _>(&row, "sha256"),
        "size": sqlx::Row::get::<i64, _>(&row, "size"),
        "actor": sqlx::Row::get::<String, _>(&row, "actor"),
        "action": sqlx::Row::get::<String, _>(&row, "action"),
        "created_at": sqlx::Row::get::<i64, _>(&row, "created_at"),
        "is_utf8": is_utf8,
        "content": content,
    })))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreRevision {
    pub confirmed: bool,
    #[serde(default)]
    pub expected_sha256: Option<String>,
}
pub async fn restore_revision(
    State(s): State<AppState>,
    a: Auth,
    axum::extract::Path(id): axum::extract::Path<i64>,
    ApiJson(body): ApiJson<RestoreRevision>,
) -> ApiResult<Json<Value>> {
    a.require("files.write")?;
    if !body.confirmed {
        return Err(ApiError::bad("Explicit confirmation is required"));
    }
    let row = sqlx::query("SELECT id, path, content FROM file_revisions WHERE id = ?")
        .bind(id)
        .fetch_optional(&s.db)
        .await?
        .ok_or_else(|| {
            ApiError(
                StatusCode::NOT_FOUND,
                "not_found",
                "File revision not found".into(),
            )
        })?;
    let stored_path: String = sqlx::Row::get(&row, "path");
    let content: Vec<u8> = sqlx::Row::get(&row, "content");
    let norm_path = normalize_relative_path(&stored_path)?;
    let (parent, name) = split_parent_and_name(&s, &norm_path)?;

    if let Ok(meta) = parent.symlink_metadata(name) {
        if meta.is_symlink() {
            return Err(conflict(
                "invalid_target",
                "Refusing to restore a revision over a symbolic link",
            ));
        }
        if meta.is_dir() {
            return Err(conflict(
                "invalid_target",
                "Refusing to restore a revision over an existing directory",
            ));
        }
    }

    if let Some(expected) = &body.expected_sha256 {
        let current = open_regular_bytes(&parent, name, MAX_TEXT_BYTES, true).map_err(|_| {
            conflict(
                "edit_conflict",
                "The target changed or was removed on disk. Reload before restoring.",
            )
        })?;
        if sha256_hex(&current) != *expected {
            return Err(conflict(
                "edit_conflict",
                "The file was modified on disk since you opened it. Reload before restoring.",
            ));
        }
    }

    let pre_bytes = read_revision_candidate(&parent, name);
    write_preserving(&parent, name, &content)?;
    if let Some(bytes) = pre_bytes {
        record_revision(&s.db, &norm_path, &a.username, "restore", &bytes).await?;
    }
    s.audit(
        Some(&a.username),
        "files.revision_restore",
        &norm_path,
        "success",
    )
    .await?;
    Ok(Json(json!({
        "ok": true,
        "path": norm_path,
        "sha256": sha256_hex(&content),
        "size": content.len(),
    })))
}
pub async fn acl(
    State(s): State<AppState>,
    a: Auth,
    ApiQuery(q): ApiQuery<PathQuery>,
) -> ApiResult<Json<Value>> {
    a.require("files.read")?;
    if q.scope != FileScope::Managed {
        return Err(ApiError::bad(
            "POSIX ACL inspection is only available in the managed server directory",
        ));
    }
    if !Path::new("/usr/bin/getfacl").is_file() {
        return Err(ApiError::unsupported(
            "Required OS tool /usr/bin/getfacl is not installed",
        ));
    }
    let norm_path = normalize_relative_path(&q.path)?;
    use cap_std::fs::MetadataExt;
    let file = if norm_path == "." {
        let dir_fd = s.files.open_with(
            ".",
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW),
        )?;
        let meta = dir_fd.metadata()?;
        if !meta.is_dir() {
            return Err(ApiError::bad(
                "Only regular single-link files and directories support ACL inspection",
            ));
        }
        dir_fd
    } else {
        let (parent, name) = split_parent_and_name(&s, &norm_path)?;
        let sym_meta = parent.symlink_metadata(name)?;
        if sym_meta.is_symlink() {
            return Err(ApiError::bad(
                "Only regular single-link files and directories support ACL inspection",
            ));
        }
        if sym_meta.is_dir() {
            let dir_fd = parent.open_with(
                name,
                OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW),
            )?;
            let meta = dir_fd.metadata()?;
            if !meta.is_dir() {
                return Err(ApiError::bad(
                    "Only regular single-link files and directories support ACL inspection",
                ));
            }
            dir_fd
        } else if sym_meta.is_file() {
            let file_fd = parent.open_with(
                name,
                OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW),
            )?;
            let meta = file_fd.metadata()?;
            if !meta.is_file() || meta.nlink() != 1 {
                return Err(ApiError::bad(
                    "Only regular single-link files and directories support ACL inspection",
                ));
            }
            file_fd
        } else {
            return Err(ApiError::bad(
                "Only regular single-link files and directories support ACL inspection",
            ));
        }
    };
    let raw_fd = file.as_raw_fd();
    let mut cmd = Command::new("/usr/bin/getfacl");
    cmd.args(["-a", "-E", "-c", &format!("/proc/self/fd/{raw_fd}")])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.as_std_mut().pre_exec(move || {
            if libc::fcntl(raw_fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn()?;
    let out = child.stdout.take().unwrap();
    let result = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let mut bytes = Vec::new();
        out.take(64 * 1024 + 1).read_to_end(&mut bytes).await?;
        let status = child.wait().await?;
        if !status.success() {
            return Err(ApiError::unsupported("getfacl could not read file ACL"));
        }
        Ok(String::from_utf8_lossy(&bytes).to_string())
    })
    .await
    .unwrap_or_else(|_| Err(ApiError::unsupported("ACL query timed out")))?;
    Ok(Json(json!({
        "path": q.path,
        "entries": parse_getfacl_output(&result),
    })))
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AdminSession;
    use crate::config::Config;
    use axum::extract::Path as AxumPath;
    use std::os::unix::fs::symlink;

    async fn test_state() -> (tempfile::TempDir, AppState, Auth) {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config {
            data_dir: dir.path().join("data"),
            file_root: dir.path().join("files"),
            helper_socket: dir.path().join("missing-helper.sock"),
            ..Config::default()
        };
        let state = AppState::initialize(cfg).await.unwrap();
        let token = auth::random_token();
        let csrf = auth::random_token();
        let hash = auth::digest(&token);
        let now = crate::database::now();
        sqlx::query("INSERT INTO sessions(token_hash,username,uid,can_administer,csrf,created_at,expires_at) VALUES(?,?,?,?,?,?,?)")
            .bind(&hash)
            .bind("alice")
            .bind(1000)
            .bind(true)
            .bind(&csrf)
            .bind(now)
            .bind(now + 3600)
            .execute(&state.db)
            .await
            .unwrap();
        state.admin_sessions.lock().unwrap().insert(
            hash.clone(),
            AdminSession {
                token: auth::random_token(),
                validated: std::time::Instant::now(),
            },
        );
        let auth = auth::from_hash(&state, &hash).await.unwrap();
        (dir, state, auth)
    }

    #[test]
    fn paths() {
        for p in ["/etc/shadow", "../etc", "a/../../x"] {
            assert!(validate(p).is_err());
        }
        assert!(validate("a/b").is_ok());
    }

    #[test]
    fn normalizes_relative_paths_and_rejects_invalid() {
        assert_eq!(normalize_relative_path(".").unwrap(), ".");
        assert_eq!(normalize_relative_path("./.").unwrap(), ".");
        assert_eq!(normalize_relative_path("./foo.txt").unwrap(), "foo.txt");
        assert_eq!(
            normalize_relative_path("sub/./nested//item.txt").unwrap(),
            "sub/nested/item.txt"
        );
        for bad in ["", "/etc/passwd", "../secret", "a/../../b", "bad\0name"] {
            assert!(normalize_relative_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parses_getfacl_entries() {
        let sample =
            "# file: sample.txt\nuser::rw-\nuser:alice:r--\ngroup::r--\nmask::r--\nother::r--\n";
        let entries = parse_getfacl_output(sample);
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0]["subject_type"], "user");
        assert_eq!(entries[0]["subject"], Value::Null);
        assert_eq!(entries[0]["write"], true);
        assert_eq!(entries[1]["subject_type"], "user");
        assert_eq!(entries[1]["subject"], "alice");
        assert_eq!(entries[1]["read"], true);
        assert_eq!(entries[1]["write"], false);
    }

    #[tokio::test]
    async fn captures_revisions_on_edit_upload_and_delete_and_restores_safely() {
        let (_dir, state, auth) = test_state().await;

        // Initial create does not create a prior revision.
        let _ = write(
            State(state.clone()),
            auth.clone(),
            ApiJson(WriteFile {
                path: "./notes.txt".into(),
                content: "v1".into(),
                confirmed: true,
                expected_sha256: None,
                create_only: true,
                scope: FileScope::Managed,
            }),
        )
        .await
        .unwrap();

        let listed = revisions(
            State(state.clone()),
            auth.clone(),
            ApiQuery(RevisionsQuery {
                path: Some("notes.txt".into()),
                dir: None,
                scope: FileScope::Managed,
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(listed["revisions"].as_array().unwrap().len(), 0);

        // Edit captures v1 with action="edit".
        let _ = write(
            State(state.clone()),
            auth.clone(),
            ApiJson(WriteFile {
                path: "notes.txt".into(),
                content: "v2".into(),
                confirmed: true,
                expected_sha256: Some(sha256_hex(b"v1")),
                create_only: false,
                scope: FileScope::Managed,
            }),
        )
        .await
        .unwrap();

        // Overwrite upload captures v2 with action="upload".
        let _ = upload(
            State(state.clone()),
            auth.clone(),
            ApiQuery(UploadQuery {
                path: "notes.txt".into(),
                confirmed: true,
                overwrite: true,
                scope: FileScope::Managed,
            }),
            Bytes::from_static(b"v3"),
        )
        .await
        .unwrap();

        // Delete captures v3 with action="delete".
        let _ = delete_entry(
            State(state.clone()),
            auth.clone(),
            ApiJson(DeleteEntry {
                path: "notes.txt".into(),
                confirmed: true,
                scope: FileScope::Managed,
            }),
        )
        .await
        .unwrap();

        let listed = revisions(
            State(state.clone()),
            auth.clone(),
            ApiQuery(RevisionsQuery {
                path: Some("./notes.txt".into()),
                dir: None,
                scope: FileScope::Managed,
            }),
        )
        .await
        .unwrap()
        .0;
        let revs = listed["revisions"].as_array().unwrap();
        assert_eq!(revs.len(), 3);
        assert_eq!(revs[0]["action"], "delete");
        assert_eq!(revs[1]["action"], "upload");
        assert_eq!(revs[2]["action"], "edit");

        // Folder-level listing discovers deleted file under root.
        let folder_list = revisions(
            State(state.clone()),
            auth.clone(),
            ApiQuery(RevisionsQuery {
                path: None,
                dir: Some(".".into()),
                scope: FileScope::Managed,
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(folder_list["revisions"].as_array().unwrap().len(), 3);

        // Detail returns UTF-8 content for v1.
        let v1_id = revs[2]["id"].as_i64().unwrap();
        let detail = revision_detail(State(state.clone()), auth.clone(), AxumPath(v1_id))
            .await
            .unwrap()
            .0;
        assert_eq!(detail["is_utf8"], true);
        assert_eq!(detail["content"], "v1");

        // Restore deleted file back to v1.
        let restored = restore_revision(
            State(state.clone()),
            auth.clone(),
            AxumPath(v1_id),
            ApiJson(RestoreRevision {
                confirmed: true,
                expected_sha256: None,
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(restored["ok"], true);
        assert_eq!(
            std::fs::read_to_string(state.config.file_root.join("notes.txt")).unwrap(),
            "v1"
        );

        // Expected SHA mismatch returns 409 edit_conflict.
        let v2_id = revs[1]["id"].as_i64().unwrap();
        let err = restore_revision(
            State(state.clone()),
            auth.clone(),
            AxumPath(v2_id),
            ApiJson(RestoreRevision {
                confirmed: true,
                expected_sha256: Some("0".repeat(64)),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(err.1, "edit_conflict");

        // Matching expected SHA restores v2 and records pre-restore snapshot with action="restore".
        let _ = restore_revision(
            State(state.clone()),
            auth.clone(),
            AxumPath(v2_id),
            ApiJson(RestoreRevision {
                confirmed: true,
                expected_sha256: Some(sha256_hex(b"v1")),
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(state.config.file_root.join("notes.txt")).unwrap(),
            "v2"
        );
        let after_restore = revisions(
            State(state.clone()),
            auth.clone(),
            ApiQuery(RevisionsQuery {
                path: Some("notes.txt".into()),
                dir: None,
                scope: FileScope::Managed,
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(after_restore["revisions"][0]["action"], "restore");
    }

    #[tokio::test]
    async fn silent_skip_over_1mib_and_dir_listing_and_home_rejection() {
        let (_dir, state, auth) = test_state().await;
        std::fs::create_dir_all(state.config.file_root.join("sub")).unwrap();
        std::fs::create_dir_all(state.config.file_root.join("sub2")).unwrap();

        // > 1 MiB file can be overwritten and deleted without blocking, and is silently skipped.
        let big_path = state.config.file_root.join("sub/large.bin");
        std::fs::write(&big_path, vec![b'A'; MAX_REVISION_BYTES + 1024]).unwrap();
        let _ = upload(
            State(state.clone()),
            auth.clone(),
            ApiQuery(UploadQuery {
                path: "sub/large.bin".into(),
                confirmed: true,
                overwrite: true,
                scope: FileScope::Managed,
            }),
            Bytes::from_static(b"small-now"),
        )
        .await
        .unwrap();
        let revs = revisions(
            State(state.clone()),
            auth.clone(),
            ApiQuery(RevisionsQuery {
                path: Some("sub/large.bin".into()),
                dir: None,
                scope: FileScope::Managed,
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(revs["revisions"].as_array().unwrap().len(), 0);

        // Deleting a > 1 MiB file also succeeds cleanly with no snapshot.
        let big_del = state.config.file_root.join("sub/large_del.bin");
        std::fs::write(&big_del, vec![b'B'; MAX_REVISION_BYTES + 512]).unwrap();
        let _ = delete_entry(
            State(state.clone()),
            auth.clone(),
            ApiJson(DeleteEntry {
                path: "sub/large_del.bin".into(),
                confirmed: true,
                scope: FileScope::Managed,
            }),
        )
        .await
        .unwrap();
        assert!(!big_del.exists());

        // Create and delete files in `sub` and `sub2` to verify `dir` prefix isolation.
        std::fs::write(state.config.file_root.join("sub/deleted.txt"), "gone").unwrap();
        std::fs::write(state.config.file_root.join("sub2/other.txt"), "other").unwrap();
        let _ = delete_entry(
            State(state.clone()),
            auth.clone(),
            ApiJson(DeleteEntry {
                path: "sub/deleted.txt".into(),
                confirmed: true,
                scope: FileScope::Managed,
            }),
        )
        .await
        .unwrap();
        let _ = delete_entry(
            State(state.clone()),
            auth.clone(),
            ApiJson(DeleteEntry {
                path: "sub2/other.txt".into(),
                confirmed: true,
                scope: FileScope::Managed,
            }),
        )
        .await
        .unwrap();

        let sub_revs = revisions(
            State(state.clone()),
            auth.clone(),
            ApiQuery(RevisionsQuery {
                path: None,
                dir: Some("sub".into()),
                scope: FileScope::Managed,
            }),
        )
        .await
        .unwrap()
        .0;
        let items = sub_revs["revisions"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["path"], "sub/deleted.txt");

        // `scope=home` is rejected.
        let home_err = revisions(
            State(state.clone()),
            auth.clone(),
            ApiQuery(RevisionsQuery {
                path: Some("notes.txt".into()),
                dir: None,
                scope: FileScope::Home,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(home_err.0, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn prunes_per_path_10_and_global_64mib_caps() {
        let (_dir, state, auth) = test_state().await;

        // Per-path cap: 12 snapshots on the same file -> retains only latest 10.
        for i in 0..12 {
            record_revision(
                &state.db,
                "capped.txt",
                &auth.username,
                "edit",
                format!("rev-{i}").as_bytes(),
            )
            .await
            .unwrap();
        }
        let listed = revisions(
            State(state.clone()),
            auth.clone(),
            ApiQuery(RevisionsQuery {
                path: Some("capped.txt".into()),
                dir: None,
                scope: FileScope::Managed,
            }),
        )
        .await
        .unwrap()
        .0;
        let revs = listed["revisions"].as_array().unwrap();
        assert_eq!(revs.len(), MAX_REVISIONS_PER_PATH);
        let newest_id = revs[0]["id"].as_i64().unwrap();
        let oldest_kept_id = revs[9]["id"].as_i64().unwrap();
        assert_eq!(
            revision_detail(State(state.clone()), auth.clone(), AxumPath(newest_id))
                .await
                .unwrap()
                .0["content"],
            "rev-11"
        );
        assert_eq!(
            revision_detail(State(state.clone()), auth.clone(), AxumPath(oldest_kept_id))
                .await
                .unwrap()
                .0["content"],
            "rev-2"
        );

        // Global cap: insert 66 x 1 MiB revisions across distinct paths -> pruned <= 64 MiB.
        let one_mib = vec![0x55u8; MAX_REVISION_BYTES];
        for i in 0..66 {
            record_revision(
                &state.db,
                &format!("bulk_{i:02}.bin"),
                &auth.username,
                "edit",
                &one_mib,
            )
            .await
            .unwrap();
        }
        let total: i64 = sqlx::query_scalar("SELECT COALESCE(SUM(size), 0) FROM file_revisions")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert!(
            total <= MAX_TOTAL_REVISION_BYTES as i64,
            "total bytes {total} exceeded cap"
        );
        // Oldest bulk entry was pruned; newest bulk entry remains.
        let count_bulk_00: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM file_revisions WHERE path = 'bulk_00.bin'")
                .fetch_one(&state.db)
                .await
                .unwrap();
        assert_eq!(count_bulk_00, 0);
        let count_bulk_65: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM file_revisions WHERE path = 'bulk_65.bin'")
                .fetch_one(&state.db)
                .await
                .unwrap();
        assert_eq!(count_bulk_65, 1);
    }

    #[tokio::test]
    async fn restore_rejects_directory_and_symlink_and_acl_supports_directories() {
        let (dir, state, auth) = test_state().await;

        std::fs::write(state.config.file_root.join("target.txt"), "original").unwrap();
        record_revision(&state.db, "target.txt", "alice", "edit", b"original")
            .await
            .unwrap();
        let rev_id: i64 =
            sqlx::query_scalar("SELECT id FROM file_revisions WHERE path = 'target.txt'")
                .fetch_one(&state.db)
                .await
                .unwrap();

        // Replace target.txt with a directory -> restore must reject.
        std::fs::remove_file(state.config.file_root.join("target.txt")).unwrap();
        std::fs::create_dir(state.config.file_root.join("target.txt")).unwrap();
        let err = restore_revision(
            State(state.clone()),
            auth.clone(),
            AxumPath(rev_id),
            ApiJson(RestoreRevision {
                confirmed: true,
                expected_sha256: None,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(err.1, "invalid_target");

        // Replace directory with a symlink -> restore must reject.
        std::fs::remove_dir(state.config.file_root.join("target.txt")).unwrap();
        let outside = dir.path().join("outside.txt");
        std::fs::write(&outside, "outside").unwrap();
        symlink(&outside, state.config.file_root.join("target.txt")).unwrap();
        let err = restore_revision(
            State(state.clone()),
            auth.clone(),
            AxumPath(rev_id),
            ApiJson(RestoreRevision {
                confirmed: true,
                expected_sha256: None,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(err.1, "invalid_target");
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "outside");

        // Directory ACL inspection works on confined directories and rejects symlinks.
        if Path::new("/usr/bin/getfacl").is_file() {
            std::fs::create_dir(state.config.file_root.join("acldir")).unwrap();
            let acl_res = acl(
                State(state.clone()),
                auth.clone(),
                ApiQuery(PathQuery {
                    path: "acldir".into(),
                    scope: FileScope::Managed,
                }),
            )
            .await
            .unwrap()
            .0;
            let entries = acl_res["entries"].as_array().unwrap();
            assert!(entries.iter().any(|e| e["subject_type"] == "user"));
            assert!(entries.iter().any(|e| e["subject_type"] == "other"));

            let sym_err = acl(
                State(state.clone()),
                auth.clone(),
                ApiQuery(PathQuery {
                    path: "target.txt".into(),
                    scope: FileScope::Managed,
                }),
            )
            .await
            .unwrap_err();
            assert_eq!(sym_err.0, StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn root_scope_rejects_non_root_and_revisions() {
        let (_tmp, state, auth) = test_state().await;

        let err = list(
            State(state.clone()),
            auth.clone(),
            ApiQuery(PathQuery {
                path: ".".into(),
                scope: FileScope::Root,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert_eq!(err.1, "forbidden");

        let rev_err = revisions(
            State(state),
            auth,
            ApiQuery(RevisionsQuery {
                path: None,
                dir: None,
                scope: FileScope::Root,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(rev_err.0, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn parses_masked_effective_acl_entries_without_dropping() {
        let sample = "\
user::rw-
user:alice:rw-\t\t#effective:r--
group::rw-\t\t#effective:r--
mask::r--
other::r--
";
        let entries = parse_getfacl_output(sample);
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[1]["subject_type"], "user");
        assert_eq!(entries[1]["subject"], "alice");
        assert_eq!(entries[1]["write"], true);
        assert_eq!(entries[2]["subject_type"], "group");
        assert_eq!(entries[2]["write"], true);
    }
}
