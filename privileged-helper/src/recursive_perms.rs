//! Confined recursive file permission, owner, and POSIX ACL updates.
//!
//! All traversals walk step-by-step from `policy.file_root` using `cap_std::fs::Dir`
//! with explicit `symlink_metadata` checks and `O_DIRECTORY | O_NOFOLLOW` on every
//! directory segment. Pre-flight traversal rejects symlinks, special files,
//! hardlinks (`nlink > 1`), setuid/setgid entries (`0o6000`), depth > 32, and
//! entry counts > 2000 before mutating anything.

use cap_std::fs::{Dir, MetadataExt, OpenOptions, OpenOptionsExt};
use linuxpilot_shared::{AclEntry, valid_acl_entries, valid_confined_path};
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    os::fd::AsRawFd,
    os::unix::process::CommandExt,
    path::{Component, Path},
    process::Stdio,
};
use tokio::process::Command;

pub const MAX_RECURSIVE_ENTRIES: usize = 2000;
pub const MAX_RECURSIVE_DEPTH: usize = 32;
pub const SETFACL_BATCH_SIZE: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
}

#[derive(Debug, Clone)]
struct CollectedEntry {
    segments: Vec<OsString>,
    kind: EntryKind,
}

pub enum RecursiveAction<'a> {
    Chmod { mode: u32 },
    Chown { uid: u32, gid: u32 },
    SetAcl { entries: &'a [AclEntry] },
}

/// Computes the effective permission bits for a file or directory under recursive `chmod`.
///
/// Files receive `mode & 0o777` without `0o002` (world-write).
/// Directories additionally inherit execute bits wherever read is granted (`(mode & 0o444) >> 2`),
/// keeping directories traversable for read-permitted roles without adding world-write.
pub fn effective_mode(mode: u32, is_dir: bool) -> u32 {
    let base = mode & 0o777 & !0o002;
    if is_dir {
        base | ((base & 0o444) >> 2)
    } else {
        base
    }
}

/// Derives directory ACL entries from base ACL entries by granting `execute: true`
/// on every entry where `read == true` so non-root users with read access can traverse
/// subdirectories.
pub fn directory_acl_entries(entries: &[AclEntry]) -> Vec<AclEntry> {
    entries
        .iter()
        .cloned()
        .map(|mut entry| {
            if entry.read {
                entry.execute = true;
            }
            entry
        })
        .collect()
}

pub fn format_acl_spec(entries: &[AclEntry]) -> String {
    entries
        .iter()
        .map(|e| {
            let perms = format!(
                "{}{}{}",
                if e.read { 'r' } else { '-' },
                if e.write { 'w' } else { '-' },
                if e.execute { 'x' } else { '-' }
            );
            match (&e.subject_type, &e.subject) {
                (linuxpilot_shared::AclSubjectType::User, None) => format!("u::{perms}"),
                (linuxpilot_shared::AclSubjectType::User, Some(s)) => format!("u:{s}:{perms}"),
                (linuxpilot_shared::AclSubjectType::Group, None) => format!("g::{perms}"),
                (linuxpilot_shared::AclSubjectType::Group, Some(s)) => format!("g:{s}:{perms}"),
                (linuxpilot_shared::AclSubjectType::Mask, _) => format!("m::{perms}"),
                (linuxpilot_shared::AclSubjectType::Other, _) => format!("o::{perms}"),
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Builds the argument vector for a single `/usr/bin/setfacl` batch invocation.
pub fn setfacl_batch_args(spec: &str, fds: &[i32]) -> Vec<String> {
    let mut args = Vec::with_capacity(1 + fds.len());
    args.push(format!("--set={spec}"));
    for fd in fds {
        args.push(format!("/proc/self/fd/{fd}"));
    }
    args
}

fn validate_confined_segments(path: &str) -> anyhow::Result<Vec<OsString>> {
    anyhow::ensure!(
        valid_confined_path(path)
            && Path::new(path)
                .components()
                .all(|c| matches!(c, Component::Normal(_))),
        "Use a relative file path without traversal"
    );
    let segments: Vec<OsString> = Path::new(path)
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_os_string()),
            _ => None,
        })
        .collect();
    anyhow::ensure!(!segments.is_empty(), "A target path is required");
    Ok(segments)
}

fn open_root_dir(file_root: &Path) -> anyhow::Result<Dir> {
    let root_meta = std::fs::symlink_metadata(file_root)?;
    anyhow::ensure!(
        !root_meta.file_type().is_symlink() && root_meta.is_dir(),
        "Managed file root must be a directory, not a symlink"
    );
    Ok(Dir::open_ambient_dir(
        file_root,
        cap_std::ambient_authority(),
    )?)
}

fn open_dir_nofollow(parent: &Dir, segment: &OsString) -> anyhow::Result<(cap_std::fs::File, Dir)> {
    let meta = parent.symlink_metadata(segment)?;
    anyhow::ensure!(
        !meta.is_symlink() && meta.is_dir(),
        "Expected a non-symlink directory segment"
    );
    let file = parent.open_with(
        segment,
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW),
    )?;
    let opened_meta = file.metadata()?;
    anyhow::ensure!(opened_meta.is_dir(), "Target segment is not a directory");
    let std_file = file.try_clone()?.into_std();
    let dir = Dir::from_std_file(std_file);
    Ok((file, dir))
}

fn open_regular_nofollow(parent: &Dir, segment: &OsString) -> anyhow::Result<cap_std::fs::File> {
    let sym = parent.symlink_metadata(segment)?;
    anyhow::ensure!(
        !sym.is_symlink() && sym.is_file(),
        "Only regular non-symlink files are permitted"
    );
    let file = parent.open_with(
        segment,
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW),
    )?;
    let m = file.metadata()?;
    anyhow::ensure!(
        m.is_file() && m.nlink() == 1 && (m.mode() & 0o6000) == 0,
        "Only regular non-special files with one link can be changed"
    );
    Ok(file)
}

/// Step-by-step `O_NOFOLLOW` pre-flight traversal from `file_root` to `path`.
/// Collects all entries to mutate and fails closed on any unsafe entry, depth > 32,
/// or count > 2000 before mutating anything.
fn collect_preflight(file_root: &Path, path: &str) -> anyhow::Result<Vec<CollectedEntry>> {
    let target_segments = validate_confined_segments(path)?;
    let mut curr_dir = open_root_dir(file_root)?;

    for seg in &target_segments[..target_segments.len() - 1] {
        let (_, next_dir) = open_dir_nofollow(&curr_dir, seg)?;
        curr_dir = next_dir;
    }

    let target_name = target_segments.last().expect("non-empty segments");
    let target_meta = curr_dir.symlink_metadata(target_name)?;
    anyhow::ensure!(
        !target_meta.is_symlink(),
        "Symlinks are prohibited in confined permission operations"
    );
    anyhow::ensure!(
        (target_meta.mode() & 0o6000) == 0,
        "Entries with setuid or setgid bits are prohibited"
    );

    if target_meta.is_file() {
        anyhow::ensure!(
            target_meta.nlink() == 1,
            "Hardlinked files (nlink > 1) are prohibited"
        );
        // Verify opening with O_NOFOLLOW | O_NONBLOCK succeeds and matches constraints.
        let _ = open_regular_nofollow(&curr_dir, target_name)?;
        return Ok(vec![CollectedEntry {
            segments: target_segments,
            kind: EntryKind::File,
        }]);
    }

    anyhow::ensure!(
        target_meta.is_dir(),
        "Special files (FIFOs, sockets, devices) are prohibited"
    );

    let (_, _target_dir) = open_dir_nofollow(&curr_dir, target_name)?;
    drop(_target_dir);
    drop(curr_dir);
    let mut collected = vec![CollectedEntry {
        segments: target_segments.clone(),
        kind: EntryKind::Dir,
    }];

    // Iterative DFS stack storing only relative path segments + depth so at most
    // 2 directory FDs are ever open simultaneously (avoiding EMFILE on wide trees).
    let mut stack: Vec<(Vec<OsString>, usize)> = vec![(target_segments, 0)];

    while let Some((dir_segments, depth)) = stack.pop() {
        let mut dir = open_root_dir(file_root)?;
        for seg in &dir_segments {
            let (_, next_dir) = open_dir_nofollow(&dir, seg)?;
            dir = next_dir;
        }
        let mut child_dirs: Vec<(Vec<OsString>, usize)> = Vec::new();
        for entry_res in dir.entries()? {
            let entry = entry_res?;
            let name = entry.file_name();
            let meta = dir.symlink_metadata(&name)?;

            anyhow::ensure!(
                !meta.is_symlink(),
                "Symlink encountered during recursive traversal; aborting without changes"
            );
            anyhow::ensure!(
                (meta.mode() & 0o6000) == 0,
                "Setuid/setgid entry encountered during recursive traversal; aborting without changes"
            );

            let child_depth = depth + 1;
            anyhow::ensure!(
                child_depth <= MAX_RECURSIVE_DEPTH,
                "Recursive traversal exceeds maximum depth of {MAX_RECURSIVE_DEPTH}; aborting without changes"
            );

            let mut child_segments = Vec::with_capacity(dir_segments.len() + 1);
            child_segments.extend(dir_segments.iter().cloned());
            child_segments.push(name.clone());

            if meta.is_file() {
                anyhow::ensure!(
                    meta.nlink() == 1,
                    "Hardlinked file (nlink > 1) encountered during recursive traversal; aborting without changes"
                );
                anyhow::ensure!(
                    collected.len() < MAX_RECURSIVE_ENTRIES,
                    "Recursive operation exceeds maximum of {MAX_RECURSIVE_ENTRIES} entries; aborting without changes"
                );
                collected.push(CollectedEntry {
                    segments: child_segments,
                    kind: EntryKind::File,
                });
            } else if meta.is_dir() {
                anyhow::ensure!(
                    collected.len() < MAX_RECURSIVE_ENTRIES,
                    "Recursive operation exceeds maximum of {MAX_RECURSIVE_ENTRIES} entries; aborting without changes"
                );
                // Verify non-symlink directory traversal up front, then close immediately.
                let _ = open_dir_nofollow(&dir, &name)?;
                collected.push(CollectedEntry {
                    segments: child_segments.clone(),
                    kind: EntryKind::Dir,
                });
                child_dirs.push((child_segments, child_depth));
            } else {
                anyhow::bail!(
                    "Special file (FIFO, socket, or device) encountered during recursive traversal; aborting without changes"
                );
            }
        }
        drop(dir);
        while let Some(next) = child_dirs.pop() {
            stack.push(next);
        }
    }

    Ok(collected)
}

/// Re-opens a collected entry step-by-step from `file_root` using `O_DIRECTORY | O_NOFOLLOW`
/// for directories and `O_NOFOLLOW | O_NONBLOCK` for files, re-verifying type, `nlink == 1`,
/// and absence of `0o6000` special bits.
fn reopen_entry(
    file_root: &Path,
    segments: &[OsString],
    expected_kind: EntryKind,
) -> anyhow::Result<cap_std::fs::File> {
    let mut curr_dir = open_root_dir(file_root)?;
    for seg in &segments[..segments.len() - 1] {
        let (_, next_dir) = open_dir_nofollow(&curr_dir, seg)?;
        curr_dir = next_dir;
    }
    let last = segments.last().expect("non-empty segments");
    let sym = curr_dir.symlink_metadata(last)?;
    anyhow::ensure!(!sym.is_symlink(), "Entry became a symlink");
    anyhow::ensure!(
        (sym.mode() & 0o6000) == 0,
        "Entry has prohibited setuid/setgid bits"
    );
    match expected_kind {
        EntryKind::Dir => {
            anyhow::ensure!(sym.is_dir(), "Directory entry changed type");
            let (dir_fd, _) = open_dir_nofollow(&curr_dir, last)?;
            let m = dir_fd.metadata()?;
            anyhow::ensure!(
                m.is_dir() && (m.mode() & 0o6000) == 0,
                "Directory entry failed verification"
            );
            Ok(dir_fd)
        }
        EntryKind::File => {
            anyhow::ensure!(
                sym.is_file() && sym.nlink() == 1,
                "Regular file entry changed type or link count"
            );
            open_regular_nofollow(&curr_dir, last)
        }
    }
}

fn open_single_entry(
    file_root: &Path,
    path: &str,
) -> anyhow::Result<(cap_std::fs::File, EntryKind)> {
    let segments = validate_confined_segments(path)?;
    let mut curr_dir = open_root_dir(file_root)?;
    for seg in &segments[..segments.len() - 1] {
        let (_, next_dir) = open_dir_nofollow(&curr_dir, seg)?;
        curr_dir = next_dir;
    }
    let last = segments.last().expect("non-empty segments");
    let sym = curr_dir.symlink_metadata(last)?;
    anyhow::ensure!(
        !sym.is_symlink(),
        "Symbolic links cannot have permissions, ownership, or ACLs modified"
    );
    if sym.is_file() {
        return Ok((open_regular_nofollow(&curr_dir, last)?, EntryKind::File));
    }
    if sym.is_dir() {
        let (file, _) = open_dir_nofollow(&curr_dir, last)?;
        let m = file.metadata()?;
        anyhow::ensure!(
            m.is_dir() && (m.mode() & 0o6000) == 0,
            "Only non-special directories can be changed"
        );
        return Ok((file, EntryKind::Dir));
    }
    anyhow::bail!("Only regular files and directories are permitted")
}

async fn run_setfacl_on_fds(spec: &str, fds: &[i32]) -> anyhow::Result<()> {
    if fds.is_empty() {
        return Ok(());
    }
    anyhow::ensure!(
        Path::new("/usr/bin/setfacl").is_file(),
        "Required OS tool /usr/bin/setfacl is not installed"
    );
    let args = setfacl_batch_args(spec, fds);
    let fds_for_exec = fds.to_vec();
    let mut cmd = Command::new("/usr/bin/setfacl");
    cmd.args(&args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    unsafe {
        cmd.as_std_mut().pre_exec(move || {
            for &fd in &fds_for_exec {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let status = tokio::time::timeout(std::time::Duration::from_secs(10), cmd.status()).await??;
    anyhow::ensure!(status.success(), "setfacl could not update the ACL");
    Ok(())
}

pub fn chmod(
    file_root: &Path,
    path: &str,
    mode: u32,
    recursive: bool,
) -> anyhow::Result<Option<Value>> {
    anyhow::ensure!(
        mode <= 0o777 && (mode & 0o002) == 0,
        "setuid, setgid, special and world-writable modes are prohibited"
    );
    if !recursive {
        let (entry, _kind) = open_single_entry(file_root, path)?;
        let target_mode = effective_mode(mode, false);
        anyhow::ensure!(
            unsafe { libc::fchmod(entry.as_raw_fd(), target_mode as libc::mode_t) } == 0,
            "Permission update denied: {}",
            std::io::Error::last_os_error()
        );
        return Ok(None);
    }

    let entries = collect_preflight(file_root, path)?;
    let mut updated_count = 0usize;
    for entry in &entries {
        let fd = reopen_entry(file_root, &entry.segments, entry.kind)?;
        let target_mode = effective_mode(mode, entry.kind == EntryKind::Dir);
        anyhow::ensure!(
            unsafe { libc::fchmod(fd.as_raw_fd(), target_mode as libc::mode_t) } == 0,
            "Permission update denied: {}",
            std::io::Error::last_os_error()
        );
        updated_count += 1;
    }
    Ok(Some(json!({ "updated_count": updated_count })))
}

pub fn chown(
    file_root: &Path,
    path: &str,
    uid: u32,
    gid: u32,
    recursive: bool,
) -> anyhow::Result<Option<Value>> {
    if !recursive {
        let (entry, _kind) = open_single_entry(file_root, path)?;
        anyhow::ensure!(
            unsafe { libc::fchown(entry.as_raw_fd(), uid, gid) } == 0,
            "Ownership update denied: {}",
            std::io::Error::last_os_error()
        );
        return Ok(None);
    }

    let entries = collect_preflight(file_root, path)?;
    let mut updated_count = 0usize;
    for entry in &entries {
        let fd = reopen_entry(file_root, &entry.segments, entry.kind)?;
        anyhow::ensure!(
            unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) } == 0,
            "Ownership update denied: {}",
            std::io::Error::last_os_error()
        );
        updated_count += 1;
    }
    Ok(Some(json!({ "updated_count": updated_count })))
}

pub async fn set_acl(
    file_root: &Path,
    path: &str,
    entries: &[AclEntry],
    recursive: bool,
) -> anyhow::Result<Option<Value>> {
    anyhow::ensure!(
        valid_acl_entries(entries),
        "Invalid or prohibited POSIX ACL specification"
    );
    if !recursive {
        let (entry, _kind) = open_single_entry(file_root, path)?;
        let spec = format_acl_spec(entries);
        run_setfacl_on_fds(&spec, &[entry.as_raw_fd()]).await?;
        return Ok(None);
    }

    let collected = collect_preflight(file_root, path)?;
    anyhow::ensure!(
        Path::new("/usr/bin/setfacl").is_file(),
        "Required OS tool /usr/bin/setfacl is not installed"
    );

    let file_spec = format_acl_spec(entries);
    let dir_entries = directory_acl_entries(entries);
    let dir_spec = format_acl_spec(&dir_entries);

    let file_items: Vec<&CollectedEntry> = collected
        .iter()
        .filter(|e| e.kind == EntryKind::File)
        .collect();
    let dir_items: Vec<&CollectedEntry> = collected
        .iter()
        .filter(|e| e.kind == EntryKind::Dir)
        .collect();

    let mut updated_count = 0usize;

    for (items, spec) in [(file_items, &file_spec), (dir_items, &dir_spec)] {
        for chunk in items.chunks(SETFACL_BATCH_SIZE) {
            let mut opened = Vec::with_capacity(chunk.len());
            let mut raw_fds = Vec::with_capacity(chunk.len());
            for item in chunk {
                let fd = reopen_entry(file_root, &item.segments, item.kind)?;
                raw_fds.push(fd.as_raw_fd());
                opened.push(fd);
            }
            run_setfacl_on_fds(spec, &raw_fds).await?;
            updated_count += opened.len();
        }
    }

    Ok(Some(json!({ "updated_count": updated_count })))
}

pub async fn apply(
    file_root: &Path,
    path: &str,
    recursive: bool,
    action: RecursiveAction<'_>,
) -> anyhow::Result<Option<Value>> {
    match action {
        RecursiveAction::Chmod { mode } => chmod(file_root, path, mode, recursive),
        RecursiveAction::Chown { uid, gid } => chown(file_root, path, uid, gid, recursive),
        RecursiveAction::SetAcl { entries } => set_acl(file_root, path, entries, recursive).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use linuxpilot_shared::AclSubjectType;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn mode_of(path: &Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    fn base_acl() -> Vec<AclEntry> {
        vec![
            AclEntry {
                subject_type: AclSubjectType::User,
                subject: None,
                read: true,
                write: true,
                execute: false,
            },
            AclEntry {
                subject_type: AclSubjectType::Group,
                subject: None,
                read: true,
                write: false,
                execute: false,
            },
            AclEntry {
                subject_type: AclSubjectType::Other,
                subject: None,
                read: false,
                write: false,
                execute: false,
            },
        ]
    }

    #[test]
    fn recursive_chmod_sets_file_mode_and_derives_directory_execute() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let sub = root.join("app");
        let nested = sub.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        let f1 = sub.join("config.toml");
        let f2 = nested.join("data.json");
        std::fs::write(&f1, "a").unwrap();
        std::fs::write(&f2, "b").unwrap();
        std::fs::set_permissions(&f1, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&f2, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o700)).unwrap();

        let res = chmod(&root, "app", 0o640, true).unwrap().unwrap();
        assert_eq!(res["updated_count"], 4);
        assert_eq!(mode_of(&f1), 0o640);
        assert_eq!(mode_of(&f2), 0o640);
        // Directories with read permission (0o640) gain execute (0o750).
        assert_eq!(mode_of(&sub), 0o750);
        assert_eq!(mode_of(&nested), 0o750);

        // Write-only mode (0o200) does not add execute on directories where read is absent.
        assert_eq!(effective_mode(0o200, true), 0o200);
        assert_eq!(effective_mode(0o644, true), 0o755);
        assert_eq!(effective_mode(0o644, false), 0o644);
    }

    #[test]
    fn non_recursive_updates_single_file_or_directory_and_rejects_symlinks() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        std::fs::create_dir_all(root.join("dir")).unwrap();
        std::fs::write(root.join("file.txt"), "hi").unwrap();
        symlink("file.txt", root.join("file-link")).unwrap();

        assert!(chmod(&root, "file.txt", 0o640, false).unwrap().is_none());
        assert_eq!(mode_of(&root.join("file.txt")), 0o640);
        assert!(chmod(&root, "dir", 0o750, false).unwrap().is_none());
        assert_eq!(mode_of(&root.join("dir")), 0o750);
        assert!(chmod(&root, "file-link", 0o640, false).is_err());
    }

    #[test]
    fn recursive_rejects_intermediate_and_leaf_symlinks_without_mutating() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(root.join("tree/sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let good_file = root.join("tree/a.txt");
        let outside_file = outside.join("secret.txt");
        std::fs::write(&good_file, "ok").unwrap();
        std::fs::write(&outside_file, "secret").unwrap();
        std::fs::set_permissions(&good_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&outside_file, std::fs::Permissions::from_mode(0o600)).unwrap();

        // Leaf symlink inside subtree
        symlink(&outside_file, root.join("tree/sub/escape.txt")).unwrap();
        assert!(chmod(&root, "tree", 0o644, true).is_err());
        // Pre-flight must abort before mutating any prior entry.
        assert_eq!(mode_of(&good_file), 0o600);
        assert_eq!(mode_of(&outside_file), 0o600);

        // Intermediate symlink in target path
        std::fs::remove_file(root.join("tree/sub/escape.txt")).unwrap();
        symlink(&outside, root.join("symdir")).unwrap();
        assert!(chmod(&root, "symdir/secret.txt", 0o644, true).is_err());
        assert_eq!(mode_of(&outside_file), 0o600);
    }

    #[test]
    fn recursive_rejects_hardlinks_special_bits_and_world_writable_without_mutating() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        std::fs::create_dir_all(root.join("tree")).unwrap();

        let first = root.join("tree/a_clean.txt");
        let linked = root.join("tree/z_hardlink.txt");
        std::fs::write(&first, "clean").unwrap();
        std::fs::write(&linked, "linked").unwrap();
        std::fs::set_permissions(&first, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&linked, std::fs::Permissions::from_mode(0o600)).unwrap();

        // World-writable mode is refused immediately.
        assert!(chmod(&root, "tree", 0o666, true).is_err());
        assert_eq!(mode_of(&first), 0o600);

        // Hardlink (nlink > 1) aborts before mutating a_clean.txt.
        std::fs::hard_link(&linked, temp.path().join("outside_hardlink")).unwrap();
        assert!(chmod(&root, "tree", 0o640, true).is_err());
        assert_eq!(mode_of(&first), 0o600);

        // Remove hardlink; add setuid bit 0o4755 on another file -> must abort before mutating.
        std::fs::remove_file(temp.path().join("outside_hardlink")).unwrap();
        let suid_file = root.join("tree/suid.bin");
        std::fs::write(&suid_file, "bin").unwrap();
        std::fs::set_permissions(&suid_file, std::fs::Permissions::from_mode(0o4755)).unwrap();
        assert!(chmod(&root, "tree", 0o640, true).is_err());
        assert_eq!(mode_of(&first), 0o600);
    }

    #[test]
    fn recursive_rejects_depth_over_32_and_entries_over_2000_without_mutating() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        std::fs::create_dir_all(&root).unwrap();

        // Build depth 33 nested tree under `deep`: deep/d1/d2/.../d33
        let mut deep_path = root.join("deep");
        std::fs::create_dir(&deep_path).unwrap();
        let sentinel = deep_path.join("sentinel.txt");
        std::fs::write(&sentinel, "keep").unwrap();
        std::fs::set_permissions(&sentinel, std::fs::Permissions::from_mode(0o600)).unwrap();
        for i in 1..=33 {
            deep_path = deep_path.join(format!("d{i}"));
            std::fs::create_dir(&deep_path).unwrap();
        }
        assert!(chmod(&root, "deep", 0o640, true).is_err());
        assert_eq!(mode_of(&sentinel), 0o600);

        // Depth 32 succeeds.
        std::fs::remove_dir(&deep_path).unwrap();
        let res = chmod(&root, "deep", 0o640, true).unwrap().unwrap();
        assert_eq!(res["updated_count"], 34); // deep + sentinel.txt + d1..d32
        assert_eq!(mode_of(&sentinel), 0o640);

        // Entry count > 2000 (1 dir + 2000 files = 2001 entries) aborts before mutating.
        let wide = root.join("wide");
        std::fs::create_dir(&wide).unwrap();
        for i in 0..2000 {
            let p = wide.join(format!("f_{i:04}.txt"));
            std::fs::write(&p, "x").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(chmod(&root, "wide", 0o644, true).is_err());
        assert_eq!(mode_of(&wide.join("f_0000.txt")), 0o600);
    }

    #[test]
    fn directory_acl_derivation_and_setfacl_batching_command_construction() {
        let entries = vec![
            AclEntry {
                subject_type: AclSubjectType::User,
                subject: None,
                read: true,
                write: true,
                execute: false,
            },
            AclEntry {
                subject_type: AclSubjectType::User,
                subject: Some("alice".into()),
                read: true,
                write: false,
                execute: false,
            },
            AclEntry {
                subject_type: AclSubjectType::Group,
                subject: None,
                read: false,
                write: false,
                execute: false,
            },
            AclEntry {
                subject_type: AclSubjectType::Mask,
                subject: None,
                read: true,
                write: false,
                execute: false,
            },
            AclEntry {
                subject_type: AclSubjectType::Other,
                subject: None,
                read: false,
                write: false,
                execute: false,
            },
        ];

        let file_spec = format_acl_spec(&entries);
        assert_eq!(file_spec, "u::rw-,u:alice:r--,g::---,m::r--,o::---");

        let dir_entries = directory_acl_entries(&entries);
        let dir_spec = format_acl_spec(&dir_entries);
        // Any entry with read=true gains execute=true; entries without read stay without execute.
        assert_eq!(dir_spec, "u::rwx,u:alice:r-x,g::---,m::r-x,o::---");

        let args = setfacl_batch_args(&dir_spec, &[11, 12, 13]);
        assert_eq!(
            args,
            vec![
                "--set=u::rwx,u:alice:r-x,g::---,m::r-x,o::---",
                "/proc/self/fd/11",
                "/proc/self/fd/12",
                "/proc/self/fd/13",
            ]
        );
    }

    #[tokio::test]
    async fn recursive_set_acl_batches_files_and_derives_directory_execute() {
        if !Path::new("/usr/bin/setfacl").is_file() || !Path::new("/usr/bin/getfacl").is_file() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let sub = root.join("tree/sub");
        std::fs::create_dir_all(&sub).unwrap();
        // Create 70 files (> SETFACL_BATCH_SIZE=64) to exercise multi-batch execution.
        for i in 0..70 {
            let dir = if i % 2 == 0 {
                root.join("tree")
            } else {
                sub.clone()
            };
            std::fs::write(dir.join(format!("item_{i:02}.txt")), "acl").unwrap();
        }
        let res = set_acl(&root, "tree", &base_acl(), true)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(res["updated_count"], 72); // 2 dirs + 70 files

        let file_out = std::process::Command::new("/usr/bin/getfacl")
            .args(["-c", root.join("tree/item_00.txt").to_str().unwrap()])
            .output()
            .unwrap();
        assert!(file_out.status.success());
        let file_acl = String::from_utf8_lossy(&file_out.stdout);
        assert!(file_acl.contains("user::rw-"), "{file_acl}");
        assert!(file_acl.contains("group::r--"), "{file_acl}");

        let dir_out = std::process::Command::new("/usr/bin/getfacl")
            .args(["-c", sub.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(dir_out.status.success());
        let dir_acl = String::from_utf8_lossy(&dir_out.stdout);
        assert!(dir_acl.contains("user::rwx"), "{dir_acl}");
        assert!(dir_acl.contains("group::r-x"), "{dir_acl}");
    }

    #[test]
    fn recursive_chown_updates_tree_and_rejects_symlinks() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let sub = root.join("tree/sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(root.join("tree/a.txt"), "a").unwrap();
        std::fs::write(sub.join("b.txt"), "b").unwrap();

        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let res = chown(&root, "tree", uid, gid, true).unwrap().unwrap();
        assert_eq!(res["updated_count"], 4);

        symlink("a.txt", root.join("tree/link")).unwrap();
        assert!(chown(&root, "tree", uid, gid, true).is_err());
    }

    #[tokio::test]
    async fn non_recursive_chmod_chown_and_acl_support_single_directory_without_recursing() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let dir = root.join("single-dir");
        std::fs::create_dir_all(&dir).unwrap();
        let child = dir.join("child.txt");
        std::fs::write(&child, "keep-me").unwrap();
        std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o640)).unwrap();

        // Non-recursive chmod changes only the directory itself, leaving children untouched.
        let res = chmod(&root, "single-dir", 0o750, false).unwrap();
        assert!(res.is_none());
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o750
        );
        assert_eq!(
            std::fs::metadata(&child).unwrap().permissions().mode() & 0o777,
            0o640
        );

        // Non-recursive chown succeeds on the directory.
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        assert!(
            chown(&root, "single-dir", uid, gid, false)
                .unwrap()
                .is_none()
        );

        // Non-recursive symlink directory is still refused.
        symlink("single-dir", root.join("dir-link")).unwrap();
        assert!(chmod(&root, "dir-link", 0o750, false).is_err());
        assert!(chown(&root, "dir-link", uid, gid, false).is_err());

        // Non-recursive ACL succeeds on a directory when setfacl is installed.
        if Path::new("/usr/bin/setfacl").is_file() {
            let acl = vec![
                AclEntry {
                    subject_type: AclSubjectType::User,
                    subject: None,
                    read: true,
                    write: true,
                    execute: true,
                },
                AclEntry {
                    subject_type: AclSubjectType::Group,
                    subject: None,
                    read: true,
                    write: false,
                    execute: true,
                },
                AclEntry {
                    subject_type: AclSubjectType::Other,
                    subject: None,
                    read: false,
                    write: false,
                    execute: false,
                },
            ];
            assert!(
                set_acl(&root, "single-dir", &acl, false)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(set_acl(&root, "dir-link", &acl, false).await.is_err());
        }
    }
}
