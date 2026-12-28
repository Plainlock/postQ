//! Ownership and mode checks for the trust and state directories
//! (format.md 6.1).

use crate::error::{Error, Result};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

/// Whether ownership checks run. Release code always uses `Enforce`; only the
/// `test-util` feature exposes the other value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Checks {
    Enforce,
    #[cfg_attr(not(any(test, feature = "test-util")), allow(dead_code))]
    SkipOwnership,
}

fn perm_err(path: &Path, why: impl Into<String>) -> Error {
    Error::Permissions { path: path.to_path_buf(), why: why.into() }
}

fn meta(path: &Path) -> Result<std::fs::Metadata> {
    std::fs::symlink_metadata(path).map_err(|source| Error::Io { path: path.to_path_buf(), source })
}

fn check_mode(path: &Path, m: &std::fs::Metadata) -> Result<()> {
    if m.file_type().is_symlink() {
        return Err(perm_err(path, "is a symbolic link"));
    }
    if m.permissions().mode() & 0o022 != 0 {
        return Err(perm_err(path, "is group- or world-writable"));
    }
    Ok(())
}

/// Owned by root, not group/world-writable, not a symlink.
pub(crate) fn root_owned(path: &Path, checks: Checks) -> Result<()> {
    let m = meta(path)?;
    if checks == Checks::Enforce {
        check_mode(path, &m)?;
        if m.uid() != 0 {
            return Err(perm_err(path, "must be owned by root"));
        }
    } else if m.file_type().is_symlink() {
        return Err(perm_err(path, "is a symbolic link"));
    }
    Ok(())
}

/// `path` and every directory above it up to `/` are root-owned and not
/// writable by anyone else. The path must be absolute.
pub(crate) fn root_owned_chain(path: &Path, checks: Checks) -> Result<()> {
    if !path.is_absolute() {
        return Err(perm_err(path, "must be an absolute path"));
    }
    let mut p: Option<&Path> = Some(path);
    while let Some(dir) = p {
        root_owned(dir, checks)?;
        p = dir.parent();
    }
    Ok(())
}

/// The effective user of this process. Linux: the owner of /proc/self.
fn euid() -> Option<u32> {
    if cfg!(target_os = "linux") { std::fs::metadata("/proc/self").ok().map(|m| m.uid()) } else { None }
}

/// Owned by this process's effective user, not group/world-writable, not a
/// symlink.
pub(crate) fn self_owned(path: &Path, checks: Checks) -> Result<()> {
    let m = meta(path)?;
    if m.file_type().is_symlink() {
        return Err(perm_err(path, "is a symbolic link"));
    }
    if checks == Checks::Enforce {
        check_mode(path, &m)?;
        if let Some(uid) = euid()
            && m.uid() != uid
        {
            return Err(perm_err(path, format!("must be owned by the verifying user (uid {uid})")));
        }
    }
    Ok(())
}
