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
    Error::Permissions {
        path: path.to_path_buf(),
        why: why.into(),
    }
}

fn meta(path: &Path) -> Result<std::fs::Metadata> {
    std::fs::symlink_metadata(path).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })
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
    plain_path(path)?;
    let mut p: Option<&Path> = Some(path);
    while let Some(dir) = p {
        root_owned(dir, checks)?;
        p = dir.parent();
    }
    Ok(())
}

/// The effective user of this process.
fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// O_NOFOLLOW for this platform.
pub(crate) fn nofollow() -> i32 {
    rustix::fs::OFlags::NOFOLLOW.bits() as i32
}

/// Reject paths whose last component could be resolved through a symlink by
/// `lstat` (a trailing slash), and `.`/`..` components that make the walk
/// above check different directories than the ones used.
fn plain_path(path: &Path) -> Result<()> {
    use std::path::{Component, PathBuf};
    // `components()` silently drops a trailing `.`, trailing slashes and
    // repeated slashes, so compare the bytes with the normalised form: any
    // difference is refused.
    let normal: PathBuf = path.components().collect();
    if normal.as_os_str() != path.as_os_str() {
        return Err(perm_err(
            path,
            "must be written plainly: no trailing slash, no //, no . components",
        ));
    }
    if path
        .components()
        .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
    {
        return Err(perm_err(path, "must not contain . or .. components"));
    }
    Ok(())
}

/// A regular file owned by root, not group/world-writable.
pub(crate) fn root_owned_file(path: &Path, checks: Checks) -> Result<()> {
    plain_path(path)?;
    root_owned(path, checks)?;
    if !meta(path)?.file_type().is_file() {
        return Err(perm_err(path, "is not a regular file"));
    }
    Ok(())
}

/// Owned by this process's effective user, not group/world-writable, not a
/// symlink.
pub(crate) fn self_owned(path: &Path, checks: Checks) -> Result<()> {
    plain_path(path)?;
    let m = meta(path)?;
    if m.file_type().is_symlink() {
        return Err(perm_err(path, "is a symbolic link"));
    }
    if checks == Checks::Enforce {
        check_mode(path, &m)?;
        let uid = euid();
        if m.uid() != uid {
            return Err(perm_err(
                path,
                format!(
                    "must be owned by the user running this (uid {uid}); run state commands as the service's user"
                ),
            ));
        }
    }
    Ok(())
}
