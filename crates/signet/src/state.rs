//! The verifier's memory (format.md section 8): last accepted generation per
//! file, last accepted policy per namespace, closed legacy windows.

use crate::error::{Error, Result};
use crate::perms::{self, Checks};
use crate::wire::{Name, hex, parse_dec, unhex};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const STATE_FILE: &str = "signet.state";
pub const LOCK_FILE: &str = "signet.lock";
const HEADER: &str = "signet-state-v1";
const MAX_STATE: u64 = 4 * 1024 * 1024;
const LOCK_WAIT: Duration = Duration::from_secs(5);

pub type Key = (Name, Name, Name);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Records {
    pub policy: BTreeMap<Name, (u64, [u8; 32])>,
    pub generation: BTreeMap<Key, (u64, [u8; 64])>,
    pub legacy_closed: BTreeSet<Key>,
}

fn serr<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::State(msg.into()))
}

impl Records {
    pub fn parse(text: &str) -> Result<Records> {
        let mut lines = text.split_inclusive('\n');
        match lines.next() {
            Some("signet-state-v1\n") => {}
            _ => return serr("missing or wrong header line"),
        }
        let mut r = Records::default();
        for (n, raw) in lines.enumerate() {
            let line_no = n + 2;
            let Some(line) = raw.strip_suffix('\n') else {
                return serr(format!("line {line_no}: no trailing newline"));
            };
            let f: Vec<&str> = line.split(' ').collect();
            let name = |s: &str| {
                Name::new(s).map_err(|_| Error::State(format!("line {line_no}: bad identifier")))
            };
            let dup = || Error::State(format!("line {line_no}: duplicate record"));
            match f.as_slice() {
                ["policy", ns, v, id] => {
                    let v = parse_dec(v)
                        .filter(|v| *v >= 1)
                        .ok_or_else(|| Error::State(format!("line {line_no}: bad version")))?;
                    let id = unhex::<32>(id)
                        .ok_or_else(|| Error::State(format!("line {line_no}: bad policy id")))?;
                    if r.policy.insert(name(ns)?, (v, id)).is_some() {
                        return Err(dup());
                    }
                }
                ["gen", ns, t, s, g, h] => {
                    let g = parse_dec(g)
                        .ok_or_else(|| Error::State(format!("line {line_no}: bad generation")))?;
                    let h = unhex::<64>(h)
                        .ok_or_else(|| Error::State(format!("line {line_no}: bad hash")))?;
                    if r.generation
                        .insert((name(ns)?, name(t)?, name(s)?), (g, h))
                        .is_some()
                    {
                        return Err(dup());
                    }
                }
                ["legacy-closed", ns, t, s] => {
                    if !r.legacy_closed.insert((name(ns)?, name(t)?, name(s)?)) {
                        return Err(dup());
                    }
                }
                _ => return serr(format!("line {line_no}: unknown or malformed record")),
            }
        }
        Ok(r)
    }

    pub fn render(&self) -> String {
        let mut s = format!("{HEADER}\n");
        for (ns, (v, id)) in &self.policy {
            s.push_str(&format!("policy {ns} {v} {}\n", hex(id)));
        }
        for ((ns, t, sub), (g, h)) in &self.generation {
            s.push_str(&format!("gen {ns} {t} {sub} {g} {}\n", hex(h)));
        }
        for (ns, t, sub) in &self.legacy_closed {
            s.push_str(&format!("legacy-closed {ns} {t} {sub}\n"));
        }
        s
    }
}

/// The state directory, opened and locked. The lock is held until this is
/// dropped.
pub struct Locked {
    dir: PathBuf,
    _lock: File,
    pub records: Records,
    checks: Checks,
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn open_lock(dir: &Path, checks: Checks) -> Result<File> {
    perms::self_owned(dir, checks)?;
    let lp = dir.join(LOCK_FILE);
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(perms::nofollow())
        .open(&lp)
        .map_err(io(&lp))?;
    perms::self_owned(&lp, checks)?;
    let start = Instant::now();
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(f),
            Err(std::fs::TryLockError::WouldBlock) if start.elapsed() < LOCK_WAIT => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return serr("another process holds the state lock");
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(io(&lp)(e)),
        }
    }
}

impl Locked {
    /// Create a fresh, empty state (install time). Fails if one exists.
    pub fn init(dir: &Path) -> Result<()> {
        Self::init_with(dir, Checks::Enforce)
    }

    pub(crate) fn init_with(dir: &Path, checks: Checks) -> Result<()> {
        let _lock = open_lock(dir, checks)?;
        let sp = dir.join(STATE_FILE);
        if std::fs::symlink_metadata(&sp).is_ok() {
            return serr(format!("{} already exists", sp.display()));
        }
        write_atomic(dir, &Records::default().render())
    }

    pub fn open(dir: &Path) -> Result<Locked> {
        Self::open_with(dir, Checks::Enforce)
    }

    pub(crate) fn open_with(dir: &Path, checks: Checks) -> Result<Locked> {
        let lock = open_lock(dir, checks)?;
        let sp = dir.join(STATE_FILE);
        let f = match OpenOptions::new()
            .read(true)
            .custom_flags(perms::nofollow())
            .open(&sp)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return serr(format!(
                    "{} is missing; create it once at install time with `signet state init` (a missing state is never treated as a fresh start)",
                    sp.display()
                ));
            }
            Err(e) => return Err(io(&sp)(e)),
        };
        perms::self_owned(&sp, checks)?;
        let len = f.metadata().map_err(io(&sp))?.len();
        if len > MAX_STATE {
            return Err(Error::TooLarge {
                what: "state",
                got: len,
                max: MAX_STATE,
            });
        }
        let mut text = String::new();
        use std::io::Read;
        (&f).take(MAX_STATE)
            .read_to_string(&mut text)
            .map_err(io(&sp))?;
        let records = Records::parse(&text)?;
        Ok(Locked {
            dir: dir.to_path_buf(),
            _lock: lock,
            records,
            checks,
        })
    }

    pub fn save(&self) -> Result<()> {
        let _ = self.checks;
        write_atomic(&self.dir, &self.records.render())
    }
}

/// Write to a temporary file, flush, rename over the state, flush the
/// directory.
fn write_atomic(dir: &Path, text: &str) -> Result<()> {
    let sp = dir.join(STATE_FILE);
    let tmp = dir.join(".signet.state.tmp");
    let _ = std::fs::remove_file(&tmp);
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(perms::nofollow())
            .open(&tmp)
            .map_err(io(&tmp))?;
        f.write_all(text.as_bytes()).map_err(io(&tmp))?;
        f.sync_all().map_err(io(&tmp))?;
    }
    std::fs::rename(&tmp, &sp).map_err(io(&sp))?;
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(io(dir))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    fn n(s: &str) -> Name {
        Name::new(s).unwrap()
    }

    #[test]
    fn roundtrip() {
        let mut r = Records::default();
        r.policy.insert(n("countersign"), (3, [1; 32]));
        r.generation.insert(
            (n("countersign"), n("config"), n("config.dell")),
            (7, [2; 64]),
        );
        r.legacy_closed
            .insert((n("countersign"), n("config"), n("config.dell")));
        assert_eq!(Records::parse(&r.render()).unwrap(), r);
    }

    #[test]
    fn rejects_malformed() {
        let h = "signet-state-v1\n";
        for bad in [
            String::new(),
            "signet-state-v2\n".into(),
            format!("{h}policy ns 01 {}\n", "00".repeat(32)),
            format!("{h}policy ns 1 {}\n", "AA".repeat(32)),
            format!("{h}policy ns 1 {}", "00".repeat(32)),
            format!(
                "{h}policy ns 1 {}\npolicy ns 2 {}\n",
                "00".repeat(32),
                "00".repeat(32)
            ),
            format!("{h}gen ns t s 1 {}\n", "00".repeat(63)),
            format!("{h}frobnicate\n"),
            format!("{h}policy  ns 1 {}\n", "00".repeat(32)),
            format!("{h}gen ns t s 1 {} extra\n", "00".repeat(64)),
        ] {
            assert!(Records::parse(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn missing_state_is_an_error_and_init_once() {
        let d = TempDir::new("state");
        assert!(matches!(
            Locked::open_with(d.path(), Checks::SkipOwnership),
            Err(Error::State(_))
        ));
        Locked::init_with(d.path(), Checks::SkipOwnership).unwrap();
        assert!(Locked::init_with(d.path(), Checks::SkipOwnership).is_err());
        let mut l = Locked::open_with(d.path(), Checks::SkipOwnership).unwrap();
        l.records.policy.insert(n("x"), (1, [0; 32]));
        l.save().unwrap();
        drop(l);
        let l = Locked::open_with(d.path(), Checks::SkipOwnership).unwrap();
        assert_eq!(l.records.policy.len(), 1);
    }

    #[test]
    fn lock_excludes_a_second_holder() {
        let d = TempDir::new("state-lock");
        Locked::init_with(d.path(), Checks::SkipOwnership).unwrap();
        let held = Locked::open_with(d.path(), Checks::SkipOwnership).unwrap();
        let t = std::time::Instant::now();
        assert!(Locked::open_with(d.path(), Checks::SkipOwnership).is_err());
        assert!(t.elapsed() >= LOCK_WAIT);
        drop(held);
        assert!(Locked::open_with(d.path(), Checks::SkipOwnership).is_ok());
    }
}
