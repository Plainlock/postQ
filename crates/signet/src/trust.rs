//! Trust: the pin, the policy chain and the state (format.md sections 6-8),
//! and the one entry point that hands verified payload bytes back.

use crate::envelope::{self, Envelope};
use crate::error::{Error, Result};
use crate::perms::{self, Checks};
use crate::policy::{Policy, Role, Signer};
use crate::state::Locked;
use crate::statement::{POLICY_SUBJECT, POLICY_TYPE};
use crate::verify::{self, Expect, check_payload_hash, require_roles, verify_entries};
use crate::wire::{Name, parse_dec, unhex};
use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const PIN_FILE: &str = "policy.pin";
pub const POLICIES_DIR: &str = "policies";
const MAX_PIN: u64 = 256;

/// A payload that passed every check, with what was accepted.
#[derive(Debug)]
pub struct Verified {
    payload: Vec<u8>,
    /// `None` only for a legacy SSHSIG acceptance.
    pub generation: Option<u64>,
    pub signers: Vec<Name>,
    pub policy_version: u64,
    pub legacy: bool,
}

impl Verified {
    /// The verified bytes. Use these; never read the file again.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    pub fn into_payload(self) -> Vec<u8> {
        self.payload
    }
}

/// A trusted policy, loaded from a pinned chain, bound to a state directory.
#[derive(Debug)]
pub struct Trust {
    policy: Policy,
    trust_dir: PathBuf,
    pin: (u64, [u8; 32]),
    state_dir: PathBuf,
    checks: Checks,
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Io {
        path: path.to_path_buf(),
        source,
    }
}

pub(crate) fn read_capped(path: &Path, max: u64, what: &'static str) -> Result<Vec<u8>> {
    let f = std::fs::File::open(path).map_err(io(path))?;
    let mut b = Vec::new();
    f.take(max + 1).read_to_end(&mut b).map_err(io(path))?;
    if b.len() as u64 > max {
        return Err(Error::TooLarge {
            what,
            got: b.len() as u64,
            max,
        });
    }
    Ok(b)
}

fn terr<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Trust(msg.into()))
}

/// Parse `signet-pin-v1 <version> <sha256-hex>\n`.
pub fn parse_pin(b: &[u8]) -> Result<(u64, [u8; 32])> {
    let text = std::str::from_utf8(b).map_err(|_| Error::Trust("pin isn't UTF-8".into()))?;
    let Some(line) = text.strip_suffix('\n') else {
        return terr("pin must end with one newline");
    };
    let f: Vec<&str> = line.split(' ').collect();
    match f.as_slice() {
        ["signet-pin-v1", v, h] if !line.contains('\r') && !line.contains('\n') => {
            let v = parse_dec(v)
                .filter(|v| *v >= 1)
                .ok_or_else(|| Error::Trust("pin: bad version".into()))?;
            let h = unhex::<32>(h)
                .ok_or_else(|| Error::Trust("pin: bad hash (64 lowercase hex digits)".into()))?;
            Ok((v, h))
        }
        _ => terr("pin must be exactly `signet-pin-v1 <version> <sha256-hex>`"),
    }
}

pub fn render_pin(version: u64, id: &[u8; 32]) -> String {
    format!("signet-pin-v1 {version} {}\n", crate::wire::hex(id))
}

/// Which file a name in the policies directory is.
enum PolicyFile {
    Toml(u64),
    Envelope(u64),
}

fn classify(name: &str) -> Option<PolicyFile> {
    if let Some(v) = name.strip_suffix(".toml.signet") {
        return parse_dec(v).map(PolicyFile::Envelope);
    }
    if let Some(v) = name.strip_suffix(".toml") {
        return parse_dec(v).map(PolicyFile::Toml);
    }
    None
}

/// format.md 6.2 step 2: check one link from `p` to `n`.
pub(crate) fn check_link(
    p: &Policy,
    n: &Policy,
    n_bytes: &[u8],
    env_bytes: &[u8],
    v: u64,
) -> Result<()> {
    if n.version != v || n.namespace != p.namespace {
        return terr(format!(
            "policy {v}: version or namespace doesn't match the chain"
        ));
    }
    for s in &n.signers {
        if let Some(old) = p.signer(&s.id)
            && old.key != s.key
        {
            return terr(format!(
                "policy {v}: signer {} changes key; a new key needs a new id",
                s.id
            ));
        }
    }
    let env = Envelope::decode(env_bytes)?;
    let st = &env.statement;
    if st.namespace != p.namespace
        || st.payload_type.as_str() != POLICY_TYPE
        || st.subject.as_str() != POLICY_SUBJECT
        || st.generation != v
        || st.policy_id != p.id
        || st.expiry.is_some()
    {
        return terr(format!(
            "policy {v}: its envelope's statement doesn't describe this link"
        ));
    }
    check_payload_hash(st, n_bytes)?;
    // Each entry verifies under the one key its id has in P or N.
    let verified = verify_entries(&env, |id| p.signer(id).or_else(|| n.signer(id)))?;
    let in_p: Vec<&Signer> = verified.iter().filter_map(|s| p.signer(&s.id)).collect();
    let in_n: Vec<&Signer> = verified.iter().filter_map(|s| n.signer(&s.id)).collect();
    for (pol, set, which) in [(p, &in_p, "current"), (n, &in_n, "new")] {
        let got = pol.count(set, true);
        if got < pol.policy_threshold {
            return terr(format!(
                "policy {v}: signed by {got} host(s) of the {which} policy, {} needed",
                pol.policy_threshold
            ));
        }
        require_roles(set, &[Role::Human]).map_err(|_| {
            Error::Trust(format!("policy {v}: no human signer of the {which} policy"))
        })?;
    }
    Ok(())
}

impl Trust {
    /// Load the pinned policy chain from `trust_dir` (root-owned, see
    /// format.md 6.1) and record it in the state in `state_dir`.
    pub fn load(trust_dir: &Path, state_dir: &Path) -> Result<Trust> {
        Self::load_with(trust_dir, state_dir, Checks::Enforce)
    }

    /// Like `load`, without the ownership and mode checks. Only for tests;
    /// only compiled with the `test-util` feature.
    #[cfg(feature = "test-util")]
    pub fn load_for_tests(trust_dir: &Path, state_dir: &Path) -> Result<Trust> {
        Self::load_with(trust_dir, state_dir, Checks::SkipOwnership)
    }

    pub(crate) fn load_with(trust_dir: &Path, state_dir: &Path, checks: Checks) -> Result<Trust> {
        perms::root_owned_chain(trust_dir, checks)?;
        let pin_path = trust_dir.join(PIN_FILE);
        perms::root_owned_file(&pin_path, checks)?;
        let (pin_v, pin_hash) = parse_pin(&read_capped(&pin_path, MAX_PIN, "pin")?)?;

        let pdir = trust_dir.join(POLICIES_DIR);
        perms::root_owned(&pdir, checks)?;
        let mut tomls = BTreeSet::new();
        let mut envs = BTreeSet::new();
        for entry in std::fs::read_dir(&pdir).map_err(io(&pdir))? {
            let entry = entry.map_err(io(&pdir))?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            match classify(&name) {
                Some(PolicyFile::Toml(v)) => tomls.insert(v),
                Some(PolicyFile::Envelope(v)) => envs.insert(v),
                None => return terr(format!("unexpected file in {}: {name:?}", pdir.display())),
            };
        }

        let read_policy = |v: u64| -> Result<Vec<u8>> {
            let p = pdir.join(format!("{v}.toml"));
            perms::root_owned_file(&p, checks)?;
            read_capped(&p, crate::policy::MAX_FILE as u64, "policy")
        };

        let first = read_policy(pin_v)?;
        if Policy::id_of(&first) != pin_hash {
            return terr(format!("{pin_v}.toml doesn't match the pin"));
        }
        let mut p = Policy::parse(&first)?;
        if p.version != pin_v {
            return terr(format!("{pin_v}.toml says version {}", p.version));
        }

        let mut v = pin_v;
        while let Some(next) = v.checked_add(1).filter(|n| tomls.contains(n)) {
            let n_bytes = read_policy(next)?;
            let n = Policy::parse(&n_bytes)?;
            let ep = pdir.join(format!("{next}.toml.signet"));
            perms::root_owned_file(&ep, checks)?;
            let env_bytes = read_capped(&ep, envelope::MAX_FILE as u64, "envelope")?;
            check_link(&p, &n, &n_bytes, &env_bytes, next)?;
            p = n;
            v = next;
        }
        // Step 3: nothing above the final version. Files below the pin, and
        // the pinned version's own envelope, are history and ignored.
        if let Some(stray) = tomls.iter().chain(envs.iter()).find(|x| **x > v) {
            return terr(format!(
                "policy files for version {stray} exist but the chain ends at {v}"
            ));
        }

        // Step 4.
        let mut state = Locked::open_with(state_dir, checks)?;
        match state.records.policy.get(&p.namespace) {
            Some((have, _)) if *have > p.version => {
                return Err(Error::PolicyRollback {
                    got: p.version,
                    have: *have,
                });
            }
            Some((have, id)) if *have == p.version && *id != p.id => {
                return Err(Error::PolicySwapped(p.version));
            }
            Some((have, _)) if *have == p.version => {}
            _ => {
                state
                    .records
                    .policy
                    .insert(p.namespace.clone(), (p.version, p.id));
                state.save()?;
            }
        }
        Ok(Trust {
            policy: p,
            trust_dir: trust_dir.to_path_buf(),
            pin: (pin_v, pin_hash),
            state_dir: state_dir.to_path_buf(),
            checks,
        })
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The single entry point for accepting a payload: format.md section 7
    /// in full. Returns the payload only if every check passed and the new
    /// generation is saved.
    pub fn open(
        &self,
        expect: &Expect,
        payload: Vec<u8>,
        envelope: &[u8],
        now: Option<u64>,
    ) -> Result<Verified> {
        let checked = verify::check(&self.policy, expect, &payload, envelope, now)?;
        let st = &checked.statement;
        let mut state = Locked::open_with(&self.state_dir, self.checks)?;
        self.check_policy_current(&state)?;
        let key = (
            st.namespace.clone(),
            st.payload_type.clone(),
            st.subject.clone(),
        );
        match state.records.generation.get(&key) {
            Some((g, _)) if st.generation < *g => {
                return Err(Error::Rollback {
                    got: st.generation,
                    have: *g,
                });
            }
            Some((g, h)) if st.generation == *g && *h != st.payload_sha512 => {
                return Err(Error::GenerationReused(st.generation));
            }
            Some((g, _)) if st.generation == *g => {}
            _ => {
                state
                    .records
                    .generation
                    .insert(key, (st.generation, st.payload_sha512));
                state.save()?;
            }
        }
        drop(state);
        Ok(Verified {
            payload,
            generation: Some(st.generation),
            signers: checked.signers,
            policy_version: self.policy.version,
            legacy: false,
        })
    }

    /// Read `payload_path` (at most `max_payload` bytes) and `envelope_path`,
    /// then `open`.
    pub fn open_files(
        &self,
        expect: &Expect,
        payload_path: &Path,
        envelope_path: &Path,
        max_payload: u64,
        now: Option<u64>,
    ) -> Result<Verified> {
        let envelope = read_capped(envelope_path, envelope::MAX_FILE as u64, "envelope")?;
        let payload = read_capped(payload_path, max_payload, "payload")?;
        self.open(expect, payload, &envelope, now)
    }

    /// Under the state lock: the pin hasn't moved, no newer policy file has
    /// appeared, and the state's policy record is still this policy. Any of
    /// those means the caller must reload the chain.
    pub(crate) fn check_policy_current(&self, state: &Locked) -> Result<()> {
        let pin_path = self.trust_dir.join(PIN_FILE);
        perms::root_owned_file(&pin_path, self.checks)?;
        let pin = parse_pin(&read_capped(&pin_path, MAX_PIN, "pin")?)?;
        if pin != self.pin {
            return Err(Error::PolicyChanged(pin.0));
        }
        // Any policy file for a later version means reload. A directory that
        // can't be read is an error, never "nothing new".
        let pdir = self.trust_dir.join(POLICIES_DIR);
        for entry in std::fs::read_dir(&pdir).map_err(io(&pdir))? {
            let entry = entry.map_err(io(&pdir))?;
            let name = entry.file_name();
            let v = match classify(&name.to_string_lossy()) {
                Some(PolicyFile::Toml(v) | PolicyFile::Envelope(v)) => v,
                None => return terr(format!("unexpected file in {}", pdir.display())),
            };
            if v > self.policy.version {
                return Err(Error::PolicyChanged(v));
            }
        }
        match state.records.policy.get(&self.policy.namespace) {
            Some((v, id)) if *v == self.policy.version && *id == self.policy.id => Ok(()),
            Some((v, _)) => Err(Error::PolicyChanged(*v)),
            None => Err(Error::State(
                "the state has no policy record; load the trust chain first".into(),
            )),
        }
    }

    #[cfg(feature = "legacy-sshsig")]
    pub(crate) fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    #[cfg(feature = "legacy-sshsig")]
    pub(crate) fn checks(&self) -> Checks {
        self.checks
    }

    #[cfg(feature = "legacy-sshsig")]
    pub(crate) fn verified_legacy(&self, payload: Vec<u8>, signer: String) -> Result<Verified> {
        Ok(Verified {
            payload,
            generation: None,
            signers: vec![Name::new(&signer).unwrap_or_else(|_| self.policy.namespace.clone())],
            policy_version: self.policy.version,
            legacy: true,
        })
    }
}

/// Recovery: drop a namespace's records (format.md 6.3). Run as the
/// service's user, as part of root's recovery ceremony.
pub fn reset_namespace(state_dir: &Path, namespace: &Name) -> Result<()> {
    let mut s = Locked::open(state_dir)?;
    s.records.policy.remove(namespace);
    s.records.generation.retain(|(ns, _, _), _| ns != namespace);
    s.records.legacy_closed.retain(|(ns, _, _)| ns != namespace);
    s.save()
}
