//! Policy files (format.md section 5): who may sign what.

use crate::error::{Error, Result};
use crate::scheme::{PublicKey, SCHEME_MLDSA65_ED25519, SCHEME_NAME};
use crate::statement::POLICY_TYPE;
use crate::wire::{Name, hex};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_FILE: usize = 262_144;
pub const MAX_SIGNERS: usize = 32;
pub const MAX_THRESHOLD: usize = crate::envelope::MAX_SIGNATURES;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    Human,
    Checker,
    Reviewer,
}

impl Role {
    fn parse(s: &str) -> Result<Role> {
        match s {
            "human" => Ok(Role::Human),
            "checker" => Ok(Role::Checker),
            "reviewer" => Ok(Role::Reviewer),
            other => Err(Error::Policy(format!(
                "unknown role {other:?} (known: human, checker, reviewer)"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Human => "human",
            Role::Checker => "checker",
            Role::Reviewer => "reviewer",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Signer {
    pub id: Name,
    pub role: Role,
    pub host: Name,
    pub scheme: u16,
    pub key: PublicKey,
}

#[derive(Clone, Debug)]
pub struct PayloadRule {
    pub payload_type: Name,
    pub threshold: usize,
    pub require_roles: Vec<Role>,
}

#[cfg(feature = "legacy-sshsig")]
#[derive(Clone, Debug)]
pub struct LegacyAllow {
    pub payload_type: Name,
    pub subject: Name,
    pub payload_sha512: [u8; 64],
    pub namespace: String,
    pub key: [u8; 32],
}

#[cfg(feature = "legacy-sshsig")]
#[derive(Clone, Debug)]
pub struct Legacy {
    /// Unix seconds of 00:00:00 UTC on the `until` date.
    pub until: u64,
    pub until_text: String,
    pub allow: Vec<LegacyAllow>,
}

#[derive(Clone, Debug)]
pub struct Policy {
    pub id: [u8; 32],
    pub namespace: Name,
    pub version: u64,
    pub threshold: usize,
    pub policy_threshold: usize,
    pub allow_same_host: bool,
    pub signers: Vec<Signer>,
    pub payloads: Vec<PayloadRule>,
    #[cfg(feature = "legacy-sshsig")]
    pub legacy: Option<Legacy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    signet_policy: u64,
    namespace: String,
    version: u64,
    threshold: u64,
    policy_threshold: u64,
    #[serde(default)]
    allow_same_host: bool,
    #[serde(default)]
    signer: Vec<RawSigner>,
    #[serde(default)]
    payload: Vec<RawPayload>,
    #[serde(default)]
    legacy_sshsig: Option<RawLegacy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSigner {
    id: String,
    role: String,
    host: String,
    scheme: String,
    public_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPayload {
    #[serde(rename = "type")]
    payload_type: String,
    threshold: Option<u64>,
    #[serde(default)]
    require_roles: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(not(feature = "legacy-sshsig"), allow(dead_code))]
struct RawLegacy {
    until: String,
    #[serde(default)]
    allow: Vec<RawLegacyAllow>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(not(feature = "legacy-sshsig"), allow(dead_code))]
struct RawLegacyAllow {
    payload_type: String,
    subject: String,
    payload_sha512: String,
    namespace: String,
    allowed_signer: String,
}

fn perr<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Policy(msg.into()))
}

fn threshold_value(v: u64, min: usize, what: &str) -> Result<usize> {
    let t = usize::try_from(v).unwrap_or(usize::MAX);
    if t < min || t > MAX_THRESHOLD {
        return perr(format!("{what} must be {min} to {MAX_THRESHOLD}, got {v}"));
    }
    Ok(t)
}

impl Policy {
    pub fn id_of(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    /// Parse and check a policy file (format.md section 5).
    pub fn parse(bytes: &[u8]) -> Result<Policy> {
        if bytes.len() > MAX_FILE {
            return Err(Error::TooLarge {
                what: "policy",
                got: bytes.len() as u64,
                max: MAX_FILE as u64,
            });
        }
        if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
            return perr("starts with a byte-order mark");
        }
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Policy("not UTF-8".into()))?;
        let raw: RawPolicy =
            toml::from_str(text).map_err(|e| Error::Policy(format!("TOML: {}", e.message())))?;

        if raw.signet_policy != 1 {
            return perr(format!(
                "signet_policy must be 1, got {}",
                raw.signet_policy
            ));
        }
        let namespace = Name::new(&raw.namespace)?;
        if raw.version == 0 || raw.version > i64::MAX as u64 {
            return perr("version must be 1 to 2^63 - 1");
        }
        let threshold = threshold_value(raw.threshold, 1, "threshold")?;
        let policy_threshold = threshold_value(raw.policy_threshold, 2, "policy_threshold")?;

        if raw.signer.is_empty() || raw.signer.len() > MAX_SIGNERS {
            return perr(format!("a policy has 1 to {MAX_SIGNERS} signers"));
        }
        let mut signers: Vec<Signer> = Vec::with_capacity(raw.signer.len());
        let mut ids = BTreeSet::new();
        let mut ml_halves = BTreeSet::new();
        let mut ed_halves = BTreeSet::new();
        for s in raw.signer {
            let id = Name::new(&s.id)?;
            if !ids.insert(id.clone()) {
                return perr(format!("signer {id} appears twice"));
            }
            if s.scheme != SCHEME_NAME {
                return perr(format!("signer {id}: unknown scheme {:?}", s.scheme));
            }
            let key_bytes = B64.decode(s.public_key.as_bytes()).map_err(|_| {
                Error::Policy(format!("signer {id}: public_key isn't canonical base64"))
            })?;
            let key = PublicKey::from_bytes(&key_bytes)
                .map_err(|e| Error::Policy(format!("signer {id}: {e}")))?;
            if !ml_halves.insert(key.mldsa_half().to_vec()) {
                return perr(format!(
                    "signer {id}: its ML-DSA key is already used by another signer"
                ));
            }
            if !ed_halves.insert(key.ed25519_half()) {
                return perr(format!(
                    "signer {id}: its Ed25519 key is already used by another signer"
                ));
            }
            signers.push(Signer {
                id,
                role: Role::parse(&s.role)?,
                host: Name::new(&s.host)?,
                scheme: SCHEME_MLDSA65_ED25519,
                key,
            });
        }

        if raw.payload.is_empty() {
            return perr("a policy declares at least one [[payload]] type");
        }
        let mut payloads = Vec::with_capacity(raw.payload.len());
        let mut types = BTreeSet::new();
        for p in raw.payload {
            let payload_type = Name::new(&p.payload_type)?;
            if payload_type.as_str().starts_with("signet-") {
                return perr(format!("payload type {payload_type} is reserved"));
            }
            if !types.insert(payload_type.clone()) {
                return perr(format!("payload type {payload_type} appears twice"));
            }
            let t = match p.threshold {
                Some(v) => threshold_value(v, 1, &format!("threshold for {payload_type}"))?,
                None => threshold,
            };
            let mut roles = Vec::new();
            for r in &p.require_roles {
                let role = Role::parse(r)?;
                if roles.contains(&role) {
                    return perr(format!(
                        "payload type {payload_type}: role {r} listed twice"
                    ));
                }
                if !signers.iter().any(|s| s.role == role) {
                    return perr(format!(
                        "payload type {payload_type} requires role {r}, which no signer holds"
                    ));
                }
                roles.push(role);
            }
            payloads.push(PayloadRule {
                payload_type,
                threshold: t,
                require_roles: roles,
            });
        }

        #[cfg_attr(not(feature = "legacy-sshsig"), allow(unused_mut))]
        let mut policy = Policy {
            id: Self::id_of(bytes),
            namespace,
            version: raw.version,
            threshold,
            policy_threshold,
            allow_same_host: raw.allow_same_host,
            signers,
            payloads,
            #[cfg(feature = "legacy-sshsig")]
            legacy: None,
        };

        // Reachability (format.md section 5).
        let hosts: BTreeSet<&Name> = policy.signers.iter().map(|s| &s.host).collect();
        let reachable = if policy.allow_same_host {
            policy.signers.len()
        } else {
            hosts.len()
        };
        for (what, t) in std::iter::once(("threshold".to_string(), policy.threshold)).chain(
            policy
                .payloads
                .iter()
                .map(|p| (format!("threshold for {}", p.payload_type), p.threshold)),
        ) {
            if t > reachable {
                return perr(format!(
                    "{what} {t} can never be met: only {reachable} countable signers"
                ));
            }
        }
        if policy.policy_threshold > hosts.len() {
            return perr(format!(
                "policy_threshold {} can never be met: policy updates count distinct hosts and there are {}",
                policy.policy_threshold,
                hosts.len()
            ));
        }
        if !policy.signers.iter().any(|s| s.role == Role::Human) {
            return perr("no signer has role human; policy updates need one");
        }

        match raw.legacy_sshsig {
            None => {}
            #[cfg(not(feature = "legacy-sshsig"))]
            Some(_) => return perr("[legacy_sshsig] needs a build with the legacy-sshsig feature"),
            #[cfg(feature = "legacy-sshsig")]
            Some(l) => {
                policy.legacy = Some(crate::legacy::parse_policy_section(
                    &policy,
                    l.until,
                    l.allow
                        .into_iter()
                        .map(|a| {
                            (
                                a.payload_type,
                                a.subject,
                                a.payload_sha512,
                                a.namespace,
                                a.allowed_signer,
                            )
                        })
                        .collect(),
                )?)
            }
        }

        Ok(policy)
    }

    pub fn id_hex(&self) -> String {
        hex(&self.id)
    }

    pub fn signer(&self, id: &Name) -> Option<&Signer> {
        self.signers.iter().find(|s| &s.id == id)
    }

    /// The rule for a payload type. Policy updates are never a payload rule.
    pub fn payload_rule(&self, t: &Name) -> Option<&PayloadRule> {
        if t.as_str() == POLICY_TYPE {
            return None;
        }
        self.payloads.iter().find(|p| &p.payload_type == t)
    }

    /// format.md section 7 step 7: distinct hosts among the verified signers
    /// (or all of them with `allow_same_host`), unless `by_host` forces host
    /// counting (policy updates).
    pub fn count(&self, verified: &[&Signer], by_host: bool) -> usize {
        if self.allow_same_host && !by_host {
            let ids: BTreeSet<&Name> = verified.iter().map(|s| &s.id).collect();
            ids.len()
        } else {
            let hosts: BTreeSet<&Name> = verified.iter().map(|s| &s.host).collect();
            hosts.len()
        }
    }

    /// A short readable summary, for the CLI.
    pub fn describe(&self) -> String {
        let mut by_role: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for s in &self.signers {
            by_role
                .entry(s.role.as_str())
                .or_default()
                .push(format!("{} on {}", s.id, s.host));
        }
        let mut out = format!(
            "policy {} version {} (id {})\n  payload threshold {} of {}, policy updates {} of {} hosts, same host counts {}\n",
            self.namespace,
            self.version,
            self.id_hex(),
            self.threshold,
            self.signers.len(),
            self.policy_threshold,
            self.signers
                .iter()
                .map(|s| &s.host)
                .collect::<BTreeSet<_>>()
                .len(),
            if self.allow_same_host {
                "separately"
            } else {
                "once"
            }
        );
        for (role, who) in by_role {
            out.push_str(&format!("  {role}: {}\n", who.join(", ")));
        }
        for p in &self.payloads {
            let roles: Vec<&str> = p.require_roles.iter().map(|r| r.as_str()).collect();
            out.push_str(&format!(
                "  payload {}: {} needed{}\n",
                p.payload_type,
                p.threshold,
                if roles.is_empty() {
                    String::new()
                } else {
                    format!(", including {}", roles.join(", "))
                }
            ));
        }
        out
    }
}

/// Parse `YYYY-MM-DD` (a real date) to Unix seconds at 00:00:00 UTC.
pub fn parse_date(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() != 10 || b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<u32> {
        let part = s.get(r)?;
        if !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days_in = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if d == 0 || d > *days_in.get((m - 1) as usize)? {
        return None;
    }
    // Days from civil (H. Hinnant's algorithm).
    let (y, m, d) = (y as i64, m as i64, d as i64);
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(parse_date("1970-01-01"), Some(0));
        assert_eq!(parse_date("2027-03-31"), Some(1_806_451_200));
        assert_eq!(parse_date("2028-02-29"), Some(1_835_395_200));
        for bad in [
            "2027-02-29",
            "2027-13-01",
            "2027-00-10",
            "2027-1-01",
            "27-01-01",
            "2027-01-32",
            "2027/01/01",
            "1969-12-31",
            "+027-01-01",
        ] {
            assert_eq!(parse_date(bad), None, "{bad}");
        }
    }
}
