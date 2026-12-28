//! Legacy OpenSSH SSHSIG acceptance for listed bytes, until a date
//! (format.md section 9, feature `legacy-sshsig`).
//!
//! The SSHSIG parser follows Countersign's `sshsig.rs` (OpenSSH
//! PROTOCOL.sshsig), made stricter: exact armour, empty `reserved`,
//! `ssh-ed25519` only, and the key must be the one the policy names.

use crate::error::{Error, Result};
use crate::policy::{Legacy, LegacyAllow, Policy, parse_date};
use crate::scheme::{ed25519_public, ed25519_verify_strict};
use crate::state::Locked;
use crate::trust::{Trust, Verified};
use crate::verify::Expect;
use crate::wire::{Name, unhex};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use sha2::{Digest, Sha256, Sha512};

const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const END: &str = "-----END SSH SIGNATURE-----";
const ED25519: &[u8] = b"ssh-ed25519";
const MAX_ARMOUR: usize = 4096;

fn lerr<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Legacy(msg.into()))
}

/// One raw `[[legacy_sshsig.allow]]` entry: payload type, subject,
/// payload_sha512, namespace, allowed_signer.
pub(crate) type RawAllow = (String, String, String, String, String);

pub(crate) fn parse_policy_section(
    policy: &Policy,
    until: String,
    allow: Vec<RawAllow>,
) -> Result<Legacy> {
    let until_secs = parse_date(&until).ok_or_else(|| {
        Error::Policy(format!(
            "legacy_sshsig.until {until:?} isn't a real YYYY-MM-DD date"
        ))
    })?;
    let mut out = Vec::new();
    for (payload_type, subject, sha, namespace, allowed_signer) in allow {
        let payload_type = Name::new(&payload_type)?;
        let subject = Name::new(&subject)?;
        if policy.payload_rule(&payload_type).is_none() {
            return Err(Error::Policy(format!(
                "legacy_sshsig: payload type {payload_type} isn't declared"
            )));
        }
        if out
            .iter()
            .any(|a: &LegacyAllow| a.payload_type == payload_type && a.subject == subject)
        {
            return Err(Error::Policy(format!(
                "legacy_sshsig: two entries for {payload_type} {subject}"
            )));
        }
        let payload_sha512 = unhex::<64>(&sha).ok_or_else(|| {
            Error::Policy("legacy_sshsig: payload_sha512 must be 128 lowercase hex digits".into())
        })?;
        if namespace.is_empty()
            || namespace.len() > 255
            || !namespace.bytes().all(|c| c.is_ascii_graphic())
        {
            return Err(Error::Policy("legacy_sshsig: bad SSHSIG namespace".into()));
        }
        let key = parse_allowed_signer(&allowed_signer)?;
        out.push(LegacyAllow {
            payload_type,
            subject,
            payload_sha512,
            namespace,
            key,
        });
    }
    if out.is_empty() {
        return Err(Error::Policy("legacy_sshsig has no allow entries".into()));
    }
    Ok(Legacy {
        until: until_secs,
        until_text: until,
        allow: out,
    })
}

/// `<principal> ssh-ed25519 <base64>`, nothing else.
fn parse_allowed_signer(line: &str) -> Result<[u8; 32]> {
    let f: Vec<&str> = line.split(' ').collect();
    let [principal, kind, b64] = f.as_slice() else {
        return Err(Error::Policy(
            "legacy_sshsig: allowed_signer must be `<principal> ssh-ed25519 <base64>`".into(),
        ));
    };
    if principal.is_empty()
        || principal.contains('"')
        || principal.contains('=')
        || kind.as_bytes() != ED25519
    {
        return Err(Error::Policy("legacy_sshsig: allowed_signer must be `<principal> ssh-ed25519 <base64>` with no options".into()));
    }
    let blob = B64
        .decode(b64)
        .map_err(|_| Error::Policy("legacy_sshsig: allowed_signer key isn't base64".into()))?;
    let key = ed25519_blob(&blob).map_err(|_| {
        Error::Policy("legacy_sshsig: allowed_signer isn't an ssh-ed25519 key".into())
    })?;
    ed25519_public(&key)
        .map_err(|e| Error::Policy(format!("legacy_sshsig: allowed_signer key: {e}")))?;
    Ok(key)
}

struct R<'a>(&'a [u8]);

impl<'a> R<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            return lerr("truncated SSH signature");
        }
        let (h, t) = self.0.split_at(n);
        self.0 = t;
        Ok(h)
    }
    fn u32(&mut self) -> Result<u32> {
        let b = self.bytes(4)?;
        let mut a = [0u8; 4];
        a.copy_from_slice(b);
        Ok(u32::from_be_bytes(a))
    }
    fn string(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.bytes(n)
    }
}

fn ed25519_blob(blob: &[u8]) -> Result<[u8; 32]> {
    let mut r = R(blob);
    if r.string()? != ED25519 {
        return lerr("key type isn't ssh-ed25519");
    }
    let k: [u8; 32] = r
        .string()?
        .try_into()
        .map_err(|_| Error::Legacy("bad key length".into()))?;
    if !r.0.is_empty() {
        return lerr("trailing bytes in key");
    }
    Ok(k)
}

fn put(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// Strict armour: BEGIN, base64 lines of at most 76 characters, END,
/// optional final line end; LF or CRLF.
fn dearmour(text: &str) -> Result<Vec<u8>> {
    if text.len() > MAX_ARMOUR {
        return lerr("signature file too large");
    }
    let body = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    let lines: Vec<&str> = body
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let (Some(first), Some(last)) = (lines.first(), lines.last()) else {
        return lerr("empty signature file");
    };
    if *first != BEGIN || *last != END || lines.len() < 3 {
        return lerr("not an armoured SSH signature");
    }
    let mut b64 = String::new();
    for l in lines.get(1..lines.len() - 1).unwrap_or_default() {
        if l.is_empty() || l.len() > 76 || l.contains('\r') {
            return lerr("bad armour line");
        }
        b64.push_str(l);
    }
    B64.decode(b64.as_bytes())
        .map_err(|_| Error::Legacy("armour isn't strict base64".into()))
}

/// Check an SSHSIG over `message` for `namespace` by exactly `key`.
pub(crate) fn verify_sshsig(
    message: &[u8],
    armoured: &str,
    namespace: &str,
    key: &[u8; 32],
) -> Result<()> {
    let blob = dearmour(armoured)?;
    let mut r = R(&blob);
    if r.bytes(6)? != b"SSHSIG" {
        return lerr("bad magic");
    }
    if r.u32()? != 1 {
        return lerr("unsupported SSHSIG version");
    }
    let pk = ed25519_blob(r.string()?)?;
    let ns = r.string()?;
    let reserved = r.string()?;
    let hash = r.string()?;
    let sig_blob = r.string()?;
    if !r.0.is_empty() {
        return lerr("trailing bytes after the signature");
    }
    if !reserved.is_empty() {
        return lerr("reserved field isn't empty");
    }
    if ns != namespace.as_bytes() {
        return lerr(format!(
            "signed for namespace {:?}, expected {namespace:?}",
            String::from_utf8_lossy(ns)
        ));
    }
    if &pk != key {
        return lerr("signed by a key the policy doesn't list for this file");
    }
    let digest: Vec<u8> = match hash {
        b"sha512" => Sha512::digest(message).to_vec(),
        b"sha256" => Sha256::digest(message).to_vec(),
        _ => return lerr("unsupported hash"),
    };
    let mut sr = R(sig_blob);
    if sr.string()? != ED25519 {
        return lerr("signature type isn't ssh-ed25519");
    }
    let sig = sr.string()?;
    if !sr.0.is_empty() {
        return lerr("trailing bytes in signature");
    }
    let mut signed = b"SSHSIG".to_vec();
    put(&mut signed, ns);
    put(&mut signed, reserved);
    put(&mut signed, hash);
    put(&mut signed, &digest);
    let vk = ed25519_public(&pk).map_err(|e| Error::Legacy(format!("key: {e}")))?;
    if !ed25519_verify_strict(&vk, &signed, sig) {
        return lerr("signature doesn't verify");
    }
    Ok(())
}

impl Trust {
    /// Accept a payload by its legacy SSHSIG (format.md section 9). Call this
    /// only when the `.signet` envelope is absent; never as a fallback after
    /// an envelope failed.
    pub fn open_legacy(
        &self,
        expect: &Expect,
        payload: Vec<u8>,
        armoured: &str,
        now: u64,
    ) -> Result<Verified> {
        let p = self.policy();
        let Some(legacy) = &p.legacy else {
            return lerr("the policy has no [legacy_sshsig] section");
        };
        if expect.namespace != p.namespace {
            return Err(Error::WrongNamespace {
                got: p.namespace.to_string(),
                expected: expect.namespace.to_string(),
            });
        }
        let key = (
            expect.namespace.clone(),
            expect.payload_type.clone(),
            expect.subject.clone(),
        );
        let mut state = Locked::open_with(self.state_dir(), self.checks())?;
        self.check_policy_current(&state)?;
        if state.records.legacy_closed.contains(&key) {
            return lerr("the legacy window for this file is closed");
        }
        if state.records.generation.contains_key(&key) {
            return lerr(
                "a signet envelope was already accepted for this file, so the legacy path is closed",
            );
        }
        if now >= legacy.until {
            state.records.legacy_closed.insert(key);
            state.save()?;
            return lerr(format!("the legacy window ended on {}", legacy.until_text));
        }
        // The lock stays held until we return, so an envelope accepted
        // concurrently can't land between this check and the answer.
        let entry = legacy
            .allow
            .iter()
            .find(|a| a.payload_type == expect.payload_type && a.subject == expect.subject)
            .ok_or_else(|| {
                Error::Legacy("the policy lists no legacy file for this type and subject".into())
            })?;
        let digest: [u8; 64] = Sha512::digest(&payload).into();
        if digest != entry.payload_sha512 {
            return lerr("these bytes aren't the file the policy lists");
        }
        verify_sshsig(&payload, armoured, &entry.namespace, &entry.key)?;
        let v = self.verified_legacy(payload, format!("legacy-{}", expect.payload_type));
        drop(state);
        v
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // ssh-keygen output shipped with RustCrypto's ssh-key tests, also used by
    // Countersign (namespace "example", message "testing").
    pub const SIG: &str = "-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgsz6u836i33yqAQ3v3qNOJB9l8b
UppPQ+0UMn9cVKq2IAAAAHZXhhbXBsZQAAAAAAAAAGc2hhNTEyAAAAUwAAAAtzc2gtZWQy
NTUxOQAAAEBPEav+tMGNnox4MuzM7rlHyVBajCn8B0kAyiOWwPKprNsG3i6X+voz/WCSik
/FowYwqhgCABUJSvRX3AERVBUP
-----END SSH SIGNATURE-----
";
    pub const PUB: &str = "user@example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti";

    #[test]
    fn real_ssh_keygen_signature() {
        let key = parse_allowed_signer(PUB).unwrap();
        verify_sshsig(b"testing", SIG, "example", &key).unwrap();
        assert!(verify_sshsig(b"testing!", SIG, "example", &key).is_err());
        assert!(verify_sshsig(b"testing", SIG, "countersign", &key).is_err());
        assert!(verify_sshsig(b"testing", SIG, "example", &[9; 32]).is_err());
        let crlf = SIG.replace('\n', "\r\n");
        verify_sshsig(b"testing", &crlf, "example", &key).unwrap();
        assert!(verify_sshsig(b"testing", &format!("x{SIG}"), "example", &key).is_err());
        assert!(verify_sshsig(b"testing", &format!("{SIG}\n"), "example", &key).is_err());
    }

    #[test]
    fn allowed_signer_syntax() {
        assert!(parse_allowed_signer(PUB).is_ok());
        assert!(parse_allowed_signer(&format!("a namespaces=\"x\" {}", &PUB[17..])).is_err());
        assert!(parse_allowed_signer(&PUB.replace(' ', "  ")).is_err());
        assert!(parse_allowed_signer(&PUB.replace("ssh-ed25519", "ssh-rsa")).is_err());
    }
}
