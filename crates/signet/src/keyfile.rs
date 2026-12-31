//! Private key files (format.md section 10, feature `keyfile`).

use crate::error::{Error, Result};
use crate::scheme::{SK_LEN, SecretKey};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 13] = b"signet-key-v1";
const KIND_ENCRYPTED: u8 = 1;
const KIND_PLAIN: u8 = 2;
const HEADER_LEN: usize = 13 + 1 + 12 + 16 + 24;
const ENCRYPTED_LEN: usize = HEADER_LEN + SK_LEN + 16;
const PLAIN_LEN: usize = 13 + 1 + SK_LEN;

/// Defaults for new keys: 256 MiB, 3 passes, 1 lane. Slow on purpose; the
/// Mac signs rarely.
pub const DEFAULT_M_COST: u32 = 262_144;
pub const DEFAULT_T_COST: u32 = 3;
pub const DEFAULT_P_COST: u32 = 1;

fn kerr<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::KeyFile(msg.into()))
}

fn derive(pass: &[u8], salt: &[u8; 16], m: u32, t: u32, p: u32) -> Result<Zeroizing<[u8; 32]>> {
    if !(65_536..=1_048_576).contains(&m) || !(1..=16).contains(&t) || !(1..=8).contains(&p) {
        return kerr("Argon2 parameters out of range");
    }
    let params = Params::new(m, t, p, Some(32))
        .map_err(|e| Error::KeyFile(format!("Argon2 parameters: {e}")))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pass, salt, &mut key[..])
        .map_err(|e| Error::KeyFile(format!("Argon2: {e}")))?;
    Ok(key)
}

/// Encrypt a secret key under a passphrase.
pub fn seal(sk: &SecretKey, passphrase: &[u8], m: u32, t: u32, p: u32) -> Result<Vec<u8>> {
    if passphrase.len() < 12 {
        return kerr("use a passphrase of at least 12 characters");
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut salt).map_err(|e| Error::KeyFile(format!("no randomness: {e}")))?;
    getrandom::fill(&mut nonce).map_err(|e| Error::KeyFile(format!("no randomness: {e}")))?;
    let key = derive(passphrase, &salt, m, t, p)?;
    let mut out = Vec::with_capacity(ENCRYPTED_LEN);
    out.extend_from_slice(MAGIC);
    out.push(KIND_ENCRYPTED);
    out.extend_from_slice(&m.to_be_bytes());
    out.extend_from_slice(&t.to_be_bytes());
    out.extend_from_slice(&p.to_be_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..])
        .map_err(|_| Error::KeyFile("cipher key".into()))?;
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: sk.as_bytes(),
                aad: &out,
            },
        )
        .map_err(|_| Error::KeyFile("encryption failed".into()))?;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// The unencrypted form, for a systemd credential.
pub fn plain(sk: &SecretKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(PLAIN_LEN);
    out.extend_from_slice(MAGIC);
    out.push(KIND_PLAIN);
    out.extend_from_slice(sk.as_bytes());
    out
}

/// Whether a key file needs a passphrase.
pub fn is_encrypted(file: &[u8]) -> bool {
    file.get(13) == Some(&KIND_ENCRYPTED)
}

/// Decrypt a passphrase-protected key file.
pub fn open_sealed(file: &[u8], passphrase: &[u8]) -> Result<SecretKey> {
    if file.len() != ENCRYPTED_LEN || !file.starts_with(MAGIC) || !is_encrypted(file) {
        return kerr("not a passphrase-protected signet key file");
    }
    let (header, ct) = file.split_at(HEADER_LEN);
    let u32_at = |i: usize| -> Result<u32> {
        let b = header
            .get(i..i + 4)
            .ok_or_else(|| Error::KeyFile("truncated".into()))?;
        let mut a = [0u8; 4];
        a.copy_from_slice(b);
        Ok(u32::from_be_bytes(a))
    };
    let (m, t, p) = (u32_at(14)?, u32_at(18)?, u32_at(22)?);
    let mut salt = [0u8; 16];
    salt.copy_from_slice(
        header
            .get(26..42)
            .ok_or_else(|| Error::KeyFile("truncated".into()))?,
    );
    let nonce = header
        .get(42..66)
        .ok_or_else(|| Error::KeyFile("truncated".into()))?;
    let key = derive(passphrase, &salt, m, t, p)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..])
        .map_err(|_| Error::KeyFile("cipher key".into()))?;
    let sk = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ct,
                    aad: header,
                },
            )
            .map_err(|_| Error::KeyFile("wrong passphrase, or the file was changed".into()))?,
    );
    SecretKey::from_bytes(&sk)
}

/// Read an unencrypted key file. The caller decides where it may come from
/// (the CLI only allows `/run/credentials/`).
pub fn open_plain(file: &[u8]) -> Result<SecretKey> {
    if file.len() != PLAIN_LEN || !file.starts_with(MAGIC) || file.get(13) != Some(&KIND_PLAIN) {
        return kerr("not an unencrypted signet key file");
    }
    SecretKey::from_bytes(file.get(14..).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_and_tamper() {
        let sk = SecretKey::from_bytes(&[5u8; 64]).unwrap();
        let f = seal(&sk, b"correct horse battery", 65_536, 1, 1).unwrap();
        assert_eq!(f.len(), ENCRYPTED_LEN);
        assert_eq!(
            open_sealed(&f, b"correct horse battery")
                .unwrap()
                .as_bytes(),
            sk.as_bytes()
        );
        assert!(open_sealed(&f, b"wrong horse battery!").is_err());
        // Any header change is caught by the AEAD.
        let mut g = f.clone();
        g[27] ^= 1;
        assert!(open_sealed(&g, b"correct horse battery").is_err());
        // Parameter caps hold before any work is done.
        let mut h = f.clone();
        h[14..18].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(open_sealed(&h, b"correct horse battery").is_err());
        assert!(seal(&sk, b"short", 65_536, 1, 1).is_err());
        let p = plain(&sk);
        assert_eq!(open_plain(&p).unwrap().as_bytes(), sk.as_bytes());
        assert!(open_plain(&f).is_err());
        assert!(open_sealed(&p, b"x").is_err());
    }
}
