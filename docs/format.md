# signet format, version 1

This document is meant to be enough to write a second, independent
implementation. Where it and the code disagree, that is a bug in one of them;
report it.

Status: draft, revised after adversarial review 1 (findings F1 to F23, listed
in the pull request). Nothing here is frozen until the `signet-api-v1` tag
exists.

## 1. Conventions

- All integers are unsigned and big-endian. `u8`, `u16`, `u32`, `u64` are 1,
  2, 4 and 8 bytes.
- `name8` is a `u8` length `n` followed by `n` bytes, where `1 <= n <= 64`,
  every byte is in `[a-z0-9._-]` and the first byte is in `[a-z0-9]`. These
  are identifiers (namespaces, payload types, subjects, signer ids, hosts),
  never free text. The same rule applies to the same identifiers in text
  files.
- "Ordered by name" means lexicographic order of the raw identifier bytes,
  where a proper prefix sorts first (`a` < `aa` < `b`). The length prefix of
  `name8` plays no part.
- `||` is concatenation. SHA-512 and SHA-256 are FIPS 180-4.
- "Reject" means the operation fails with an error and returns nothing else.
  There are no warnings and no partial results.
- A decoder must reject: a length beyond the input, a length beyond the stated
  cap, any byte left over after the last field, and any value outside the
  stated range. Caps are checked before memory is allocated for the field.
- `generation` and policy `version` are at most 2^63 - 1 (they also have to
  fit a TOML integer). Larger values are rejected.

## 2. Signature scheme

There is one scheme in version 1.

| scheme id (`u16`) | name | defined by |
|---|---|---|
| `0x0001` | `mldsa65-ed25519-sha512` | RFC 10073, `id-MLDSA65-Ed25519-SHA512` |

Any other scheme id is rejected. RFC 10073 is the published form of
draft-ietf-lamps-pq-composite-sigs-19; signet follows the RFC (section 3,
"Composite ML-DSA Functions": key generation, signing and verification;
section 4, serialisation; section 7, the parameter table). Section numbers
were taken from draft 19 and should be rechecked against the RFC's final
numbering.

From RFC 10073, for this scheme:

- Public key (1984 bytes): `mldsaPK (1952) || ed25519PK (32)`.
- Private key (64 bytes): `mldsaSeed (32) || ed25519SK (32)`. The ML-DSA-65
  key pair is derived from the seed with `ML-DSA.KeyGen_internal` from FIPS 204
  (final, August 2024), which hashes `seed || u8(k) || u8(l)`. Code written
  against the pre-final draft of FIPS 204 derives different keys.
- Signature (3373 bytes): `mldsaSig (3309) || ed25519Sig (64)`.
- To sign message `M` with context `ctx` (`len(ctx) <= 255`):
  - `M' = Prefix || Label || u8(len(ctx)) || ctx || SHA-512(M)`
  - `Prefix` = the 32 ASCII bytes `CompositeAlgorithmSignatures2025`
  - `Label` = the 30 ASCII bytes `COMPSIG-MLDSA65-Ed25519-SHA512`
  - `mldsaSig = ML-DSA-65.Sign(mldsaSK, M', ctx = Label)` (pure ML-DSA,
    FIPS 204 Algorithm 2, not HashML-DSA; hedged or deterministic signing
    verify the same way)
  - `ed25519Sig = Ed25519.Sign(ed25519SK, M')` (RFC 8032 section 5.1.6,
    PureEdDSA, no context)
- To verify, recompute `M'` and require **both** component signatures to
  verify. Either failing fails the whole signature.

signet always uses `ctx` = the 9 ASCII bytes `signet/v1`. A composite
signature made by the same key for any other purpose (another `ctx`, or none)
can never verify as a signet signature.

### 2.1 Ed25519 rules

Stricter than RFC 8032, so anything accepted here is accepted by any RFC 8032
verifier, not the other way round. With `A` the public key, `R || S` the
signature, `p = 2^255 - 19` and `L` the group order:

1. Reject `S >= L`.
2. Reject a non-canonical encoding of `A` or `R`: the encoded `y` is `>= p`,
   or `x = 0` with the sign bit set.
3. Reject `A` or `R` of small order (order dividing 8).
4. Check the cofactorless equation `[S]B = R + [k]A` with
   `k = SHA-512(R || A || M') mod L`, by recomputing `R` and comparing its
   canonical encoding with the given bytes.

Public keys are checked against rules 2 and 3 when a policy is loaded; a
policy holding a bad Ed25519 key is rejected.

### 2.2 ML-DSA rules

FIPS 204 Algorithm 3 (ML-DSA.Verify) with `ctx = Label`. A public key must be
exactly 1952 bytes and a signature exactly 3309 bytes; FIPS 204 decoding
rules (including the hint checks of Algorithm 21) apply.

## 3. Statement

The statement is the message `M` that every signer signs. It names the payload
by hash, so the payload file is never altered.

```
statement :=
    magic          19 bytes  "signet-statement-v1"
    namespace      name8     which tool (for example "countersign")
    payload_type   name8     what kind of file (for example "config")
    subject        name8     which file (for example "config.dell")
    payload_len    u64
    payload_sha512 64 bytes   SHA-512 of the payload file's exact bytes
    generation     u64       <= 2^63 - 1
    policy_id      32 bytes   SHA-256 of the exact bytes of the policy file
                              that authorises this statement (section 5)
    has_expiry     u8         0 or 1
    expiry         u64        Unix seconds; must be 0 when has_expiry is 0
```

Length: between 146 and 335 bytes.

Rules:

- `payload_type` values beginning with `signet-` are reserved. Version 1
  defines one: `signet-policy` (section 6).
- `subject` lets one verifier load several files of the same type without
  them being swappable, and can name the host a file is meant for, so a file
  signed for one machine doesn't verify on another. For `signet-policy` the
  subject is `policy`.
- `generation` is chosen by the signer. For a normal payload it must rise
  each time the payload changes (section 7). For `signet-policy` it is the new
  policy's version.

## 4. Envelope

The envelope is the detached signature file, conventionally `<payload>.signet`.

```
envelope :=
    magic          18 bytes  "signet-envelope-v1"
    stmt_len       u32       146 <= stmt_len <= 335
    statement      stmt_len bytes, parsed as section 3 with nothing left over
    count          u8        1 <= count <= 16
    count times:
        signer_id  name8
        scheme     u16       must be 0x0001
        sig_len    u16       must be 3373 for scheme 0x0001
        signature  sig_len bytes
    (end of input)
```

- Signer entries must be strictly ordered by name (section 1). This rules out
  the same signer appearing twice and makes the encoding of a given set of
  signatures unique. Example: `checker` < `mac` < `mac-2` < `reviewer`.
- Largest valid envelope: 18 + 4 + 335 + 1 + 16 x (1 + 64 + 2 + 2 + 3373)
  = 55,430 bytes. A reader rejects any envelope longer than 65,536 bytes
  without reading further.

## 5. Policy

A policy is a UTF-8 TOML 1.1.0 file without a byte-order mark. Its identity is
`policy_id = SHA-256(file bytes)`; whitespace and comments count. A reader
rejects files over 262,144 bytes before parsing, and rejects anything TOML 1.1.0
does not allow. (A TOML 1.0 parser rejects a few 1.1 forms, such as
newlines inside inline tables; a second implementation must parse 1.1.)
Integers must be non-negative and fit in 63 bits. Arrays of
tables may be written as `[[signer]]` blocks or as inline tables; they mean
the same.

```toml
signet_policy = 1                # format version; must be 1
namespace = "countersign"        # name8 rules
version = 1                      # >= 1
threshold = 2                    # default k for payloads
policy_threshold = 2             # k for policy updates; >= 2
allow_same_host = false          # optional, default false

[[signer]]
id = "mac"                       # name8 rules; unique
role = "human"                   # one of: human, checker, reviewer
host = "mac-offline"             # name8 rules; label for the machine
scheme = "mldsa65-ed25519-sha512"
public_key = "BASE64..."         # standard base64, padded, canonical
                                 # (unused bits zero), no whitespace;
                                 # 1984 bytes once decoded

[[payload]]
type = "config"                  # name8 rules; unique; not signet-*
threshold = 2                    # optional; defaults to the top-level one
require_roles = ["human"]        # optional; no duplicates

[legacy_sshsig]                  # optional; see section 9
until = "2027-03-31"             # TOML string YYYY-MM-DD, a real date, UTC
[[legacy_sshsig.allow]]
payload_type = "config"          # declared in [[payload]]
subject = "config.dell"
payload_sha512 = "hex..."        # 128 lowercase hex digits
namespace = "countersign"        # the SSHSIG namespace it was signed with
allowed_signer = "principal ssh-ed25519 AAAA..."
```

Policy rules (any violation rejects the policy):

- Every key, table and array not listed above is an error.
- 1 to 32 signers. Signer ids are unique.
- Public keys are unique, and no ML-DSA component and no Ed25519 component
  appears in two signers' keys. Every Ed25519 component passes section 2.1
  rules 2 and 3.
- `1 <= threshold <= 16`, `2 <= policy_threshold <= 16`, and every
  `[[payload]].threshold` is in `1..=16`.
- Every role in any `require_roles` is held by at least one signer.
- Every threshold is reachable: let `H` be the number of distinct hosts among
  the signers (or the number of signers, with `allow_same_host = true`).
  Each threshold must be `<= H`, and `policy_threshold` must be at most the
  number of distinct hosts even when `allow_same_host = true` (policy updates
  always count by host). At least one signer has role `human`.
- At least one `[[payload]]` table.
- `[legacy_sshsig]` in a build without the `legacy-sshsig` feature is
  rejected, so nobody believes a window is enforced where it isn't.

## 6. Policy chain

### 6.1 Files and permissions

| what | where | owner and mode |
|---|---|---|
| pin | `<trust_dir>/policy.pin` | root, not group- or world-writable |
| policies | `<trust_dir>/policies/<version>.toml` and `.toml.signet` | root, not group- or world-writable |
| state | `<state_dir>/signet.state` and `signet.lock` | the verifying service's user, mode 0600, directory 0700 |

`<trust_dir>` is `/etc/signet/<namespace>` by default, and `<state_dir>` is
chosen by the tool (for example `/var/lib/countersign/signet`). Keep the
trust directory outside any directory the tool's own user can write. The
verifier checks, and rejects otherwise:

- `<trust_dir>`, every directory above it up to `/`, the pin, the policies
  directory and every policy file it reads: owned by root, not group- or
  world-writable, not symbolic links. Because no ancestor is writable by
  anyone but root, nobody else can rename or swap them between the check and
  the read.
- `<state_dir>`, the state file and the lock file: owned by the verifying
  process's effective user, not group- or world-writable, not symbolic links.

Tests can turn these checks off; the release API can't.

The deployment this assumes: the account that can write the tool's config
files (adversary A in the threat model) is not the service's own account and
not root. If it is the service's account, it can edit the state and rollback
protection is gone.

The pin is exactly one line with one trailing LF and no CR:

```
signet-pin-v1 <version> <sha256-hex-lowercase>
```

`<version>` is decimal without leading zeros.

### 6.2 Loading

This follows TUF specification 1.0.x section 5.3 (update the root role),
with policy versions in place of root.json versions.

1. Read `<version>.toml` for the pinned version. Its SHA-256 must equal the
   pin. Parse it; its `version` must equal the pinned version. This is the
   trusted policy `P`.
2. For `v = P.version + 1, P.version + 2, ...` while `v.toml` exists:
   1. Parse `v.toml` as policy `N`. Reject if it doesn't parse. `N.version`
      must equal `v` and `N.namespace` must equal `P.namespace`.
   2. A signer id present in both `P` and `N` must have the same public key
      in both. (To change a signer's key, give the new key a new id.)
   3. Read `v.toml.signet`. Its statement must have namespace `P.namespace`,
      payload type `signet-policy`, subject `policy`, `payload_sha512` and
      `payload_len` of `v.toml`'s bytes, `generation = v`,
      `policy_id = id(P)`, and `has_expiry = 0`.
   4. Each signature entry with id `s` must verify under the key for `s` in
      `P` or `N` (by step 2 it is the same key if `s` is in both). An id in
      neither, or a signature that doesn't verify, rejects.
   5. The entries whose id is in `P` must meet `P.policy_threshold`, counted
      as the number of distinct `host` values among them **regardless of
      `allow_same_host`**, and include a `human` signer of `P`.
   6. The entries whose id is in `N` must meet `N.policy_threshold`, counted
      the same way, and include a `human` signer of `N`. (TUF requires the new root to
      be signed by its own threshold too, so a typo in a new key can't install
      a policy nobody can use.)
   7. `P = N`.
3. Files for versions below the pinned version, and the pinned version's own
   envelope, are ignored (they are history and may stay as evidence). A file
   for a version above the final version rejects (a gap is an error, not the
   end of the chain), and so does any name not of the form `<n>.toml` or
   `<n>.toml.signet`. To stage a new version, write `<v>.toml.signet` first
   and `<v>.toml` last; a verifier that sees only the envelope rejects until
   both are present.
4. With the state locked (section 8): if the state has a `policy` record for
   this namespace, reject when its version is higher than `P.version`, or
   equal with a different id. Otherwise write `P.version` and `id(P)`. A
   failed write rejects.

Removing a signer is a policy update. There is no other revocation path.

A payload statement must carry `policy_id = id(P)` for the final `P`. After a
policy update, payloads signed under the older policy no longer verify and
must be signed again. This is intended: it is what makes removing a signer
take effect.

### 6.3 Rolling out a policy, and recovering from a bad one

Every rollout ends with root moving the pin to the new version and hash, so
the pin, not only the state, bounds how far back anyone can go.

If a bad policy version was installed (for example the human key and one
other were compromised), root on the verifying host removes the policies
directory, writes a new first policy with a version higher than any bad one,
pins it, and runs `signet state reset <state_dir> <namespace>` as the
service's user (never as root, which would leave root-owned state the
service can't use), which drops the
namespace's `policy`, `gen` and `legacy-closed` records (a compromised quorum
may also have pushed generations up to freeze a payload type). Every payload
in the namespace then needs a fresh signature under the new policy. This is a
root ceremony on the box; nothing remote can do it.

A quorum can sign a generation of 2^63 - 1, after which that payload type and
subject can never move forward without this reset. That is a property of
trusting the quorum, not a bug signet can remove.

## 7. Verifying a payload

Inputs: the trusted policy `P`, the expected namespace, payload type and
subject, the payload bytes, the envelope bytes, the locked state, and a clock
(required only when the statement has an expiry).

In this order, stopping at the first failure:

1. Envelope size cap, then decode the envelope (section 4).
2. `namespace`, `payload_type` and `subject` equal the expected values, and
   the expected namespace is `P.namespace`. The payload type is declared in
   `P` and is not `signet-policy` (policies are only accepted through
   section 6).
3. `policy_id = id(P)`.
4. If `has_expiry = 1`: a clock is required, and `now < expiry`.
5. `payload_len` equals the payload's length and `payload_sha512` its SHA-512.
6. Every signer id is in `P`, the entry's scheme equals the signer's scheme,
   and the signature verifies against the statement bytes (section 2).
   One bad signature rejects the whole envelope; signatures are not skipped.
7. Counting. Let `V` be the set of verified signers.
   - The count is the number of distinct `host` values in `V`, or `|V|` when
     `allow_same_host = true`. It must reach the payload type's threshold.
   - Every role in the payload type's `require_roles` must be the role of at
     least one signer in `V`.
8. With the state locked: the state's `policy` record for the namespace must
   equal `(P.version, id(P))`. If another process has since recorded a newer
   policy, reject, so a long-running verifier can't keep trusting a signer
   that has been removed. The caller reloads the chain and tries again.
   Then the generation, against the state's record for
   `(namespace, payload_type, subject)`:
   - no record: accept;
   - `generation` lower than recorded: reject (rollback);
   - equal, with a different `payload_sha512`: reject (generation reused);
   - equal, same hash: accept (a restart);
   - higher: accept.
9. Write the new record to the state and release the lock. If saving fails,
   reject.
10. Only now hand the payload bytes to the caller. Callers must use these
    bytes and never read the file again.

## 8. State

Kept by the verifying host in `<state_dir>`, writable only by the verifying
service. Text, one record per line, each ending in LF, fields separated by
one space:

```
signet-state-v1
policy <namespace> <version >= 1> <policy-sha256-hex>
gen <namespace> <payload_type> <subject> <generation> <sha512-hex>
legacy-closed <namespace> <payload_type> <subject>
```

Numbers are decimal without leading zeros, at most 2^63 - 1; hex is
lowercase. Lines after the
first may come in any order. An unknown line, a malformed line or two lines
for the same key reject the state, and with it every verification, until a
human fixes it.

**A missing state file rejects.** The state is created once at install time
(`signet state init`), never implicitly. A state holding only the first line
is first use.

Concurrency and durability: every operation that reads the state, including
`init` and `reset`, takes `flock(LOCK_EX)` on `signet.lock` (BSD-style
whole-file lock; on Linux this does not interact with `fcntl` locks, so every
implementation must use `flock`) and holds it until it has written; it
rejects if the lock can't be taken within five seconds. Writes go to a temporary file in the same directory, which is
flushed to disk, renamed over `signet.state`, and followed by a flush of the
directory.

## 9. Legacy SSHSIG (feature `legacy-sshsig`, off by default)

For moving one already-installed file that was signed with
`ssh-keygen -Y sign` and an Ed25519 key. Its authority comes from the policy,
which lists the exact bytes; the SSHSIG check is kept as a second condition.

The caller asks for the legacy path explicitly. Callers use it only when the
envelope file is absent; a present but bad envelope never falls back. It
accepts only when all of these hold:

1. the library was built with the feature and the policy has
   `[legacy_sshsig]`;
2. a clock is supplied and `now` is before 00:00:00 UTC on `until`;
3. the state has no `gen` record and no `legacy-closed` record for this
   `(namespace, payload_type, subject)`;
4. the `[[legacy_sshsig.allow]]` entry for this payload type and subject
   (the section must have at least one entry; each entry's SSHSIG
   `namespace` is 1 to 255 printable ASCII characters)
   (at most one entry per pair; a second rejects the policy) has a
   `payload_sha512` equal to the payload's SHA-512;
5. the signature file is a strict armoured SSHSIG (OpenSSH PROTOCOL.sshsig):
   the exact BEGIN and END lines, base64 lines of at most 76 characters, each
   line ending in LF or CRLF (they may differ from line to line), nothing before or after but one optional final line end,
   strict base64; magic `SSHSIG`, version 1; public key type exactly
   `ssh-ed25519`; `reserved` empty; hash `sha256` or `sha512`; namespace equal
   to the entry's `namespace`; signature type exactly `ssh-ed25519`; and the
   key equal to the entry's `allowed_signer` key, which must be written
   exactly as `<principal> ssh-ed25519 <base64>` with no options and is
   checked when the policy loads (strict base64, a 32-byte key that passes
   section 2.1 rules 2 and 3). The Ed25519 signature follows section 2.1.

On success nothing is recorded (there is no generation). The first time a
legacy attempt for that triple sees `now >= until`, it writes `legacy-closed`
before rejecting, so a clock moved back later can't reopen the window. The
first accepted signet envelope for the triple writes a `gen` record, which
closes it the same way.

What this costs, stated plainly: until the date, the listed file is protected
by root's pin of a policy that names its hash, plus one classical Ed25519
signature. It is not post-quantum. If the listing is in the pinned first
policy, its authority is root's installation, not a human signature; only a
listing added by a later, signed policy carries the `human` guarantee. Moving
the clock forward closes the window early (a denial of service only). Only the listed bytes are accepted, so an older
legacy-signed file can't be brought back.

## 10. Key files (CLI, not needed to verify)

```
public key line:   signet-pub-v1 mldsa65-ed25519-sha512 <base64 1984 bytes>

private key file:
    magic       13 bytes "signet-key-v1"
    kind        u8   1 = passphrase-encrypted, 2 = plain
    kind 1:
        m_cost  u32  Argon2id memory in KiB   (65536 <= m_cost <= 1048576)
        t_cost  u32  Argon2id passes          (1 <= t_cost <= 16)
        p_cost  u32  Argon2id lanes           (1 <= p_cost <= 8)
        salt    16 bytes
        nonce   24 bytes
        ct      80 bytes  XChaCha20-Poly1305(key, nonce, aad, sk64) incl. tag
      key = Argon2id(passphrase, salt, m_cost, t_cost, p_cost, 32 bytes)
            (RFC 9106, version 0x13)
      aad = every byte of the file before ct
    kind 2:
        sk      64 bytes
```

The CLI reads kind 2 only from a path under `/run/credentials/`, where systemd
places credentials it has decrypted with a host-bound key. This guards
against a plaintext key being used by mistake; it is not a defence against
someone who can already read the file.

## 11. References

- RFC 10073, Composite ML-DSA for use in X.509 PKI and CMS (published form of
  draft-ietf-lamps-pq-composite-sigs-19). Test vectors: the RFC's companion
  repository, `src/testvectors.json`; the entries used are in
  `crates/signet/tests/data/rfc10073.json` with their source noted.
- FIPS 204 (ML-DSA), FIPS 180-4 (SHA-2), RFC 8032 (Ed25519), RFC 9106
  (Argon2).
- TUF specification 1.0.x, section 5.3.
- OpenSSH PROTOCOL.sshsig (legacy only).
- Related, not used: draft-miller-sshm-mldsa65-ed25519-composite-sigs
  (`ssh-mldsa65-ed25519@openssh.com`) signs over an SSH-specific encoding.
  signet neither produces nor accepts SSH composite signatures.
