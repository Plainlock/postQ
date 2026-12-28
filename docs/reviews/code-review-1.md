# signet code review 1 (adversarial)

Scope: `/home/claude/postq`, branch `claude/signet-core`, `crates/signet/src`, `crates/signet-cli/src`, checked against `docs/format.md` and `docs/threat-model.md`. Nothing in the repo was edited. Proof-of-concept code is in `/home/claude/postq-review/scratch/poc` (`cargo run -- c1|slash|reset|nest|toml-date`).

Baseline: `cargo test --workspace --all-features` passes (0 failures). `cargo clippy --workspace --all-features --all-targets` is clean with the workspace's deny lints (unwrap, expect, panic, indexing).

I found no way to make `Trust::open`, `Trust::load` or `check` accept a forged or under-threshold envelope. The decoders, the composite construction, the counting and the chain logic hold up. The real problems are in the CLI that produces the human's signature, in how long a superseded policy stays live, and in a few permission-check edges.

---

## C1: medium. `sign-policy` signs an existing envelope without checking its statement is a policy update

`crates/signet-cli/src/main.rs:360-366`

When `NEW.toml.signet` already exists (the normal case: the Dell prepares and signs it, then the Mac adds the human signature), `sign_policy` checks only `payload_len`/`payload_sha512` against the new policy bytes, `policy_id == cur.id` and `generation == new.version`. It never checks `namespace`, `payload_type == "signet-policy"`, `subject == "policy"` or `expiry == None`. `sign` does check namespace, type, subject and policy for payloads (`main.rs:322-327`). `sign-policy` doesn't.

A compromised Dell can therefore write an envelope whose statement says `payload_type = "config"`, `subject = "config.dell"`, payload = the new policy's bytes, and sign it with `checker`. The human runs `signet sign-policy`, sees "About to sign the update as mac" under two policy summaries, types the hash prefix, and the result is a valid human + checker signature over those bytes as a countersign `config`.

Reproduction (`poc c1`): the CLI's three checks pass, then
`signet::check(cur, countersign/config/config.dell, new_policy_bytes, env)` returns `Ok((["checker","mac"], 2))`, with `require_roles = ["human"]` met.

What's limiting it: the payload has to parse as a valid policy (the CLI calls `Policy::parse` on `--new`), so whether this does damage depends on how leniently the consumer parses a policy-shaped TOML file. Shepherd's `rules.toml` with all-default fields is the case to worry about. The summary does print `payload type config`. But this is exactly threats F and J, and the threat model counts the human as the last defence.

Fix: in `sign_policy`, require the existing statement to equal the one the CLI would build (namespace, `POLICY_TYPE`, `POLICY_SUBJECT`, len, hash, generation, policy_id, `expiry: None`). The simplest way is to build the expected `Statement` and compare `env.statement_bytes == expected.encode()`. Do the same byte-equality check in `sign`, and also verify the signatures already in the envelope (or refuse foreign entries) so the operator isn't co-signing junk.

## C2: medium. A long-running verifier keeps a superseded policy, and a removed signer stays valid

`crates/signet/src/trust.rs:232-236, 274-280`. Threat model, last bullet: "it never silently keeps a superseded policy".

`Trust::open` only compares its in-memory policy with the state's `policy` record. That record moves only when some process calls `Trust::load`. If the only verifier is a long-running watcher (Shepherd's allowlist watcher, Countersign's daemon), root can install `v+1.toml`, which removes a compromised signer, and move the pin, and the watcher will keep accepting envelopes from the removed signer until it restarts or someone happens to run `Trust::load` against the same state dir. format.md 6.2 calls removing a signer the only revocation path, so this delays revocation without limit and says nothing about it.

Fix (any of these): (a) in `open`, under the state lock, re-read the pin and check that `<P.version+1>.toml` doesn't exist and the pin's version is ≤ `P.version`, rejecting with `PolicyChanged` otherwise. It costs a few `stat`s. (b) have `Trust::load` record a generation counter that `open` compares against a cheap dir mtime or listing. (c) at minimum, make `open_files` re-validate the chain whenever the trust dir's mtime changes, and fix the threat-model sentence.

## C3: low-medium. The ownership check for the state directory fails open when `/proc` isn't there, and is skipped on non-Linux

`crates/signet/src/perms.rs:375-394`

`euid()` returns the owner of `/proc/self`, or `None` on non-Linux or if `/proc` can't be read. On `None` the uid comparison is skipped and only the mode check runs. So on macOS or a BSD, or in a chroot, container or sandbox without `/proc`, the state, lock and state-dir ownership checks silently stop happening. Also, for a non-dumpable process (file capabilities, setuid helpers, `prctl(PR_SET_DUMPABLE,0)`), the kernel makes `/proc/self` root-owned, so the check then demands root-owned state. That fails closed, but confusingly.

Fix: use a real `geteuid()`. `rustix::process::geteuid()` is safe, so `forbid(unsafe_code)` stays. Treat "can't determine euid" as an error under `Checks::Enforce`.

## C4: low. Race in the legacy path: the lock is dropped before verifying, and nothing is re-checked

`crates/signet/src/legacy.rs:197-221`

`open_legacy` takes the lock, checks there's no `gen` record and no `legacy-closed` record, then `drop(state)`, and only after that hashes and verifies the SSHSIG and returns success. Success records nothing. If another process (the CLI, or a second instance) accepts a signet envelope for the same triple in that window and writes a `gen` record, the legacy call still returns the old listed bytes afterwards. That's a rollback to pre-migration content after a newer generation was accepted, which format.md 9 says the first accepted envelope prevents.

Fix: keep the `Locked` guard until return. The SSHSIG verify is microseconds, so there's no reason to release it.

## C5: low. A trailing slash on `trust_dir` follows a final-component symlink and skips the target's ancestors

`crates/signet/src/perms.rs:332-372`

`symlink_metadata` is `lstat`, and on Linux `lstat("…/link/")` follows the symlink because of the trailing slash. `Path::parent("/a/link/")` is `/a`. So `Trust::load("/etc/signet/countersign/", …)` with `countersign` a symlink passes the "not a symbolic link" check, checks only the target directory itself, and never checks the target's parents. If the target lives under a directory adversary A can write, A can rename it and swap in its own tree, which defeats the argument in format.md 6.1 ("because no ancestor is writable by anyone but root…").

Reproduction (`poc slash`): `symlink_metadata(".../link/")` → `is_symlink=false is_dir=true`; parent = `.../slash`; without the slash, `is_symlink=true`.

It needs root to have created the symlink, but config values with trailing slashes are common. Fix: rebuild the path from `Path::components()` before checking (that drops the trailing separator), or reject paths that end in `/`. Better: walk with `openat(O_NOFOLLOW|O_DIRECTORY)` and `fstat` each fd (rustix), which also removes the check-then-open gap (C8).

## C6: low, docs vs code. `signet state reset` as root fails on the service-owned state

`crates/signet/src/trust.rs:305-311` → `state.rs:103-115` → `perms.rs:381-394`. format.md 6.3.

The recovery ceremony says root "runs `signet state reset <namespace>`". `reset_namespace` uses `Locked::open` with `Enforce`, which requires the state dir to be owned by the effective uid (0). Reproduction (`poc reset`), running as root on a state dir owned by uid 1000:
`Err(Permissions { …, why: "must be owned by the verifying user (uid 0)" })`. It fails closed, but the documented procedure doesn't work. If root "fixes" that by chowning the state to root, the service then can't open it.

Fix: either document `runuser -u <service> -- signet state reset …` in 6.3 and the CLI usage, or let reset (and only reset) accept a state owned by any non-root uid when euid is 0, re-chowning what it writes to the dir's owner.

## C7: nit. `O_NOFOLLOW` is hard-coded

`crates/signet/src/state.rs:129-133`

`0o400000` is right for x86_64 and aarch64. On 32-bit ARM and PowerPC that value is `O_LARGEFILE`, and `O_NOFOLLOW` is `0o100000`, so the flag silently does nothing there. The later `lstat` checks in `self_owned` and the `O_EXCL` on the temp file cover the gap, so I see no way to exploit it today. Use `rustix::fs::OFlags::NOFOLLOW` or `libc::O_NOFOLLOW`.

## C8: nit. Permission checks are by path, not on the opened descriptor

`trust.rs:179-183, 199-200`; `state.rs:157-167`

Trust files are checked with `lstat` and then opened by path. The state file is opened and then `lstat`ed. That's safe under the stated assumption (root-only ancestors; a service-owned state dir), but C5 shows that assumption can be weakened from outside. `fstat` on the opened fd (owner, mode, `S_ISREG`) would make the checks hold on their own terms. While you're there, require regular files: a root-owned FIFO or device in `policies/` would currently be read (capped, so it's harmless).

## C9: nit. Places where format.md and the code disagree (the doc claims it's enough for a second implementation)

- §7 step 2 and §9: the code also rejects when `Expect.namespace != P.namespace` (`verify.rs:379`, `legacy.rs:193`). Good behaviour; the doc should list it.
- §5/§9: the code requires `[legacy_sshsig]` to have at least one `allow` entry, and the SSHSIG `namespace` to be 1–255 printable ASCII (`legacy.rs:45, 51`). The doc says neither.
- §9: "LF or CRLF line ends". The code accepts a mix within one file (`legacy.rs:119`). Say "consistently" and enforce it, or document the mix.
- §8: the state parser accepts `policy <ns> 0 …` although policy versions are ≥ 1.
- The threat model points to `design.md` and the CLI usage points to `docs/ceremony.md`. Neither is in the repo.
- `policy.rs:182-183`: a version above 2^63-1 is reported as "version must be at least 1".
- §5 says TOML 1.1.0. The crate resolves `toml 1.x+spec-1.1.0`, so that matches, but a second implementation on a TOML 1.0 parser will reject files signet accepts (multi-line inline tables). Worth saying in §5.

## C10: nit. CLI loose ends

- `sign` with an existing envelope ignores `--expires` without saying so (`main.rs:319-334`). Reject it, or require it to match.
- `--generation`/`--expires`/`--now` go through `u64::from_str`, which accepts `+5`. `--expires 0` makes an envelope that's dead on arrival. Reject `expires <= now`.
- `load_key` reads the file, then `canonicalize`s the path (`main.rs:239-245`). The location check and the read are separate operations. It can't be exploited (a swapped key fails `add_signature`'s key match), but `fstat` plus `/proc/self/fd` or open-then-`canonicalize` of the fd would be cleaner.
- `keygen --plain`: the `Vec` holding the plaintext key isn't zeroized after writing. `rpassword` returns a plain `String` before it's wrapped.
- `confirm` reads stdin, so a wrapper script can pipe the 8 characters. That's fine for automation, but the human path could read `/dev/tty`, as `rpassword` does, so a compromised wrapper on the Mac can't auto-confirm.

## C11: low. Test-vector provenance and backend coverage

`crates/signet/tests/data/rfc10073.json`: the RFC vectors were copied from the `xenseal 0.1.3` crate, not from the IETF repository. They're the only external check on the `M'`/`ctx = Label` construction. If that copy is wrong, or was regenerated by a library with the same misreading, the test agrees with it. Re-fetch from `lamps-wg/draft-composite-sigs` at the cited commit, and pin its SHA-256 in the test.

Also, with both features on, `mldsa::verify` always uses aws-lc, so the composite `PublicKey::verify` path is never exercised end to end on RustCrypto. A `--no-default-features --features rustcrypto,sign` CI job running `vectors.rs` would close that.

---

## Checked and found sound

- **Wire decoding** (`wire.rs`, `statement.rs`, `envelope.rs`): bounds-checked reader; caps checked before any allocation; the 64 KiB envelope cap applied before parsing; `stmt_len` 146..=335; count 1..=16; scheme and `sig_len` fixed; strict signer order (`>=` rejects duplicates); trailing bytes rejected; `u63` for generation; `has_expiry`/`expiry` consistency; name grammar. Every truncation is tested.
- **Composite construction** (`scheme.rs`): `M' = Prefix‖Label‖u8(len ctx)‖ctx‖SHA-512(M)`; ML-DSA gets `ctx = Label`; Ed25519 signs `M'`; ctx is `signet/v1`; both halves are evaluated and combined with `&`. Checked against the RFC vector, with and without ctx, plus single-byte corruption of each half.
- **Ed25519**: in ed25519-dalek 3.0.0, `verify_strict` rejects S ≥ L, small-order A and R, and compares the recomputed R byte for byte (which also covers a non-canonical R). Keys are checked for canonical encoding and small order at policy load. The x=0 and sign-bit cases are right.
- **aws-lc-rs 1.20.0**: `PqdsaVerifier::verify_with_context` and `sign_with_context` pass the context through to pure ML-DSA; `from_seed` is the FIPS 204 seed. The length checks happen before parsing. Both backends agree on the Wycheproof and RFC vectors.
- **Policy parsing**: `deny_unknown_fields` at every level; size cap and BOM; canonical padded base64 (the base64 0.22 `STANDARD` engine); uniqueness of ids, ML-DSA halves and Ed25519 halves; threshold ranges; reachability by host, with `policy_threshold` always counted by host; at least one human; reserved `signet-` types. The TOML recursion limit holds: 100k nested arrays give a clean error (`poc nest`). A bare TOML date for `until` is rejected (`poc toml-date`).
- **Chain** (`trust.rs`): pin format (exactly one LF, no CR, decimal with no leading zeros, lowercase hex); pinned file hash and version; files below the pin ignored; next version only from the listing; envelope required; key change under the same id rejected; envelope statement fields checked exactly; P∪N lookup; any bad entry rejects; distinct hosts counted per policy regardless of `allow_same_host`; a human from P and a human from N required (each judged by that policy's roles); gaps, strays and unknown names rejected; state step 4 handles rollback and swap correctly.
- **Payload verification** (`verify.rs`, `Trust::open`): the order matches §7; `signet-policy` is refused as a payload; the policy_id binds the statement; a missing clock with an expiry rejects; the hash and length are checked before the signatures; all entries must verify; roles are judged among verified signers; the policy-current check runs under the lock; the generation rules match §8; a failed save rejects; bytes are returned only after the save.
- **State**: strict line parser, duplicates rejected, missing file is an error, `init` refuses to overwrite, `flock` exclusive lock with a 5 s timeout (std `try_lock`), temp file with `O_EXCL` + fsync + rename + directory fsync.
- **Legacy** (apart from C4): requires the feature, the policy section and a clock; checks `legacy-closed` and `gen` first; writes the closure when the window has passed; requires the listed hash; strict armour and base64; `reserved` empty; the key must match exactly; strict Ed25519; only `sha256`/`sha512`.
- **Key files**: Argon2 parameter caps checked before any work; the AEAD covers the whole header; exact lengths; plain keys only from `/run/credentials/`. **CLI**: `keygen` uses `create_new` with mode 0600 and never overwrites; `--yes` only for credential keys; envelopes are replaced via `O_EXCL` temp file + rename; `sign` checks an existing envelope's namespace, type, subject, policy, generation and hash; `add_signature` checks the key against the policy.
