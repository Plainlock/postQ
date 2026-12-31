# signet code review 2 (adversarial, on commit 2bfca91)

Scope: how 2bfca91 answers code-review-1 (C1–C11), and new bugs it brings in. Nothing in `/home/claude/postq` was edited. Proof-of-concept code is in `/home/claude/postq-review/scratch2/poc` (`poc2 dot|dotroot|eacces|gap|comp`).

Baseline: `cargo test --workspace --all-features` passes. So does `cargo test -p signet --no-default-features --features rustcrypto,sign --lib`. `cargo clippy --workspace --all-features --all-targets` is clean.

## Verdicts

| | Verdict | Evidence |
|---|---|---|
| C1 | **Fixed** | `sign-policy` now builds the full expected `Statement` and requires `env.statement_bytes == want.encode()`. `sign` does the same through `statement_for`. Since the comparison is byte-for-byte on exactly what gets signed, no field can be smuggled in. The CLI test `sign_policy_refuses_a_planted_envelope_of_another_type` covers it. Still open: entries already in the envelope aren't verified (see N6). |
| C2 | **Fixed, with a fail-open edge** | `check_policy_current` re-reads the pin and looks for `<v+1>.toml` and `<v+1>.toml.signet` under the lock. A running verifier now stops when a new policy appears, when the pin moves, or when another process loads. Rolling back by deleting v+1 after someone loaded it is still caught by the state record. See N2 and N3. |
| C3 | **Fixed** | `rustix::process::geteuid()`, with no `Option`. The non-dumpable `/proc/self` quirk is gone. |
| C4 | **Fixed** | `open_legacy` keeps the `Locked` guard through the hash check, the SSHSIG verify and building the result. It also calls `check_policy_current` now. |
| C5 | **Partial: still bypassable** | `plain_path` rejects a trailing `/` and `.`/`..` *components*. But `Path::components()` silently drops a trailing `.`, so `/root/base/countersign/.` passes (N1). |
| C6 | **Fixed (docs route)** | format.md 6.3, ceremony.md §9 and the error text all say to run `state reset` as the service's user. The comment on `reset_namespace` (`trust.rs:386`) still says "Root-only". |
| C7 | **Fixed** | `rustix::fs::OFlags::NOFOLLOW.bits()`. That value comes from linux-raw-sys for the target arch (libc on other OSes), so 32-bit ARM and PPC get the right value. |
| C8 | **Partial** | `root_owned_file` adds an `lstat` regular-file check, but the checks are still by path and then the file is opened by path. There's no `fstat` on the opened fd. The new pin re-read in `check_policy_current` does no checks at all (N4). |
| C9 | **Fixed** | format.md now covers the namespace check, the legacy entry and namespace rules, mixed line ends, state `version >= 1` (enforced in the parser), the 2^63-1 cap and the TOML 1.1 note. The policy error now says "1 to 2^63 - 1". design.md and ceremony.md now exist. |
| C10 | **Mostly fixed** | Numbers are digits only. `--expires` on an existing envelope is folded into the byte comparison. A new envelope refuses `expires <= now`. The keygen buffer and passphrases are `Zeroizing`. Still open: `load_key` still reads the file before `canonicalize` (harmless), and the stdin confirmation is now documented as a known limit rather than fixed. |
| C11 | **Partial** | Backend coverage: `rfc10073_composite_vector_rustcrypto_by_hand` checks both halves on RustCrypto alone, and that `message_representative` equals the hand-built M'. That closes most of the gap. The CI rustcrypto job runs `--lib` only, so `vectors.rs` still never runs without aws-lc. Provenance is documented in the threat model, but the file still isn't re-fetched and its SHA-256 isn't pinned. Acceptable given the offline constraint, but it is still open. |

## New findings

### N1: low (same class as C5). A trailing `/.` gets past `plain_path`

`perms.rs:82-96`. `Path::new("/a/link/.").components()` yields `[/, a, link]` and `parent()` yields `/a` (`poc2 comp`). `lstat("/a/link/.")` resolves `link`. So the symlink itself is never `lstat`ed, and the target's ancestors are never walked.

Reproduction with full `Checks::Enforce`, as root (`poc2 dotroot`). The setup: `/root/sr2-base/countersign` is a symlink to `…/scratch2/evil/trust`, and `evil` is owned by uid 1000.
- `Trust::load(target)` → "evil: must be owned by root"
- `Trust::load(link)` → "is a symbolic link"
- `Trust::load(link/.)` → **Ok(policy 1)**

The same applies to `self_owned` on the state dir.

Fix: refuse any path whose bytes differ from `path.components().collect::<PathBuf>()`. That one check covers trailing `/`, `/.`, `//` and interior `.` together. Better still, use the `openat(O_NOFOLLOW|O_DIRECTORY)` walk with `fstat` that C5 and C8 already suggested.

### N2: low. `check_policy_current` treats any `lstat` error as "no newer policy"

`trust.rs:350-353`: `if symlink_metadata(..).is_ok()`. EACCES, ENOTDIR, ELOOP and EIO are all read as absent. Reproduction (`runuser -u ubuntu -- poc2 eacces`): load v1, write `2.toml`, and `open` returns `PolicyChanged(2)`. Then remove the search bit on `policies/`: `lstat` gives `PermissionDenied`, and `open` returns **Ok**. A fresh `load` fails, so nothing moves the state record, and the running verifier keeps the superseded policy with no warning. Getting there needs root to change directory modes after loading, but this is exactly the "never silently keeps a superseded policy" promise C2 was about.

Fix: `match` on the error. Treat `NotFound` as absent, and return every other error as `Err`.

### N3: nit. A running verifier only looks one version ahead

With `3.toml` present and no `2.toml` (`poc2 gap`), a fresh `load` fails ("files for version 3 exist"), but the running verifier keeps accepting. It isn't exploitable, because v3 can't become valid without v2. Still, the two paths disagree. Listing `policies/` and rejecting anything above `v` would match `load` step 3, for one `readdir` under the lock.

### N4: nit. The pin re-read happens under the state lock with no file-type check

`check_policy_current` calls `read_capped(pin)`, which uses `File::open` and follows symlinks. If root replaces the pin with a FIFO, `open` blocks forever while holding the `flock`. Every other verifier and CLI call then times out after 5 s. It's root-only, but cheap to fix: open with `O_NOFOLLOW|O_NONBLOCK`, and `fstat` for `S_ISREG`.

### N5: nit. The race window and the wording

`open` runs `verify::check` before taking the lock, and checks currency after. A policy installed between `check_policy_current` and `save` still lets one envelope through under the old policy. That's inherent and fine (it linearises at the check), but the threat model should say so. ceremony.md §8 step 4 says verifiers stop "as soon as `2.toml` appears", but step 3 installs `2.toml.signet` first, and the probe already trips on that file. Between the two installs, fresh loads also fail as "stray". `PolicyChanged`'s message says "the recorded policy moved on to version N" when only a file appeared or the pin moved. The message should cover all three causes.

### N6: nit (left over from C1). Co-signing doesn't verify existing entries

`sign` and `sign-policy` accept whatever signatures are already in the envelope. A compromised Dell can plant a bogus `checker` entry. The human then adds a real signature, and the finished envelope fails at load. That's denial of service only. Verifying the existing entries against `cur ∪ new` (or the policy) before prompting would report it at the Mac instead of at install time.

## Checked, no problem found

- `sign`/`sign-policy` byte-equality: `statement_bytes` is kept exactly as read and `Statement::decode` is strict, so the comparison is against what was signed.
- `check_policy_current` vs. concurrent `Trust::load`: both serialise on the state lock; deleting v+1 after a load is caught by the record; apart from N2, probe errors fail closed. Only root can trip the probes, so no denial of service by a non-root adversary.
- rustix: `geteuid` is safe (`forbid(unsafe_code)` holds); `OFlags` bits fit `i32`.
