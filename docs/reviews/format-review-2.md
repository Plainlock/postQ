# signet format v1: adversarial review 2

Scope: revised `format.md` and `threat-model.md` against review 1. No code read. Statement (146 to 335) and envelope (55,430) sizes recheck correctly.

## Part 1: verdicts on F1 to F23

| # | Verdict | Why |
|---|---|---|
| F1 | Fixed | Exact bytes pinned per (type, subject) in the policy, the library checks state itself, and a `gen` or `legacy-closed` record makes the path one-way. |
| F2 | Fixed, wording wrong | Only one pinned hash is accepted, so a bypassed threshold can't choose the content, and the cost is now written down. "The human who signed that policy" is wrong for the pinned policy, which is never signed (N6). |
| F3 | Fixed | Explicit legacy call, no fallback from a bad envelope, and `legacy-closed` is kept in state. "Only when the envelope is absent" binds callers only, which is harmless now. |
| F4 | Fixed | Per-entry SSHSIG namespace and type, no options in `allowed_signer`, `ssh-ed25519` only, `reserved` empty, strict armour. |
| F5 | Fixed for policy rollback, partial for payload rollback | A missing state file rejects, `init` is explicit and the pin bounds policy rollback. Payload rollback still holds only against someone who can't write `<state_dir>`, and the verifier doesn't check that directory (N2). |
| F6 | Fixed | The policy record carries the sha256, and the same version with a different id rejects. |
| F7 | Fixed | `has_expiry = 0` is required on policy statements. |
| F8 | Fixed | `subject` is in the statement, checked, and part of the `gen` key. |
| F9 | Partial | Lock and directory fsync added. The lock type is left open, so two conforming implementations need not exclude each other (N3). The lock is also split across two operations (N1). |
| F10 | Fixed | Roles are checked over all verified signers `V` and count is by distinct hosts. That's deterministic. |
| F11 | Fixed | One id keeps one key across a link, and rotation uses a new id. |
| F12 | Fixed, one gap | `policy_threshold >= 2`, separate from the payload default. With `allow_same_host = true`, one host can still meet it alone (N7). |
| F13 | Partial | `trust_dir` checks added, but parents are left to the OS, and the doc's own example puts `trust_dir` inside A's writable `/etc/countersign`. The checks work by path, so there's a TOCTOU gap (N4). |
| F14 | Fixed | Ed25519 rules spelled out, keys validated at load, FIPS 204 final noted. The threat model still says "`verify_strict`". It should cite §2.1. |
| F15 | Fixed | Raw-byte order with a prefix-first rule, plus an example. |
| F16 | Mostly fixed | Everything asked for is done. `0x2`, `1_0` and `+1` are now implicitly allowed. They change `policy_id` but not meaning, which is fine but should be said. |
| F17 | Fixed | Every threshold is capped at 16. |
| F18 | Fixed, overcorrected | Parse failures, gaps and failed state writes reject. Strictness about files below the pin creates outage windows (N8). |
| F19 | Partial | A recovery ceremony exists, but it leaves the compromise's `gen` records in place (N5). `reset-policy` is also redundant when the new version is higher than the bad one. |
| F20 | Fixed by convention | Putting the host in `subject` works only if the caller's expected subject differs per host. |
| F21 | Fixed | The path is under `/run/credentials/`, the guard is honestly described as one against mistakes, and Argon2 caps are lowered. |
| F22 | Not fixed | Capping at 2^63−1 moves the ceiling without removing the freeze. A quorum that signs 2^63−1 still freezes the type for good, and nothing documents it (N5). |
| F23 | Fixed | Every nit addressed. |

## Part 2: new problems

### N1. Medium-high: removing a signer doesn't reach a running verifier

§6.2 step 4 checks and writes the policy record under the lock. §7 takes the lock again for `gen`, but never re-checks that the state's `policy` record still equals `(P.version, id(P))`. A daemon loads `P = 5`. Root rolls out 6 to remove a compromised signer, and a CLI check or another tool sharing the state records `policy 6`. The daemon keeps accepting payloads bound to `id(5)`, including ones signed by the removed key, until it restarts. §6.2's "this is what makes removing a signer take effect" holds only per process start.

Fix: in §7, under the same lock as the `gen` check, require the state's `policy` record for the namespace to equal `(P.version, id(P))`. If it doesn't, reject with "policy changed, reload". Better still, define a single locked operation: load the chain, then verify the payload.

### N2. Medium: payload rollback depends on an unchecked state directory, possibly writable by A

The verifier checks `trust_dir` but not `<state_dir>`. Whoever owns the state (the service's user) can lower a `gen` line by hand, without even deleting the file. Row A presents "missing state is an error" as a defence against A. But in many deployments A, who writes the tool's config directory, *is* the service's user. A can then replay any payload signed under the current policy, which with a long-lived policy can be years of configs.

Fix: (a) state in the threat model that payload rollback protection needs the config directory not to be writable by the state's owner, and give the required deployment shape. (b) Check `<state_dir>`, the state file and the lock: owned by the verifier's uid, 0700/0600, not symlinks. (c) Optionally add a root-owned `min_generation` floor so that root can bound payload rollback the way the pin bounds policy rollback.

### N3. Medium: the lock type is unspecified, and implementations may not exclude each other

"An advisory whole-file lock" covers both `flock(2)` and POSIX `fcntl` locks. On Linux the two kinds don't see each other, so an flock implementation and an fcntl implementation sharing one state get no exclusion at all. That brings back F9's lost update, and with it rollback. POSIX locks also don't exclude threads in one process, and they drop when any descriptor for the file closes. For a spec meant for second implementations, the lock kind is part of the format.

Fix: specify `flock(fd, LOCK_EX)`, or open-file-description locks (`F_OFD_SETLKW`). Say that the lock file is created `O_CREAT|O_NOFOLLOW` with mode 0600 and that NFS is unsupported. Require `state init` and `reset-policy` to take the same lock, and `init` to refuse when a state already exists.

### N4. Low-medium: trust-directory checks by path, with a parent A can write

The example `trust_dir` is `/etc/countersign/signet`, and its parent is exactly the directory A writes. A can rename the root-owned `signet` directory within that parent. It can then swap it, between the verifier's checks and its reads, for another root-owned directory (a stale copy set aside earlier, or one restored from backup), or move it aside during a rollout. With state present this is a denial of service. After a state reset (N2, a reimage) it becomes a rollback to an older pin.

Fix: require the whole parent chain to be root-owned and not writable by others, or default to `/etc/signet/<namespace>/`. Check opened descriptors, not paths: `O_DIRECTORY|O_NOFOLLOW` on `trust_dir`, then `openat` plus `fstat` for each file. Say that the envelopes are checked too.

### N5. Medium-low: generation freeze survives the recovery ceremony

F22 isn't fixed, and §6.3 resets only the `policy` record. `gen` records written under the bad policy survive. An attacker's generation of 2^63−1, or any number far above the real one, leaves each subject frozen after recovery. Row D lets automatic-only quorums do this for non-human types with no compromise of the human at all.

Fix: `reset-policy` also clears every `gen` record for the namespace (and the ceremony re-signs all payloads), or add `signet state reset-gen`. Document the freeze in the threat model, or limit how far one acceptance can jump the generation.

### N6. Low: legacy details

- `[[legacy_sshsig.allow]]` entries aren't required to be unique per `(payload_type, subject)`. Two entries with different hashes give A two files to swap between inside the window. Require uniqueness.
- The `allowed_signer` key isn't validated at load against §2.1 rules 2 and 3, as policy keys are.
- The window's authority is the pinned policy, which carries no signature at all, so for the first migration policy the guarantee is root's pin plus one Ed25519 signature. Say that, rather than "the human who signed that policy".
- Clock adversary N can set the clock forward once and write `legacy-closed` for good. That's only a DoS, but worth a line in row N.

### N7. Low: `policy_threshold` and `allow_same_host`

With `allow_same_host = true`, two `human` keys on the Mac (the envelope example's `mac` and `mac-2` suggests this) meet `policy_threshold = 2` from one stolen Mac. Row E's statement that "E alone can't rewrite the policy" then fails. Fix: always count policy updates by distinct host, whatever `allow_same_host` says, or qualify row E.

### N8. Low: strict policies directory makes rollouts non-atomic

§6.2 step 3 rejects files below the pin and the pinned version's envelope. Advancing the pin from 5 to 6 means writing the pin and deleting three files. No order of those steps avoids a moment where every verification rejects, and root has to destroy the signature that authorised the current policy. Rejecting these files buys nothing, because the walk can never select them. Fix: ignore files below the pin and the pinned version's envelope. Keep "reject" for gaps, unknown names and anything above the pin. Also state the staging order for a new version (`.signet` before `.toml`, since a `.toml` without its envelope rejects).

## Checked and found sound

- Roles over `V` with host counting: deterministic, and no lower-trust set gets through.
- Same key across a link: a key may take a new id or role in `N`, but every link still needs `P`'s threshold and a human from `P`.
- Policy envelopes can't be swapped between links (`policy_id = id(P)`, `generation = v`).
