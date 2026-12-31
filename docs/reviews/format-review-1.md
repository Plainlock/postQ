# signet format v1: adversarial review 1

Scope: `docs/format.md` and `docs/threat-model.md` only. No code was read. RFC 10073 is checked against my knowledge of draft-ietf-lamps-pq-composite-sigs (-13 and later); I did not fetch the published RFC, so the OID and exact Label bytes should be checked against its test vectors.

---

## F1 — critical — §9 Legacy SSHSIG: rollback through the legacy path

A legacy signature carries no generation and writes no record. "The caller must apply its own rollback check" is fail-open by default. Concrete attack by adversary A (write access to `/etc/countersign`), inside the window: composite gen 7 has been accepted. A deletes `config.toml.signet`, puts back any older `config.toml` + `.sig` ever signed by an allowed legacy key (for example the pre-migration config that sent keys to a decommissioned host), and it is accepted. It also outlives policy updates, because nothing binds it to `policy_id`.

Fix: (a) legacy is refused for `(namespace, payload_type)` once any `gen` record exists for it. Migration then becomes one-way: the first composite acceptance closes legacy for that type. (b) The library does the rollback check, never the caller. Store `gen ... legacy <sha512>` and refuse a different hash unless a composite statement with a higher generation follows. (c) Better still, accept exactly one legacy hash per type, pinned in the policy (`legacy_sshsig.payload_sha512 = [...]`). The migration only has to carry the one currently installed file.

## F2 — high — §9 + threat model "Read this first", rows D/E: legacy bypasses threshold and `human`

"A legacy signature counts as satisfying the payload type's threshold and roles by itself." `allowed_signers` entries have no role or host. A single Ed25519 key, probably the key that signs Countersign's config today and so probably on the Dell, satisfies a `threshold = 2, require_roles = ["human"]` type. That contradicts the threat model's central claim that "payload types that require human cannot be satisfied by any number of Dell keys", and row D's "can't touch human payloads". During the window it is also Ed25519-only, so row G (an Ed25519 or quantum break) is unprotected too.

Fix: each `allowed_signers` entry names a policy `signer` id, and the legacy signature counts as that one signer (role and host) toward the normal threshold. Otherwise, state in the threat model that during the window each legacy type is 1-of-1, classical-only, and has no human guarantee. Also add a compile-time latest-allowed `until` so that a policy update can't extend the window indefinitely.

## F3 — high — §9: clock trust, and path selection or fallback unspecified

1. `now < until` uses a caller-supplied clock. Root, a bad NTP source or a VM snapshot restore that sets the clock back reopens legacy after `until`. "After until, the same file is rejected" is only as true as the clock.
2. The spec never says how a verifier chooses between `.signet` and SSHSIG. If an implementation tries the envelope and falls back to legacy on failure (or on a missing file), that is a downgrade, and A controls which file is present.

Fix: the caller names the format explicitly, with no fallback. If a `.signet` exists, legacy is never tried. Record `legacy-closed <namespace>` in state the first time a verification sees `now >= until`, or the first composite acceptance (F1a), so that a clock moved back later can't reopen it.

## F4 — medium — §9: legacy has no payload-type binding, and grammar gaps

SSHSIG binds only its namespace. With `payload_types = ["config", "rules"]`, a signature over a config file verifies as rules (and the reverse), defeating row J on this path. Also unspecified: `allowed_signers` options (`cert-authority`, `namespaces=`, `valid-before=`), whether principals matter, whether the `reserved` field must be empty, the armour grammar (line length, CRLF, trailing data, base64 strictness), and whether `sk-ssh-ed25519` or cert key types are refused. And will existing Countersign `.sig` files match "namespace equal to the expected namespace" at all? If they were made with `-n file`, the migration path doesn't work as written.

Fix: one payload type per legacy entry, or a per-type SSHSIG namespace written in the policy. Allowed lines must be exactly `<principal> ssh-ed25519 <base64>`, with options rejected. `reserved` must be empty. Publickey type must be exactly `ssh-ed25519`. Strict armour.

## F5 — high — §6 step 3, §8, threat model "First use" and row A: missing state means policy rollback, and the stated bound is wrong

A missing state file is silently treated as first use, while a corrupt one fails closed. With no state (fresh install, reimage, restore from backup, a tool that runs verify with an unwritable or empty state dir, or B deleting it), adversary A can delete `N.toml` files and pin the chain back to any version from the pin up. That brings back removed signers, and every payload ever signed under those older policies becomes acceptable again. The threat model says first use is "limited to payloads signed since the last policy change". That is false: it is limited to payloads signed since the **pin**. Row A's "deleting newer policy files is caught" holds only while state exists.

Fix: a missing state file is a reject. First use is an explicit `signet init` run by root that creates it. Root advances the pin (version and hash) as part of every policy rollout, so the pin itself bounds rollback. Correct the threat model text.

## F6 — medium — §6/§8: state records the policy version, not its identity

`policy <namespace> <version>` has no hash. If two different `5.toml` files ever both carry valid signatures (a superseded draft that was signed, a re-sign after a typo, a ceremony done twice), A can swap between them freely. The chain verifies either, and the version check passes.

Fix: record `policy <namespace> <version> <sha256>`, and reject the same version with a different id. This matches the `gen` rule ("equal, different hash: reject").

## F7 — medium — §6 step 2.2: policy-link expiry is a time bomb and the clock is unspecified

The whole chain is walked again on every load. A policy envelope with an expiry verifies until that moment, then breaks the chain for good. Every verification then rejects, or (if an implementation treats the failure as "chain stops") it hits the state check and rejects. Section 6 also never says a clock is required, so one implementation may skip the check without a clock (fail open) while another rejects.

Fix: forbid `has_expiry = 1` on `signet-policy` statements, or check expiry only for links newer than the state's recorded version, and require a clock in that case.

## F8 — high — §3/§7: the statement does not name the file, so files of one type can be swapped

Generation is per `(namespace, payload_type)`, and the statement names no file. If a verifier loads more than one file of the same type (Argus1 skill bundles are the obvious case, or per-host configs), A can put file X's bytes and envelope in place of file Y. Both are validly signed with the same namespace and type, and the shared generation counter either accepts the swap (`gen(X) >= gen(Y)`) or rejects legitimate files as rollbacks. Row J is incomplete.

Fix: add a `subject name8` (logical file name) to the statement, checked against the caller's expectation and keyed into `gen` records. Otherwise, mandate exactly one file per payload type per verifier and say so in both documents.

## F9 — medium — §8: concurrent writers and durability

The atomic rename prevents torn files, not lost updates. Two processes (a daemon and a CLI check, or two tools sharing a state dir) each read the state, verify and rename. The last writer drops the other's `gen` line, and that key becomes "no record: accept" (a rollback). The spec also flushes the temp file but not the directory, so after a power loss the rename can be lost and the state reverts.

Fix: an exclusive lock (`flock` on a lock file) held across read, check and write, re-reading under the lock. `fsync` the directory after the rename. Reject if the lock can't be taken.

## F10 — medium — §5 vs §7.7: roles among "counted" or "verified" signers?

The §5 comment says "each role must be present among the counted signers". §7.7 says "every role ... must belong to a verified signer". With host collapsing these differ: a human and a checker on one host, `require_roles = ["human", "checker"]`, `threshold = 1`. Under one reading this passes. Under the other, which of the two collapsed signers is "counted" is arbitrary, so it is non-deterministic. Two implementations will disagree.

Fix: pick one and define it as an algorithm. I suggest "verified signers", stated in both places, and that `require_roles` is a set with duplicates rejected.

## F11 — medium — §6 step 2.3: signer id reused across P and N with a different key

"Verify against the key of the same signer id in P or in N" is ambiguous when the id exists in both with different keys. Does an implementation try P's key and reject on failure, or try both? And because the envelope allows one entry per id, rotating the only human's key while keeping its id can't be done: one entry can't verify under both the old key (needed for step 4) and the new key (step 5).

Fix: define it per entry: `vP` = id in P and verifies under P's key; `vN` likewise for N; reject if neither is true. Then either forbid an id from changing key across one link (rotation needs a new id), or allow two entries for one id in policy envelopes. Document the first option.

## F12 — medium — §5/§6: the policy-update threshold is the top-level threshold, which may be 1

Steps 4 and 5 use `P.threshold`. `threshold = 1` is legal, so a single human key (row E) can install a policy that drops everyone else. The row E text "still needs a second signer" holds only by convention. The top-level threshold also doubles as the payload default, so lowering one lowers the other.

Fix: a separate required `policy_threshold` (≥ 2 is sensible here), or reject policies whose top-level threshold is < 2. State the actual guarantee in row E.

## F13 — medium — §6/§8: pin and state locations and permissions unspecified

Adversary A can write `/etc/<tool>`. If the pin or state lives there, or under a parent directory A can write, A replaces the pin and owns the trust root. "Installed by root" says nothing about where.

Fix: name the locations (for example `/etc/signet/<namespace>.pin` and `/var/lib/signet/<namespace>/`). The verifier checks that the file and every parent are root-owned and not group- or world-writable, opens without following symlinks, and rejects otherwise.

## F14 — medium — §2: Ed25519 rules defined by a library, plus key validation

"The strict rules of `ed25519-dalek`'s `verify_strict` ... see `tests/wycheproof.rs`" makes the spec depend on the code. That is exactly the ZIP-215 class of disagreement. Spell it out: reject `S >= L`; reject non-canonical `A` and `R` (y ≥ p, or x = 0 with the sign bit set); reject small-order `A` and `R`; use the cofactorless equation. Also validate Ed25519 public keys at policy load with the same rules. Today a small-order or non-canonical key counts toward "threshold reachable" but can never verify. And byte-equality uniqueness of components can be evaded with two encodings of one point if non-canonical keys are accepted. Also note that FIPS 204 final `KeyGen_internal` hashes `ξ || k || l`: say so, because seed-to-key code written against the pre-final draft yields different keys.

## F15 — low — §4: sort order is ambiguous

"Ascending byte order of signer_id" can mean the raw id bytes (`aa` < `b`) or the `name8` encoding with its length prefix (`01 'b'` < `02 'aa'`). Fix: lexicographic over the raw id bytes, with a proper prefix sorting first. Give a test vector.

## F16 — low — §5/§6/§8: parser and grammar ambiguities

- TOML version: 1.0 vs 1.1 (1.1 adds multi-line inline tables, trailing commas, `\e`, `\xHH`). Pin TOML 1.0, and say whether a leading BOM is rejected.
- `version` is called u64, but TOML integers are i64. Cap at 2^63−1. Say whether `0x2`, `1_0` and `+1` are accepted (TOML allows them).
- Base64: 1984 bytes ends in `==` with 4 unused bits. Require those bits to be zero, and no whitespace inside the string.
- `until`: a quoted string or a TOML local-date? Reject impossible dates (`2027-02-30`).
- Pin and state lines: exact separators, a trailing LF required or forbidden, no leading zeros, no CR, u64 overflow behaviour.
- `[legacy_sshsig]` in a build without the feature: ignored or rejected? Pick one (rejecting is safer, because a policy author would otherwise believe the window is enforced where it isn't).
- Inline-table spelling of `signer`/`payload` arrays: say explicitly that it is equivalent.

## F17 — low — §4/§5: thresholds above 16 can't be met

A policy allows 32 signers and `threshold <= number of signers`, but an envelope holds at most 16 entries. Fix: cap thresholds at 16, or raise `count`.

## F18 — low — §6: present-but-invalid policy files, stray files, state-write failure

Unspecified: whether a `v.toml` that exists but fails parsing or verification is a reject or the end of the chain. Whether files past a gap (`5.toml` when `4.toml` is missing) are an error. What happens when step 4's state write fails. Fix: reject in all three cases.

## F19 — low — §6: no recovery procedure after a policy compromise

If E plus D install a malicious `6.toml`, re-pinning at 5 doesn't help: the walk reaches 6 again, and deleting 6 trips the state check. Recovery needs a documented root procedure: a new pin at a new version, plus resetting the state's policy record.

## F20 — low — §7: no audience, cross-host replay

The statement doesn't bind a verifier or host. A config signed for host X verifies on host Y with the same namespace and type. For Countersign (where keys get delivered) that redirects key delivery. Either use distinct payload types per host (document it) or add an optional audience. Missing from the threat model.

## F21 — low — §10: key files

The kind-2 restriction keys on `$CREDENTIALS_DIRECTORY`, which any caller can set. It guards against mistakes, not attackers, so say that, or require the path under `/run/credentials/` and owned by root. The Argon2 caps (4 GiB × 64 passes) let a crafted key file cost minutes and 4 GiB. CLI-only, but lower the caps.

## F22 — low — §7.8: generation near u64::MAX freezes a type

A quorum (including automatic-only quorums for non-human types, row D) can sign generation 2^64−1, and the type can never move forward again without editing state by hand. Fix: cap generation (for example below 2^63) or document it.

## F23 — nit — threat model

- "Section numbers are cited in format.md": they aren't. Cite the RFC 10073 sections for M', key and signature layout.
- Row H: "public statements in December 2026" is uncited. Cite it or drop it.
- Missing adversary: whoever controls the clock (expiry is the only freeze defence and depends on it; legacy `until`; F3, F7).
- Row F: the CLI shows the hash and so on, but not which `policy_id` (or version) the statement binds. Show it.
- Note for callers: they must use the bytes the library returns and never re-open the file (TOCTOU against A). §7.10 implies this; say it as an API rule.

---

## Checked and found sound

- Composite construction matches RFC 10073 as I know it: Prefix and Label lengths (32/30), `u8 len(ctx) || ctx || SHA-512(M)`, ML-DSA ctx = Label, pure ML-DSA and pure Ed25519, both halves required. Sizes 1952 + 32, 3309 + 64 and the 64-byte seed private key are correct. No new combiner is invented.
- The `signet/v1` application ctx gives real domain separation from other composite uses of the same key.
- Statement length bounds (144–270) and the largest envelope (55,365) add up. `has_expiry = 0` forcing `expiry = 0` keeps the encoding canonical. Caps come before allocation, and trailing bytes are rejected.
- Namespace, payload type and `policy_id` sit inside the signed statement and are checked. `signet-` reserved and `signet-policy` refused in §7, so policy and payload statements can't be swapped.
- Sorted unique envelope ids plus unique keys and components per policy: no signer counts twice in one policy.
- Chain links need the old threshold plus a human under P, and the new threshold plus a human under N, with exact `v+1`, a fixed namespace and `policy_id = id(P)`. This is a sound TUF 5.3 analogue, apart from F6, F7 and F11.
- Binding payloads to the current `policy_id` does make signer removal take effect (given state, F5).
- The generation rules (lower: reject; equal with a different hash: reject) and "write state before returning" are correct for the single-writer case.
- A corrupt or duplicated state fails closed. "One bad signature rejects the envelope" is the right choice.
- No hash-then-sign gaps: exact payload bytes go through SHA-512, then the statement, then SHA-512 inside M'.
