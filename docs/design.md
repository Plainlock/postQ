# signet: design decisions

Each decision with the reason and what would change it. `format.md` is the
specification; this file is the why.

## ML-DSA backend

**Decision: AWS-LC (aws-lc-rs 1.20.0, pinned exactly) for shipped
verification and signing; RustCrypto `ml-dsa` 0.1.3 compiled into tests and
CI, and available as the `rustcrypto` feature.**

- RFC 10073 calls ML-DSA with a non-empty context (the Label). aws-lc-rs
  has ML-DSA in its stable API since 1.18, but **only with an empty
  context**. `sign_with_context` and `PqdsaVerifier::verify_with_context`
  exist only behind its `unstable` feature. So the "stable API" claim in the
  brief doesn't cover what RFC 10073 needs. signet turns on `unstable` and
  pins `=1.20.0` so an API change can't arrive in a minor update. A bump is a
  reviewed change that has to keep `tests/vectors.rs` green.
- Why still AWS-LC: as its maintainers document it, AWS-LC's ML-DSA comes
  from the mldsa-native project, which carries machine-checked
  memory-safety proofs and is what AWS ships in its validated module (not
  re-checked here). RustCrypto `ml-dsa`
  describes itself as never independently audited. For the verifier, the
  part that decides what gets accepted, the more scrutinised code wins.
- What it costs: a C build (aws-lc-sys, built with `cc`; it built here on
  Linux x86_64 without CMake) inside two tools that are small on purpose.
  That is the price of the better-checked implementation, and it is written
  down here rather than hidden.
- The cross-check: both backends must agree on RFC 10073's vectors,
  Wycheproof's ML-DSA-65 verify and seeded-sign vectors (the RustCrypto
  backend must reproduce the deterministic signatures byte for byte), and
  each other's signatures on generated messages. These run on every CI run
  and are release-blocking.
- RustCrypto signs deterministically (FIPS 204's optional deterministic
  variant), because its hedged API needs an RNG trait wiring that adds
  dependencies for no verification difference. AWS-LC signs hedged. Both
  verify the same way. Deterministic signing is weaker only against fault
  attacks on the signing machine.

## The Mac signer

Not confirmed from here: whether aws-lc-sys builds on the Mac's macOS
version, and which version that is. Two routes, in order of preference:

1. CI builds `signet` for `x86_64-apple-darwin` on an Intel macOS runner
   with `MACOSX_DEPLOYMENT_TARGET=11.0` and attaches the binary to the run.
   The owner copies it to the Mac by USB and checks its SHA-256 against the
   one printed in the CI log. No compiler ever runs on the Mac.
2. If AWS-LC won't build or run there: build with
   `--no-default-features --features rustcrypto` (pure Rust). The verifiers
   on Linux keep AWS-LC. The cross-check tests then stop being a nicety:
   they are what guarantees the Mac's signatures verify on the Dell.

The workflow file for route 1 is in `.github/workflows/ci.yml`; it has not
run yet (it runs once the PR is pushed and Actions are enabled on the repo).

## Envelope and statement

- **Fixed binary layout, not JSON.** No canonicalisation questions; a second
  implementation needs a page of `format.md`, not a JSON spec.
- **The statement names the payload by hash.** The payload file is never
  changed, so `config.toml` stays a normal file that tools and people read.
- **`subject`** was added after review 1: without it, two files of the same
  type could be swapped, and a per-host file could be replayed on another
  host.
- **Signer entries sorted, duplicates rejected** rather than "counted once":
  stricter than the brief's wording, with the same effect on counting and
  one encoding per meaning.

## Policy

- **TOML** because a person writes and reads it on the Mac before signing.
  Its identity is the SHA-256 of the exact bytes, so formatting never needs
  canonicalising.
- **Hosts, not just signers, are counted.** The brief's warning (two Dell
  signers are one signer) is enforced unless the policy says
  `allow_same_host = true`. Policy updates always count hosts.
- **`policy_threshold` is separate and at least 2**, and every policy update
  needs a `human` of both the old and the new policy, so one human key can't
  rewrite the signer set on its own.
- **A signer id can't change key between policy versions.** Rotating a key
  means a new id, so every link is unambiguous about which key verifies.

## State

- **A missing state is an error.** Created once at install (`signet state
  init`, run as the service's user).
- **`flock`, temp file, rename, directory fsync.** Two verifiers on one state
  can't lose each other's records.
- **Live policy check.** Each `open` re-reads the pin and looks for the next
  policy file under the lock, so a running daemon stops accepting a removed
  signer as soon as the new policy is installed, not at its next restart.

## Legacy SSHSIG

The installed Countersign config was signed by one Ed25519 key on the Mac.
The legacy path lists the exact SHA-512 of that file in the policy, so it
accepts that file and nothing else, until a date or until the first signet
envelope for it is accepted, whichever comes first. It is not a general
"accept old signatures" switch.

## What signet does not depend on

- No network, no clock unless a statement has an expiry (or for the legacy
  date), no private key to verify.
- No async, no serde for the binary formats, no `unsafe` in signet's crates
  (`#![forbid(unsafe_code)]`; `rustix` is used for `geteuid` and `O_NOFOLLOW`
  instead of hand-written libc calls).
