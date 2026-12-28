# STATUS

Kept current so anyone can resume from here without the conversation that
produced it. Times are UTC.

## Done

- `docs/format.md`, `docs/threat-model.md` written first, attacked twice by a
  reviewer that saw only the documents (`docs/reviews/format-review-1.md`,
  23 findings; `format-review-2.md`, 8 more). Every finding fixed or written
  down as a limit.
- `crates/signet`: statement and envelope encoding, RFC 10073 composite
  scheme, TOML policies, pinned policy chain, locked state, legacy SSHSIG
  (feature), signing and key files (features).
- `crates/signet-cli`: `keygen`, `pubkey`, `policy check`, `sign`,
  `sign-policy`, `verify`, `inspect`, `state init|reset`.
- Tests (`cargo test --workspace --all-features`): RFC 10073 vectors,
  Wycheproof ML-DSA-65 (verify and seeded sign) and Ed25519 vectors, both
  ML-DSA backends cross-checked both ways, the brief's negative table, chain
  and state cases, CLI end to end.
- Fuzzing: four cargo-fuzz targets (`envelope`, `policy`, `state`, `check`),
  each run 900 seconds on 2026-12-28 with no crash (59.1M, 3.8M, 19.7M and
  5.5M executions). Minimised corpora committed (policy corpus cut to its
  300 smallest inputs to keep the repo small).
- Code review by a fresh context (`docs/reviews/code-review-1.md`): no
  forgery or counting bug found. Fixed: C1 (sign-policy now requires the
  exact policy-update statement), C2 (each `open` re-reads the pin and looks
  for the next policy under the lock), C3 (`geteuid` via rustix), C4 (legacy
  holds the lock until it returns), C5 (trailing slash and `.`/`..` refused),
  C6 (docs: state commands run as the service user), C7 (`O_NOFOLLOW` from
  rustix), C8 (policy and pin must be regular files), C9 (format.md
  updated), C10 (number parsing, past expiry, `--expires` on an existing
  envelope, zeroised key buffer; stdin confirmation written down as a
  limit), C11 (composite vector checked by hand on the RustCrypto backend;
  vector provenance written down).
- Second code review of those fixes (`docs/reviews/code-review-2.md`): six
  closed outright; then fixed N1 (any path that differs from its normalised
  form is refused, closing the trailing `/.` bypass), N2 and N3 (a running
  verifier lists the policies directory under the lock: any later version
  or an unreadable directory stops it), N4 (pin type and owner checked on
  re-read), N5 (docs and error text), N6 (the CLI verifies existing
  signatures before adding one), and C11 (the RustCrypto-only build runs the
  negative and chain tests in CI; the vector file's SHA-256 is pinned in a
  test). Still by path, not by opened descriptor (C8): written down; every
  ancestor is root-owned, so only root can swap a path.
- `cargo deny check`: advisories, bans, licences, sources ok. Duplicate
  versions of the RustCrypto 0.10/0.11 families (sha2, digest) come from
  `ml-dsa`; warnings only.

## Decisions (reasons in docs/design.md)

- AWS-LC for shipped ML-DSA, pinned `=1.20.0` with its `unstable` feature,
  because only that exposes ML-DSA contexts, which RFC 10073 needs.
- RFC 10073 (the published draft 19), not the draft text.
- Statement carries a `subject`; envelope signers sorted and unique; missing
  state is an error; policy updates count hosts and need a human of both
  policies; a signer id can't change key.

## Not done / not run

- The macOS signer build has never run (CI job written, runner label
  `macos-15-intel` unconfirmed). The Mac's macOS version is unknown.
- No ACVP files bundled (Wycheproof and RFC vectors instead).
- MSRV job (1.89) written, not run here (local toolchain is 1.100).
- No independent human review, no audit.

## Open questions for the owner

1. Which macOS version is on the Mac? (Decides the deployment target.)
2. Is a separate `backup` human key (docs/ceremony.md) what you want, or an
   encrypted copy of the Mac key?

## Exact next step

Freeze the API with tag `signet-api-v1` on the reviewed commit, then
Deliverable B (Shepherd) and C (Countersign), pinned to that commit.
