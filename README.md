# postQ

`signet`: a small Rust library and command-line tool that produces and checks
hybrid signatures (Ed25519 together with ML-DSA-65: the composite scheme
MLDSA65-Ed25519-SHA512 from RFC 10073) under a k-of-n signer policy.

Both halves of every signature must verify, so a break of either Ed25519 or
ML-DSA alone forges nothing. A policy says who may sign what, counts signers
on the same machine once, can require a human signer, and changes only by a
TUF-style signed update from a pinned starting point. Verifiers remember the
last accepted version of every file, so nothing can be swapped, replayed or
rolled back.

Status: pre-release. Not audited. See `STATUS.md`.

- `docs/format.md`: the wire format and verification rules, precise enough
  for a second implementation.
- `docs/threat-model.md`: what it defends, and what it doesn't. Read the box
  about same-host signers.
- `docs/design.md`: decisions and why.
- `docs/ceremony.md`: key generation and first install, step by step.
- `docs/reviews/`: the adversarial reviews and what changed because of them.

```
cargo test --workspace --all-features
cargo run -p signet-cli -- help
```

Licensed under either of MIT or Apache-2.0, at your option.
`crates/signet/tests/data/rfc10073.json` holds IETF test vectors under the
licence beside it.

Copyright (c) 2026 HayHunt Solutions.
