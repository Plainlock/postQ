# postQ

Work in progress. Nothing here is usable yet.

This repository will hold `signet`, a small Rust library and command-line tool
that produces and checks hybrid signatures (Ed25519 together with ML-DSA-65,
the composite scheme MLDSA65-Ed25519-SHA512 from RFC 10073) under a k-of-n
signer policy. It is meant to be the one place that Plainlock's tools
(Shepherd, Countersign and others) get their signature checks from.

Until a tagged release exists, do not depend on it and do not trust it.

Licensed under either of MIT or Apache-2.0, at your option.

Copyright (c) 2026 HayHunt Solutions.
