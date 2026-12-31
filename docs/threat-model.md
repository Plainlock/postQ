# signet threat model

Status: draft for review, written before the code.

## What signet is for

Three tools load files that change what a machine is allowed to do:
Countersign's `config.toml` (where freshly minted API keys get delivered),
Shepherd's `rules.toml` (what an AI agent may run) and, later, Argus1's skill
bundle (text that becomes part of agents' instructions). Whoever can change
those files and get them accepted controls the machine's behaviour. signet's
job is to make "accepted" mean "signed by enough of the right signers, for
this tool, for this kind of file, not older than what was already accepted".

## Assets

1. The integrity of each accepted payload.
2. The policy: who may sign what. Changing it is changing everything.
3. The signers' private keys.
4. Each verifier's state: the last accepted generation and policy version.

## Read this first: what 2-of-3 is worth today

> **Two automatic signers on the same host, or under accounts that can reach
> each other, are one signer.**
>
> The planned policy is 2 of 3: the offline Mac (`human`), a deterministic
> checker and a model reviewer. Today both automatic signers would run on the
> Dell, and on the Dell the `argus` user is in the `docker` group, which makes
> it root. Anyone who gets that far holds both automatic keys. Until there is
> a separate machine or a hardware token for one of them, 2-of-3 with two
> Dell signers gives **no more than 1-of-1 against a Dell compromise**.
>
> signet enforces this where it can: each signer carries a `host` label, and
> two signers with the same label count once unless the policy says
> `allow_same_host = true`. The label is only as honest as whoever writes the
> policy. Labelling two Dell signers with different hosts defeats it.
>
> What keeps the Dell from signing on its own is the `human` role. Payload
> types that require `human` (rules, config, policy updates) cannot be
> satisfied by any number of Dell keys. The one exception is the dated legacy
> window in `format.md` section 9, which is spelled out there.

## Adversaries and what stops them

| Adversary | Can | signet's answer |
|---|---|---|
| A. Write access to the tool's config directory (a bad deploy, a confused admin tool, a process that can write `/etc/<tool>` but not run as root) | Replace payloads and envelopes; delete files | Payload accepted only with a valid envelope under the trusted policy. The pin and policies sit in a root-owned trust directory that the verifier checks for ownership and mode. Deleting newer policy files is caught by the recorded policy version and bounded by the pin. A missing state file is an error, not a fresh start. |
| B. Root on a verifying host (includes `argus` on the Dell via `docker`) | Anything: swap the binary, edit state, read the automatic signers' keys if they live there | **Not defended.** signet runs on that host. It can only make the attack visible in other places (the Mac sees what it signs; logs elsewhere). B can sign anything that needs only automatic roles. |
| C. Holder of one automatic signer key | Sign as that signer | Below threshold on its own. Can't satisfy `human`. |
| D. Holder of both automatic keys (in practice: B on the Dell) | Sign as both | Meets a 2-of-3 threshold for payload types that don't require `human`, unless the host rule counts them as one. Can't touch `human` payloads or policy updates. |
| E. Holder of the human key (a stolen or compromised Mac) | Sign as `human` | Needs a second signer for any 2-threshold, and `policy_threshold` is at least 2 by rule, so E alone can't rewrite the policy. E plus D can sign anything, including a new policy that drops the others; that is the limit of 2-of-3, and recovery is the root ceremony in `format.md` 6.3. |
| F. Someone who tricks the human into signing | Get a real human signature on bad bytes | The CLI shows the payload hash, size, namespace, type, subject, generation, expiry and the policy id and version it binds to, plus a summary, and requires typing a confirmation. The Mac operator is the last defence against a compromised Dell; this only helps if they read what they sign. Comparing the hash with one computed independently on the Mac is in the ceremony. |
| G. A cryptanalytic break of Ed25519 or of the 256-bit curves generally (including a large quantum computer) | Forge the Ed25519 half | The ML-DSA-65 half still has to verify. |
| H. A cryptanalytic break of ML-DSA or of structured lattices | Forge the ML-DSA half | The Ed25519 half still has to verify. signet does not depend on either family alone. |
| I. Replay of an older, validly signed payload | Roll a tool back to looser rules or an old consumer list | Generation must not go down, and the same generation can't carry different bytes. Optional expiry for payloads that should die on their own. |
| J. Cross-use of a signature | Present a `countersign` signature to Shepherd, a `config` signature as `rules`, file X's signature for file Y, or one host's config on another | Namespace, payload type and subject are inside the signed statement and checked against what the caller expects; tools put the host in the subject where a file is per-host. The composite context `signet/v1` keeps signatures made by the same key for anything else from verifying. |
| K. Malformed input (fuzzing, truncated or oversized files) | Crash or mislead the parser | Fixed binary layout, caps before allocation, no trailing bytes, no panics on any input, no unsafe code in signet's crates, fuzz targets. |
| L. A malicious or broken dependency (supply chain) | Anything inside the process | Few dependencies, `cargo deny`, exact pinning by the consumers, two ML-DSA implementations cross-checked in CI. Not eliminated. |
| N. Whoever controls the clock (root, a bad time source, a restored VM snapshot) | Make an expired payload look current; reopen the legacy window | Expiry is only as good as the clock. The legacy window closes for good in the state the first time it is seen expired, so moving the clock back later doesn't reopen it. |
| M. A model reviewer that is wrong or manipulated | Sign something bad as `reviewer` | It is one vote. It never satisfies `human`. Prompt-injection of the reviewer is likely; the policy should not let reviewer plus checker alone authorise anything sensitive. |

## Things signet deliberately does not try to do

- **Freshness.** An attacker who can withhold files can keep a verifier on the
  current accepted version forever (a freeze attack). signet only stops going
  backwards. Use `expiry` on payloads where staleness is dangerous.
- **First use.** The state is created by an explicit install step, and a
  missing state file is an error. Someone who can delete and recreate it (the
  service's own user or root) resets rollback protection: any payload validly
  signed under the current policy can be accepted once, and any policy version
  from the pin upward can be selected by deleting newer policy files. Root
  moving the pin forward with every policy rollout is what bounds this.
- **Proving which model wrote something.** A key held by a daemon proves the
  daemon signed, not which model produced the text.
- **Threshold cryptography.** Each signature is independent and complete.
  There is no key splitting, aggregation or distributed key generation.
- **Key storage.** On Linux the automatic signers read their keys from systemd
  credentials (encrypted at rest with a host key, TPM-bound where available).
  That protects a copied disk, not a running compromised host.

## Specific decisions and why

- **Composite, both halves required.** RFC 10073's construction (sections
  cited in `format.md` section 2). Not a new combiner.
- **Pure ML-DSA with the RFC's own context**, and signet's own context string
  for domain separation.
- **Strict Ed25519.** `verify_strict`, so malleable or small-order inputs are
  rejected.
- **Statement names the policy.** Signatures under a superseded policy stop
  working after a policy update, which is what makes removing a signer
  meaningful.
- **New policy signed by old and new thresholds, both with a human.** TUF's
  rule plus the owner's rule that policy changes are sensitive.
- **Undeclared payload types are rejected.** A policy has to say what it
  covers.
- **Envelope signers sorted and unique.** One encoding per meaning; a second
  implementation can't disagree about duplicates.
- **One bad signature rejects the envelope.** A corrupted or forged entry is a
  sign of tampering and is not silently ignored.
- **Legacy SSHSIG only for listed bytes, with a dated end.** It exists to move
  the currently installed Countersign config without a flag day. The policy
  names the file's hash, so nothing older can be brought back; the window
  closes on the date, or when the first signet envelope for that file is
  accepted, and stays closed in the state.
- **Callers use the returned bytes.** The API hands back the verified payload;
  re-reading the file afterwards would reopen a swap window.

## Known limits

- The host label is self-declared.
- Two ML-DSA backends are compiled in tests only. The shipped verifier uses
  one (see `design.md` for which and why). A bug in that backend that accepts
  a bad ML-DSA signature still leaves the Ed25519 half in place, and the
  reverse.
- The Mac's macOS version and toolchain have not been confirmed from here.
- No known-answer tests from NIST ACVP files are bundled; ML-DSA KATs come
  from Wycheproof's seeded vectors and RFC 10073's published vectors. The
  RFC vectors were copied from a third-party crate's copy, not fetched from
  the IETF repository (the network here doesn't reach it); two independent
  ML-DSA implementations agreeing on them is the check.
- The signing CLI reads the typed confirmation from standard input, so a
  script on the Mac could type it. It stops a mistake, not the Mac's own
  operator.
- Rollback protection assumes the account that can write a tool's config
  files is neither the service's own account nor root. The verifier checks
  that the state belongs to the service and the trust directory (and every
  directory above it) to root, but it cannot tell two humans sharing one
  account apart.
- A long-running verifier reloads the policy chain when told to (or when a
  verification is rejected because the recorded policy moved on); it never
  silently keeps a superseded policy.
