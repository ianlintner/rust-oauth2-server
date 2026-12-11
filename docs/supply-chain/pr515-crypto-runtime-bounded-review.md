# PR #515 scoped slice: crypto/main-runtime bounded supply-chain review

## Ownership and decision

On 2026-12-10, repository owner Ian Lintner (@ianlintner) authorized the
recommended bounded supply-chain path for the grouped dependency PR #515
(successor head to the Dependabot `cargo-minor-patch` group bump). The
approved scope is the crypto/main-runtime slice only; the `jiff` major/new
split, the RabbitMQ/syscall stack, and the `env_logger` bump (which is
inseparable from the `jiff` 1.x migration) are deferred to separate,
separately-reviewed work.

This document records the AI-assisted source-level delta review of the exact
seven crates below, performed by the agent on Ian's instruction. The resulting
`safe-to-deploy` entries (exemptions, and owner-attributed audit entries for
the two crypto crates) are **not** an independent human audit, not a
third-party certification, and not merge approval. They are repository-local
attestations of a bounded delta review whose ownership rests with Ian; Ian's
approval of the exact PR head finalizes them. The residual risks at the end of
this document remain open unless the owner accepts them explicitly.

## Exact artifact and feature scope

All seven artifacts are from `registry+https://github.com/rust-lang/crates.io-index`.
Their `.crate` SHA-256 values match `Cargo.lock` exactly. The unified workspace
feature graph (`cargo metadata --locked --all-features --format-version 1`) is
what Cargo actually builds; any other optional feature of these crates is outside
this attestation. A CI guard (`scripts/check_pr515_runtime_scope.py`) fail-closes
before `cargo vet` if the versions, registry source, checksums, or resolved
features drift from the reviewed set.

| Crate | Version | Resolved features | SHA-256 (Cargo.lock) |
| --- | --- | --- | --- |
| sha2 | 0.11.3 | alloc, default, oid | `820083d430c52864bf834423fc988cbcf61685d6f9d22a765a64e3f6cfe3521c` |
| rustls-connector | 0.23.12 | futures, platform-verifier, rustls--aws_lc_rs | `304d7aa7911485ca4c16c97575bc4ca7f515da8486e17ae5c296f6d0516e5e3c` |
| uuid | 1.29.3 | default, js, rng, serde, std, v4 | `3c14b15dffa2f4bd712103e857140aa04a4f2ff6e955c77d7eb8e53ee02a3b64` |
| lru | 0.19.2 | default, hashbrown | `d4e2a1b977b42ee8b53a2a4adbd1183431c493f1d1960b7ccd893e2f0b9407ba` |
| yaml-rust2 | 0.13.2 | default, encoding | `4a8af4469040402b7fe43c26575bab9a3069f0717c4a2931ecf4fb8728ee4cec` |
| actix-rt | 2.16.0 | actix-macros, default, macros, net, signal | `07c6d0b470c2b069868a1dc26ad646516e7d19dbf6f9563997c4a563faff6674` |
| actix-files | 0.7.5 | (default) | `35587505432a51eb52536fbf86c89d57a3ebe792f3eb1d94e01da0b917aa07bc` |

Version, registry, checksum, or feature changes require a new scope assessment
and owner decision.

## Source-level delta review

### sha2 0.11.1 -> 0.11.3 (crypto)

Bugfix release only. Changelog: fixes the `aarch64_sha2`/`aarch64_sha3` backends
for big-endian targets, compilation for the explicitly selected `aarch64-sha2`
backend, and the `riscv_zknh/unroll` backend for 32-bit RISC-V. 0.11.2 was
yanked (backend-selection regressions); 0.11.3 supersedes it.

Reviewed delta:
- `src/lib.rs`: a `cfg` backend-selection attribute corrected from
  `sha2_256_backend = "riscv-zknh"` to `sha2_512_backend = "riscv-zknh"`.
- `src/consts.rs`: round-constant arrays renamed (`K32` -> `SHA256_RK`,
  `K64` -> `SHA512_RK`) and sized via new `SHA256_ROUNDS=64` / `SHA512_ROUNDS=80`
  consts; the constant values themselves are unchanged.
- `src/sha256/aarch64_sha2.rs`: the NEON `load_block` now uses
  `block.as_chunks::<16>()` with an `assert!(tail.is_empty())` instead of
  manual `&block[16 * i..][..16]` slicing, then the same `vld1q_u8` /
  `vreinterpretq_u32_u8(vrev32q_u8(c))` unsafe sequence. The unsafe block and
  the big-endian load semantics are unchanged in substance; only the safe
  chunk-borrow changed. The `#[target_feature(enable = "neon")]` functions are
  still gated behind CPU feature selection (`cfg`).

No new unsafe blocks were added beyond the pre-existing NEON/assembly paths
that the earlier `safe-to-deploy` exemption for 0.11.1 already covered. The
reviewed feature scope is `alloc, default, oid`; the AVX2/x86 and RISC-V
assembly backends are outside this scope and gated by target/feature `cfg`.
Inspection is not execution coverage on every architecture.

### rustls-connector 0.23.6 -> 0.23.12 (crypto/TLS)

Meaningful behavioral change to crypto-provider selection. Reviewed delta
(`src/lib.rs`, the only source change beyond CI/docs/tests):

- New `crypto_provider()` helper: returns the process-level default via
  `CryptoProvider::get_default()` if already installed; otherwise installs the
  provider selected by the crate's features (aws-lc-rs when
  `rustls--aws_lc_rs` is enabled, ring otherwise), calling
  `install_default()` and re-reading `get_default()` to tolerate a concurrent
  installer with `.cloned()`. Errors are surfaced as `io::Error`.
- When neither provider feature is enabled, the fallback variant calls
  `ClientConfig::builder()` and clones its provider, panicking-free because
  `builder()` reports a provider error rather than panicking.
- New native-certificate loading: `native_certs()`, `parsable_native_certs()`,
  and `needs_native_certs()` decide, from `SSL_CERT_FILE` / `SSL_CERT_DIR`
  environment and the target platform, whether the platform verifier needs the
  native certs as extra webpki roots. There is no untrusted input parsed here
  beyond the OS cert store and two well-known environment variables read via
  `std::env::var_os`; the code handles empty and absent values defensively.
- A `OnceLock<Vec<TrustAnchor>>` plus an `AtomicBool` deduplicates webpki root
  parsing and the "ignored roots" warning, avoiding re-entrant logger builds.
- `RustlsConnectorConfig` gained `native_certs` / `webpki_root_certs` fields
  with a custom `Debug` impl that counts rather than dumps the certificate
  DER bytes.

No `unsafe` blocks were introduced. The added surface is process-global
(provider install) and environment-reading (two cert path vars); this is an
ambient-capability change but is consistent with rustls's own
`ClientConfig::builder()` behavior. The reviewed feature scope is
`futures, platform-verifier, rustls--aws_lc_rs`; the `rustls--ring` and
`native-certs`/`webpki-root-certs` combinators are outside this attestation.

### uuid 1.29.2 -> 1.29.3

Portability bugfix. `src/timestamp.rs` (`context` module): the v1 clock-sequence
counter switched from the `atomic` crate's `Atomic<u16>` to a target-conditional
`AtomicU16` type alias — `std::sync::atomic::AtomicU16` on targets with 16-bit
atomics, `std::cell::Cell<u16>` otherwise — with a `fetch_increment` helper that
does `fetch_add(..., AcqRel)` or a `Cell`-based `wrapping_add`. This makes the
crate build on targets lacking 16-bit atomics. No new unsafe; the change is
safe (in the atomic path) and correct for the `Cell` fallback, which is only
ever used in a single-threaded-capable context. Other files (`error.rs`,
`serde_support.rs`, `parser.rs`) carry doc/formatting-only changes.

### lru 0.19.0 -> 0.19.2

New API + docs only. `src/lib.rs`: adds `get_or_push` (returns `(&V, Option<(K, V)>)`
with any evicted entry) and re-routes `get_or_insert` through `get_or_push`;
both are `#[inline]`, pure-Rust, no unsafe. The existing unsafe node/pointer
machinery (`NonNull<LruEntry>`) is untouched. Doc comment corrections.

### yaml-rust2 0.13.0 -> 0.13.2

Tooling/edition bump. Changelog: Rust edition raised to 2024; `encoding_rs`
dependency pin relaxed from an exact version to `v0.8`. Cargo.toml changes only;
no `src/` changes. No unsafe introduced.

### actix-rt 2.15.0 -> 2.16.0

New API + MSRV bump. `src/arbiter.rs`: adds `Arbiter::builder()` and an
`ArbiterBuilder`, factoring the previous `spawn`/`exec` thread-spawn logic into
the builder (thread naming, channel setup, `System::set_current`, register/
deregister). The moved code is behavior-preserving; no new unsafe. MSRV raised
to 1.89 (changelog).

### actix-files 0.7.4 -> 0.7.5

Security hardening (positive). `src/range.rs`: `HttpRange::parse` now runs a
syntax pre-validation pass over the `Range` header before delegating to
`http_range::HttpRange::parse`, rejecting malformed byte positions — signs
(`+0-1`), embedded whitespace (`0 - 1`), empty `-`-only elements, and
non-ASCII digits (e.g. Arabic-Indic `\u{660}`) — turning parser ambiguity into
an explicit `InvalidRange` error. This follows the 0.7.4 hidden-file-bypass fix
(GHSA-8hcm-m7r7-frwc). No unsafe; the change tightens untrusted-input handling.
The remaining `src/*.rs` changes are test-macro updates (`#[actix_web::test]`
-> `#[tokio::test(flavor = "local")]`) and the `ParseRangeErr` display string.

## Residual risks

- sha2 and rustls-connector are crypto/TLS crates: this is a delta review of
  bounded scope, not a line-by-line proof of memory safety or a cryptographic
  security audit. sha2's NEON/x86/RISC-V backend selection is `cfg`-gated and
  the non-default backends were inspected for dispatch, not executed on each
  target.
- rustls-connector's process-global crypto-provider install and cert-path
  environment handling are behavior changes; correctness of the platform-verifier
  matrix on every OS is assumed from upstream CI, not independently executed.
- Inspection is not execution coverage. `cargo test` + the CI security gate
  (`cargo audit`, `cargo deny check`, `cargo vet --locked`) remain the
  deterministic enforcement of the reviewed versions and features.

This review is bounded AI-assisted analysis, not a proof of safety.
