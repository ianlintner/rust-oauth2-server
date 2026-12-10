# serde 1.0.229 -> 1.0.230 lockfile delta: AI-assisted review (proposed)

## Scope and ownership

This document records an AI-assisted source-delta review of the three crates
`serde`, `serde_core` and `serde_derive` at `1.0.230`, performed for the shared
main-branch security repair (card `t_ff4691c5`). It accompanies three
**proposed, repository-scoped, non-importable** `safe-to-deploy` delta audit
entries in `supply-chain/audits.toml`.

The three audit entries are **owner-attributed to Ian Lintner but effective only
if Ian approves the exact PR head on GitHub** after reading this evidence. That
is the explicit human ownership gate. They are **not** an independent human
audit, not a third-party certification, and not merge approval. Ian has not
reviewed the source in this work. No bot-attributed active audit, blind
exemption, yanked ignore, or weakening of any existing scope guard is added;
`deny.toml`'s `yanked = "deny"` and every existing guard are unchanged. The
version-pinned exemptions in `supply-chain/config.toml` are left untouched:
`cargo vet --locked` succeeds without changing them because the new delta
audits cover 1.0.230; changing them would add no coverage.

## Why the Security job failed on main

`origin/main` at `024a2f9` locks `serde`, `serde_core` and `serde_derive` at
`1.0.229`. The crates.io sparse index marks **all three 1.0.229 releases
`yanked: true`**. `deny.toml` has `yanked = "deny"`, so `cargo deny check`
reports three `error[yanked]` findings. Reproduction on the untouched base:

```
cargo audit                  -> exit 0
cargo deny check             -> exit 1 (3x error[yanked]: serde/serde_core/serde_derive 1.0.229)
cargo vet fmt                -> exit 0
cargo vet --locked           -> exit 0 (1.0.229 covered by existing exemptions)
```

`cargo audit` is clean; the failing gate is `cargo deny`, not an advisory.
The exact failing CI job named on the card is
`https://github.com/ianlintner/rust-oauth2-server/actions/runs/48429385208/job/148751656058`.
The card's read-only diagnosis report path
`/home/ilintner/lab/programs/standups/evidence/2026-12-10/rust-security-diagnosis.md`
does not exist on this lane host; the diagnosis above was re-verified from live
registry metadata and local producer output.

## Version selection (smallest non-yanked compatible release)

From the local crates.io sparse index cache (`index.crates.io-1949cf8c6b5b557f`,
entries `se/rd/serde`, `se/rd/serde_core`, `se/rd/serde_derive`), read 2026-12-10:

| crate | 1.0.229 | 1.0.230 |
|---|---|---|
| serde | yanked=true, `4148590afebada386688f18773da617792bf2ef03ffc1e4cbd2b1d45b023e0ba` | yanked=false, `8437a8b4601ee770ce0c773480d21c760ee62f8fd64acfa662c4ab70a984f7a9` |
| serde_core | yanked=true, `67dca2c9c51e58a4791a4b1ed58308b39c64224d349a935ab5039aa360942a48` | yanked=false, `10d1b8f4d9b0d838d1d99669695e4f1624eee663c864b8082bf19e9ee97d9d28` |
| serde_derive | yanked=true, `e7a5d71263a5a7d47b41f6b3f06ba276f10cc18b0931f1799f710578e2309348` | yanked=false, `b0ae7ca74a3d1f19b1f0505dd53c9be96d8f4b54175516764124da7422cfb85e` |

1.0.230 is the smallest non-yanked release above 1.0.229 for all three crates,
and `serde =1.0.230` pins `serde_core =1.0.230`, so the three must move
together. `cargo update -p serde --precise 1.0.230` produced exactly 12 changed
lock lines (three versions and three checksums); no other package changed.

## Coverage search (no importable audit found)

All six configured cargo-vet imports in `supply-chain/config.toml` were fetched
and searched for `serde`, `serde_core` and `serde_derive` version/delta entries:
bytecode-alliance (wasmtime), embark-studios, google, isrg (libprio-rs),
mozilla (supply-chain), zcash. The highest coverage found stops short:
google serde/serde_derive -> 1.0.219, isrg -> 1.0.226, mozilla and zcash -> 1.0.228;
google serde_core version 1.0.228, isrg serde_core -> 1.0.226,
mozilla/zcash serde_core -> 1.0.228. `supply-chain/imports.lock` has no audit
entry for these crates. No importable source covers 1.0.229 or 1.0.230.
Local `supply-chain/audits.toml` had no entry for any of the three crates.

## Artifact provenance

Published `.crate` archives were downloaded over HTTPS and hashed locally:

```
curl https://static.crates.io/crates/serde/serde-1.0.230.crate
curl https://static.crates.io/crates/serde_core/serde_core-1.0.230.crate
curl https://static.crates.io/crates/serde_derive/serde_derive-1.0.230.crate
sha256sum  ->
  serde         8437a8b4601ee770ce0c773480d21c760ee62f8fd64acfa662c4ab70a984f7a9
  serde_core    10d1b8f4d9b0d838d1d99669695e4f1624eee663c864b8082bf19e9ee97d9d28
  serde_derive  b0ae7ca74a3d1f19b1f0505dd53c9be96d8f4b54175516764124da7422cfb85e
```

Each SHA256 equals the corresponding `Cargo.lock` checksum and the sparse-index
`cksum`. This proves byte identity with the locked artifact, **not** publisher
integrity; the 1.0.229 archives came from the pre-populated local cargo cache
and were hashed/compared in the same way. Upstream source:
`https://github.com/serde-rs/serde`, release commits from `.cargo_vcs_info.json`:
1.0.229 `7fc3b4c30c94f73a96ebd1553f2b090d928fc3a8`,
1.0.230 `0233d417233589e5429d6235cacdb93d738d543a`. The GitHub API was
rate-limited (403) on this host, so release commits were not independently
fetched; only the published crates.io artifacts were compared.

## Delta review (1.0.229 -> 1.0.230, all changed files inspected)

Full `diff -ru` of both extracted published archives was generated for each
crate (569 / 472 / 193 diff lines including metadata). Files changed, by class:

- Metadata: `.cargo_vcs_info.json`, `Cargo.lock` (upstream dev-only),
  `Cargo.toml`, `Cargo.toml.orig`, `README.md`. Exact dependency edges:
  `serde -> serde_core =1.0.230`; `serde_core -> serde_derive =1.0.230` under
  `cfg(any())` (i.e. not a real dependency); `serde_derive` keeps
  `proc-macro2`, `quote`, `syn`. No new production dependency.
- MSRV: `serde` and `serde_core` `rust-version` 1.56 -> 1.71. This workspace
  declares 1.89, so the raised floor is below the workspace floor.
  `serde_derive` MSRV is unchanged at 1.71.
- `build.rs` (serde/core): the legacy `no_core_cstr`, `no_serde_derive`,
  `no_std_atomic*`, `no_target_has_atomic` check-cfg/cfg emissions are removed
  and the `match ... Some/None` rewritten as `let-else`. No new build action,
  file write, env read, command execution or network access.
- `src/core/crate_root.rs`, `src/crate_root.rs`: `CStr` imported unconditionally
  from `core::ffi` (formerly gated on `no_core_cstr`); atomic type re-exports
  now use only `target_has_atomic` cfg. 1.71 is the first Rust with stable
  `core::ffi::CStr` and `target_has_atomic`, so this is dead-cfg removal.
- `src/*/de/impls.rs`, `src/*/ser/impls.rs`: CString/CStr cfg simplifications
  and atomic impls consolidated into one `target_has_atomic`-gated macro block;
  same impls for the same targets under the workspace's toolchain.
- `src/*/de/mod.rs`, `src/private/de.rs`, `src/private/ser.rs`: captured
  identifiers in `format_args!`/`format!` (`{}` -> `{var}`), one
  `map_or(false, ..)` -> `is_some_and(..)`, and message reflow. No logic change.
- `src/lib.rs`, `src/core/lib.rs`, `src/core/private/mod.rs`,
  `src/private/mod.rs`: docs URL version update; removal of the
  `cfg_attr(feature = "unstable", feature(never_type))` nightly attribute and
  the associated `no_serde_derive` cfg guards on internal `tri!`/content
  modules. The `unstable` feature name still appears in the packaged manifest
  but no nightly feature is activated by it after this change.
- `src/integer128.rs`: deprecated `serde_if_integer128!` annotation restyled
  to `#[deprecated(note = ..., since = "1.0.187")]`.
- `serde_derive/src/de.rs`, `ser.rs`: `#[automatically_derived]` removed from
  the generated inherent `serialize`/`deserialize` impls for remote derives.
  This changes lint/documentation presentation of generated code, not runtime
  behavior or generated call sequences. No new `quote!` output besides that
  attribute, no parser changes.

**Unsafe:** both 1.0.229 and 1.0.230 contain exactly two `unsafe` blocks per
runtime crate, the same `str::from_utf8_unchecked` sites in `format.rs` and
`ser/impls.rs` (line number shifts only). `serde_derive` has no unsafe code.
No `extern`, `asm!`, `include!`, new build script, or new feature gate was
introduced. Generated code shape is unchanged apart from the attribute removal.

**Residual trust:** this is a bounded delta inspection of two published
archives, not a full re-audit of serde, not an independent human review, and
not a guarantee of absence of vulnerabilities. The release commit hashes were
not independently fetched from GitHub. The CI enforcement precedent used for
older scoped audits (`scripts/check_*_scope.py` run before vet) is **not**
extended by this PR because `.github/` is out of this card's scope; the new
delta grants are bound by exact crate name, delta, `importable = false`, and
the precise checksums recorded above. Drift to any other version requires a
new review.

## Verification after the bump

```
cargo audit                  -> exit 0
cargo deny check             -> exit 0 (advisories ok, bans ok, licenses ok, sources ok)
cargo vet fmt                -> exit 0
cargo vet --locked           -> exit 255 before the three delta audit entries:
                                3 unvetted dependencies (serde/serde_core/serde_derive 1.0.230)
                                -> exit 0 after adding them
cargo fmt --all -- --check / clippy / workspace tests: see PR description
```

The `cargo deny check --all-features` spelling in the card is not accepted by
the installed cargo-deny 0.22.3 (`unexpected argument '--all-features'`);
`cargo deny check --help` shows `which` subcommands only. The equivalent
default `cargo deny check` was run and preserved above.
