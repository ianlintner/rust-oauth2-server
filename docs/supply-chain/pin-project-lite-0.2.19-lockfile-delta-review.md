# pin-project-lite 0.2.17 -> 0.2.19 lockfile delta: AI-assisted review

## Scope and ownership

AI-assisted source-delta review by the IkitClaw agent (profile `coder-claude`)
for a single `supply-chain/audits.toml` entry on `pin-project-lite`. It is
**owner-attributed** (`Ian Lintner`) but is **effective only if the owner
approves the exact PR head on GitHub** after reading this evidence — the human
ownership gate required by the maintenance policy for an AI-assisted exemption
proposal. It is not an independent third-party audit, not a certification, and
not a merge approval. It is `importable = false`. No exemption was added, no
gate was disabled or bypassed, and `deny.toml`'s `yanked = "deny"` policy is
unchanged.

## Why the Security job failed on main

`main` pins `pin-project-lite 0.2.17`, which the upstream maintainer has
**yanked** (confirmed via the crates.io API on 2026-12-06: `yanked: true`).
`deny.toml` sets `[advisories] yanked = "deny"`, so `cargo deny check` rejects
the locked 0.2.17 with `error[yanked]: detected yanked crate`. 0.2.17 is also
the only version with an existing `[[exemptions.pin-project-lite]]` entry in
`supply-chain/config.toml`, so bumping to a non-yanked release requires a new
vet grant or the `cargo vet --locked` gate fails on the unvetted version.

The two failures are distinct gates, not cache noise: `cargo deny` fails on
0.2.17 (yanked), and `cargo vet` fails on 0.2.19 (no audit/exemption).

## Why 0.2.19 (not another tree change)

`pin-project-lite` is a transitive dependency of the `actix` runtime stack
(`actix` -> `pin-project-lite`). There is no direct workspace `Cargo.toml`
declaration to change; the fix is a lockfile-only bump to the newest non-yanked
0.2.x release, `0.2.19`. 0.2.18 was itself yanked by the maintainer due to a bug
fixed in 0.2.19, so 0.2.19 is the correct target. No other dependency is touched
by this change.

## Source evidence (crates.io artifacts as locked)

| Crate | From -> To | sha256 of downloaded `.crate` |
| --- | --- | --- |
| pin-project-lite | 0.2.17 -> 0.2.19 | `f120c8d5021b34abd2f2ffd7ee96687cbcd6c54a3e68d86b6169f4a5cd480ffe` |

The `Cargo.lock` checksum for 0.2.19 equals `f120c8d5021b34abd2f2ffd7ee96687cbcd6c54a3e68d86b6169f4a5cd480ffe`,
which matches the published crates.io `0.2.19` `.crate` downloaded for this
review. It proves byte identity with the locked artifact, not publisher
integrity. (0.2.17's checksum `a89322df9ebe1c1578d689c92318e070967d1042b512afbe49518723f4e6d5cd`
was also confirmed before the bump.)

## Delta analysis (0.2.17 -> 0.2.19)

Both releases are a single-crate proc-macro of ~3000 lines in `src/lib.rs` with
a large compile-time test suite (`tests/`). The release delta is exclusively
macro parsing/safety hardening; there is **no crate dependency change** in the
production graph (only a dev-dependency swap `rustversion` -> `build-context`
for the test harness, which is not compiled into consumers).

Per the upstream CHANGELOG, 0.2.18 fixed the `Drop`-impl check for
always-unsized types (#96), and 0.2.19 fixed parsing bugs where pin-project-lite
incorrectly accepted syntax that `pin-project` rejects:

- Reject `project_replace` used together with `PinnedDrop` (a violation of the
  pinning "drop guarantee"; #100).
- Reject a handwritten `Drop` impl when the `PinnedDrop` impl is `cfg`-disabled.
- Reject `PinnedDrop` impls for a different type.
- Reject unsupported trait names in `#[project(!Unpin)]`.

These are all *tighter validation* (rejecting code that was previously
accepted), which cannot introduce unsoundness into existing downstream uses;
they fix a real soundness hole where the drop guarantee could be violated.

Key `src/lib.rs` observations from the diff:

- The `__pin_project_make_drop_impl!` macro is reorganized to thread a
  `proj_replace` marker through the nested `pin_project!`/`__pin_project_inner!`
  invocations and reject the projection-replace + pinned-drop combination.
- A new `__private::GeneratedDrop<Marker>` unsafe trait and a
  `DetectDrop<T>`/`verify_drop` helper are introduced to statically detect a
  handwritten `Drop` impl without relying on the previous lint-based
  `MustNotImplDrop` bound (`impl<T: ?Sized + Drop> MustNotImplDrop`).
- The `unsafe` surface is unchanged: the generated drop glue still uses the
  same `Pin::new_unchecked(self)` / `__DropInner::__drop_inner` split, with the
  same "only drop once, never accessible to users" safety argument carried over.
- No `extern`, `asm!`, `include!`, build script, SIMD, or new production
  dependencies. `Cargo.toml.orig` only changes the version, swaps a
  dev-dependency, and adds one clippy lint allow for the test build.

This crate is a well-known, widely-vetted member of the `taiki-e` pin-project
family. It is `#![no_std]`-compatible proc-macro output consumed transitively by
the actix stack with default features; the workspace does not enable any
non-default feature of `pin-project-lite`.

## Verification (local, x86_64 Linux)

- `cargo deny check` advisories/bans/licenses/sources clean after the bump
  (0.2.19 is not yanked).
- `cargo vet --locked` succeeds after adding the owner-attributed delta audit
  (and fails without it, proving the entry is the active gate).
- `cargo audit` clean aside from the pre-existing, separately-managed advisory
  ignores already in `deny.toml` (unchanged by this PR).
- `cargo test --test client_cache_invalidation` — 4 passed (the fixture repair
  in this same PR).

## Not covered

No Miri, sanitizer, fuzzing, or non-x86_64 execution. The macro output was read,
not executed on every downstream consumer; the review is bounded to the crate
delta above, not a re-audit of the entire pin-project family lineage. Approval
is scoped to the exact `pin-project-lite 0.2.19` crates.io artifact named above
and does not authorize any other dependency or version change.
