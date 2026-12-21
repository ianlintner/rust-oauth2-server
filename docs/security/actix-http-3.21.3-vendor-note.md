# actix-http 3.21.3 vendor refresh and rustix 1.1.6

## Why these versions

The amended D-RREL-2 decision retains actix-web 4.18.2. Its HTTP dependency
now rejects bare LF in trailers (RUSTSEC-2026-0552, fixed in 3.21.1), times
out partial pipelined request heads (-0554, 3.21.2), and validates quoted
chunk extensions (-0553, 3.21.3). **3.21.2 alone is insufficient.**
Rustix 1.1.6 fixes zero-length xattr reads (RUSTSEC-2026-0486).

The registry manifest still enables base64 defaults. Following PR #414, the
only local edit is in the normalized `Cargo.toml` under `[dependencies.base64]`:
add `default-features = false` and `features = ["std"]`. No source, original
manifest, license, provenance or nested lockfile changes relative to 3.21.3.
The unified base64 0.23.1 features are `alloc,std`, without `simd-unsafe`.

## Reproduce from the workspace root

SHA-256 values checked against the crates.io index (baseline → replacement):

- actix-http 3.20.5 `26d4b0133245a77674c3703c71b416c59cbee8b570368fc263d3154604c6841c`
- actix-http 3.21.3 `b90352ea64d82226a82060c41dc5fe3925696076f55998ec1bd44ae54611e593`
- rustix 1.1.4 `b6fe4565b9518b83ef4f91bb47ce29620ca828bd32cb7e408f0062e9930ba190`
- rustix 1.1.6 `e5e76742e5294153d4dde1207dbec5bdd81eef6fabdc0d2118babadabfd858aa`

```sh
d=$(mktemp -d)
curl -fsSL https://static.crates.io/crates/actix-http/actix-http-3.21.3.crate -o "$d/http.crate"
echo "b90352ea64d82226a82060c41dc5fe3925696076f55998ec1bd44ae54611e593  $d/http.crate" | sha256sum -c - && tar xzf "$d/http.crate" -C "$d"
diff -ru "$d/actix-http-3.21.3" vendor/actix-http-3.21.3  # expect exit 1, only the two additions above
cargo metadata --locked --all-features --format-version 1 | jq -e '
  .workspace_root as $root | [.packages[] | select(.name == "actix-http") | .manifest_path]
  == [$root + "/vendor/actix-http-3.21.3/Cargo.toml"]'
python3 scripts/check_base64_audit_scope.py
```

## AI-assisted source delta review

**actix-http** (31 changed files). The HTTP/1 chunk parser tracks quoted
pairs and rejects invalid controls; the dispatcher starts a header deadline
on an incomplete next head. Vectored writes retain pending body bytes,
advance the head by at most its length, and consume only the remaining bytes
written from the body. Length encoding caps writes at the remaining payload;
chunked and non-vectored cases retain buffering. Also reviewed the pinned
infallible body adapter, TCP_NODELAY default change, manifests and test
deltas. No new explicit unsafe sites found. Actix-web and actix-files use
the override with WebSockets, HTTP/2 and gzip, Brotli and Zstd enabled.

**rustix** (68 changed files). All six get/list xattr paths now mark zero
bytes initialized on size queries, not the reported size. Nonempty reads use
the successful syscall length. Reviewed the transparent padding wrapper and
its non-reading Debug impl, 32-bit uid/gid syscall selection, terminal flags,
timeout carry checks, and ancillary-data bounds before extracting whole file
descriptors. Also checked build probes, cfgs, MSRV (1.65) and bitflags floor.
The workspace uses fs and termios via tempfile, xattr and terminal_size;
standalone tests also exercised net, process and thread features.

On Linux x86-64, the vendored HTTP library suite passed 290 tests (one
ignored) and the rustix library suite passed 41. Cross-target resolution is
not execution: no other architecture, Miri, sanitizers or extended fuzzing.

## Limits and ownership

`cargo audit` cannot check the path package (no registry source/checksum in
Cargo.lock). Check future RustSec records manually. `audit-as-crates-io`
subjects the published version to vet, not the local tree. The scalar CI guard
checks features, not every vendor byte; repeat the diff above on refresh.
Checksums establish consistency, not publisher integrity. No matching version
audit or applicable delta was found in the stores checked. The version-specific
exemptions in `supply-chain/config.toml` retain safe-to-deploy for actix-http
and safe-to-run for rustix. They are risk acceptance, not new audits. Ian
Lintner's approval of the exact PR head is required to accept that risk.
