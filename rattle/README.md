# Rattle cores in kixel

Edit the Rattle and AnTT sources here. During Wave 1, Cargo and Nix build
the committed `src/generated/` trees offline, without invoking `snek`.
The dev shell pins [snek](https://github.com/kixel-ai/snek) and through it the
Rattle compiler and standard library. Run proofs on x86-64 Linux, ARM64 Linux
or ARM64 macOS. The first run downloads the pinned toolchain.

## After editing a core

From the repository root, run these inside `nix develop`.

```sh
snek toolchain
snek fmt kixel_policy
just mir
just rattle
just ci
```

Both `just mir` and `just prove` run `snek toolchain` to fetch or verify
the compiler and standard library. `just mir` runs `snek prove --write`, then
`snek rs materialize NAME` for each Rust export crate from `snek list`.
It runs `snek upload` with the four `SNEK_R2_*` variables supplied by
`bws exec` for that command alone. Only trusted maintainers with bucket
access can publish missing objects. For a local edit without write access,
run the proof and materialization commands and arrange for a maintainer to
upload the proven MIR before the PR is ready.

Commit the sources, `mir/` ledgers and all of `src/generated/`, including
`manifest.sha256`, together. Keep `rattle/** -text` in `.gitattributes`
because the source hashes cover exact bytes. Never hand-edit generated files.

`just prove` checks proofs and committed ledgers with `snek prove --check`,
and runs `snek prove --tests NAME` for any Rattle crate that defines `#[test]`
functions. `just rattle` also runs `snek upload --check` against the public
store, fetches the pinned MIR and regenerates in a temporary directory. It
compares all files and the checksum manifests byte for byte, catching missing,
extra or stale outputs even if someone recomputed the checksums. These checks
need no upload credentials. `just ci`, Quest's Rattle gate and the Check
workflow all run `just rattle`.

## Adding a Rust export crate

Follow [kixel_policy](kixel_policy) or [kixel_proxy](kixel_proxy). Give
`rattle/NAME` its own `snek.toml` with `[rs]` exports. Expose shared modules
from `src/lib.rt` for other Rattle crates and reach the same functions from
`src/main.rt` so the program retains their MIR. For example,
[kixel_policy](kixel_policy) depends on the Rattle-only library
[kixel_hash](kixel_hash) (`deps = ["kixel_hash"]`) and calls
`kixel_hash::normalize_hash` on trimmed bytes.
Add a Cargo package with the generated include, register
it in the workspace and add a path dependency to the caller. Keep generated
unsafe code in that package. Use the safe exports in the node and test
against an independent oracle before removing the original implementation.
Rattle-only libraries need no Cargo package.

## What the proof covers

Rattle proves properties of **64-bit MIR**. Wave 1 ships two translated cores —
[kixel_policy](kixel_policy) (peer/client admission and lease revocation) and
[kixel_proxy](kixel_proxy) (TCP permit/timeout and UDP session/target state
machines) — plus the Rattle-only library [kixel_hash](kixel_hash), where every
function terminates, is panic-free, and every successful fingerprint
normalization preserves the input digits in order after prefix removal,
separator validation and case folding to 64 lowercase ASCII hex bytes.

Tests cover the accepted fingerprint syntax, Unicode trimming in Rust, error
mapping, independent state-machine oracles, and how real nodes use these
results. The proof does not cover `mir2rs`, the generated wrappers, Cargo
compilation, rustc or the Rust callers. See the
[fingerprint](kixel_hash/src/fingerprint.rt) contract, the
[digit invariant](kixel_hash/specs/Lib.antt), and [kixel_policy](kixel_policy/README.md).
