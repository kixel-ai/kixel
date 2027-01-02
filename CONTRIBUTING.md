# Contributing

Keep pull requests focused on one quest or a small, clearly related fix. Run
`nix develop --command just ci` before opening a pull request and describe the
checks in the pull request body. This checks [Rattle proofs, public MIR and
generated Rust](rattle/README.md), Rust formatting, Clippy with `-D warnings`
including `--package kixel --bins`, workspace tests, release signing and quests.
Use Linux (x86-64 or ARM64) or ARM64 macOS for proofs. Plain Cargo builds use
the committed Rust and need no `snek`.

The Check and Nix workflows run on `push` to `main` only (pull requests run no
CI; `v*` tag pushes trigger `release.yml`). When changing `Cargo.lock`,
`flake.nix`, `flake.lock`, or `nix/`, also run `nix build .#kixel --no-link`
(and `nix flake check` on Linux) locally before pushing.

Enable the pre-push hook once per clone so every push runs `just ci`. It uses
`nix develop` when available. Without Nix, put the same revision of `snek`,
`just` and a `cargo` with rustfmt and Clippy on `PATH`.

```sh
git config core.hooksPath .githooks
```

Install [`quest`](https://github.com/kixel-ai/quest/blob/main/SETUP.md) first;
the Nix dev shell does not include it.
