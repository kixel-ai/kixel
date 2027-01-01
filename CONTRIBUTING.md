# Contributing

Keep pull requests focused on one quest or a small, clearly related fix. Run
`just ci` (`cargo fmt`, Clippy with `-D warnings` including `--package kixel --bins`,
workspace tests, the release-signing smoke test, and `quest check`) before
opening a pull request, and describe the checks you ran in the pull request body.
(`quest test` runs the Rust suites inside the `flake.nix` dev shell; `just ci`
works either with Nix or with the Rust toolchain, `just`, and `quest` on `PATH`.)

The Check and Nix workflows run on `push` to `main` only (pull requests run no
CI; `v*` tag pushes trigger `release.yml`). When changing `Cargo.lock`,
`flake.nix`, `flake.lock`, or `nix/`, also run `nix build .#kixel --no-link`
(and `nix flake check` on Linux) locally before pushing.

Enable the pre-push hook once per clone so every push runs `just ci` (it enters
`nix develop` automatically unless `just` and a `cargo` with rustfmt and Clippy
are on `PATH`):

```sh
git config core.hooksPath .githooks
```

Install [`quest`](https://github.com/kixel-ai/quest/blob/main/SETUP.md) first;
the Nix dev shell does not include it.
