# Contributing

Keep pull requests focused on one quest or a small, clearly related fix. Run
`just ci` (`cargo fmt`, Clippy with `-D warnings`, workspace tests, the
release-signing smoke test, and `quest check`) before opening a pull request,
and describe the checks you ran in the pull request body.

GitHub Actions workflows run on `push` to `main` only. When changing
`Cargo.lock`, `flake.nix`, or `nix/`, also run `nix build .#kixel --no-link`
(and `nix flake check` on Linux) locally before pushing.

Enable the pre-push hook once per clone so every push runs `just ci`:

```sh
git config core.hooksPath .githooks
```

Install [`quest`](https://github.com/kixel-ai/quest/blob/main/SETUP.md) first; the
Nix dev shell does not include it. Then push from `nix develop`, or with the Rust
toolchain and `just` on your `PATH`.
