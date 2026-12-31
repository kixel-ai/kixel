# Contributing

Keep pull requests focused on one quest or a small, clearly related fix.
Format Rust with `cargo fmt`, treat Clippy warnings as errors, and run
`just check` before opening a pull request. Run `quest check` after editing
quest files. Describe the checks you ran in the pull request body.

Enable the pre-push hook once per clone so every push runs `just ci`
(`just check` plus `quest check`):

```sh
git config core.hooksPath .githooks
```

Install [`quest`](https://github.com/kixel-ai/quest/blob/main/SETUP.md) first; the
Nix dev shell does not include it. Then push from `nix develop`, or with the Rust
toolchain and `just` on your `PATH`.
