# Contributing to OxiWG

Thanks for your interest! OxiWG is a personal project, so replies may take a while, but bug reports,
test results on real machines and pull requests are all welcome.

## Reporting bugs and asking for features

- Use the [issue templates](https://github.com/fsadannn/OxiWG/issues/new/choose).
- For a bug, attach a diagnostics report (**Settings → Diagnostics report**, or `oxiwg diag report.txt`).
  It holds no private keys, but it does include addresses and routes: review it before posting.
- **Never post a tunnel's `.conf` with its `PrivateKey` or `PresharedKey`.**
- Security problems go through [SECURITY.md](SECURITY.md), not public issues.

## Pull requests

- One topic per pull request, against `main`. Don't base a PR on another PR's branch: merged branches
  are deleted automatically, which closes PRs based on them.
- Nothing runs automatically on pull requests. Run the checks locally before pushing (details in
  [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md#checks-and-tests)):
  ```sh
  cargo fmt --all --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  ```
- New dependencies must pass `cargo deny check` (only permissive licenses are allowed, see
  [deny.toml](deny.toml)).
- If you change IPC messages, bump `PROTOCOL_VERSION`.
- Never log private keys; the diagnostics report and the usage log must stay key-free.
- If users will notice the change, add a line under _Unreleased_ in [CHANGELOG.md](CHANGELOG.md)
  (for `oxiwg-server`, in [its own](crates/server-cli/CHANGELOG.md)).
- Say in the PR what you tested and on which OS.

## License

Unless you say otherwise, any contribution you submit for inclusion in OxiWG is dual licensed under
MIT OR Apache-2.0, as the project itself, without any additional terms or conditions.
