### Bun text lockfile inventory (2026-12-05)

- Added Bun v1 text lockfile parsing with trailing commas, package locators, scoped names, npm aliases, and local workspace/file/link filtering. Unsupported sources retain known packages and mark inventory incomplete for review.
- Verification: `cargo fmt --all --check` passed; `cargo clippy --workspace --all-targets -- -D warnings` passed; `cargo test -p security-monitor-inventory` passed (10 tests). The rebuilt CLI offline scan of `openship` reported 2,542 npm, 109 Go, and 2 PyPI components (2,653 total), with `inventory_complete=false` and `needs_review` because the lock contains a GitHub source. Optional `cargo test --workspace --quiet` could not complete: Windows returned OS error 267 while launching `rustc` for `erased-serde`.
