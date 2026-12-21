## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
node scripts/check-webmail-i18n.js
node scripts/check-adm-i18n.js
sh scripts/test-ui.sh          # Playwright browser tests in the device lab
```

CI runs these on x64 and arm64, plus `cargo deny`, a coverage floor,
PostgreSQL contract tests, ACME against Pebble, CodeQL and a Trivy scan of the
image. Rust 2024, `unsafe` forbidden, every network input bounded.
