# Contributing to rmail

Thanks for helping. rmail is a mail server, so correctness and safety come
first: every change needs a test, and nothing is committed to `main` directly.

## Workflow

1. Fork or branch from `main`.
2. Keep the change focused. Add a test for new behaviour; the tests next to
   the code you touch show the style.
3. Run the checks locally:

   ```sh
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets --locked -- -D warnings
   cargo test --workspace --locked
   sh scripts/test-ui.sh        # browser tests, needs Docker
   ```

4. Update `doc/` when a command, setting, listener or migration changes, and
   add a line under `Unreleased` in [CHANGELOG.md](CHANGELOG.md).
5. Open a pull request. CI must pass before it is merged.

Good first issues are labelled
[`good first issue`](https://github.com/arumes31/rmail/labels/good%20first%20issue).

## Ground rules

- `unsafe` is forbidden. Every network input is bounded (sizes, counts, time).
- Never log secrets, passwords or message content.
- JavaScript, CSS and fonts are served by rmail itself: no CDNs.
- Icon-only buttons need an `aria-label` and a `title` tooltip.
- Use only synthetic data in tests and the device lab.

The development guide is in [doc/development.md](doc/development.md). By
taking part you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).
