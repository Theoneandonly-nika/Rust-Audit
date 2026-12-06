# Validation notes

## Imported source baseline

The repository starts from the uploaded `isip-browser-audit` v0.3.0 source
package. Its complete SHA-256 inventory was checked before preparing this repo.
The earlier v0.2.0 package contained no files missing from v0.3.0.

The original package recorded ten passing Rust unit tests, a passing Clippy run,
and seventeen real-browser fixture acceptance groups on Linux. Those are
historical package records, not newly executed checks for this repository.
Production audit reports and environment-specific validation transcripts are
not included here.

The repository preparation replaces live-site configurations with reserved-domain
examples, removes server-specific helpers, and rewrites documentation. Executable
Rust behavior is preserved; two unit-test fixture URLs are made generic. A script
checks this against the source baseline during preparation.

## Current verification

The preparation environment had Chromium but no Cargo/Rust on PATH. Rust
compilation and browser fixtures therefore require CI or a local development
machine before a new build can be described as verified. Static
checks include package checksum verification, JSON example structure, Python
fixture syntax, ignored local configuration/report paths, and publication-scope
review. They are not a substitute for the Rust and browser tests.

GitHub Actions defines Linux/Windows Rust builds and tests plus a Linux browser
fixture job. Check the actual workflow result rather than assuming it passed.
The loopback chart fixture supplies the minimum Chart.js instance shape; it is
not a full Chart.js library rendering integration test.

## Reproduce

```text
cargo build --locked
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
python3 tests/fixture_test.py
```

The Python fixture runner currently expects the Linux/macOS debug binary path;
run browser acceptance tests on Linux. Windows Rust compilation/unit tests are
separate from real Windows Chrome/Edge and Task Scheduler validation.
