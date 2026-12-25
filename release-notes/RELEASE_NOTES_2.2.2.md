# sanitization 2.2.2

This maintenance release updates all six crates together. The workspace now
uses Rust `1.101.0` for development and CI. The minimum supported version
remains Rust `1.90.0`. No public API or default features changed.

The optional Serde and BLAKE3 integrations now require `serde 1.0.230` and
`blake3 1.8.9` or compatible newer releases. All nine lockfiles were
refreshed, including the test dependency `serde_json 1.0.157`.

The Linux and macOS bootstrap scripts pin rustup `1.29.4` by version and
installer checksum. The verification tools now use Kani `0.69.0` in CI,
cargo-deny `0.22.3`, and cargo-public-api `0.53.0`.
