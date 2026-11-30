# sanitization 2.2.1

This maintenance release updates all six crates together. It adds Rust
`1.100.1` to the compatibility matrix and uses it for release builds. The
minimum supported Rust version remains `1.90.0`.

The refreshed lockfiles include `sha2 0.11.3`, `blake3 1.8.8`,
`bytes 1.12.2`, and `arrayvec 0.7.9`. CI uses `cargo-deny 0.22.2`.
The crypto adapter now packages without an unused-dependency warning when
no hash adapter is enabled. No public API or default features changed.
