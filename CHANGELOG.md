# Changelog

## 0.1.0 - 2026-12-14

First release.

- Encrypt and decrypt single files in the [age](https://c2sp.org/age) format, to
  post-quantum recipients (ML-KEM-768 + X25519) or with a passphrase. Cryptography
  from the `age` crate 0.13.0; classic keys can be opened but not encrypted to.
- Never overwrites. Output is written to a private temporary file and published only
  when finished; decrypted again first when a key for that is available.
- `verify`, `inspect`, `keygen`, `recipient`, `doctor`, `demo` and a menu.
- `migrate`: moves a ccrypt `.cpt` file to age on Linux and macOS, keeping the original.
- Refuses age headers over 256 KiB and has age parse each header once; crafted headers could otherwise take minutes.
