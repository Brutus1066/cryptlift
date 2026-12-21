# Changelog

## 0.2.0 - 2026-12-21

- Identity files can be protected with a passphrase: `keygen --passphrase` (or
  `--passphrase-file`). Every command that takes an identity file opens them, asking for
  the passphrase or reading it with `--identity-passphrase-file`. They are ordinary age
  files, so identities made with `age-keygen` and `age -p` work here, and ours work there.
  The new file is opened again before it is published.
- Security fix: `inspect` printed the recipient types of a header as they stood, so a
  crafted file could send escape codes to your terminal (clear it, change its title,
  disguise text). Headers with anything but visible ASCII there are now refused, as the
  age format requires, and unusual characters in file names, and in what ccrypt prints,
  are shown as a replacement character. Present in 0.1.0; decrypting was not affected.
- `inspect` stays short for headers with very many or very long recipient types.
- A note when a passphrase file can be read by other users, as there already was for
  identity files, and when a new passphrase is short.
- Without a terminal, the message names the option that fits what was asked for.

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
