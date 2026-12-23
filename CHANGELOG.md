# Changelog

## 1.0.0 - 2026-12-23

- **Exit codes changed**, to the ones the other Kindware tools use: `1` now means that a
  file could not be opened, failed authentication or is not what was expected, and `2` that
  something was not done (wrong usage, refused, read or write error). They were the other
  way round. Check scripts that look for `1` or `2`.
- `rekey`: gives age files new recipients or a new passphrase. The old file is
  authenticated to its end, the plaintext only passes through memory, the new file is
  checked like any other, and the old one is kept.
- `encrypt`, `decrypt`, `verify`, `inspect`, `rekey` and `migrate` take many files, folders
  with `--recursive`, and wildcards in PowerShell and cmd. `--out-dir` puts the results in
  another folder with the same subfolders. A bad file does not stop the others, and a second
  run does only what is missing.
- `inspect` on a folder shows which files still use classic keys; `--require-pq` turns that
  into an exit code.
- `encrypt -` reads standard input. `decrypt -o -` writes to standard output, but only after
  the whole file has authenticated.
- `--json` for `verify` and `inspect`, and a progress line for large files.
- Fixed: `inspect`, `verify` and `decrypt` waited forever when they were given a named pipe.
- The menu knows folders and `rekey`, suggests a passphrase for new keys, and understands
  files dragged into PowerShell, macOS and Linux terminals.
- The installer script works on macOS.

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
