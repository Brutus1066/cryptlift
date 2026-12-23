# CryptLift

[![crates.io](https://img.shields.io/crates/v/cryptlift)](https://crates.io/crates/cryptlift)

File encryption that is careful with your files, and a way out of old keys. It uses the standard [age](https://c2sp.org/age) format, with post-quantum keys or a passphrase, for one file or a whole folder.

- **Never overwrites.** A new file appears only when it is complete, and checked.
- **Finds your old files.** `inspect` shows which age files still use classic keys, which a future quantum computer could break.
- **Moves them.** `rekey` gives them new keys without writing the plaintext to disk. `migrate` does the same for old **ccrypt** (`.cpt`) files.

![cryptlift demo: a key is made, a file is encrypted, checked and moved to a new key, an overwrite is refused and a damaged copy is rejected](https://raw.githubusercontent.com/Brutus1066/cryptlift/main/docs/screenshot.png)

Output of `cryptlift demo`, rendered as an image. The demo's data is made up.

CryptLift is **not** a new cipher. All cryptography comes from the [`age` crate](https://github.com/str4d/rage) 0.13.0, and its files open in [age](https://github.com/FiloSottile/age) and [rage](https://github.com/str4d/rage). What CryptLift adds is the file handling around it. It has **not had an independent security audit**.

## Install

Windows, in PowerShell (no administrator rights needed):

```
irm https://raw.githubusercontent.com/Brutus1066/cryptlift/main/install.ps1 | iex
```

Linux and macOS:

```
curl -fsSL https://raw.githubusercontent.com/Brutus1066/cryptlift/main/install.sh | sh
```

Or `cargo install cryptlift --locked`, or download a binary from the releases page: Windows x64, Linux x64 and arm64 (static), macOS Apple silicon and Intel. Each release has a `SHA256SUMS.txt` and build attestations (`gh attestation verify FILE -R Brutus1066/cryptlift`).

## Quickstart

Run `cryptlift` on its own for a menu, or use the commands.

**With a passphrase** (asked twice, never shown):

```
cryptlift encrypt report.pdf --passphrase
cryptlift decrypt report.pdf.age --passphrase -o report-copy.pdf
```

**With a key** (post-quantum, ML-KEM-768 + X25519):

```
cryptlift keygen -o identity.agekey
cryptlift recipient identity.agekey > recipients.txt
cryptlift encrypt report.pdf -R recipients.txt --check-identity identity.agekey
cryptlift verify report.pdf.age -i identity.agekey
```

`keygen --passphrase` protects the identity file itself, so a stolen copy is not enough to open your files. Every command then asks for that passphrase, or reads it with `--identity-passphrase-file FILE`. These are ordinary age files: identities made with `age-keygen` and `age -p` work too.

**Whole folders**, at any depth, keeping the subfolders:

```
cryptlift encrypt Documents --recursive -R recipients.txt --out-dir Sealed
cryptlift verify Sealed --recursive -i identity.agekey
```

Several files (`a.pdf b.pdf`) and wildcards (`*.pdf`, also in PowerShell and cmd) work too. One bad file does not stop the others: it is named, and the exit code says so. Run the same command again later and only new files are done. A file that was edited after it was encrypted is pointed out, because its encrypted copy is never replaced.

Give other people the line in `recipients.txt`. Keep `identity.agekey` secret, and **back it up: if it is lost, the files cannot be recovered by anyone.**

## Commands

| Command | What it does |
|---|---|
| `encrypt FILE...` | New `FILE.age`. `--passphrase`, `--passphrase-file`, `-r age1pq1...` or `-R recipients.txt` |
| `decrypt FILE.age...` | New file without `.age`. `-i identity`, `--passphrase` or `--passphrase-file` |
| `verify FILE.age...` | Decrypts to nowhere: proves the key works and every chunk authenticates. `--expect-sha256`, `--json` |
| `inspect FILE.age...` | What the header claims. No key needed, and **not authenticated**. `--require-pq`, `--json` |
| `rekey FILE.age...` | The same content for a new key or passphrase, as a new file |
| `keygen -o FILE` | A new post-quantum identity. `--passphrase` or `--passphrase-file` protects it |
| `recipient IDENTITY` | Its public recipient |
| `migrate FILE.cpt...` | ccrypt to age (Linux and macOS) |
| `doctor [FOLDER]` | What this build and platform support; unfinished files left in a folder |
| `demo` | A full round with made-up data |

`--recursive` works on folders, `-o` names one new file, and `--out-dir` chooses the folder for many. Links inside folders are not followed.

Exit codes: `0` done, `1` a file could not be opened, failed authentication or is not what was expected, `2` not done (wrong usage, refused, read or write error), `130` cancelled. When both happen in a folder, `1` wins. Ctrl-C stops cleanly and removes the unfinished output; a second Ctrl-C stops at once.

## Leaving classic keys behind

Someone who copies an encrypted file today can keep it until quantum computers are able to break its key. age files made for classic keys (`age1...` without `pq`) have that problem. Files made for SSH keys do too, but CryptLift cannot open those: decrypt them with `age` and encrypt them again here.

```
cryptlift inspect Archive --recursive
cryptlift rekey Archive --recursive -i old.key -R recipients.txt --check-identity identity.agekey --out-dir New
```

The first command lists what protects each file. The second decrypts and encrypts again in memory, and checks each new file before it gets its name. The old files are kept, and **they still open with the old key**: delete them yourself once you are sure. Copies that others already have cannot be changed by anyone.

`cryptlift inspect Archive --recursive --require-pq` exits with 1 when a file relies on a classic or unknown key, for scripts and CI. Passphrase files pass, because they hold no public-key exchange to break.

`rekey` also changes a passphrase: `cryptlift rekey notes.age --passphrase --new-passphrase -o notes-new.age`.

## In a pipe

```
pg_dump shop | cryptlift encrypt - -R recipients.txt -o shop.sql.age
cryptlift decrypt shop.sql.age -i identity.agekey -o - | psql shop
```

`decrypt -o -` reads the file twice: it authenticates all of it before the first byte goes out, so a damaged backup never feeds half its content to the next program. `encrypt -` refuses an empty stream, but it cannot know whether the program before it failed halfway: check that program's own exit code (`set -o pipefail` in bash). Windows PowerShell and PowerShell before 7.4 change binary data in pipes; use cmd or a newer PowerShell there.

## How your files are protected

- **Nothing is replaced.** An existing destination is refused, including links, and the final rename cannot replace a file that appeared in the meantime.
- **No half-finished output.** Work goes to a `.cryptlift-*.partial` file in the same folder and gets its real name only after everything succeeded. A damaged or changed input leaves no plaintext behind. On Linux and macOS the partial file is readable only by you; on Windows it has the folder's usual permissions, so decrypt into a folder only you can read. If the process is killed, the partial file stays (it may hold plaintext while decrypting); `cryptlift doctor <folder>` lists it.
- **Checked before published.** With a passphrase, or with `--check-identity`, the new file is read back, decrypted again and must give the same bytes.
- **Sources are only read.** Nothing is deleted, ever.
- **Secrets stay out of sight.** Passphrases are never taken from the command line or the environment, and a protected identity is only ever decrypted in memory.
- **Files cannot talk to your terminal.** What a header or a file name says is checked or cleaned before it is printed.

## Moving ccrypt files over

```
cryptlift migrate archive.cpt --passphrase
cryptlift migrate archive.cpt -R recipients.txt --check-identity identity.agekey
cryptlift migrate OldFiles --recursive --passphrase --out-dir NewFiles
```

You need [ccrypt](https://ccrypt.sourceforge.net/) installed (`apt install ccrypt`, `dnf install ccrypt`, `brew install ccrypt`); CryptLift runs it as a separate program and never downloads it. The old key is typed at a prompt (or read with `--ccrypt-key-file`) and handed to ccrypt through a pipe. The decrypted data goes straight into the new file without touching the disk. The `.cpt` file is kept. Files in a folder that have another ccrypt key are named; run the command again with that key and only those are done.

**ccrypt cannot detect damage.** A `.cpt` file with a changed byte or a cut-off end still "decrypts" successfully, into wrong or missing data. So CryptLift reports the old file's integrity as **unknown**. If you have the SHA-256 of the original content, pass `--expect-sha256`: it is the only way to prove the old file was intact, and a mismatch publishes nothing.

Migration is not supported on Windows in this version.

## What it protects against, and what not

It protects the contents of a file at rest or in transit against someone who gets the encrypted file, and it detects changes to it. It does **not** protect against a compromised computer, a stolen key, a weak passphrase, or someone learning file names and sizes. It does not sign files: a valid file does not tell you who made it. Deleting the original afterwards is up to you, and normal deletion does not erase data. "Post-quantum" means the recipient keys use a hybrid with ML-KEM-768; it is not a promise against every future attack, and this is not a FIPS-validated build.

## Details

- **Passphrase strength.** scrypt work factor 18 (256 MiB), the same as age, so files open anywhere. `--work-factor 19` to `22` makes guessing slower and opening needs more memory (22 = 4 GiB).
- **Slow headers are avoided.** The `age` library re-parses a header after every line it reads, so a crafted header can take minutes (measured: 256 KiB of minimal stanzas took 3.5 minutes; [reported upstream](https://github.com/str4d/rage/issues/368)). CryptLift checks the header with its own bounded scanner, refuses headers over 256 KiB (still about 140 recipients), and hands `age` the whole header in one read so it is parsed once.
- **Speed and memory** (a 2 GiB file on the development PC): 8.9 s to encrypt and check, 6.4 s to decrypt, 11.8 s to `rekey` and check, 6 MiB peak memory.
- **Key and passphrase files** in UTF-8 (with or without a byte-order mark) or UTF-16 with a byte-order mark, so files written by Windows PowerShell work. Text with NUL bytes, such as UTF-16 without a mark, is refused rather than read wrongly.
- **Not supported:** packing a folder into one file (every file is encrypted on its own, so names and sizes stay visible), SSH or classic X25519 recipients for new files, plugin and hardware keys.

## Tests

Unit and end-to-end tests cover damaged, cut-off and hostile files, existing destinations, links, a killed process folders, pipes and every command. Cross-tool tests exchange files with age 1.4.0 and rage 0.13.0 in both directions, and move a folder of real classic files to post-quantum keys; migration tests use the real ccrypt 1.11. CI runs them on Linux, Windows and macOS (migration on Linux and macOS).

## Licence

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your choice. ccrypt is a separate GPL program and no part of it is included.

Made by [kindware.dev](https://kindware.dev).
