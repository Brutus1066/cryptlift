# Contributing to CryptLift

Thanks for helping. Bug reports, tests and small focused fixes are welcome.

**Security problems:** please do not open a public issue. Use the private report
described in [SECURITY.md](SECURITY.md).

## Reporting a bug

Open an issue with the CryptLift version (`cryptlift --version`), your operating
system, the exact command and what happened. Never attach real keys, passphrases or
private files: a small made-up example is enough.

## Making a change

1. Open an issue first for anything larger than a small fix, so we can agree on it.
2. Keep to the ground rules: no custom cryptography (all encryption is done by the
   `age` library), never overwrite or delete user files, no secrets in arguments,
   environment variables, logs or error messages.
3. Add a test that fails without your change.
4. Before opening a pull request, run:

   ```sh
   cargo fmt --check
   cargo clippy --all-targets -- -D warnings
   cargo test
   ```

   The interoperability and ccrypt tests run when `age`, `rage` and `ccrypt` are
   available; CI runs them on Linux, Windows and macOS.

By contributing you agree that your work is licensed under MIT OR Apache-2.0, like the
rest of the project.
