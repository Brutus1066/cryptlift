# Security

CryptLift has **not had an independent security audit**.

## Reporting a problem

Please report vulnerabilities privately through GitHub: the repository's **Security**
tab, **Report a vulnerability**. Do not open a public issue, and do not send real
secrets or private files; a small made-up example is enough. Fixes go into a new
release, noted in the changelog.

## Scope

In scope: CryptLift publishing a damaged or partial file, replacing an existing file,
leaking a passphrase or key, or accepting a changed file as authentic.

The encryption itself comes from the [`age`](https://github.com/str4d/rage) crate;
problems in it should also be reported to that project.

## Known notices

`cargo audit` reports `basic-toml` as unmaintained (RUSTSEC-2026-0374). It is used
only at build time by `age`'s translation macros.
