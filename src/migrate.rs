//! Moving one ccrypt (.cpt) file to age.
//!
//! ccrypt is GPL-2.0-or-later, so none of its code is in CryptLift: the user's own
//! installed `ccrypt` runs as a separate process, started directly (no shell), as
//! `ccrypt -c -k - /absolute/path/file.cpt`. The key goes in on its stdin pipe,
//! never on the command line or in the environment; the ciphertext is read by
//! ccrypt from the file; the plaintext comes out on its stdout straight into the
//! age encryptor, so no plaintext is written to disk.
//!
//! The new file is published only when: ccrypt exited 0, the .cpt did not change,
//! the new file was decrypted again and gave exactly the same bytes, and (if given)
//! the content matched the expected SHA-256.
//!
//! Limit, measured with ccrypt 1.11: a .cpt with a changed byte or cut short still
//! decrypts with exit 0 and wrong or missing content. ccrypt cannot tell, so neither
//! can CryptLift: the old file's integrity is reported as unknown unless the user
//! supplies the expected SHA-256.

use std::ffi::OsStr;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use age::secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::backend::{self, DecKey, EncKey, Summary};
use crate::error::{Error, Result};
use crate::ops::{self, Step, Watch};
use crate::txn::{self, Output};

/// The ccrypt release CryptLift was tested with.
pub const TESTED_VERSION: &str = "1.11";
const STDERR_LIMIT: u64 = 16 * 1024;

#[derive(Debug, Clone)]
pub struct Ccrypt {
    pub path: PathBuf,
    pub version: String,
}

/// `archive.cpt` -> `archive.age`; `report.pdf.cpt` -> `report.pdf.age`.
pub fn default_name(src: &Path) -> Result<PathBuf> {
    let name = src
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Error::Usage("cannot work out an output name; give one with -o".into()))?;
    let lower = name.to_ascii_lowercase();
    match lower.strip_suffix(".cpt") {
        Some(stem) if !stem.is_empty() => {
            Ok(src.with_file_name(format!("{}.age", &name[..stem.len()])))
        }
        _ => Err(Error::Usage(format!(
            "{name} does not end in .cpt, so CryptLift will not guess an output name; give one with -o"
        ))),
    }
}

/// Finds ccrypt (explicit path, else PATH) and checks it really is ccrypt.
pub fn find(explicit: Option<&Path>) -> Result<Ccrypt> {
    let path = match explicit {
        Some(p) => p.to_path_buf(),
        None => search_path("ccrypt").ok_or_else(|| {
            Error::Usage(
                "ccrypt was not found on PATH. Install it from your package manager (apt install ccrypt, \
                 dnf install ccrypt, brew install ccrypt) or give its path with --ccrypt. CryptLift never downloads it"
                    .into(),
            )
        })?,
    };
    let out = Command::new(&path)
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| Error::io_path("run", &path, e))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let first = text.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    match (parts.next(), parts.next()) {
        (Some("ccrypt"), Some(v)) if out.status.success() => Ok(Ccrypt {
            path,
            version: v.trim_end_matches('.').to_owned(),
        }),
        _ => Err(Error::Usage(format!(
            "{} does not answer --version like ccrypt does",
            path.display()
        ))),
    }
}

fn search_path(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths)
        .map(|d| d.join(format!("{name}{}", std::env::consts::EXE_SUFFIX)))
        .find(|p| p.is_file())
}

#[derive(Debug)]
pub struct MigrateReport {
    pub plaintext: Summary,
    pub ciphertext_len: u64,
    /// Some(true) when the user gave an expected SHA-256 and it matched.
    pub expected_matched: Option<bool>,
}

/// Migrates one .cpt file. `check` must be able to open the new file.
#[allow(clippy::too_many_arguments)]
pub fn migrate(
    cc: &Ccrypt,
    src: &Path,
    dest: &Path,
    legacy_key: &SecretString,
    key: &EncKey,
    check: &DecKey,
    expect: Option<[u8; 32]>,
    watch: Watch,
) -> Result<MigrateReport> {
    if cfg!(windows) {
        return Err(Error::Usage(
            "ccrypt migration is not supported on Windows in this version (not tested there); run it on Linux or macOS"
                .into(),
        ));
    }
    let k = legacy_key.expose_secret();
    if k.is_empty() || k.contains(['\n', '\r']) {
        return Err(Error::Usage(
            "the ccrypt key must be one non-empty line".into(),
        ));
    }
    let (_, stamp) = txn::open_source(src)?;
    // Absolute path: a name starting with '-' can never be read as an option.
    let abs = std::fs::canonicalize(src).map_err(|e| Error::io_path("resolve", src, e))?;
    let mut out = Output::create(dest)?;

    let mut child = Command::new(&cc.path)
        .args(["-c", "-k", "-"])
        .arg(OsStr::new(&abs))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::io_path("start", &cc.path, e))?;

    // The key is a few bytes, far below any pipe buffer, so this cannot block.
    let key_write;
    {
        let mut stdin = child.stdin.take().expect("piped stdin");
        let mut line = Zeroizing::new(Vec::with_capacity(k.len() + 1));
        line.extend_from_slice(k.as_bytes());
        line.push(b'\n');
        // If ccrypt exits before reading the key (bad file, wrong options), the write
        // fails; its own exit status and message below explain why.
        key_write = stdin.write_all(&line).err();
        // Dropping stdin closes the pipe: ccrypt sees end of input after the key.
    }
    let stderr = child.stderr.take().expect("piped stderr");
    let err_reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr.take(STDERR_LIMIT).read_to_string(&mut s);
        s
    });

    let stdout = child.stdout.take().expect("piped stdout");
    let streamed = {
        let w = BufWriter::with_capacity(256 * 1024, out.file());
        backend::encrypt(key, BufReader::with_capacity(256 * 1024, stdout), w, &|n| {
            watch(Step::Encrypt, n)
        })
        .and_then(|(sum, w)| {
            w.into_inner()
                .map_err(|e| Error::io("write the new file", e.into_error()))?
                .flush()
                .map_err(|e| Error::io("write the new file", e))?;
            Ok(sum)
        })
    };
    let plaintext = match streamed {
        Ok(s) => s,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = err_reader.join();
            return Err(e);
        }
    };
    let status = child.wait().map_err(|e| Error::io("wait for ccrypt", e))?;
    let err_text = err_reader.join().unwrap_or_default();
    if !status.success() {
        let first = err_text.lines().next().unwrap_or("").trim();
        return Err(match status.code() {
            Some(4) => Error::Decrypt(format!(
                "ccrypt says the key does not match, or this is not a ccrypt file ({first}); nothing was written"
            )),
            code => Error::Refused(format!(
                "ccrypt failed (exit {}): {first}; nothing was published",
                code.map_or("by signal".into(), |c| c.to_string())
            )),
        });
    }
    if let Some(e) = key_write {
        return Err(Error::io("pass the key to ccrypt", e));
    }
    txn::check_unchanged(src, stamp, stamp.len)?;
    let ciphertext_len = out
        .file()
        .metadata()
        .map_err(|e| Error::io("read the size of the new file", e))?
        .len();
    ops::self_check(&mut out, check, plaintext, watch)?;
    let expected_matched = match expect {
        Some(h) if h != plaintext.sha256 => {
            return Err(Error::Decrypt(format!(
                "the recovered content's SHA-256 ({}) is not the expected one; nothing was published. \
                 The .cpt file may be damaged, or this is not the file you meant",
                plaintext.hex()
            )));
        }
        Some(_) => Some(true),
        None => None,
    };
    out.commit()?;
    Ok(MigrateReport {
        plaintext,
        ciphertext_len,
        expected_matched,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(
            default_name(Path::new("d/archive.cpt")).unwrap(),
            Path::new("d/archive.age")
        );
        assert_eq!(
            default_name(Path::new("r.pdf.CPT")).unwrap(),
            Path::new("r.pdf.age")
        );
        assert!(default_name(Path::new("r.pdf")).is_err());
        assert!(default_name(Path::new(".cpt")).is_err());
    }

    #[test]
    fn a_missing_ccrypt_is_an_error() {
        assert!(find(Some(Path::new("no-such-folder/ccrypt"))).is_err());
    }
}
