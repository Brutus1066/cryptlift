//! File-level operations: what each command does, without any printing.

use std::ffi::OsString;
use std::io::{self, BufReader, BufWriter, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use age::secrecy::SecretString;
use sha2::{Digest as _, Sha256};

use crate::backend::{self, DecKey, EncKey, Sealer, Summary};
use crate::error::{Error, Result};
use crate::keys;
use crate::txn::{self, Output};

/// `report.pdf` -> `report.pdf.age`
pub fn default_encrypt_name(src: &Path) -> PathBuf {
    let mut s: OsString = src.as_os_str().to_owned();
    s.push(".age");
    PathBuf::from(s)
}

/// `report.pdf.age` -> `report.pdf`; other names need `-o`.
pub fn default_decrypt_name(src: &Path) -> Result<PathBuf> {
    let name = src
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Error::Usage("cannot work out an output name; give one with -o".into()))?;
    let lower = name.to_ascii_lowercase();
    match lower.strip_suffix(".age") {
        Some(stem) if !stem.is_empty() => Ok(src.with_file_name(&name[..stem.len()])),
        _ => Err(Error::Usage(format!(
            "{name} does not end in .age, so CryptLift will not guess an output name; give one with -o"
        ))),
    }
}

#[derive(Debug)]
pub struct EncryptReport {
    pub plaintext: Summary,
    pub ciphertext_len: u64,
    /// The new file was decrypted again before publishing and matched.
    pub self_checked: bool,
}

/// What a long operation is busy with, for a progress line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Encrypt,
    Decrypt,
    /// Reading back what was just written.
    Check,
}

/// Called between buffers with the step and the plaintext bytes done in it; returning
/// true stops the work with `Error::Cancelled`.
pub type Watch<'a> = &'a dyn Fn(Step, u64) -> bool;

const BUF: usize = 256 * 1024;

fn buffered<T>(file: T) -> BufReader<T>
where
    T: io::Read,
{
    BufReader::with_capacity(BUF, file)
}

/// Writes out what a `BufWriter` still holds. Its `Drop` would hide an error.
fn flush<W: Write>(w: BufWriter<W>) -> Result<()> {
    w.into_inner()
        .map_err(|e| Error::io("write the new file", e.into_error()))?
        .flush()
        .map_err(|e| Error::io("write the new file", e))
}

/// Encrypts `src` to a new file `dest`. With `check`, the new file is decrypted
/// again (read back from the new file) and must give back exactly the same bytes before it is
/// published.
pub fn encrypt_file(
    src: &Path,
    dest: &Path,
    key: &EncKey,
    check: Option<&DecKey>,
    watch: Watch,
) -> Result<EncryptReport> {
    let (source, stamp) = txn::open_source(src)?;
    let mut out = Output::create(dest)?;
    let plaintext = seal(&mut out, key, buffered(source), watch)?;
    txn::check_unchanged(src, stamp, plaintext.bytes)?;
    publish(out, plaintext, check, watch)
}

/// Encrypts a stream, such as standard input, to a new file `dest`. An empty stream is
/// refused: it nearly always means that the program feeding it failed.
pub fn encrypt_stream<R: io::Read>(
    input: R,
    dest: &Path,
    key: &EncKey,
    check: Option<&DecKey>,
    watch: Watch,
) -> Result<EncryptReport> {
    let mut out = Output::create(dest)?;
    let plaintext = seal(&mut out, key, input, watch)?;
    if plaintext.bytes == 0 {
        return Err(Error::Refused(
            "nothing arrived on standard input; no file was made".into(),
        ));
    }
    publish(out, plaintext, check, watch)
}

fn seal<R: io::Read>(out: &mut Output, key: &EncKey, input: R, watch: Watch) -> Result<Summary> {
    let w = BufWriter::with_capacity(BUF, out.file());
    let (sum, w) = backend::encrypt(key, input, w, &|n| watch(Step::Encrypt, n))?;
    flush(w)?;
    Ok(sum)
}

/// The last steps for every new encrypted file: check it, then give it its name.
fn publish(
    mut out: Output,
    plaintext: Summary,
    check: Option<&DecKey>,
    watch: Watch,
) -> Result<EncryptReport> {
    let ciphertext_len = out
        .file()
        .metadata()
        .map_err(|e| Error::io("read the size of the new file", e))?
        .len();
    if let Some(dk) = check {
        self_check(&mut out, dk, plaintext, watch)?;
    }
    out.commit()?;
    Ok(EncryptReport {
        plaintext,
        ciphertext_len,
        self_checked: check.is_some(),
    })
}

/// Decrypts the unpublished output again, read back from the file, and requires exactly the same
/// plaintext (size and SHA-256). Any failure means nothing may be published.
pub(crate) fn self_check(
    out: &mut Output,
    dk: &DecKey,
    expected: Summary,
    watch: Watch,
) -> Result<()> {
    let f = out.file();
    f.seek(SeekFrom::Start(0))
        .map_err(|e| Error::io("re-read the new file", e))?;
    let again = backend::decrypt(dk, BufReader::new(&*f), io::sink(), &|n| {
        watch(Step::Check, n)
    })
    .map_err(|e| match e {
        Error::Cancelled => Error::Cancelled,
        other => Error::Refused(format!(
            "self-check failed, nothing was published: the new file could not be opened again ({other})"
        )),
    })?
    .0;
    if again != expected {
        return Err(Error::Refused(
            "self-check failed, nothing was published: decrypting the new file did not give the same bytes".into(),
        ));
    }
    Ok(())
}

/// Decrypts `src` to a new file `dest`. The plaintext stays in a private temporary
/// file until the whole stream, including the final chunk, has authenticated.
pub fn decrypt_file(src: &Path, dest: &Path, key: &DecKey, watch: Watch) -> Result<Summary> {
    let (source, stamp) = txn::open_source(src)?;
    let mut out = Output::create(dest)?;
    let w = BufWriter::with_capacity(BUF, out.file());
    let (sum, w) = backend::decrypt(key, buffered(source), w, &|n| watch(Step::Decrypt, n))?;
    flush(w)?;
    txn::check_unchanged(src, stamp, stamp.len)?;
    out.commit()?;
    Ok(sum)
}

/// Decrypts `src` into a stream, such as standard output. What is written there cannot be
/// taken back, so the file is read twice: the first time to authenticate all of it, and
/// only then to write it.
pub fn decrypt_to<W: Write>(src: &Path, key: &DecKey, out: W, watch: Watch) -> Result<Summary> {
    let (mut source, _) = txn::open_source(src)?;
    let (first, _) = backend::decrypt(key, buffered(&source), io::sink(), &|n| {
        watch(Step::Check, n)
    })?;
    source
        .seek(SeekFrom::Start(0))
        .map_err(|e| Error::io_path("read again", src, e))?;
    let (sum, mut out) =
        backend::decrypt(key, buffered(&source), out, &|n| watch(Step::Decrypt, n))?;
    out.flush().map_err(|e| Error::io("write the output", e))?;
    if sum != first {
        return Err(Error::Refused(format!(
            "{} changed while it was being read; do not use what was written",
            src.display()
        )));
    }
    Ok(sum)
}

/// Encrypts the content of an age file to other keys or another passphrase, as a new file.
/// The plaintext only passes through memory, and the old file is kept.
pub fn rekey_file(
    src: &Path,
    dest: &Path,
    old: &DecKey,
    new: &EncKey,
    check: Option<&DecKey>,
    watch: Watch,
) -> Result<EncryptReport> {
    let (source, stamp) = txn::open_source(src)?;
    let mut out = Output::create(dest)?;
    let sealer = Sealer::new(new, BufWriter::with_capacity(BUF, out.file()))?;
    let (read, sealer) =
        backend::decrypt(old, buffered(source), sealer, &|n| watch(Step::Encrypt, n))?;
    let (written, w) = sealer.finish()?;
    flush(w)?;
    txn::check_unchanged(src, stamp, stamp.len)?;
    if written != read {
        return Err(Error::Refused(
            "not all of the content reached the new file; nothing was published".into(),
        ));
    }
    publish(out, written, check, watch)
}

/// Decrypts to nowhere: proves the key works and every chunk authenticates.
pub fn verify_file(src: &Path, key: &DecKey, watch: Watch) -> Result<Summary> {
    let (source, _) = txn::open_source(src)?;
    let (sum, _) = backend::decrypt(key, buffered(source), io::sink(), &|n| {
        watch(Step::Check, n)
    })?;
    Ok(sum)
}

/// Writes a new post-quantum identity file, protected when a passphrase is given;
/// returns its public recipient.
pub fn keygen(dest: &Path, now_rfc3339: &str, protect: Option<&SecretString>) -> Result<String> {
    let (text, public) = keys::new_identity_file(now_rfc3339);
    let mut out = Output::create(dest)?;
    let mut write = |bytes: &[u8]| {
        out.file()
            .write_all(bytes)
            .map_err(|e| Error::io("write the identity file", e))
    };
    match protect {
        None => write(text.as_bytes())?,
        Some(p) => {
            write(&keys::protect_identity(&text, p)?)?;
            // A key that cannot be opened again would cost every file encrypted to it.
            let expected = Summary {
                bytes: text.len() as u64,
                sha256: Sha256::digest(text.as_bytes()).into(),
            };
            self_check(
                &mut out,
                &DecKey::Passphrase(p.clone()),
                expected,
                &|_, _| false,
            )?;
        }
    }
    out.commit()?;
    Ok(public)
}

/// Parses a SHA-256 given as 64 hex digits.
pub fn parse_sha256(s: &str) -> Result<[u8; 32]> {
    let s = s.trim();
    let bad = || Error::Usage(format!("{s} is not a SHA-256 (64 hex digits)"));
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn never(_: Step, _: u64) -> bool {
        false
    }

    #[test]
    fn names() {
        assert_eq!(
            default_encrypt_name(Path::new("a/b.pdf")),
            Path::new("a/b.pdf.age")
        );
        assert_eq!(
            default_decrypt_name(Path::new("a/b.pdf.AGE")).unwrap(),
            Path::new("a/b.pdf")
        );
        assert!(default_decrypt_name(Path::new("a/b.pdf")).is_err());
        assert!(default_decrypt_name(Path::new(".age")).is_err());
    }

    #[test]
    fn file_roundtrip_with_self_check_and_source_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("ünïcode file.bin");
        let data: Vec<u8> = (0..150_000u32).map(|i| (i % 253) as u8).collect();
        fs::write(&src, &data).unwrap();
        let id = age::pq::Identity::generate();
        let ek = EncKey::Recipients(vec![id.to_public()]);
        let dk = DecKey::Identities(vec![Box::new(id)]);
        let enc = default_encrypt_name(&src);
        let r = encrypt_file(&src, &enc, &ek, Some(&dk), &never).unwrap();
        assert!(r.self_checked);
        assert_eq!(r.plaintext.bytes, data.len() as u64);
        assert_eq!(fs::read(&src).unwrap(), data, "source untouched");
        let back = dir.path().join("back.bin");
        let s = decrypt_file(&enc, &back, &dk, &never).unwrap();
        assert_eq!(fs::read(&back).unwrap(), data);
        assert_eq!(s, r.plaintext);
        assert_eq!(verify_file(&enc, &dk, &never).unwrap(), r.plaintext);
        assert!(txn::leftovers(dir.path()).is_empty());
    }

    #[test]
    fn self_check_with_a_key_that_is_not_a_recipient_publishes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("s");
        fs::write(&src, b"x").unwrap();
        let a = age::pq::Identity::generate();
        let b = age::pq::Identity::generate();
        let dest = dir.path().join("s.age");
        let e = encrypt_file(
            &src,
            &dest,
            &EncKey::Recipients(vec![a.to_public()]),
            Some(&DecKey::Identities(vec![Box::new(b)])),
            &never,
        )
        .unwrap_err();
        assert!(matches!(e, Error::Refused(_)), "{e}");
        assert!(!dest.exists());
        assert!(txn::leftovers(dir.path()).is_empty());
    }

    #[test]
    fn tampered_file_leaves_no_plaintext_behind() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("s");
        fs::write(&src, vec![9u8; 200_000]).unwrap();
        let p = || SecretString::from("a long test passphrase".to_owned());
        let enc = dir.path().join("s.age");
        encrypt_file(
            &src,
            &enc,
            &EncKey::Passphrase(p(), crate::backend::DEFAULT_WORK_FACTOR),
            None,
            &never,
        )
        .unwrap();
        let mut ct = fs::read(&enc).unwrap();
        let n = ct.len();
        ct[n - 100] ^= 0x80; // inside the last chunk
        let bad = dir.path().join("bad.age");
        fs::write(&bad, &ct).unwrap();
        let out = dir.path().join("out");
        let e = decrypt_file(&bad, &out, &DecKey::Passphrase(p()), &never).unwrap_err();
        assert_eq!(e.exit_code(), crate::error::EXIT_DECRYPT, "{e}");
        assert!(!out.exists(), "no plaintext published");
        assert!(
            txn::leftovers(dir.path()).is_empty(),
            "temp plaintext removed"
        );
    }

    #[test]
    fn existing_output_is_never_touched() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("s");
        fs::write(&src, b"new").unwrap();
        let dest = dir.path().join("s.age");
        fs::write(&dest, b"old").unwrap();
        let id = age::pq::Identity::generate();
        let e = encrypt_file(
            &src,
            &dest,
            &EncKey::Recipients(vec![id.to_public()]),
            None,
            &never,
        )
        .unwrap_err();
        assert!(matches!(e, Error::Refused(_)));
        assert_eq!(fs::read(&dest).unwrap(), b"old");
        // Same for the source as destination.
        let e = encrypt_file(
            &src,
            &src,
            &EncKey::Recipients(vec![id.to_public()]),
            None,
            &never,
        )
        .unwrap_err();
        assert!(matches!(e, Error::Refused(_)));
        assert_eq!(fs::read(&src).unwrap(), b"new");
    }

    #[test]
    fn keygen_refuses_to_overwrite_and_key_works() {
        let dir = tempfile::tempdir().unwrap();
        let k = dir.path().join("id.agekey");
        let public = keygen(&k, "2026-12-14T00:00:00Z", None).unwrap();
        let before = fs::read(&k).unwrap();
        assert!(keygen(&k, "x", None).is_err());
        assert_eq!(fs::read(&k).unwrap(), before);
        let never = &mut |_: &Path| -> Result<SecretString> { panic!("no passphrase needed") };
        let ids = keys::load_identities(std::slice::from_ref(&k), never).unwrap();
        assert_eq!(ids.pq, 1);
        let (rs, classic) = keys::recipients_of(&k, never).unwrap();
        assert_eq!((rs, classic), (vec![public], 0));
    }

    fn pair() -> (EncKey, DecKey) {
        let id = age::pq::Identity::generate();
        (
            EncKey::Recipients(vec![id.to_public()]),
            DecKey::Identities(vec![Box::new(id)]),
        )
    }

    #[test]
    fn rekey_changes_the_key_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let at = |n: &str| dir.path().join(n);
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(at("s"), &data).unwrap();
        let (old_e, old_d) = pair();
        let (new_e, new_d) = pair();
        let first = encrypt_file(&at("s"), &at("old.age"), &old_e, None, &never).unwrap();
        let before = fs::read(at("old.age")).unwrap();
        let (from, to) = (at("old.age"), at("new.age"));
        let r = rekey_file(&from, &to, &old_d, &new_e, Some(&new_d), &never).unwrap();
        assert_eq!(r.plaintext, first.plaintext);
        assert!(r.self_checked);
        assert_eq!(fs::read(&from).unwrap(), before, "the old file is kept");
        assert_eq!(verify_file(&to, &new_d, &never).unwrap(), first.plaintext);
        assert!(
            verify_file(&to, &old_d, &never).is_err(),
            "the old key is out"
        );

        // A damaged last chunk, a wrong old key and a check key that does not fit.
        let mut ct = before.clone();
        *ct.last_mut().unwrap() ^= 1;
        fs::write(at("bad.age"), &ct).unwrap();
        for (src, old, check) in [
            (at("bad.age"), &old_d, &new_d),
            (at("old.age"), &new_d, &new_d),
            (at("old.age"), &old_d, &old_d),
        ] {
            assert!(rekey_file(&src, &at("x"), old, &new_e, Some(check), &never).is_err());
            assert!(!at("x").exists());
        }
        assert!(txn::leftovers(dir.path()).is_empty());
    }

    #[test]
    fn a_stream_gets_nothing_from_a_file_that_is_damaged_at_its_end() {
        let dir = tempfile::tempdir().unwrap();
        let at = |n: &str| dir.path().join(n);
        fs::write(at("s"), vec![7u8; 300_000]).unwrap();
        let (e, d) = pair();
        encrypt_file(&at("s"), &at("s.age"), &e, None, &never).unwrap();
        let mut out = Vec::new();
        decrypt_to(&at("s.age"), &d, &mut out, &never).unwrap();
        assert_eq!(out, vec![7u8; 300_000]);

        let mut ct = fs::read(at("s.age")).unwrap();
        *ct.last_mut().unwrap() ^= 1;
        fs::write(at("s.age"), &ct).unwrap();
        let mut out = Vec::new();
        assert!(decrypt_to(&at("s.age"), &d, &mut out, &never).is_err());
        assert!(out.is_empty(), "{} bytes came out", out.len());
    }

    #[test]
    fn an_empty_stream_makes_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("x.age");
        let (e, d) = pair();
        assert!(encrypt_stream(io::empty(), &dest, &e, Some(&d), &never).is_err());
        assert!(!dest.exists());
        encrypt_stream(&b"dump"[..], &dest, &e, Some(&d), &never).unwrap();
        assert_eq!(verify_file(&dest, &d, &never).unwrap().bytes, 4);
    }

    #[test]
    fn stopping_in_any_step_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let at = |n: &str| dir.path().join(n);
        fs::write(at("s"), vec![1u8; 300_000]).unwrap();
        let (e, d) = pair();
        for step in [Step::Encrypt, Step::Check] {
            let stop = move |s: Step, done: u64| s == step && done > 0;
            let r = encrypt_file(&at("s"), &at("s.age"), &e, Some(&d), &stop);
            assert!(matches!(r, Err(Error::Cancelled)), "{step:?}");
            assert!(!at("s.age").exists());
            assert!(txn::leftovers(dir.path()).is_empty());
        }
    }

    #[test]
    fn sha256_parse() {
        assert!(parse_sha256(&"ab".repeat(32)).is_ok());
        assert!(parse_sha256("abc").is_err());
        assert!(parse_sha256(&"zz".repeat(32)).is_err());
        // 64 bytes but not ASCII: must be an error, not a panic.
        assert!(parse_sha256(&format!("{}a", "€".repeat(21))).is_err());
    }
}
