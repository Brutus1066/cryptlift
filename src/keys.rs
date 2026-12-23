//! Recipients, identities and passphrases.
//!
//! All key formats are age's own (parsed by the `age` crate). This module only
//! decides which kinds CryptLift accepts and turns mistakes into clear messages.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::Path;

use age::pq;
use age::secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::backend::{self, DecKey, EncKey};
use crate::error::{Error, Result, shown};
use crate::inspect::{self, Kind};

/// Identity and recipient files are small; anything bigger is a mistake.
const KEY_FILE_LIMIT: u64 = 1 << 20;
/// Passphrase files: only the first line is used.
const PASSPHRASE_FILE_LIMIT: u64 = 4096;

pub const PQ_RECIPIENT_PREFIX: &str = "age1pq1";
pub const PQ_IDENTITY_PREFIX: &str = "AGE-SECRET-KEY-PQ-1";

/// Why a recipient line was refused, in words a user can act on.
fn refuse_recipient(line: &str) -> String {
    let l = line.to_ascii_lowercase();
    if l.starts_with("age-secret-key-") {
        "this is a SECRET key, not a recipient. Never share it. A recipient (public key) starts with age1pq1".into()
    } else if l.starts_with("age1tag") {
        "a hardware-tag recipient (age1tag...). CryptLift does not support plugin or tag recipients"
            .into()
    } else if l.starts_with("age1") && !l.starts_with(PQ_RECIPIENT_PREFIX) {
        // Bech32 data never contains '1', so a classic key cannot start with age1pq1.
        "a classic X25519 recipient (age1...). CryptLift encrypts only to post-quantum recipients (age1pq1...). \
         Ask the key owner for one made with `cryptlift keygen` or age-keygen 1.4 or later"
            .into()
    } else if l.starts_with("ssh-") || l.starts_with("ecdsa-") {
        "an SSH public key. CryptLift encrypts only to post-quantum age recipients (age1pq1...)"
            .into()
    } else {
        "not a post-quantum age recipient (expected age1pq1...)".into()
    }
}

/// Parses one recipient string. Only `age1pq1...` is accepted.
pub fn parse_recipient(s: &str) -> std::result::Result<pq::Recipient, String> {
    let s = s.trim();
    if s.starts_with(PQ_RECIPIENT_PREFIX) {
        s.parse::<pq::Recipient>()
            .map_err(|e| format!("not a valid post-quantum recipient ({e})"))
    } else {
        Err(refuse_recipient(s))
    }
}

/// Parses a recipients file: one recipient per line, `#` comments and blank lines allowed.
/// Duplicate recipients are kept once.
pub fn parse_recipients_text(text: &str, origin: &str) -> Result<Vec<pq::Recipient>> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let r = parse_recipient(line)
            .map_err(|why| Error::Usage(format!("{origin}, line {}: {why}", i + 1)))?;
        if seen.insert(r.to_string()) {
            out.push(r);
        }
    }
    Ok(out)
}

/// Collects recipients from `-r` values and recipient files. At least one is required.
pub fn load_recipients(
    args: &[String],
    files: &[std::path::PathBuf],
) -> Result<Vec<pq::Recipient>> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for (i, a) in args.iter().enumerate() {
        let r = parse_recipient(a).map_err(|why| {
            Error::Usage(format!("recipient {} on the command line: {why}", i + 1))
        })?;
        if seen.insert(r.to_string()) {
            out.push(r);
        }
    }
    for f in files {
        let text = read_small_text(f, KEY_FILE_LIMIT)?;
        let list = parse_recipients_text(&text, &f.display().to_string())?;
        if list.is_empty() {
            return Err(Error::Usage(format!(
                "{} has no recipients in it",
                f.display()
            )));
        }
        for r in list {
            if seen.insert(r.to_string()) {
                out.push(r);
            }
        }
    }
    if out.is_empty() {
        return Err(Error::Usage("no recipients given".into()));
    }
    Ok(out)
}

fn read_small(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>> {
    let f = File::open(path).map_err(|e| Error::io_path("open", path, e))?;
    let mut buf = Zeroizing::new(Vec::new());
    f.take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|e| Error::io_path("read", path, e))?;
    if buf.len() as u64 > limit {
        return Err(Error::Usage(format!(
            "{} is larger than {} bytes; that is not a key file",
            path.display(),
            limit
        )));
    }
    Ok(buf)
}

fn read_small_text(path: &Path, limit: u64) -> Result<Zeroizing<String>> {
    text_of(path, &read_small(path, limit)?)
}

fn text_of(path: &Path, bytes: &[u8]) -> Result<Zeroizing<String>> {
    decode_text(bytes).ok_or_else(|| {
        Error::Usage(format!(
            "{} is not UTF-8 text or UTF-16 with a byte-order mark; save it as UTF-8",
            path.display()
        ))
    })
}

/// Gives the passphrase of a protected identity file.
pub type Unlock<'a> = &'a mut dyn FnMut(&Path) -> Result<SecretString>;

fn is_encrypted(bytes: &[u8]) -> bool {
    bytes.starts_with(b"age-encryption.org/")
        || bytes.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
}

/// The text of an identity file. One protected with a passphrase (`cryptlift keygen
/// --passphrase`, or `age -p`) is decrypted in memory only. The second value says
/// whether it was protected.
fn read_identity_file(path: &Path, unlock: Unlock) -> Result<(Zeroizing<String>, bool)> {
    let bytes = read_small(path, KEY_FILE_LIMIT)?;
    if is_encrypted(&bytes) {
        return Ok((decrypt_identity_file(path, &bytes, unlock)?, true));
    }
    let text = text_of(path, &bytes)?;
    // Armor that PowerShell saved as UTF-16 is only visible now.
    if is_encrypted(text.as_bytes()) {
        return Ok((decrypt_identity_file(path, text.as_bytes(), unlock)?, true));
    }
    Ok((text, false))
}

fn decrypt_identity_file(path: &Path, bytes: &[u8], unlock: Unlock) -> Result<Zeroizing<String>> {
    let within = |e: Error| match e {
        Error::Decrypt(why) => Error::Decrypt(format!("identity file {}: {why}", shown(path))),
        other => other,
    };
    let header = inspect::scan(bytes).map_err(within)?;
    if !header
        .tags
        .iter()
        .any(|t| inspect::kind_of(t) == Kind::Passphrase)
    {
        return Err(Error::Usage(format!(
            "{} is encrypted to a key. An identity file can only be protected with a passphrase",
            path.display()
        )));
    }
    let key = DecKey::Passphrase(unlock(path)?);
    // The content is smaller than the file, so this never moves in memory, which would
    // leave a copy behind.
    let mut content = Zeroizing::new(Vec::with_capacity(bytes.len()));
    backend::decrypt(&key, Cursor::new(bytes), &mut *content, &|_| false).map_err(within)?;
    let text = text_of(path, &content)?;
    if is_encrypted(text.as_bytes()) {
        return Err(Error::Usage(format!(
            "{} is encrypted twice",
            path.display()
        )));
    }
    Ok(text)
}

/// Encrypts an identity file's text with a passphrase, in the way `age -p` does.
pub fn protect_identity(text: &str, passphrase: &SecretString) -> Result<Vec<u8>> {
    let key = EncKey::Passphrase(passphrase.clone(), backend::DEFAULT_WORK_FACTOR);
    let (_, bytes) = backend::encrypt(&key, text.as_bytes(), Vec::new(), &|_| false)?;
    Ok(bytes)
}

/// Decodes a key file, removing a byte-order mark. Windows PowerShell 5.1 writes
/// UTF-16 with `>` and adds a UTF-8 mark with `Set-Content -Encoding utf8`; left in
/// place, that mark would silently become part of a passphrase.
fn decode_text(bytes: &[u8]) -> Option<Zeroizing<String>> {
    let utf16 = |rest: &[u8], unit: fn([u8; 2]) -> u16| {
        let (pairs, odd) = rest.as_chunks::<2>();
        if !odd.is_empty() {
            return None;
        }
        let mut out = Zeroizing::new(String::with_capacity(rest.len() * 2));
        for c in char::decode_utf16(pairs.iter().map(|p| unit(*p))) {
            out.push(c.ok()?);
        }
        Some(out)
    };
    match bytes {
        [0xFF, 0xFE, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, u16::from_be_bytes),
        _ => {
            let body = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
            // NUL bytes: most likely UTF-16 without a byte-order mark. Read as UTF-8
            // they would become part of a passphrase nobody can type.
            if body.contains(&0) {
                return None;
            }
            let s = std::str::from_utf8(body).ok()?;
            Some(Zeroizing::new(s.to_owned()))
        }
    }
}

/// Identities loaded from one or more identity files.
pub struct Identities {
    pub list: Vec<Box<dyn age::Identity + Send + Sync>>,
    /// Count of post-quantum and classic identities, for messages.
    pub pq: usize,
    pub classic: usize,
    /// Non-fatal notes, e.g. a key file other users can read.
    pub warnings: Vec<String>,
}

/// Loads identity files in age's format (age-keygen / cryptlift keygen output).
/// `unlock` is asked for the passphrase of each file that is protected with one.
pub fn load_identities(files: &[std::path::PathBuf], unlock: Unlock) -> Result<Identities> {
    let mut ids = Identities {
        list: Vec::new(),
        pq: 0,
        classic: 0,
        warnings: Vec::new(),
    };
    for f in files {
        let (text, protected) = read_identity_file(f, unlock)?;
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with(PQ_IDENTITY_PREFIX) {
                ids.pq += 1;
            } else if t.starts_with("AGE-SECRET-KEY-1") {
                ids.classic += 1;
            } else if t.starts_with("AGE-PLUGIN-") {
                return Err(Error::Usage(format!(
                    "{} holds a plugin identity. CryptLift does not run age plugins",
                    f.display()
                )));
            }
        }
        let file = age::IdentityFile::from_buffer(text.as_bytes())
            .map_err(|e| Error::Usage(format!("{}: {e}", f.display())))?;
        let list = file
            .into_identities()
            .map_err(|e| Error::Usage(format!("{}: {e}", f.display())))?;
        if list.is_empty() {
            return Err(Error::Usage(format!(
                "{} has no identities in it",
                f.display()
            )));
        }
        ids.list.extend(list);
        if !protected && let Some(w) = loose_permissions(f) {
            ids.warnings.push(w);
        }
    }
    Ok(ids)
}

/// A note when other users can read a file that holds a secret.
#[cfg(unix)]
pub fn loose_permissions(path: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path).ok()?.permissions().mode();
    (mode & 0o077 != 0).then(|| {
        format!(
            "{} can be read by other users (mode {:o}); run: chmod 600 {}",
            path.display(),
            mode & 0o777,
            path.display()
        )
    })
}

#[cfg(not(unix))]
pub fn loose_permissions(_path: &Path) -> Option<String> {
    None
}

/// Public recipients for the post-quantum identities in an identity file,
/// plus how many classic identities were skipped.
pub fn recipients_of(path: &Path, unlock: Unlock) -> Result<(Vec<String>, usize)> {
    let (text, _) = read_identity_file(path, unlock)?;
    let mut out = Vec::new();
    let mut classic = 0;
    for (i, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with(PQ_IDENTITY_PREFIX) {
            let id: pq::Identity = t.parse().map_err(|e| {
                Error::Usage(format!(
                    "{}, line {}: invalid identity ({e})",
                    path.display(),
                    i + 1
                ))
            })?;
            out.push(id.to_public().to_string());
        } else if t.starts_with("AGE-SECRET-KEY-1") {
            classic += 1;
        } else {
            return Err(Error::Usage(format!(
                "{}, line {}: not an identity line",
                path.display(),
                i + 1
            )));
        }
    }
    Ok((out, classic))
}

/// A new post-quantum identity in age-keygen's file format, and its recipient.
pub fn new_identity_file(now_rfc3339: &str) -> (Zeroizing<String>, String) {
    let id = pq::Identity::generate();
    let public = id.to_public().to_string();
    let secret = id.to_string();
    let text = Zeroizing::new(format!(
        "# created: {now_rfc3339}\n# public key: {public}\n{}\n",
        secret.expose_secret()
    ));
    (text, public)
}

/// Reads the first line of a passphrase file. The file is chosen explicitly by the
/// user; CryptLift never takes a passphrase from argv or the environment.
pub fn passphrase_from_file(path: &Path) -> Result<SecretString> {
    let text = read_small_text(path, PASSPHRASE_FILE_LIMIT)?;
    let first = text.lines().next().unwrap_or("");
    let first = first.strip_suffix('\r').unwrap_or(first);
    if first.is_empty() {
        return Err(Error::Usage(format!(
            "{}: the first line is empty",
            path.display()
        )));
    }
    Ok(SecretString::from(first.to_owned()))
}

/// Asks for a secret on the terminal (never echoed). With `confirm`, asks twice.
/// `option` is what to use instead when there is no terminal.
pub fn secret_from_terminal(prompt: &str, confirm: bool, option: &str) -> Result<SecretString> {
    // rpassword reads the console itself (CONIN$ / /dev/tty), not stdin, so without
    // this check a script with no one at the keyboard would wait forever.
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        return Err(Error::Usage(format!(
            "no terminal to ask for a passphrase (standard input is redirected); use {option} FILE"
        )));
    }
    let first = Zeroizing::new(rpassword::prompt_password(prompt).map_err(|e| {
        Error::io(
            format!(
                "read the passphrase from the terminal (use {option} when no terminal is attached)"
            ),
            e,
        )
    })?);
    if first.is_empty() {
        return Err(Error::Usage("empty passphrase".into()));
    }
    if confirm {
        let again = Zeroizing::new(
            rpassword::prompt_password("Same again: ")
                .map_err(|e| Error::io("read the passphrase from the terminal", e))?,
        );
        if *again != *first {
            return Err(Error::Usage(
                "the two passphrases do not match; nothing was written".into(),
            ));
        }
    }
    Ok(SecretString::from(first.as_str().to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_recipient_roundtrips_through_text() {
        let (file, public) = new_identity_file("2026-12-14T00:00:00Z");
        assert!(public.starts_with(PQ_RECIPIENT_PREFIX));
        assert!(file.contains("# public key: "));
        let list = parse_recipients_text(&format!("# c\n\n{public}\n{public}\n"), "t").unwrap();
        assert_eq!(list.len(), 1, "duplicates kept once");
    }

    #[test]
    fn classic_ssh_and_secret_lines_are_refused_with_reasons() {
        // A real classic X25519 recipient (from the age spec test vectors format).
        let classic = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
        let e = parse_recipient(classic).unwrap_err();
        assert!(e.contains("classic X25519"), "{e}");
        let e = parse_recipient("ssh-ed25519 AAAAC3Nza... me@host").unwrap_err();
        assert!(e.contains("SSH"), "{e}");
        let e = parse_recipient("AGE-SECRET-KEY-PQ-1ABC").unwrap_err();
        assert!(e.contains("SECRET"), "{e}");
        let e = parse_recipient("age1pq1notvalid").unwrap_err();
        assert!(e.contains("not a valid"), "{e}");
    }

    #[test]
    fn protected_identities_open_with_their_passphrase_only() {
        let dir = tempfile::tempdir().unwrap();
        let pass = || SecretString::from("synthetic words".to_owned());
        let (text, public) = new_identity_file("x");
        let write = |name: &str, bytes: &[u8]| {
            let path = dir.path().join(name);
            std::fs::write(&path, bytes).unwrap();
            path
        };
        let binary = protect_identity(&text, &pass()).unwrap();
        assert!(!String::from_utf8_lossy(&binary).contains(PQ_IDENTITY_PREFIX));
        let mut armored = Vec::new();
        let mut w =
            age::armor::ArmoredWriter::wrap_output(&mut armored, age::armor::Format::AsciiArmor)
                .unwrap();
        std::io::Write::write_all(&mut w, &binary).unwrap();
        w.finish().unwrap();
        let armored = String::from_utf8(armored).unwrap();
        let mut utf16 = vec![0xFF, 0xFE];
        utf16.extend(armored.encode_utf16().flat_map(u16::to_le_bytes));

        for (name, bytes) in [("a", &binary[..]), ("b", armored.as_bytes()), ("c", &utf16)] {
            let path = write(name, bytes);
            let ids = load_identities(std::slice::from_ref(&path), &mut |_| Ok(pass())).unwrap();
            assert_eq!((ids.pq, ids.list.len()), (1, 1), "{name}");
            let (list, _) = recipients_of(&path, &mut |_| Ok(pass())).unwrap();
            assert_eq!(list, [public.as_str()], "{name}");
            let wrong = &mut |_: &Path| Ok(SecretString::from("no".to_owned()));
            let e = recipients_of(&path, wrong).unwrap_err();
            assert_eq!(e.exit_code(), crate::error::EXIT_DECRYPT, "{e}");
        }

        let twice = protect_identity(&armored, &pass()).unwrap();
        let e = recipients_of(&write("d", &twice), &mut |_| Ok(pass())).unwrap_err();
        assert!(e.to_string().contains("twice"), "{e}");

        let to_key = EncKey::Recipients(vec![parse_recipient(&public).unwrap()]);
        let (_, bytes) =
            backend::encrypt(&to_key, text.as_bytes(), Vec::new(), &|_| false).unwrap();
        let never = &mut |_: &Path| -> Result<SecretString> { panic!("asked for nothing") };
        let e = recipients_of(&write("e", &bytes), never).unwrap_err();
        assert!(e.to_string().contains("only be protected"), "{e}");
    }

    #[test]
    fn byte_order_marks_and_utf16_are_handled() {
        let want = "pässword 1";
        let mut utf8 = vec![0xEF, 0xBB, 0xBF];
        utf8.extend_from_slice(want.as_bytes());
        let mut le = vec![0xFF, 0xFE];
        let mut be = vec![0xFE, 0xFF];
        for u in want.encode_utf16() {
            le.extend_from_slice(&u.to_le_bytes());
            be.extend_from_slice(&u.to_be_bytes());
        }
        for bytes in [&utf8, &le, &be, &want.as_bytes().to_vec()] {
            assert_eq!(decode_text(bytes).unwrap().as_str(), want, "{bytes:?}");
        }
        assert!(decode_text(&[0xFF, 0xFE, 0x41]).is_none(), "odd length");
        assert!(
            decode_text(&[0xFF, 0xFE, 0x00, 0xD8]).is_none(),
            "lone surrogate"
        );
        assert!(decode_text(&[0x80, 0x81]).is_none(), "not UTF-8");
        let mut no_bom = Vec::new();
        for u in "pass\r\n".encode_utf16() {
            no_bom.extend_from_slice(&u.to_le_bytes());
        }
        assert!(
            decode_text(&no_bom).is_none(),
            "UTF-16 without a mark is refused"
        );
    }

    #[test]
    fn uppercase_recipient_is_rejected_by_age() {
        let (_, public) = new_identity_file("x");
        assert!(parse_recipient(&public.to_uppercase()).is_err());
    }
}
