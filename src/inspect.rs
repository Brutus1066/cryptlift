//! Bounded, read-only look at an age header.
//!
//! The header is NOT authenticated here: anyone can write any header. `inspect`
//! reports what the file claims; only `verify`/`decrypt` prove anything.
//!
//! The same scanner runs before every decryption as a guard: the `age` crate's
//! header reader has no size limit and re-parses the header after every line, so a
//! hostile file could use a lot of memory or time. Headers over `HEADER_LIMIT` are
//! refused before age sees them.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use crate::error::{Error, Result};
use crate::txn;

/// Largest header CryptLift accepts. Measured (age 0.13.0, release build): age's
/// header parse time grows with the square of the header size: 64 KiB took 43 ms,
/// 256 KiB 0.7 s, 1 MiB 11 s and 2 MiB 44 s for hostile 64-column body lines.
/// One post-quantum recipient takes about 1.7 KiB, so 256 KiB still allows about
/// 140 recipients.
pub const HEADER_LIMIT: usize = 256 * 1024;
const V1: &[u8] = b"age-encryption.org/v1\n";
const ARMOR_BEGIN: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----";
/// age v1 payload: 64 KiB plaintext chunks, each with a 16-byte tag; 16-byte nonce.
const CHUNK: u64 = 64 * 1024;
const TAG: u64 = 16;
const NONCE: u64 = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub armored: bool,
    /// Bytes of the (de-armored) header including the MAC line.
    pub header_len: u64,
    /// Stanza tags in file order.
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    PostQuantum,
    Passphrase,
    Classic,
    Ssh,
    HardwareTag { pq: bool },
    Grease,
    Other,
}

pub fn kind_of(tag: &str) -> Kind {
    match tag {
        "mlkem768x25519" => Kind::PostQuantum,
        "scrypt" => Kind::Passphrase,
        "X25519" => Kind::Classic,
        "ssh-ed25519" | "ssh-rsa" => Kind::Ssh,
        "p256tag" | "p256tagv2" => Kind::HardwareTag { pq: false },
        "mlkem768p256tag" | "mlkem768p256tagv2" => Kind::HardwareTag { pq: true },
        t if t.ends_with("-grease") => Kind::Grease,
        _ => Kind::Other,
    }
}

pub fn describe(tag: &str) -> &'static str {
    match kind_of(tag) {
        Kind::PostQuantum => "post-quantum hybrid key (ML-KEM-768 + X25519)",
        Kind::Passphrase => "passphrase (scrypt)",
        Kind::Classic => "classic X25519 key (not post-quantum)",
        Kind::Ssh => "SSH key (not post-quantum)",
        Kind::HardwareTag { pq: true } => "hardware tag, post-quantum hybrid",
        Kind::HardwareTag { pq: false } => "hardware tag (not post-quantum)",
        Kind::Grease => "random filler added by age (ignored)",
        Kind::Other => "plugin or unknown recipient type",
    }
}

/// Scans a header from a buffered reader positioned at the start of the file.
/// Linear time, at most `HEADER_LIMIT` bytes.
pub fn scan<R: BufRead>(mut r: R) -> Result<Header> {
    let first = peek_start(&mut r)?;
    let armored = first.starts_with(ARMOR_BEGIN);
    if armored {
        let mut ar = BufReader::new(age::armor::ArmoredReader::new(r));
        scan_v1(&mut ar, true)
    } else {
        scan_v1(&mut r, false)
    }
}

fn peek_start<R: BufRead>(r: &mut R) -> Result<Vec<u8>> {
    let buf = r.fill_buf().map_err(|e| Error::io("read the file", e))?;
    Ok(buf[..buf.len().min(64)].to_vec())
}

fn not_age() -> Error {
    Error::Decrypt("not an age file, or its header is damaged".into())
}

fn scan_v1<R: BufRead>(r: &mut R, armored: bool) -> Result<Header> {
    let mut total = 0usize;
    let mut line = Vec::new();
    let mut tags = Vec::new();
    let mut first = true;
    loop {
        line.clear();
        let room = HEADER_LIMIT.saturating_sub(total) as u64;
        let n = r
            .by_ref()
            .take(room + 1)
            .read_until(b'\n', &mut line)
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::InvalidData | std::io::ErrorKind::UnexpectedEof => not_age(),
                _ => Error::io("read the file", e),
            })?;
        if n == 0 {
            return Err(not_age());
        }
        total += n;
        if total > HEADER_LIMIT {
            return Err(Error::Decrypt(format!(
                "the header is larger than {} KiB; refused (real files are far smaller)",
                HEADER_LIMIT / 1024
            )));
        }
        if line.last() != Some(&b'\n') {
            return Err(not_age());
        }
        if first {
            first = false;
            if line.as_slice() != V1 {
                return Err(if line.starts_with(b"age-encryption.org/") {
                    Error::Decrypt("this is an age file of a newer, unknown version".into())
                } else {
                    not_age()
                });
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix(b"-> ") {
            // The age format: words of visible ASCII, one space between them. Anything
            // else is damage, or an attempt to write to the terminal through `inspect`.
            let text = rest.strip_suffix(b"\n").unwrap_or(rest);
            let mut words = text.split(|b| *b == b' ');
            if !words
                .clone()
                .all(|w| !w.is_empty() && w.iter().all(u8::is_ascii_graphic))
            {
                return Err(not_age());
            }
            tags.push(String::from_utf8_lossy(words.next().unwrap_or_default()).into_owned());
        } else if line.starts_with(b"--- ") {
            if tags.is_empty() {
                return Err(not_age());
            }
            return Ok(Header {
                armored,
                header_len: total as u64,
                tags,
            });
        } else if tags.is_empty() {
            return Err(not_age());
        }
        // Otherwise a stanza body line; age itself checks its encoding.
    }
}

/// Everything `inspect` prints.
#[derive(Debug, Clone)]
pub struct Inspection {
    pub header: Header,
    pub file_len: u64,
    /// For binary files only: plaintext size implied by the file size.
    pub estimated_plaintext: Option<u64>,
}

impl Inspection {
    pub fn counts(&self) -> BTreeMap<&str, usize> {
        let mut m = BTreeMap::new();
        for t in &self.header.tags {
            *m.entry(t.as_str()).or_default() += 1;
        }
        m
    }

    /// What opens the file, in a word or two. As claimed by the header.
    pub fn protection(&self) -> &'static str {
        let has = |k: Kind| self.header.tags.iter().any(|t| kind_of(t) == k);
        if self.all_post_quantum() {
            "post-quantum"
        } else if has(Kind::Passphrase) {
            "passphrase"
        } else if has(Kind::Classic) {
            "classic key"
        } else if has(Kind::Ssh) {
            "SSH key"
        } else if has(Kind::HardwareTag { pq: false }) {
            "hardware key"
        } else {
            "unknown"
        }
    }

    /// Whether `rekey` can move it: CryptLift opens classic age keys, not SSH or hardware keys.
    pub fn can_be_moved(&self) -> bool {
        self.header.tags.iter().any(|t| kind_of(t) == Kind::Classic)
    }

    /// False when a quantum computer could one day open the file, or when that is not
    /// known. A passphrase file holds no public-key exchange to break.
    pub fn is_quantum_safe(&self) -> bool {
        self.all_post_quantum()
            || self
                .header
                .tags
                .iter()
                .all(|t| matches!(kind_of(t), Kind::Passphrase | Kind::Grease))
    }

    /// True when every real recipient is post-quantum (grease ignored).
    pub fn all_post_quantum(&self) -> bool {
        let real: Vec<_> = self
            .header
            .tags
            .iter()
            .filter(|t| kind_of(t) != Kind::Grease)
            .collect();
        !real.is_empty()
            && real.iter().all(|t| {
                matches!(
                    kind_of(t),
                    Kind::PostQuantum | Kind::HardwareTag { pq: true }
                )
            })
    }
}

/// Plaintext size implied by a binary age file's length, or None if impossible.
pub fn plaintext_len(file_len: u64, header_len: u64) -> Option<u64> {
    let payload = file_len.checked_sub(header_len)?.checked_sub(NONCE)?;
    if payload < TAG {
        return None;
    }
    let chunks = payload.div_ceil(CHUNK + TAG).max(1);
    let pt = payload - chunks * TAG;
    // The last chunk may be empty only when it is the only chunk.
    let full = (chunks - 1) * CHUNK;
    if pt < full || (chunks > 1 && pt == full) {
        return None;
    }
    Some(pt)
}

pub fn inspect(path: &Path) -> Result<Inspection> {
    let (f, stamp) = txn::open_source(path)?;
    let file_len = stamp.len;
    let header = scan(BufReader::new(f))?;
    let estimated_plaintext = if header.armored {
        None
    } else {
        plaintext_len(file_len, header.header_len)
    };
    Ok(Inspection {
        header,
        file_len,
        estimated_plaintext,
    })
}

/// Guard used before decrypting a file: bounded scan, result discarded.
pub fn precheck(path: &Path) -> Result<Header> {
    let (f, _) = txn::open_source(path)?;
    scan(BufReader::new(f))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{EncKey, encrypt};

    fn never(_: u64) -> bool {
        false
    }

    #[test]
    fn plaintext_estimate_matches_real_files() {
        let id = age::pq::Identity::generate();
        let ek = EncKey::Recipients(vec![id.to_public()]);
        for len in [0usize, 1, 65535, 65536, 65537, 131072, 131073, 300_000] {
            let (_, ct) = encrypt(&ek, &vec![1u8; len][..], Vec::new(), &never).unwrap();
            let h = scan(&ct[..]).unwrap();
            let real: Vec<_> = h
                .tags
                .iter()
                .filter(|t| kind_of(t) != Kind::Grease)
                .collect();
            assert_eq!(real, vec!["mlkem768x25519"]);
            assert_eq!(
                plaintext_len(ct.len() as u64, h.header_len),
                Some(len as u64),
                "len {len}"
            );
        }
    }

    #[test]
    fn oversized_and_garbage_headers_are_refused_fast() {
        let mut big = b"age-encryption.org/v1\n-> X25519 abc\n".to_vec();
        big.extend(std::iter::repeat_n(b'A', HEADER_LIMIT + 10));
        assert!(scan(&big[..]).is_err());
        let mut lines = b"age-encryption.org/v1\n-> X25519 abc\n".to_vec();
        for _ in 0..(HEADER_LIMIT / 4) {
            lines.extend_from_slice(b"AAA\n");
        }
        let t = std::time::Instant::now();
        assert!(scan(&lines[..]).is_err());
        assert!(t.elapsed().as_secs() < 2);
        for g in [
            &b""[..],
            b"hello\n",
            b"age-encryption.org/v1\n",
            b"age-encryption.org/v1\n--- abc\n",
            b"age-encryption.org/v9\n",
        ] {
            assert!(scan(g).is_err(), "{:?}", String::from_utf8_lossy(g));
        }
    }

    #[test]
    fn kinds() {
        assert!(matches!(kind_of("mlkem768x25519"), Kind::PostQuantum));
        assert!(matches!(kind_of("abc-grease"), Kind::Grease));
        assert!(matches!(kind_of("X25519"), Kind::Classic));
    }
}
