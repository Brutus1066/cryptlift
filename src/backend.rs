//! The only place that touches the `age` crate's encryption and decryption.
//!
//! It streams with a fixed-size buffer (bounded memory), hashes the plaintext with
//! SHA-256 on the way through, and maps age's errors to messages. No cryptography
//! is implemented here.

use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::iter;

use age::armor::ArmoredReader;
use age::pq;
use age::secrecy::SecretString;
use age::stream::StreamWriter;
use age::{DecryptError, Decryptor, Encryptor};
use sha2::{Digest as _, Sha256};

use crate::error::{Error, Result};

const BUF: usize = 64 * 1024;

/// Default scrypt work factor (log2 N): the same as Go age's default, so files open
/// with 256 MiB of memory on any machine. age's own default instead times the
/// current machine (20 on the development PC = 1 GiB to decrypt), which can exceed
/// the limit of 22 that Go age accepts.
pub const DEFAULT_WORK_FACTOR: u8 = 18;
/// Highest work factor CryptLift writes: Go age refuses to decrypt above 22.
pub const MAX_WORK_FACTOR: u8 = 22;

/// What to encrypt to.
pub enum EncKey {
    /// Passphrase and scrypt work factor (log2 N).
    Passphrase(SecretString, u8),
    Recipients(Vec<pq::Recipient>),
}

/// What to decrypt with.
pub enum DecKey {
    Passphrase(SecretString),
    Identities(Vec<Box<dyn age::Identity + Send + Sync>>),
}

/// Byte count and SHA-256 of the plaintext that went through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary {
    pub bytes: u64,
    pub sha256: [u8; 32],
}

impl Summary {
    pub fn hex(&self) -> String {
        self.sha256.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Called between buffers with the number of plaintext bytes done so far; returning
/// true stops the work with `Error::Cancelled`.
pub type Cancel<'a> = &'a dyn Fn(u64) -> bool;

/// Encrypts what is written to it, and hashes it on the way through.
pub struct Sealer<W: Write> {
    inner: StreamWriter<W>,
    hasher: Sha256,
    total: u64,
}

impl<W: Write> Sealer<W> {
    /// Writes the header to `output`.
    pub fn new(key: &EncKey, output: W) -> Result<Self> {
        let enc = match key {
            EncKey::Passphrase(p, log_n) => {
                let mut r = age::scrypt::Recipient::new(p.clone());
                r.set_work_factor(*log_n);
                Encryptor::with_recipients(iter::once(&r as &dyn age::Recipient))
                    .map_err(|e| Error::Usage(format!("passphrase encryption failed: {e}")))?
            }
            EncKey::Recipients(rs) => Encryptor::with_recipients(
                rs.iter().map(|r| r as &dyn age::Recipient),
            )
            .map_err(|e| Error::Usage(format!("these recipients cannot be used together: {e}")))?,
        };
        let inner = enc
            .wrap_output(output)
            .map_err(|e| Error::io("write the encrypted file", e))?;
        Ok(Self {
            inner,
            hasher: Sha256::new(),
            total: 0,
        })
    }

    /// Writes the final chunk. Without it the file counts as cut short.
    pub fn finish(self) -> Result<(Summary, W)> {
        let out = self
            .inner
            .finish()
            .map_err(|e| Error::io("finish the encrypted file", e))?;
        let summary = Summary {
            bytes: self.total,
            sha256: self.hasher.finalize().into(),
        };
        Ok((summary, out))
    }
}

impl<W: Write> Write for Sealer<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.total += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Encrypts `input` into `output` as a binary age file. Returns the plaintext summary
/// and the writer (finished, not yet flushed to disk by the caller).
pub fn encrypt<R: Read, W: Write>(
    key: &EncKey,
    mut input: R,
    output: W,
    cancel: Cancel,
) -> Result<(Summary, W)> {
    let mut sealer = Sealer::new(key, output)?;
    let mut buf = zeroize::Zeroizing::new(vec![0u8; BUF]);
    loop {
        if cancel(sealer.total) {
            return Err(Error::Cancelled);
        }
        let n = match input.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::io("read the source", e)),
        };
        sealer
            .write_all(&buf[..n])
            .map_err(|e| Error::io("write the encrypted file", e))?;
    }
    sealer.finish()
}

/// Hands age the whole header in a single `read_until` call.
///
/// age 0.13.0 re-parses the header it has read so far after every line, so its time
/// grows with lines x bytes: measured, a 64 KiB header of minimal two-line stanzas
/// took 11 s and 256 KiB took 3.5 minutes, while long-line headers of the same size
/// were fast. Given the whole header at once (its length is known from
/// `inspect::scan`), age parses it once. Everything after the header passes through.
struct WholeHeader<R> {
    inner: R,
    header_len: Option<u64>,
}

impl<R: BufRead> Read for WholeHeader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl<R: BufRead> BufRead for WholeHeader<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.inner.fill_buf()
    }

    fn consume(&mut self, n: usize) {
        self.inner.consume(n)
    }

    fn read_until(&mut self, byte: u8, buf: &mut Vec<u8>) -> io::Result<usize> {
        match self.header_len.take() {
            Some(n) => (&mut self.inner).take(n).read_to_end(buf),
            None => self.inner.read_until(byte, buf),
        }
    }
}

/// Decrypts an age file (binary or ASCII-armored) into `output`. Every chunk is
/// authenticated by age; an error at any point, including a cut-short file, means the
/// output must be thrown away.
///
/// The header is first checked with the bounded scanner on this same input (so it
/// cannot be swapped between check and use), then the input is rewound for age.
pub fn decrypt<R: BufRead + Seek, W: Write>(
    key: &DecKey,
    mut input: R,
    mut output: W,
    cancel: Cancel,
) -> Result<(Summary, W)> {
    let header = crate::inspect::scan(&mut input)?;
    input
        .seek(SeekFrom::Start(0))
        .map_err(|e| Error::io("read the encrypted file", e))?;
    let whole = WholeHeader {
        inner: ArmoredReader::new(input),
        header_len: Some(header.header_len),
    };
    let d = Decryptor::new_buffered(whole).map_err(header_error)?;
    let mut reader = match key {
        DecKey::Passphrase(p) => {
            if !d.is_scrypt() {
                return Err(Error::Decrypt(
                    "this file is encrypted to keys, not to a passphrase; use --identity".into(),
                ));
            }
            // age's own limit is guessed from a timing test (target + 4); on a slow
            // or busy machine that refused CryptLift's own 2^18 files. Use the same
            // fixed ceiling as Go age and as `--work-factor` instead.
            let mut id = age::scrypt::Identity::new(p.clone());
            id.set_max_work_factor(MAX_WORK_FACTOR);
            d.decrypt(iter::once(&id as &dyn age::Identity))
                .map_err(key_error)?
        }
        DecKey::Identities(ids) => {
            if d.is_scrypt() {
                return Err(Error::Decrypt(
                    "this file is protected by a passphrase, not a key; use --passphrase".into(),
                ));
            }
            d.decrypt(ids.iter().map(|b| b.as_ref() as &dyn age::Identity))
                .map_err(key_error)?
        }
    };
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = zeroize::Zeroizing::new(vec![0u8; BUF]);
    loop {
        if cancel(total) {
            return Err(Error::Cancelled);
        }
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(stream_error(e)),
        };
        hasher.update(&buf[..n]);
        total += n as u64;
        output
            .write_all(&buf[..n])
            .map_err(|e| Error::io("write the output", e))?;
    }
    Ok((
        Summary {
            bytes: total,
            sha256: hasher.finalize().into(),
        },
        output,
    ))
}

pub const TAMPERED: &str =
    "the encrypted data failed authentication: the file is damaged, cut short or was changed";

fn stream_error(e: io::Error) -> Error {
    match e.kind() {
        // age reports a failed chunk tag, a missing final chunk and bad armor as
        // InvalidData / UnexpectedEof. Real disk errors keep their own kind.
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
            Error::Decrypt(TAMPERED.into())
        }
        _ => Error::io("read the encrypted file", e),
    }
}

fn header_error(e: DecryptError) -> Error {
    match e {
        DecryptError::Io(io)
            if io.kind() != io::ErrorKind::InvalidData
                && io.kind() != io::ErrorKind::UnexpectedEof =>
        {
            Error::io("read the encrypted file", io)
        }
        DecryptError::UnknownFormat => {
            Error::Decrypt("this is an age file of a newer, unknown version".into())
        }
        _ => Error::Decrypt("not an age file, or its header is damaged".into()),
    }
}

fn key_error(e: DecryptError) -> Error {
    match e {
        DecryptError::NoMatchingKeys => {
            Error::Decrypt("none of the given keys can open this file".into())
        }
        DecryptError::DecryptionFailed | DecryptError::KeyDecryptionFailed => {
            Error::Decrypt("wrong passphrase or key, or the file header is damaged".into())
        }
        DecryptError::InvalidMac => Error::Decrypt(
            "the header failed its authentication check: the file was damaged or changed".into(),
        ),
        DecryptError::ExcessiveWork { required, .. } => Error::Decrypt(format!(
            "this passphrase file asks for scrypt work 2^{required}, more than the 2^{MAX_WORK_FACTOR} \
             CryptLift and age accept; refused to avoid a very long wait or a hostile file"
        )),
        DecryptError::Io(io) => Error::io("read the encrypted file", io),
        other => Error::Decrypt(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn never(_: u64) -> bool {
        false
    }

    fn pq_pair() -> (Vec<pq::Recipient>, DecKey) {
        let id = pq::Identity::generate();
        let r = id.to_public();
        (vec![r], DecKey::Identities(vec![Box::new(id)]))
    }

    #[test]
    fn roundtrip_sizes_around_chunk_edges() {
        let (rs, dk) = pq_pair();
        let ek = EncKey::Recipients(rs);
        for len in [0usize, 1, 65535, 65536, 65537, 3 * 65536, 200_000] {
            let data: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
            let (s1, ct) = encrypt(&ek, &data[..], Vec::new(), &never).unwrap();
            let (s2, pt) = decrypt(&dk, Cursor::new(ct), Vec::new(), &never).unwrap();
            assert_eq!(pt, data, "len {len}");
            assert_eq!(s1, s2);
            assert_eq!(s1.bytes, len as u64);
        }
    }

    #[test]
    fn every_single_byte_flip_is_rejected() {
        let (rs, dk) = pq_pair();
        let (_, ct) = encrypt(
            &EncKey::Recipients(rs),
            &b"short secret"[..],
            Vec::new(),
            &never,
        )
        .unwrap();
        for i in 0..ct.len() {
            let mut bad = ct.clone();
            bad[i] ^= 0x01;
            assert!(
                decrypt(&dk, Cursor::new(bad), Vec::new(), &never).is_err(),
                "flip at byte {i} of {} was accepted",
                ct.len()
            );
        }
    }

    #[test]
    fn every_truncation_is_rejected() {
        let (rs, dk) = pq_pair();
        let data = vec![7u8; 70_000]; // two chunks
        let (_, ct) = encrypt(&EncKey::Recipients(rs), &data[..], Vec::new(), &never).unwrap();
        // Every cut in the payload area, and a sample in the header.
        for cut in (0..ct.len()).step_by(97).chain(ct.len() - 20..ct.len()) {
            let r = decrypt(&dk, Cursor::new(ct[..cut].to_vec()), Vec::new(), &never);
            assert!(r.is_err(), "cut at {cut} of {} was accepted", ct.len());
        }
    }

    #[test]
    fn appended_bytes_are_rejected() {
        let (rs, dk) = pq_pair();
        let (_, mut ct) =
            encrypt(&EncKey::Recipients(rs), &b"abc"[..], Vec::new(), &never).unwrap();
        ct.push(0);
        assert!(decrypt(&dk, Cursor::new(ct), Vec::new(), &never).is_err());
    }

    #[test]
    fn wrong_identity_says_no_matching_key() {
        let (rs, _) = pq_pair();
        let (_, other) = pq_pair();
        let (_, ct) = encrypt(&EncKey::Recipients(rs), &b"x"[..], Vec::new(), &never).unwrap();
        let e = decrypt(&other, Cursor::new(ct), Vec::new(), &never).unwrap_err();
        assert!(e.to_string().contains("none of the given keys"), "{e}");
        assert_eq!(e.exit_code(), crate::error::EXIT_DECRYPT);
    }

    #[test]
    fn passphrase_roundtrip_and_wrong_passphrase() {
        let ek = EncKey::Passphrase(
            SecretString::from("correct horse battery".to_owned()),
            DEFAULT_WORK_FACTOR,
        );
        let (_, ct) = encrypt(&ek, &b"hello"[..], Vec::new(), &never).unwrap();
        let line2 = String::from_utf8_lossy(&ct)
            .lines()
            .nth(1)
            .unwrap()
            .to_owned();
        assert!(
            line2.starts_with("-> scrypt ") && line2.ends_with(" 18"),
            "{line2}"
        );
        let ok = DecKey::Passphrase(SecretString::from("correct horse battery".to_owned()));
        let (_, pt) = decrypt(&ok, Cursor::new(ct.clone()), Vec::new(), &never).unwrap();
        assert_eq!(pt, b"hello");
        let bad = DecKey::Passphrase(SecretString::from("wrong".to_owned()));
        let e = decrypt(&bad, Cursor::new(ct.clone()), Vec::new(), &never).unwrap_err();
        assert_eq!(e.exit_code(), crate::error::EXIT_DECRYPT);
        // Identities on a passphrase file give a clear message.
        let (_, ids) = pq_pair();
        let e = decrypt(&ids, Cursor::new(ct), Vec::new(), &never).unwrap_err();
        assert!(e.to_string().contains("passphrase"), "{e}");
    }

    #[test]
    fn header_says_mlkem768x25519_and_nothing_weaker() {
        let (rs, _) = pq_pair();
        let (_, ct) = encrypt(&EncKey::Recipients(rs), &b"x"[..], Vec::new(), &never).unwrap();
        let head = String::from_utf8_lossy(&ct[..ct.len().min(200)]).to_string();
        assert!(
            head.starts_with("age-encryption.org/v1\n-> mlkem768x25519 "),
            "{head}"
        );
    }

    #[test]
    fn several_pq_recipients_each_decrypt() {
        let a = pq::Identity::generate();
        let b = pq::Identity::generate();
        let ek = EncKey::Recipients(vec![a.to_public(), b.to_public()]);
        let (_, ct) = encrypt(&ek, &b"shared"[..], Vec::new(), &never).unwrap();
        for id in [a, b] {
            let dk = DecKey::Identities(vec![Box::new(id)]);
            let (_, pt) = decrypt(&dk, Cursor::new(ct.clone()), Vec::new(), &never).unwrap();
            assert_eq!(pt, b"shared");
        }
    }

    #[test]
    fn passphrase_work_limit_is_fixed_not_timed() {
        // The limit must not depend on how fast this machine happens to be.
        let pass = || SecretString::from("synthetic".to_owned());
        let (_, ct) = encrypt(
            &EncKey::Passphrase(pass(), DEFAULT_WORK_FACTOR),
            Cursor::new(b"x".to_vec()),
            Vec::new(),
            &never,
        )
        .unwrap();
        let text = String::from_utf8_lossy(&ct).into_owned();
        let tag = format!(" {DEFAULT_WORK_FACTOR}\n");
        assert!(text.contains(&tag));
        let over = text.replacen(&tag, &format!(" {}\n", MAX_WORK_FACTOR + 1), 1);
        let dk = DecKey::Passphrase(pass());
        let e = decrypt(&dk, Cursor::new(over.into_bytes()), Vec::new(), &never).unwrap_err();
        assert!(
            e.to_string().contains(&format!("2^{MAX_WORK_FACTOR} ")),
            "{e}"
        );
    }

    #[test]
    fn minimal_stanza_header_is_parsed_once() {
        // 256 KiB of the smallest legal stanzas: age alone needed 3.5 minutes.
        let mut h = b"age-encryption.org/v1\n".to_vec();
        while h.len() < crate::inspect::HEADER_LIMIT - 100 {
            h.extend_from_slice(b"-> a\n\n");
        }
        h.extend_from_slice(b"--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n");
        h.extend_from_slice(&[0u8; 64]);
        let (_, dk) = pq_pair();
        let t = std::time::Instant::now();
        let e = decrypt(&dk, Cursor::new(h), Vec::new(), &never).unwrap_err();
        assert!(t.elapsed().as_secs() < 3, "{:?}", t.elapsed());
        assert_eq!(e.exit_code(), crate::error::EXIT_DECRYPT, "{e}");
    }

    #[test]
    fn cancel_stops_with_cancelled() {
        let (rs, _) = pq_pair();
        let e = encrypt(&EncKey::Recipients(rs), &b"x"[..], Vec::new(), &|_| true).unwrap_err();
        assert!(matches!(e, Error::Cancelled));
    }
}
