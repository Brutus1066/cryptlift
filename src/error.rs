//! One error type for the whole tool, with a fixed exit code per kind.

use std::fmt;
use std::io;
use std::path::Path;

/// Exit codes, the same as in the other Kindware tools: 1 is an answer about the file,
/// 2 means there is no answer.
pub const EXIT_OK: i32 = 0;
/// The file could not be opened with the given key, failed authentication or is not
/// what was expected.
pub const EXIT_DECRYPT: i32 = 1;
/// Not done: usage problems, refused actions (existing destination, weak policy), I/O errors.
pub const EXIT_ERROR: i32 = 2;
/// Ctrl-C: the partial output was removed.
pub const EXIT_CANCELLED: i32 = 130;

#[derive(Debug)]
pub enum Error {
    /// The user asked for something CryptLift will not do, or gave bad input.
    Usage(String),
    /// A safety rule stopped the action (existing destination, changed source, ...).
    Refused(String),
    /// An operating-system error, with what was being done.
    Io { what: String, source: io::Error },
    /// Wrong key, no matching key, or the data failed authentication.
    Decrypt(String),
    /// Ctrl-C was pressed; nothing was published.
    Cancelled,
}

impl Error {
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::Usage(_) | Error::Refused(_) | Error::Io { .. } => EXIT_ERROR,
            Error::Decrypt(_) => EXIT_DECRYPT,
            Error::Cancelled => EXIT_CANCELLED,
        }
    }

    pub fn io(what: impl Into<String>, source: io::Error) -> Self {
        Error::Io {
            what: what.into(),
            source,
        }
    }

    pub fn io_path(verb: &str, path: &Path, source: io::Error) -> Self {
        Error::io(format!("{verb} {}", shown(path)), source)
    }
}

/// A path for messages. A secret key pasted where a file name was expected is
/// never repeated back.
pub fn shown(path: &Path) -> String {
    let s = path.display().to_string();
    if looks_like_secret_key(&s) {
        "(a secret key, given where a file name was expected)".into()
    } else {
        s
    }
}

pub fn looks_like_secret_key(s: &str) -> bool {
    s.trim_start()
        .to_ascii_uppercase()
        .starts_with("AGE-SECRET-KEY-")
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Usage(m) | Error::Refused(m) | Error::Decrypt(m) => f.write_str(m),
            Error::Io { what, source } => write!(f, "could not {what}: {source}"),
            Error::Cancelled => f.write_str("cancelled; the unfinished output was removed"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_keys_are_not_echoed_as_paths() {
        let e = Error::io_path(
            "open",
            Path::new("AGE-SECRET-KEY-PQ-1QQQSECRET"),
            io::Error::from(io::ErrorKind::NotFound),
        );
        assert!(!e.to_string().contains("QQQSECRET"), "{e}");
        let e = Error::io_path(
            "open",
            Path::new("a.txt"),
            io::Error::from(io::ErrorKind::NotFound),
        );
        assert!(e.to_string().contains("a.txt"));
    }
}
