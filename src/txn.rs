//! Safe output files.
//!
//! Output goes to a new temporary file in the destination's own folder
//! (`.cryptlift-XXXXXX.partial`, created exclusively, mode 0600 on Unix). Only when
//! the work has fully succeeded is it flushed to disk and given its real name with
//! the operating system's no-replace rename (Linux `renameat2(RENAME_NOREPLACE)`,
//! macOS `renamex_np(RENAME_EXCL)`, Windows `MoveFileExW` without
//! `MOVEFILE_REPLACE_EXISTING`, through the `tempfile` crate). If anything fails, or
//! the name was taken in the meantime, the temporary file is removed and nothing
//! existing is touched. Sources are only ever opened for reading.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use tempfile::NamedTempFile;

use crate::error::{Error, Result};

pub const TEMP_PREFIX: &str = ".cryptlift-";
pub const TEMP_SUFFIX: &str = ".partial";

/// Refuses a destination that exists in any form: file, folder, symlink (even a
/// dangling one) or hard link.
pub fn ensure_absent(dest: &Path) -> Result<()> {
    match fs::symlink_metadata(dest) {
        Ok(_) => Err(Error::Refused(format!(
            "{} already exists. CryptLift never overwrites; pick another name with -o or move the old file yourself",
            crate::error::shown(dest)
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::io_path("check", dest, e)),
    }
}

fn parent_of(dest: &Path) -> &Path {
    match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// An output file that is not visible under its real name until `commit`.
pub struct Output {
    tmp: NamedTempFile,
    dest: PathBuf,
}

impl Output {
    pub fn create(dest: &Path) -> Result<Self> {
        ensure_absent(dest)?;
        let dir = parent_of(dest);
        let meta = fs::metadata(dir).map_err(|e| Error::io_path("open the folder", dir, e))?;
        if !meta.is_dir() {
            return Err(Error::Usage(format!("{} is not a folder", dir.display())));
        }
        let tmp = tempfile::Builder::new()
            .prefix(TEMP_PREFIX)
            .suffix(TEMP_SUFFIX)
            .tempfile_in(dir)
            .map_err(|e| Error::io_path("create a temporary file in", dir, e))?;
        Ok(Self {
            tmp,
            dest: dest.to_path_buf(),
        })
    }

    pub fn file(&mut self) -> &mut File {
        self.tmp.as_file_mut()
    }

    /// Path of the temporary file (for reading it back before commit).
    pub fn temp_path(&self) -> &Path {
        self.tmp.path()
    }

    pub fn dest(&self) -> &Path {
        &self.dest
    }

    /// Flushes the data to disk, then publishes it under the real name without
    /// replacing anything. On any error the temporary file is removed.
    pub fn commit(self) -> Result<()> {
        let Output { tmp, dest } = self;
        tmp.as_file()
            .sync_all()
            .map_err(|e| Error::io("flush the output to disk", e))?;
        match tmp.persist_noclobber(&dest) {
            Ok(_) => {}
            Err(pe) => {
                // `pe.file` is dropped here, which deletes the temporary file.
                return Err(if pe.error.kind() == std::io::ErrorKind::AlreadyExists {
                    Error::Refused(format!(
                        "{} appeared while CryptLift was working; nothing was replaced and the new output was removed",
                        dest.display()
                    ))
                } else {
                    Error::io_path("give the output its name", &dest, pe.error)
                });
            }
        }
        sync_dir(parent_of(&dest));
        Ok(())
    }
}

/// Best effort: makes the new directory entry durable. Not available on Windows.
fn sync_dir(_dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = File::open(_dir) {
        let _ = d.sync_all();
    }
}

/// Size and modification time of a source file, to notice changes while reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    pub len: u64,
    pub modified: Option<SystemTime>,
}

/// Opens a source for reading and records its stamp. Only regular files are
/// accepted (a symlink to a regular file is followed).
pub fn open_source(path: &Path) -> Result<(File, Stamp)> {
    let meta = fs::metadata(path).map_err(|e| Error::io_path("open", path, e))?;
    if !meta.is_file() {
        return Err(Error::Usage(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let f = File::open(path).map_err(|e| Error::io_path("open", path, e))?;
    let stamp = stamp_of(&f).map_err(|e| Error::io_path("read the details of", path, e))?;
    Ok((f, stamp))
}

pub fn stamp_of(f: &File) -> std::io::Result<Stamp> {
    let m = f.metadata()?;
    Ok(Stamp {
        len: m.len(),
        modified: m.modified().ok(),
    })
}

/// Fails if the source changed while it was being read.
pub fn check_unchanged(path: &Path, before: Stamp, bytes_read: u64) -> Result<()> {
    let now = fs::metadata(path).map_err(|e| Error::io_path("re-check", path, e))?;
    let after = Stamp {
        len: now.len(),
        modified: now.modified().ok(),
    };
    if after != before || bytes_read != before.len {
        return Err(Error::Refused(format!(
            "{} changed while it was being read; nothing was written. Try again when nothing else is writing to it",
            path.display()
        )));
    }
    Ok(())
}

/// Leftover temporary files from a crash or power cut in `dir`.
pub fn leftovers(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name();
            let n = name.to_string_lossy();
            if n.starts_with(TEMP_PREFIX) && n.ends_with(TEMP_SUFFIX) {
                out.push(e.path());
            }
        }
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn commit_publishes_and_leaves_no_temp() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out.age");
        let mut o = Output::create(&dest).unwrap();
        o.file().write_all(b"data").unwrap();
        o.commit().unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"data");
        assert!(leftovers(dir.path()).is_empty());
    }

    #[test]
    fn dropping_without_commit_removes_temp() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out.age");
        {
            let mut o = Output::create(&dest).unwrap();
            o.file().write_all(b"half").unwrap();
            assert_eq!(leftovers(dir.path()).len(), 1);
        }
        assert!(!dest.exists());
        assert!(leftovers(dir.path()).is_empty());
    }

    #[test]
    fn existing_destination_is_refused_up_front() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("x");
        fs::write(&dest, b"keep me").unwrap();
        assert!(matches!(Output::create(&dest), Err(Error::Refused(_))));
        assert_eq!(fs::read(&dest).unwrap(), b"keep me");
    }

    #[test]
    fn destination_created_during_work_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("race");
        let mut o = Output::create(&dest).unwrap();
        o.file().write_all(b"new").unwrap();
        fs::write(&dest, b"someone else's").unwrap();
        assert!(matches!(o.commit(), Err(Error::Refused(_))));
        assert_eq!(fs::read(&dest).unwrap(), b"someone else's");
        assert!(
            leftovers(dir.path()).is_empty(),
            "temp removed after refusal"
        );
    }

    #[test]
    fn a_source_that_changes_while_read_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("s");
        fs::write(&src, b"12345").unwrap();
        let (_f, stamp) = open_source(&src).unwrap();
        assert!(check_unchanged(&src, stamp, 5).is_ok());
        assert!(
            matches!(check_unchanged(&src, stamp, 4), Err(Error::Refused(_))),
            "short read"
        );
        fs::write(&src, b"123456").unwrap();
        assert!(
            matches!(check_unchanged(&src, stamp, 5), Err(Error::Refused(_))),
            "grew"
        );
    }

    #[cfg(unix)]
    #[test]
    fn dangling_symlink_destination_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path().join("nowhere"), &dest).unwrap();
        assert!(matches!(Output::create(&dest), Err(Error::Refused(_))));
        assert!(!dir.path().join("nowhere").exists());
    }

    #[cfg(unix)]
    #[test]
    fn temp_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let o = Output::create(&dir.path().join("p")).unwrap();
        let mode = fs::metadata(o.temp_path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "mode {mode:o}");
    }
}
