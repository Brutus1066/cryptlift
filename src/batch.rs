//! From what was typed (files, folders, wildcards) to a list of files to work on and the
//! name each result gets. Decided before any key is asked for; nothing is written here.

use std::collections::{BTreeSet, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result, shown};
use crate::txn::{TEMP_PREFIX, TEMP_SUFFIX};

/// Which files of a folder are meant. A file that was named itself is always taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pick {
    /// Everything that is not encrypted yet.
    Plain,
    /// `*.age`
    Age,
    /// `*.cpt`
    Ccrypt,
}

impl Pick {
    fn wants(self, name: &OsStr) -> bool {
        let name = name.to_string_lossy().to_lowercase();
        match self {
            Pick::Plain => {
                !name.ends_with(".age")
                    && !(name.starts_with(TEMP_PREFIX) && name.ends_with(TEMP_SUFFIX))
            }
            Pick::Age => name.ends_with(".age"),
            Pick::Ccrypt => name.ends_with(".cpt"),
        }
    }

    fn what(self) -> &'static str {
        match self {
            Pick::Plain => "files that are not encrypted yet",
            Pick::Age => ".age files",
            Pick::Ccrypt => ".cpt files",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub path: PathBuf,
    /// The part below the folder that was named, or just the file name.
    pub relative: PathBuf,
}

#[derive(Debug, Default)]
pub struct Found {
    pub files: Vec<Source>,
    /// Folders that could not be read, and why.
    pub unread: Vec<String>,
    /// Links in folders are not followed.
    pub links: usize,
    /// More than one file was asked for, even if only one was found.
    pub many: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub source: PathBuf,
    pub dest: PathBuf,
}

/// Lists the files to work on, in a fixed order and each one once. `leave_out` is a
/// folder that gets the results, in case it is inside a folder that is being read.
pub fn find(
    inputs: &[PathBuf],
    recursive: bool,
    pick: Pick,
    leave_out: Option<&Path>,
) -> Result<Found> {
    let leave_out = leave_out.and_then(|p| fs::canonicalize(p).ok());
    let mut found = Found {
        many: inputs.len() > 1 || recursive,
        ..Found::default()
    };
    for input in inputs {
        let named = match expand(input)? {
            Some(list) => {
                found.many = true;
                list
            }
            None => vec![input.clone()],
        };
        for path in named {
            let meta = fs::metadata(&path).map_err(|e| Error::io_path("open", &path, e))?;
            if !meta.is_dir() {
                let relative = path.file_name().map(PathBuf::from).unwrap_or_default();
                found.files.push(Source { path, relative });
            } else if recursive {
                walk(&path, pick, leave_out.as_deref(), &mut found);
            } else {
                return Err(Error::Usage(format!(
                    "{} is a folder; add --recursive to work on the {} in it",
                    shown(&path),
                    pick.what()
                )));
            }
        }
    }
    let mut seen = HashSet::new();
    found.files.retain(|f| seen.insert(f.path.clone()));
    if found.files.is_empty() && found.unread.is_empty() {
        return Err(Error::Usage(format!("found no {} there", pick.what())));
    }
    Ok(found)
}

fn walk(root: &Path, pick: Pick, leave_out: Option<&Path>, found: &mut Found) {
    let mut files = BTreeSet::new();
    let mut folders = vec![PathBuf::new()];
    while let Some(folder) = folders.pop() {
        // `join("")` would add a slash to the end.
        let at = |name: &Path| {
            if name.as_os_str().is_empty() {
                root.to_path_buf()
            } else {
                root.join(name)
            }
        };
        let here = at(&folder);
        // The root itself is never left out: `jobs` then says what is wrong.
        if !folder.as_os_str().is_empty()
            && leave_out.is_some_and(|out| fs::canonicalize(&here).is_ok_and(|h| h == out))
        {
            continue;
        }
        let mut read = || -> std::io::Result<()> {
            for entry in fs::read_dir(&here)? {
                let entry = entry?;
                let kind = entry.file_type()?;
                let relative = folder.join(entry.file_name());
                if kind.is_symlink() {
                    found.links += 1;
                } else if kind.is_dir() {
                    folders.push(relative);
                } else if kind.is_file() && pick.wants(&entry.file_name()) {
                    files.insert(relative);
                }
            }
            Ok(())
        };
        if let Err(e) = read() {
            found.unread.push(format!("{}: {e}", here.display()));
        }
    }
    found.files.extend(files.into_iter().map(|relative| Source {
        path: root.join(&relative),
        relative,
    }));
}

/// PowerShell and cmd hand `*.pdf` over as it was typed. No Windows file name can hold
/// `*` or `?`, so there it is always meant as a wildcard; other shells have done this
/// already.
fn expand(input: &Path) -> Result<Option<Vec<PathBuf>>> {
    if !cfg!(windows) {
        return Ok(None);
    }
    let text = input.to_string_lossy();
    // `\\?\C:\...` is how Windows writes a very long path.
    if !text.trim_start_matches(r"\\?\").contains(['*', '?']) {
        return Ok(None);
    }
    let pattern = input.file_name().unwrap_or_default().to_string_lossy();
    let folder = input.parent().unwrap_or(Path::new(""));
    if folder
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .contains(['*', '?'])
    {
        return Err(Error::Usage(format!(
            "{text}: wildcards work in the file name only, not in folder names"
        )));
    }
    let look_in = if folder.as_os_str().is_empty() {
        Path::new(".")
    } else {
        folder
    };
    let entries = fs::read_dir(look_in).map_err(|e| Error::io_path("read", look_in, e))?;
    let mut list: Vec<PathBuf> = entries
        .flatten()
        .filter(|e| e.path().is_file() && matches(&pattern, &e.file_name().to_string_lossy()))
        .map(|e| folder.join(e.file_name()))
        .collect();
    if list.is_empty() {
        return Err(Error::Usage(format!("no file matches {text}")));
    }
    list.sort();
    Ok(Some(list))
}

/// `*` is any run of characters and `?` is one. Upper and lower case are the same, as in
/// Windows file names.
fn matches(pattern: &str, name: &str) -> bool {
    let fold = |s: &str| s.to_lowercase().chars().collect::<Vec<_>>();
    let (pattern, name) = (fold(pattern), fold(name));
    let (mut p, mut n) = (0, 0);
    // Where to go on when the last `*` has to take one more character.
    let mut retry = None;
    while n < name.len() {
        match pattern.get(p) {
            Some('*') => {
                retry = Some((p + 1, n));
                p += 1;
            }
            Some(&c) if c == '?' || c == name[n] => {
                p += 1;
                n += 1;
            }
            _ => match retry {
                Some((after, from)) => {
                    p = after;
                    n = from + 1;
                    retry = Some((after, n));
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}

/// Gives every file the name of its result, and refuses when two would get the same one.
pub fn jobs(
    files: &[Source],
    output: Option<&Path>,
    out_dir: Option<&Path>,
    name: impl Fn(&Path) -> Result<PathBuf>,
) -> Result<Vec<Job>> {
    if let Some(dest) = output {
        let [only] = files else {
            return Err(Error::Usage(format!(
                "-o names one file, but there are {}; use --out-dir FOLDER",
                files.len()
            )));
        };
        return Ok(vec![Job {
            source: only.path.clone(),
            dest: dest.to_path_buf(),
        }]);
    }
    let mut list = Vec::with_capacity(files.len());
    let mut names: HashSet<PathBuf> = HashSet::new();
    for f in files {
        let dest = match out_dir {
            Some(dir) => name(&dir.join(&f.relative))?,
            None => name(&f.path)?,
        };
        let real = |p: &Path| fs::canonicalize(p).ok();
        if real(&dest).is_some_and(|d| real(&f.path) == Some(d)) {
            return Err(Error::Usage(format!(
                "the new file would be {} itself; choose another folder for the new files",
                shown(&f.path)
            )));
        }
        if !names.insert(dest.clone()) {
            return Err(Error::Usage(format!(
                "two of these files would both become {}; do them separately",
                shown(&dest)
            )));
        }
        list.push(Job {
            source: f.path.clone(),
            dest,
        });
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::{default_decrypt_name, default_encrypt_name};

    fn make(dir: &Path, names: &[&str]) {
        for n in names {
            let p = dir.join(n);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, n).unwrap();
        }
    }

    fn relative(f: &Found) -> Vec<String> {
        let text = |s: &Source| s.relative.to_string_lossy().replace('\\', "/");
        f.files.iter().map(text).collect()
    }

    #[test]
    fn a_folder_gives_the_files_that_fit_the_command() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        make(
            d,
            &[
                "b.txt",
                "a.txt",
                "sub/c.pdf",
                "sub/c.pdf.AGE",
                "old.cpt",
                ".cryptlift-x1.partial",
            ],
        );
        let roots = [d.to_path_buf()];
        let get = |pick| relative(&find(&roots, true, pick, None).unwrap());
        assert_eq!(get(Pick::Plain), ["a.txt", "b.txt", "old.cpt", "sub/c.pdf"]);
        assert_eq!(get(Pick::Age), ["sub/c.pdf.AGE"]);
        assert_eq!(get(Pick::Ccrypt), ["old.cpt"]);
        let e = find(&roots, false, Pick::Age, None).unwrap_err();
        assert!(e.to_string().contains("--recursive"), "{e}");

        // The folder for the results may be inside.
        let out = d.join("sub");
        let f = find(&roots, true, Pick::Plain, Some(&out)).unwrap();
        assert_eq!(relative(&f), ["a.txt", "b.txt", "old.cpt"]);
        let empty = d.join("empty");
        fs::create_dir(&empty).unwrap();
        assert!(find(&[empty], true, Pick::Age, None).is_err());
    }

    #[test]
    fn a_named_file_is_taken_whatever_it_is_called_and_only_once() {
        let t = tempfile::tempdir().unwrap();
        make(t.path(), &["x.age"]);
        let p = t.path().join("x.age");
        let f = find(&[p.clone(), p.clone()], false, Pick::Plain, None).unwrap();
        assert_eq!(relative(&f), ["x.age"]);
        assert!(f.many);
        assert!(!find(&[p], false, Pick::Plain, None).unwrap().many);
        assert!(find(&[t.path().join("no")], false, Pick::Plain, None).is_err());
    }

    #[test]
    fn names_of_results() {
        let s = |path: &str, relative: &str| Source {
            path: path.into(),
            relative: relative.into(),
        };
        let files = [s("in/a.txt", "a.txt"), s("in/sub/b.txt", "sub/b.txt")];
        let j = jobs(&files, None, None, |p| Ok(default_encrypt_name(p))).unwrap();
        assert_eq!(j[1].dest, Path::new("in/sub/b.txt.age"));
        let out = Some(Path::new("out"));
        let j = jobs(&files, None, out, |p| Ok(default_encrypt_name(p))).unwrap();
        assert_eq!(j[1].dest, Path::new("out/sub/b.txt.age"));
        let one = Some(Path::new("one"));
        assert!(jobs(&files, one, None, |p| Ok(default_encrypt_name(p))).is_err());
        assert_eq!(
            jobs(&files[..1], one, None, |_| unreachable!()).unwrap()[0].dest,
            Path::new("one")
        );
        // Two files, one name.
        let twins = [s("a/x.age", "x.age"), s("b/x.age", "x.age")];
        assert!(jobs(&twins, None, out, default_decrypt_name).is_err());
        assert!(jobs(&twins, None, None, default_decrypt_name).is_ok());
    }

    #[test]
    fn a_result_is_never_the_file_itself() {
        let t = tempfile::tempdir().unwrap();
        make(t.path(), &["x.age"]);
        let root = t.path();
        let f = find(&[root.to_path_buf()], true, Pick::Age, Some(root)).unwrap();
        assert_eq!(relative(&f), ["x.age"]);
        let e = jobs(&f.files, None, Some(root), |p| Ok(p.to_path_buf())).unwrap_err();
        assert!(e.to_string().contains("itself"), "{e}");
    }

    #[test]
    fn wildcards() {
        for (pattern, name, fits) in [
            ("*.pdf", "Report.PDF", true),
            ("*.pdf", "report.pdf.age", false),
            ("re?ort*", "report 2.txt", true),
            ("*a*b*", "xxaxxbxx", true),
            ("*a*b", "ab-abx", false),
            ("?", "", false),
            ("*", "anything", true),
        ] {
            assert_eq!(matches(pattern, name), fits, "{pattern} {name}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_wildcards_are_expanded_here() {
        let t = tempfile::tempdir().unwrap();
        make(t.path(), &["b.txt", "a.txt", "c.pdf"]);
        let f = find(&[t.path().join("*.txt")], false, Pick::Plain, None).unwrap();
        assert_eq!(relative(&f), ["a.txt", "b.txt"]);
        assert!(f.many);
        assert!(find(&[t.path().join("*.zip")], false, Pick::Plain, None).is_err());
        assert!(find(&[t.path().join("*").join("x")], false, Pick::Plain, None).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn links_in_folders_are_counted_not_followed() {
        let t = tempfile::tempdir().unwrap();
        make(t.path(), &["real/a.txt"]);
        std::os::unix::fs::symlink(t.path().join("real"), t.path().join("real/loop")).unwrap();
        let f = find(&[t.path().to_path_buf()], true, Pick::Plain, None).unwrap();
        assert_eq!(relative(&f), ["real/a.txt"]);
        assert_eq!(f.links, 1);
    }
}
