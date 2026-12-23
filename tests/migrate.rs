//! ccrypt migration, end to end, against the real ccrypt and a fake one.
//!
//! Real ccrypt: CRYPTLIFT_CCRYPT=/path/to/ccrypt or `ccrypt` on PATH. Without it the
//! real-ccrypt tests print "skipped", unless CRYPTLIFT_REQUIRE_CCRYPT=1 (CI).
//! Unix only: migration is refused on Windows (tested by `windows_refuses`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn bin() -> PathBuf {
    std::env::var_os("CRYPTLIFT_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_cryptlift")))
}

fn cl(dir: &Path, args: &[&str]) -> Output {
    Command::new(bin())
        .args(args)
        .current_dir(dir)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[cfg(windows)]
#[test]
fn windows_refuses() {
    let t = tempfile::tempdir().unwrap();
    fs::write(t.path().join("a.cpt"), b"x").unwrap();
    fs::write(t.path().join("p"), "pass phrase\n").unwrap();
    let o = cl(
        t.path(),
        &[
            "migrate",
            "a.cpt",
            "--passphrase-file",
            "p",
            "--ccrypt-key-file",
            "p",
        ],
    );
    assert_eq!(o.status.code(), Some(2));
    assert!(
        text(&o).contains("not supported on Windows"),
        "{}",
        text(&o)
    );
    assert!(!t.path().join("a.age").exists());
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn real_ccrypt() -> Option<PathBuf> {
        if let Some(p) = std::env::var_os("CRYPTLIFT_CCRYPT") {
            return Some(PathBuf::from(p));
        }
        let found = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .map(|d| d.join("ccrypt"))
            .find(|p| p.is_file());
        if found.is_none() {
            if std::env::var("CRYPTLIFT_REQUIRE_CCRYPT").as_deref() == Ok("1") {
                panic!("ccrypt not found but CRYPTLIFT_REQUIRE_CCRYPT=1");
            }
            eprintln!("skipped: ccrypt not found");
        }
        found
    }

    fn sha256(data: &[u8]) -> String {
        use sha2::Digest as _;
        sha2::Sha256::digest(data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// Encrypts `data` with the real ccrypt into `dir/name.cpt`.
    fn make_cpt(cc: &Path, dir: &Path, name: &str, data: &[u8], key: &str) -> PathBuf {
        let p = dir.join(name);
        fs::write(&p, data).unwrap();
        let mut c = Command::new(cc)
            .args(["-e", "-k", "-"])
            .arg(&p)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        c.stdin
            .take()
            .unwrap()
            .write_all(format!("{key}\n").as_bytes())
            .unwrap();
        assert!(c.wait().unwrap().success());
        let cpt = dir.join(format!("{name}.cpt"));
        assert!(cpt.exists() && !p.exists());
        cpt
    }

    struct Lab {
        _t: tempfile::TempDir,
        d: PathBuf,
        cc: PathBuf,
    }

    fn lab() -> Option<Lab> {
        let cc = real_ccrypt()?;
        let t = tempfile::tempdir().unwrap();
        let d = t.path().to_path_buf();
        fs::write(d.join("old.key"), "legacy synthetic key\n").unwrap();
        fs::write(d.join("new.pass"), "new synthetic passphrase\n").unwrap();
        assert!(cl(&d, &["keygen", "-o", "id.agekey"]).status.success());
        let o = cl(&d, &["recipient", "id.agekey"]);
        fs::write(d.join("rec.txt"), &o.stdout).unwrap();
        Some(Lab { _t: t, d, cc })
    }

    fn cc_arg(l: &Lab) -> String {
        l.cc.to_string_lossy().into_owned()
    }

    #[test]
    fn passphrase_and_recipient_migrations_roundtrip() {
        let Some(l) = lab() else { return };
        let samples: Vec<(&str, Vec<u8>)> = vec![
            ("empty", vec![]),
            ("one", vec![7]),
            (
                "-dash start ünï space",
                b"name starts with a dash\r\n\x1a".to_vec(),
            ),
            (
                "big",
                (0..3_000_000u32)
                    .map(|i| (i.wrapping_mul(2654435761) >> 11) as u8)
                    .collect(),
            ),
        ];
        for (name, data) in samples {
            let cpt = make_cpt(&l.cc, &l.d, name, &data, "legacy synthetic key");
            // "./" so a name starting with '-' is not read as an option by our own CLI.
            let cpt_name = format!("./{}", cpt.file_name().unwrap().to_string_lossy());
            let before = fs::read(&cpt).unwrap();
            // Passphrase target.
            let out_p = format!("./{name}.p.age");
            let o = cl(
                &l.d,
                &[
                    "migrate",
                    &cpt_name,
                    "-o",
                    &out_p,
                    "--passphrase-file",
                    "new.pass",
                    "--ccrypt-key-file",
                    "old.key",
                    "--ccrypt",
                    &cc_arg(&l),
                ],
            );
            assert!(o.status.success(), "{name}: {}", text(&o));
            assert!(
                text(&o).contains("UNKNOWN"),
                "integrity must be reported unknown"
            );
            let back = format!("./{name}.p.back");
            assert!(
                cl(
                    &l.d,
                    &[
                        "decrypt",
                        &out_p,
                        "--passphrase-file",
                        "new.pass",
                        "-o",
                        &back
                    ]
                )
                .status
                .success()
            );
            assert_eq!(fs::read(l.d.join(&back)).unwrap(), data, "{name}");
            // Recipient target with the expected hash.
            let out_r = format!("./{name}.r.age");
            let o = cl(
                &l.d,
                &[
                    "migrate",
                    &cpt_name,
                    "-o",
                    &out_r,
                    "-R",
                    "rec.txt",
                    "--check-identity",
                    "id.agekey",
                    "--ccrypt-key-file",
                    "old.key",
                    "--ccrypt",
                    &cc_arg(&l),
                    "--expect-sha256",
                    &sha256(&data),
                ],
            );
            assert!(o.status.success(), "{name}: {}", text(&o));
            assert!(text(&o).contains("old file was intact"));
            let back = format!("./{name}.r.back");
            assert!(
                cl(&l.d, &["decrypt", &out_r, "-i", "id.agekey", "-o", &back])
                    .status
                    .success()
            );
            assert_eq!(fs::read(l.d.join(&back)).unwrap(), data, "{name}");
            assert_eq!(
                fs::read(&cpt).unwrap(),
                before,
                "{name}: .cpt must be unchanged"
            );
        }
    }

    #[test]
    fn wrong_key_exit_1_nothing_written() {
        let Some(l) = lab() else { return };
        make_cpt(&l.cc, &l.d, "w", b"secret", "the right key");
        let o = cl(
            &l.d,
            &[
                "migrate",
                "w.cpt",
                "--passphrase-file",
                "new.pass",
                "--ccrypt-key-file",
                "old.key",
                "--ccrypt",
                &cc_arg(&l),
            ],
        );
        assert_eq!(o.status.code(), Some(1), "{}", text(&o));
        assert!(text(&o).contains("does not match"), "{}", text(&o));
        assert!(!l.d.join("w.age").exists());
        assert!(
            fs::read_dir(&l.d)
                .unwrap()
                .flatten()
                .all(|e| !e.file_name().to_string_lossy().starts_with(".cryptlift-"))
        );
    }

    #[test]
    fn a_folder_of_cpt_files_with_one_that_has_another_key() {
        let Some(l) = lab() else { return };
        fs::create_dir_all(l.d.join("in/sub")).unwrap();
        let key = "legacy synthetic key";
        make_cpt(&l.cc, &l.d.join("in"), "a", b"first", key);
        make_cpt(&l.cc, &l.d.join("in/sub"), "b", b"second", key);
        make_cpt(&l.cc, &l.d.join("in"), "other", b"third", "another key");
        fs::write(l.d.join("other.key"), "another key\n").unwrap();
        let cc = cc_arg(&l);
        let migrate = |key_file: &str| {
            let line = "migrate in --recursive --out-dir out -R rec.txt --check-identity id.agekey";
            let mut args: Vec<&str> = line.split(' ').collect();
            args.extend(["--ccrypt-key-file", key_file, "--ccrypt", &cc]);
            cl(&l.d, &args)
        };
        let o = migrate("old.key");
        assert_eq!(o.status.code(), Some(1), "{}", text(&o));
        assert!(text(&o).contains("1 not done") && text(&o).contains("UNKNOWN"));
        assert!(!l.d.join("out/other.age").exists());
        assert!(l.d.join("in/sub/b.cpt").exists(), "the originals stay");
        // The second run does only the one that is left.
        let o = migrate("other.key");
        assert_eq!(o.status.code(), Some(0), "{}", text(&o));
        for (name, content) in [("a", "first"), ("sub/b", "second"), ("other", "third")] {
            let from = format!("out/{name}.age");
            let to = format!("{}.back", name.replace('/', "-"));
            let o = cl(&l.d, &["decrypt", &from, "-i", "id.agekey", "-o", &to]);
            assert!(o.status.success(), "{}", text(&o));
            assert_eq!(fs::read_to_string(l.d.join(&to)).unwrap(), content);
        }
    }

    #[test]
    fn damaged_cpt_is_only_caught_by_the_expected_hash() {
        let Some(l) = lab() else { return };
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let cpt = make_cpt(&l.cc, &l.d, "dmg", &data, "legacy synthetic key");
        let mut bytes = fs::read(&cpt).unwrap();
        bytes[5_000] ^= 0x10;
        fs::write(l.d.join("flip.cpt"), &bytes).unwrap();
        fs::write(l.d.join("cut.cpt"), &bytes[..40_000]).unwrap();
        for f in ["flip.cpt", "cut.cpt"] {
            // ccrypt itself does not notice (measured), so without a hash the
            // migration completes and says integrity is unknown.
            let out = f.replace(".cpt", ".noexp.age");
            let o = cl(
                &l.d,
                &[
                    "migrate",
                    f,
                    "-o",
                    &out,
                    "--passphrase-file",
                    "new.pass",
                    "--ccrypt-key-file",
                    "old.key",
                    "--ccrypt",
                    &cc_arg(&l),
                ],
            );
            assert!(o.status.success(), "{f}: {}", text(&o));
            assert!(text(&o).contains("UNKNOWN"));
            // With the expected hash it is refused and nothing is published.
            let out = f.replace(".cpt", ".exp.age");
            let o = cl(
                &l.d,
                &[
                    "migrate",
                    f,
                    "-o",
                    &out,
                    "--passphrase-file",
                    "new.pass",
                    "--ccrypt-key-file",
                    "old.key",
                    "--ccrypt",
                    &cc_arg(&l),
                    "--expect-sha256",
                    &sha256(&data),
                ],
            );
            assert_eq!(o.status.code(), Some(1), "{f}: {}", text(&o));
            assert!(text(&o).contains("not the expected one"));
            assert!(!l.d.join(&out).exists());
        }
    }

    #[test]
    fn refusals_before_any_work() {
        let Some(l) = lab() else { return };
        make_cpt(&l.cc, &l.d, "r", b"x", "legacy synthetic key");
        // Recipients without a check identity.
        let o = cl(
            &l.d,
            &[
                "migrate",
                "r.cpt",
                "-R",
                "rec.txt",
                "--ccrypt-key-file",
                "old.key",
                "--ccrypt",
                &cc_arg(&l),
            ],
        );
        assert_eq!(o.status.code(), Some(2));
        assert!(text(&o).contains("--check-identity"));
        // Existing destination.
        fs::write(l.d.join("r.age"), "keep").unwrap();
        let o = cl(
            &l.d,
            &[
                "migrate",
                "r.cpt",
                "--passphrase-file",
                "new.pass",
                "--ccrypt-key-file",
                "old.key",
                "--ccrypt",
                &cc_arg(&l),
            ],
        );
        assert_eq!(o.status.code(), Some(2));
        assert_eq!(fs::read(l.d.join("r.age")).unwrap(), b"keep");
        // Not ccrypt / missing.
        let o = cl(
            &l.d,
            &[
                "migrate",
                "r.cpt",
                "-o",
                "z.age",
                "--passphrase-file",
                "new.pass",
                "--ccrypt-key-file",
                "old.key",
                "--ccrypt",
                "/nonexistent/ccrypt",
            ],
        );
        assert_eq!(o.status.code(), Some(2));
        let not_cc = l.d.join("not-ccrypt");
        fs::write(&not_cc, "#!/bin/sh\necho 'something else 2.0'\n").unwrap();
        fs::set_permissions(&not_cc, fs::Permissions::from_mode(0o755)).unwrap();
        let o = cl(
            &l.d,
            &[
                "migrate",
                "r.cpt",
                "-o",
                "z.age",
                "--passphrase-file",
                "new.pass",
                "--ccrypt-key-file",
                "old.key",
                "--ccrypt",
                not_cc.to_str().unwrap(),
            ],
        );
        assert_eq!(o.status.code(), Some(2), "{}", text(&o));
        assert!(!l.d.join("z.age").exists());
    }

    /// A fake ccrypt that records its arguments, environment and stdin, then
    /// behaves as told by $MODE.
    fn fake(dir: &Path, body: &str) -> PathBuf {
        let p = dir.join("fake-ccrypt");
        fs::write(
            &p,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'ccrypt 1.11. fake'; exit 0; fi\n\
                 printf '%s\\n' \"$@\" > \"{d}/argv.txt\"\nenv > \"{d}/env.txt\"\nhead -n 1 > \"{d}/stdin.txt\"\n{body}\n",
                d = dir.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn key_goes_only_through_the_pipe() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        fs::write(d.join("old.key"), "UNIQUE-LEGACY-KEY-93f1\n").unwrap();
        fs::write(d.join("new.pass"), "new synthetic passphrase\n").unwrap();
        fs::write(d.join("x.cpt"), b"irrelevant").unwrap();
        let f = fake(d, "printf 'plain data'; exit 0");
        let o = cl(
            d,
            &[
                "migrate",
                "x.cpt",
                "--passphrase-file",
                "new.pass",
                "--ccrypt-key-file",
                "old.key",
                "--ccrypt",
                f.to_str().unwrap(),
            ],
        );
        assert!(o.status.success(), "{}", text(&o));
        let argv = fs::read_to_string(d.join("argv.txt")).unwrap();
        let env = fs::read_to_string(d.join("env.txt")).unwrap();
        let stdin = fs::read_to_string(d.join("stdin.txt")).unwrap();
        assert!(!argv.contains("UNIQUE-LEGACY-KEY"), "key in argv: {argv}");
        assert!(!env.contains("UNIQUE-LEGACY-KEY"), "key in environment");
        assert!(!text(&o).contains("UNIQUE-LEGACY-KEY"), "key in output");
        assert_eq!(stdin, "UNIQUE-LEGACY-KEY-93f1\n");
        let args: Vec<&str> = argv.lines().collect();
        assert_eq!(&args[..3], &["-c", "-k", "-"]);
        assert!(args[3].starts_with('/'), "absolute path: {}", args[3]);
        let back = "x.back";
        assert!(
            cl(
                d,
                &[
                    "decrypt",
                    "x.age",
                    "--passphrase-file",
                    "new.pass",
                    "-o",
                    back
                ]
            )
            .status
            .success()
        );
        assert_eq!(fs::read(d.join(back)).unwrap(), b"plain data");
    }

    #[test]
    fn ccrypt_crash_mid_stream_publishes_nothing() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        fs::write(d.join("old.key"), "k\n").unwrap();
        fs::write(d.join("new.pass"), "new synthetic passphrase\n").unwrap();
        fs::write(d.join("x.cpt"), b"irrelevant").unwrap();
        for (body, code) in [
            (
                "head -c 500000 /dev/zero; echo 'ccrypt: disk exploded' >&2; exit 3",
                "exit 3",
            ),
            ("head -c 500000 /dev/zero; kill -9 $$", "by signal"),
        ] {
            let f = fake(d, body);
            let o = cl(
                d,
                &[
                    "migrate",
                    "x.cpt",
                    "--passphrase-file",
                    "new.pass",
                    "--ccrypt-key-file",
                    "old.key",
                    "--ccrypt",
                    f.to_str().unwrap(),
                ],
            );
            assert_eq!(o.status.code(), Some(2), "{body}: {}", text(&o));
            assert!(text(&o).contains(code), "{}", text(&o));
            assert!(!d.join("x.age").exists(), "{body}");
            assert!(
                fs::read_dir(d)
                    .unwrap()
                    .flatten()
                    .all(|e| !e.file_name().to_string_lossy().starts_with(".cryptlift-"))
            );
        }
    }
}
