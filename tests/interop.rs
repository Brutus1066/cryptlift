//! Cross-tool tests against the real Go age and rage binaries.
//!
//! Set CRYPTLIFT_AGE_DIR (folder with age, age-keygen, age-plugin-batchpass) and
//! CRYPTLIFT_RAGE_DIR (folder with rage, rage-keygen). Without them these tests
//! print "skipped" and pass, unless CRYPTLIFT_REQUIRE_INTEROP=1, which CI sets.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The binary under test; CRYPTLIFT_BIN overrides it (cross-built suites).
fn bin() -> PathBuf {
    std::env::var_os("CRYPTLIFT_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_cryptlift")))
}

fn tool_dir(var: &str) -> Option<PathBuf> {
    match std::env::var_os(var) {
        Some(d) => Some(PathBuf::from(d)),
        None => {
            if std::env::var("CRYPTLIFT_REQUIRE_INTEROP").as_deref() == Ok("1") {
                panic!("{var} is not set but CRYPTLIFT_REQUIRE_INTEROP=1");
            }
            eprintln!("skipped: {var} not set");
            None
        }
    }
}

fn exe(dir: &Path, name: &str) -> PathBuf {
    let p = dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    assert!(p.exists(), "missing {}", p.display());
    p
}

fn run(cmd: &mut Command) -> Output {
    let out = cmd.output().expect("start process");
    assert!(
        out.status.success(),
        "{:?} failed: {}\n{}",
        cmd,
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn cl(args: &[&dyn AsRef<std::ffi::OsStr>]) -> Command {
    let mut c = Command::new(bin());
    for a in args {
        c.arg(a);
    }
    c.env("NO_COLOR", "1");
    c
}

/// Samples: empty, one byte, around a chunk edge, and a mixed 300 KB file.
fn samples(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut v = Vec::new();
    for (name, data) in [
        ("empty file", Vec::new()),
        ("one.bin", vec![0x42]),
        ("edge 65536.bin", vec![0xA5; 65536]),
        (
            "größe ünïcode 300k.bin",
            (0..300_000u32)
                .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
                .collect(),
        ),
    ] {
        let p = dir.join(name);
        fs::write(&p, &data).unwrap();
        v.push((p, data));
    }
    v
}

#[test]
fn cryptlift_encrypts_go_age_and_rage_decrypt() {
    let (Some(ad), Some(rd)) = (
        tool_dir("CRYPTLIFT_AGE_DIR"),
        tool_dir("CRYPTLIFT_RAGE_DIR"),
    ) else {
        return;
    };
    let t = tempfile::tempdir().unwrap();
    let id = t.path().join("go-id.txt");
    let rec = t.path().join("go-rec.txt");
    // Go age-keygen makes a post-quantum key by default since 1.3.
    run(Command::new(exe(&ad, "age-keygen")).arg("-o").arg(&id));
    run(Command::new(exe(&ad, "age-keygen"))
        .arg("-y")
        .arg("-o")
        .arg(&rec)
        .arg(&id));
    assert!(fs::read_to_string(&rec).unwrap().starts_with("age1pq1"));
    for (src, data) in samples(t.path()) {
        let enc = t.path().join(format!(
            "{}.cl.age",
            src.file_name().unwrap().to_string_lossy()
        ));
        run(&mut cl(&[
            &"encrypt",
            &src,
            &"-R",
            &rec,
            &"--check-identity",
            &id,
            &"-o",
            &enc,
        ]));
        let out_go = t.path().join("go.out");
        let out_rage = t.path().join("rage.out");
        let _ = fs::remove_file(&out_go);
        let _ = fs::remove_file(&out_rage);
        run(Command::new(exe(&ad, "age"))
            .arg("-d")
            .arg("-i")
            .arg(&id)
            .arg("-o")
            .arg(&out_go)
            .arg(&enc));
        run(Command::new(exe(&rd, "rage"))
            .arg("-d")
            .arg("-i")
            .arg(&id)
            .arg("-o")
            .arg(&out_rage)
            .arg(&enc));
        assert_eq!(
            fs::read(&out_go).unwrap(),
            data,
            "Go age, {}",
            src.display()
        );
        if data.is_empty() {
            // Measured: rage 0.13.0 creates no -o file at all for empty content,
            // even for its own files (exit 0). Go age and CryptLift create it.
            assert!(fs::read(&out_rage).map(|d| d.is_empty()).unwrap_or(true));
        } else {
            assert_eq!(
                fs::read(&out_rage).unwrap(),
                data,
                "rage, {}",
                src.display()
            );
        }
    }
}

#[test]
fn go_age_and_rage_encrypt_cryptlift_decrypts() {
    let (Some(ad), Some(rd)) = (
        tool_dir("CRYPTLIFT_AGE_DIR"),
        tool_dir("CRYPTLIFT_RAGE_DIR"),
    ) else {
        return;
    };
    let t = tempfile::tempdir().unwrap();
    let id = t.path().join("cl-id.agekey");
    run(&mut cl(&[&"keygen", &"-o", &id]));
    let out = run(&mut cl(&[&"recipient", &id]));
    let recipient = String::from_utf8(out.stdout).unwrap().trim().to_owned();
    assert!(recipient.starts_with("age1pq1"));
    for (src, data) in samples(t.path()) {
        let name = src.file_name().unwrap().to_string_lossy().to_string();
        for (tool, armor) in [
            ("age", false),
            ("age", true),
            ("rage", false),
            ("rage", true),
        ] {
            let dir = if tool == "age" { &ad } else { &rd };
            let enc = t.path().join(format!(
                "{name}.{tool}{}.age",
                if armor { ".a" } else { "" }
            ));
            let mut c = Command::new(exe(dir, tool));
            c.arg("-r").arg(&recipient);
            if armor {
                c.arg("-a");
            }
            run(c.arg("-o").arg(&enc).arg(&src));
            let back = t.path().join(format!("{name}.{tool}{armor}.back"));
            run(&mut cl(&[&"decrypt", &enc, &"-i", &id, &"-o", &back]));
            assert_eq!(
                fs::read(&back).unwrap(),
                data,
                "{tool} armor={armor} {name}"
            );
            run(&mut cl(&[&"verify", &enc, &"-i", &id]));
        }
    }
}

#[test]
fn passphrase_files_work_both_ways_with_go_age() {
    let Some(ad) = tool_dir("CRYPTLIFT_AGE_DIR") else {
        return;
    };
    let t = tempfile::tempdir().unwrap();
    let pass = "synthetic test passphrase 7f3a";
    let pf = t.path().join("pass.txt");
    fs::write(&pf, format!("{pass}\n")).unwrap();
    let src = t.path().join("p.txt");
    fs::write(&src, b"passphrase interop\n").unwrap();
    // The batchpass plugin must be found on PATH.
    let path = std::env::join_paths(std::iter::once(ad.clone()).chain(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    )))
    .unwrap();

    // CryptLift -> Go age (Go age refuses scrypt work factors above 22).
    let enc = t.path().join("p.cl.age");
    run(&mut cl(&[
        &"encrypt",
        &src,
        &"--passphrase-file",
        &pf,
        &"-o",
        &enc,
    ]));
    let back = t.path().join("p.go.out");
    let o = Command::new(exe(&ad, "age"))
        .env("PATH", &path)
        .env("AGE_PASSPHRASE", pass)
        .args(["-d", "-j", "batchpass", "-o"])
        .arg(&back)
        .arg(&enc)
        .output()
        .unwrap();
    let head = fs::read(&enc).unwrap();
    let line = String::from_utf8_lossy(&head[..head.len().min(80)])
        .lines()
        .nth(1)
        .unwrap_or("")
        .to_owned();
    assert!(
        o.status.success(),
        "Go age could not open a CryptLift passphrase file ({line}): {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(fs::read(&back).unwrap(), b"passphrase interop\n");

    // Go age -> CryptLift.
    let enc2 = t.path().join("p.go.age");
    run(Command::new(exe(&ad, "age"))
        .env("PATH", &path)
        .env("AGE_PASSPHRASE", pass)
        .args(["-e", "-j", "batchpass", "-o"])
        .arg(&enc2)
        .arg(&src));
    let back2 = t.path().join("p.cl.out");
    run(&mut cl(&[
        &"decrypt",
        &enc2,
        &"--passphrase-file",
        &pf,
        &"-o",
        &back2,
    ]));
    assert_eq!(fs::read(&back2).unwrap(), b"passphrase interop\n");
}

#[test]
fn protected_identities_work_both_ways_with_go_age() {
    let Some(ad) = tool_dir("CRYPTLIFT_AGE_DIR") else {
        return;
    };
    let t = tempfile::tempdir().unwrap();
    let at = |name: &str| t.path().join(name);
    let pass = "synthetic test passphrase 51c9";
    fs::write(at("pass"), format!("{pass}\n")).unwrap();
    fs::write(at("src"), b"identity interop\n").unwrap();
    let path = std::env::join_paths(std::iter::once(ad.clone()).chain(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    )))
    .unwrap();
    let batch = |args: &[&dyn AsRef<std::ffi::OsStr>]| {
        let mut c = Command::new(exe(&ad, "age"));
        c.env("PATH", &path).env("AGE_PASSPHRASE", pass);
        for a in args {
            c.arg(a);
        }
        run(&mut c);
    };
    let recipient = |id: &Path| {
        let unlock: &dyn AsRef<std::ffi::OsStr> = &"--identity-passphrase-file";
        let o = run(&mut cl(&[&"recipient", &id, unlock, &at("pass")]));
        String::from_utf8(o.stdout).unwrap().trim().to_owned()
    };

    // Made by CryptLift: Go age opens it, and the key inside is the one we printed.
    let ours = at("ours");
    run(&mut cl(&[
        &"keygen",
        &"-o",
        &ours,
        &"--passphrase-file",
        &at("pass"),
    ]));
    let public = recipient(&ours);
    batch(&[&"-d", &"-j", &"batchpass", &"-o", &at("ours.plain"), &ours]);
    batch(&[&"-r", &public, &"-o", &at("a.age"), &at("src")]);
    batch(&[
        &"-d",
        &"-i",
        &at("ours.plain"),
        &"-o",
        &at("a.out"),
        &at("a.age"),
    ]);
    assert_eq!(fs::read(at("a.out")).unwrap(), b"identity interop\n");

    // Made by Go age, binary and armored: CryptLift uses it.
    run(Command::new(exe(&ad, "age-keygen"))
        .args(["-pq", "-o"])
        .arg(at("go.plain")));
    for (name, armor) in [("go.bin", false), ("go.asc", true)] {
        let id = at(name);
        let mut args: Vec<&dyn AsRef<std::ffi::OsStr>> =
            vec![&"-e", &"-j", &"batchpass", &"-o", &id];
        if armor {
            args.push(&"-a");
        }
        let plain = at("go.plain");
        args.push(&plain);
        batch(&args);
        let enc = at(&format!("{name}.age"));
        batch(&[&"-r", &recipient(&id), &"-o", &enc, &at("src")]);
        let out = at(&format!("{name}.out"));
        run(&mut cl(&[
            &"decrypt",
            &enc,
            &"-i",
            &id,
            &"--identity-passphrase-file",
            &at("pass"),
            &"-o",
            &out,
        ]));
        assert_eq!(fs::read(&out).unwrap(), b"identity interop\n", "{name}");
    }
}

#[test]
fn classic_keys_decrypt_but_are_never_encrypted_to() {
    let Some(ad) = tool_dir("CRYPTLIFT_AGE_DIR") else {
        return;
    };
    let t = tempfile::tempdir().unwrap();
    let id = t.path().join("classic.txt");
    let rec = t.path().join("classic.rec");
    run(Command::new(exe(&ad, "age-keygen"))
        .arg("-pq=false")
        .arg("-o")
        .arg(&id));
    run(Command::new(exe(&ad, "age-keygen"))
        .arg("-y")
        .arg("-o")
        .arg(&rec)
        .arg(&id));
    let src = t.path().join("c.txt");
    fs::write(&src, b"old file").unwrap();
    let enc = t.path().join("c.age");
    run(Command::new(exe(&ad, "age"))
        .arg("-R")
        .arg(&rec)
        .arg("-o")
        .arg(&enc)
        .arg(&src));
    let back = t.path().join("c.back");
    run(&mut cl(&[&"decrypt", &enc, &"-i", &id, &"-o", &back]));
    assert_eq!(fs::read(&back).unwrap(), b"old file");

    let refused = t.path().join("c2.age");
    let o = cl(&[&"encrypt", &src, &"-R", &rec, &"-o", &refused])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("classic X25519"));
    assert!(!refused.exists());
}

/// The way out of classic keys, with files and keys that Go age made.
#[test]
fn a_folder_of_classic_files_is_found_and_moved_to_post_quantum() {
    let Some(ad) = tool_dir("CRYPTLIFT_AGE_DIR") else {
        return;
    };
    let t = tempfile::tempdir().unwrap();
    let at = |n: &str| t.path().join(n);
    for (name, kind) in [("old", "-pq=false"), ("new", "-pq")] {
        let id = at(&format!("{name}.key"));
        run(Command::new(exe(&ad, "age-keygen"))
            .arg(kind)
            .arg("-o")
            .arg(&id));
        run(Command::new(exe(&ad, "age-keygen"))
            .arg("-y")
            .arg("-o")
            .arg(at(&format!("{name}.rec")))
            .arg(&id));
    }
    fs::create_dir_all(at("in/sub")).unwrap();
    for (path, content) in [("in/a.age", "first"), ("in/sub/b.age", "second")] {
        fs::write(at("plain"), content).unwrap();
        run(Command::new(exe(&ad, "age"))
            .arg("-R")
            .arg(at("old.rec"))
            .arg("-o")
            .arg(at(path))
            .arg(at("plain")));
    }
    let pq_only = |folder: &str| {
        cl(&[&"inspect", &at(folder), &"--recursive", &"--require-pq"])
            .output()
            .unwrap()
            .status
            .code()
    };
    assert_eq!(pq_only("in"), Some(1));
    run(&mut cl(&[
        &"rekey",
        &at("in"),
        &"--recursive",
        &"-i",
        &at("old.key"),
        &"-R",
        &at("new.rec"),
        &"--check-identity",
        &at("new.key"),
        &"--out-dir",
        &at("out"),
    ]));
    assert_eq!(pq_only("out"), Some(0));
    for (path, content) in [("out/a.age", "first"), ("out/sub/b.age", "second")] {
        let back = run(Command::new(exe(&ad, "age"))
            .arg("-d")
            .arg("-i")
            .arg(at("new.key"))
            .arg(at(path)));
        assert_eq!(back.stdout, content.as_bytes(), "{path}");
    }
}
