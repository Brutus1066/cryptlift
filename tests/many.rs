//! End-to-end tests for many files, new keys, pipes and machine-readable output.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn bin() -> PathBuf {
    std::env::var_os("CRYPTLIFT_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_cryptlift")))
}

/// Runs a command line, split at spaces, with `input` on standard input.
fn cl(dir: &Path, line: &str, input: &[u8]) -> Output {
    let mut child = Command::new(bin())
        .args(line.split_whitespace())
        .current_dir(dir)
        .env("NO_COLOR", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_vec();
    // A command that refuses does not read it.
    let feed = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let out = child.wait_with_output().unwrap();
    feed.join().unwrap();
    out
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// Runs it and requires this exit code.
fn run(dir: &Path, line: &str, code: i32) -> String {
    let o = cl(dir, line, b"");
    assert_eq!(o.status.code(), Some(code), "{line}\n{}", text(&o));
    text(&o)
}

fn json(dir: &Path, line: &str, code: i32) -> serde_json::Value {
    let o = cl(dir, line, b"");
    assert_eq!(o.status.code(), Some(code), "{line}\n{}", text(&o));
    serde_json::from_slice(&o.stdout).unwrap()
}

/// Every file below `dir`, with `/` between folders.
fn tree(dir: &Path) -> Vec<String> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
        for e in fs::read_dir(dir).unwrap().flatten() {
            if e.path().is_dir() {
                walk(root, &e.path(), out);
            } else {
                let p = e.path();
                let p = p.strip_prefix(root).unwrap().to_string_lossy();
                out.push(p.replace('\\', "/"));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

/// Two keys (a and b) and a folder `docs` with three files.
fn setup() -> (tempfile::TempDir, PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let d = t.path().to_path_buf();
    for k in ["a", "b"] {
        run(&d, &format!("keygen -o {k}.agekey"), 0);
        let o = cl(&d, &format!("recipient {k}.agekey"), b"");
        fs::write(d.join(format!("{k}.txt")), &o.stdout).unwrap();
    }
    fs::write(d.join("pass"), "synthetic passphrase for tests\n").unwrap();
    fs::write(d.join("pass2"), "another synthetic passphrase\n").unwrap();
    fs::create_dir_all(d.join("docs/sub")).unwrap();
    fs::write(d.join("docs/one.txt"), "one").unwrap();
    fs::write(d.join("docs/two.txt"), "two two").unwrap();
    fs::write(d.join("docs/sub/three.bin"), vec![3u8; 100_000]).unwrap();
    (t, d)
}

/// Changes the last byte, so that everything but the last chunk is still good.
fn damage(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(path, bytes).unwrap();
}

#[test]
fn a_folder_there_and_back() {
    let (_t, d) = setup();
    let out = run(&d, "encrypt docs -R a.txt", 2);
    assert!(out.contains("--recursive"), "{out}");
    let out = run(
        &d,
        "encrypt docs --recursive -R a.txt --check-identity a.agekey --out-dir sealed",
        0,
    );
    assert!(out.contains("3 files"), "{out}");
    assert!(!out.contains("not decrypted again"), "{out}");
    let sealed = ["one.txt.age", "sub/three.bin.age", "two.txt.age"];
    assert_eq!(tree(&d.join("sealed")), sealed);
    assert_eq!(
        tree(&d.join("docs")),
        ["one.txt", "sub/three.bin", "two.txt"]
    );

    let out = run(&d, "verify sealed --recursive -i a.agekey", 0);
    assert!(out.contains("3 files"), "{out}");
    run(
        &d,
        "decrypt sealed --recursive -i a.agekey --out-dir back",
        0,
    );
    for f in tree(&d.join("docs")) {
        let read = |root: &str| fs::read(d.join(root).join(&f)).unwrap();
        assert_eq!(read("back"), read("docs"), "{f}");
    }

    // Again: nothing to do, and nobody is asked for a key.
    let before = fs::read(d.join("sealed/one.txt.age")).unwrap();
    let out = run(
        &d,
        "encrypt docs --recursive --passphrase --out-dir sealed",
        0,
    );
    assert!(
        out.contains("nothing to do") && out.contains("SKIPPED"),
        "{out}"
    );
    assert_eq!(fs::read(d.join("sealed/one.txt.age")).unwrap(), before);

    // One that was edited since is named, and still not replaced.
    let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
    let edited = fs::File::options()
        .append(true)
        .open(d.join("docs/one.txt"))
        .unwrap();
    edited.set_modified(later).unwrap();
    fs::write(d.join("docs/four.txt"), "four").unwrap();
    let out = run(&d, "encrypt docs --recursive -R a.txt --out-dir sealed", 2);
    assert!(out.contains("is newer than"), "{out}");
    assert_eq!(fs::read(d.join("sealed/one.txt.age")).unwrap(), before);
    assert!(d.join("sealed/four.txt.age").exists(), "the others go on");
}

#[test]
fn beside_the_originals_a_folder_can_be_done_twice() {
    let (_t, d) = setup();
    run(&d, "encrypt docs --recursive -R a.txt", 0);
    assert_eq!(tree(&d.join("docs")).len(), 6);
    run(&d, "encrypt docs --recursive -R a.txt", 0);
    assert_eq!(tree(&d.join("docs")).len(), 6, "no .age.age");
}

#[test]
fn one_bad_file_does_not_stop_the_others() {
    let (_t, d) = setup();
    run(&d, "encrypt docs --recursive -R a.txt --out-dir s", 0);
    run(&d, "encrypt docs/one.txt -R b.txt -o s/other-key.age", 0);
    fs::write(d.join("s/text.age"), "not an age file").unwrap();
    damage(&d.join("s/sub/three.bin.age"));

    let out = run(&d, "decrypt s --recursive -i a.agekey --out-dir back", 1);
    assert_eq!(tree(&d.join("back")), ["one.txt", "two.txt"], "{out}");
    assert!(out.contains("3 not done"), "{out}");
    for name in ["three.bin.age", "other-key.age", "text.age"] {
        let line = out.lines().find(|l| l.contains(name));
        assert!(line.is_some_and(|l| l.contains("FAILED")), "{name}: {out}");
    }

    let v = json(&d, "verify s --recursive -i a.agekey --json", 1);
    let list = v.as_array().unwrap();
    let count = |r: &str| list.iter().filter(|f| f["result"] == r).count();
    assert_eq!((count("ok"), count("failed")), (2, 3), "{v}");
    let one = list
        .iter()
        .find(|f| f["file"].as_str().unwrap().ends_with("one.txt.age"))
        .unwrap();
    assert_eq!(one["bytes"], 3);
    assert_eq!(
        one["sha256"],
        "7692c3ad3540bb803c020b3aee66cd8887123234ea0c6e7143c0add73ff431ed"
    );
}

#[test]
fn names_that_clash_are_refused_before_any_work() {
    let (_t, d) = setup();
    fs::write(d.join("one.txt"), "another one").unwrap();
    run(
        &d,
        "encrypt one.txt docs/one.txt -R a.txt --out-dir sealed",
        2,
    );
    assert!(!d.join("sealed").exists());
    let out = run(&d, "encrypt docs/one.txt docs/two.txt -R a.txt -o x.age", 2);
    assert!(out.contains("--out-dir"), "{out}");
    let out = run(&d, "encrypt docs/one.txt -R a.txt -o docs", 2);
    assert!(out.contains("--out-dir docs"), "{out}");
    run(
        &d,
        "encrypt docs/one.txt -R a.txt -o x.age --out-dir docs",
        2,
    );
}

#[cfg(windows)]
#[test]
fn a_wildcard_works_without_a_shell_that_expands_it() {
    let (_t, d) = setup();
    let out = run(&d, r"encrypt docs\*.txt -R a.txt --out-dir s", 0);
    assert!(out.contains("2 files"), "{out}");
    assert_eq!(tree(&d.join("s")), ["one.txt.age", "two.txt.age"]);
}

#[test]
fn rekey_to_a_key_and_to_a_passphrase() {
    let (_t, d) = setup();
    run(&d, "encrypt docs/one.txt -R a.txt -o 1.age", 0);
    let out = run(&d, "rekey 1.age -i a.agekey -R b.txt", 2);
    assert!(out.contains("--out-dir"), "{out}");
    let out = run(
        &d,
        "rekey 1.age -i a.agekey -R b.txt --check-identity b.agekey -o 2.age",
        0,
    );
    assert!(out.contains("old key"), "{out}");
    run(&d, "verify 2.age -i b.agekey", 0);
    run(&d, "verify 2.age -i a.agekey", 1);
    run(&d, "verify 1.age -i a.agekey", 0);

    run(
        &d,
        "rekey 2.age -i b.agekey --new-passphrase-file pass -o 3.age",
        0,
    );
    run(
        &d,
        "rekey 3.age --passphrase-file pass --new-passphrase-file pass2 -o 4.age",
        0,
    );
    run(&d, "decrypt 4.age --passphrase-file pass2 -o back", 0);
    assert_eq!(fs::read(d.join("back")).unwrap(), b"one");

    // Wrong old key, damaged old file: no new file.
    run(&d, "rekey 2.age -i a.agekey -R b.txt -o no.age", 1);
    damage(&d.join("2.age"));
    run(&d, "rekey 2.age -i b.agekey -R a.txt -o no.age", 1);
    assert!(!d.join("no.age").exists());
    assert!(!tree(&d).iter().any(|f| f.contains(".partial")));
}

#[test]
fn rekey_a_folder() {
    let (_t, d) = setup();
    run(&d, "encrypt docs --recursive -R a.txt --out-dir old", 0);
    let out = run(
        &d,
        "rekey old --recursive -i a.agekey -R b.txt --out-dir old",
        2,
    );
    assert!(out.contains("itself"), "{out}");
    // Even inside the folder that is read, and even twice.
    for _ in 0..2 {
        run(
            &d,
            "rekey old --recursive -i a.agekey -R b.txt --out-dir old/new",
            0,
        );
        assert_eq!(tree(&d.join("old")).len(), 6);
    }
    run(&d, "verify old/new --recursive -i b.agekey", 0);
}

#[test]
fn inspect_finds_the_files_with_classic_keys() {
    let (_t, d) = setup();
    run(&d, "encrypt docs/one.txt -R a.txt -o docs/pq.age", 0);
    run(
        &d,
        "encrypt docs/one.txt --passphrase-file pass -o docs/pass.age",
        0,
    );
    run(&d, "inspect docs --recursive --require-pq", 0);
    // A header as age writes it for a classic key; its content does not matter here.
    let classic = "age-encryption.org/v1\n-> X25519 QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVoxMjM0NTY\n\
         QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVoxMjM0NTY\n--- QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVoxMjM0NTY\n";
    fs::write(d.join("docs/sub/classic.age"), classic).unwrap();
    let out = run(&d, "inspect docs --recursive", 0);
    assert!(
        out.contains("classic key") && out.contains("rekey"),
        "{out}"
    );
    run(&d, "inspect docs --recursive --require-pq", 1);
    let out = run(&d, "inspect docs/sub/classic.age --require-pq", 1);
    assert!(out.contains("rekey"), "{out}");
    // `rekey` cannot open this one, so it is not suggested.
    let ssh = classic.replace("X25519", "ssh-ed25519");
    fs::write(d.join("ssh.age"), ssh).unwrap();
    for line in ["inspect ssh.age", "inspect ssh.age ssh.age"] {
        let out = run(&d, line, 0);
        assert!(!out.contains("rekey") && out.contains("with age"), "{out}");
    }
    let v = json(&d, "inspect docs --recursive --json", 0);
    let kinds: Vec<_> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["protection"].as_str().unwrap(), f["quantum_safe"] == true))
        .collect();
    assert_eq!(
        kinds,
        [
            ("passphrase", true),
            ("post_quantum", true),
            ("classic_key", false)
        ]
    );
    fs::write(d.join("docs/broken.age"), "x").unwrap();
    run(&d, "inspect docs --recursive", 1);
}

#[test]
fn a_pipe_in_and_a_pipe_out() {
    let (_t, d) = setup();
    let dump: Vec<u8> = (0..300_000u32).map(|i| (i % 256) as u8).collect();
    let line = "encrypt - -R a.txt --check-identity a.agekey -o dump.age";
    let o = cl(&d, line, &dump);
    assert!(o.status.success(), "{}", text(&o));
    let o = cl(&d, "decrypt dump.age -i a.agekey -o -", b"");
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(o.stdout, dump, "the content and nothing else");
    assert!(o.stderr.is_empty(), "{}", text(&o));

    // Damaged at the very end: not one byte of the good part comes out.
    damage(&d.join("dump.age"));
    let o = cl(&d, "decrypt dump.age -i a.agekey -o -", b"");
    assert_eq!(o.status.code(), Some(1));
    assert!(o.stdout.is_empty(), "{} bytes came out", o.stdout.len());

    // The program before failed and sent nothing.
    let out = run(&d, "encrypt - -R a.txt -o empty.age", 2);
    assert!(out.contains("nothing arrived"), "{out}");
    assert!(!d.join("empty.age").exists());

    for refused in [
        "encrypt - -R a.txt",
        "encrypt docs/one.txt -R a.txt -o -",
        "encrypt - docs/one.txt -R a.txt --out-dir s",
        "decrypt - -i a.agekey -o x",
        "decrypt dump.age dump.age -i a.agekey -o -",
    ] {
        run(&d, refused, 2);
    }
    assert!(!d.join("-").exists() && !d.join("-.age").exists());
}

/// Opening a named pipe waits until somebody writes to it, which may be never.
#[cfg(unix)]
#[test]
fn a_named_pipe_is_refused_and_not_waited_for() {
    let (_t, d) = setup();
    let made = Command::new("mkfifo").arg(d.join("p.age")).status();
    assert!(made.unwrap().success());
    for line in [
        "inspect p.age",
        "verify p.age -i a.agekey",
        "decrypt p.age -i a.agekey",
        "encrypt p.age -R a.txt",
    ] {
        let mut child = Command::new(bin())
            .args(line.split_whitespace())
            .current_dir(&d)
            .stderr(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let start = std::time::Instant::now();
        let status = loop {
            if let Some(s) = child.try_wait().unwrap() {
                break s;
            }
            if start.elapsed().as_secs() > 20 {
                child.kill().unwrap();
                panic!("{line}: still waiting");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert_eq!(status.code(), Some(2), "{line}");
    }
}
