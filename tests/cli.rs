//! End-to-end tests of the cryptlift binary. No network, no external tools.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// The binary under test; CRYPTLIFT_BIN overrides it (to run a cross-built test
/// suite on another system).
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

fn leftovers(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".cryptlift-")
        })
        .collect()
}

/// A folder with an identity, its recipient file and a passphrase file.
fn setup() -> (tempfile::TempDir, PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let d = t.path().to_path_buf();
    let o = cl(&d, &["keygen", "-o", "id.agekey"]);
    assert!(o.status.success(), "{}", text(&o));
    let o = cl(&d, &["recipient", "id.agekey"]);
    fs::write(d.join("rec.txt"), &o.stdout).unwrap();
    fs::write(d.join("pass.txt"), "synthetic passphrase for tests\n").unwrap();
    fs::write(d.join("data.txt"), "hello from the test suite\n").unwrap();
    (t, d)
}

#[test]
fn full_cycle_with_keys() {
    let (_t, d) = setup();
    let o = cl(
        &d,
        &[
            "encrypt",
            "data.txt",
            "-R",
            "rec.txt",
            "--check-identity",
            "id.agekey",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("read back and decrypted before publishing"));
    let o = cl(&d, &["verify", "data.txt.age", "-i", "id.agekey"]);
    assert!(o.status.success(), "{}", text(&o));
    let o = cl(&d, &["inspect", "data.txt.age"]);
    assert!(text(&o).contains("mlkem768x25519"), "{}", text(&o));
    assert!(text(&o).contains("NOT authenticated"));
    fs::rename(d.join("data.txt"), d.join("orig.txt")).unwrap();
    let o = cl(&d, &["decrypt", "data.txt.age", "-i", "id.agekey"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(
        fs::read(d.join("data.txt")).unwrap(),
        fs::read(d.join("orig.txt")).unwrap()
    );
    assert!(leftovers(&d).is_empty());
}

#[test]
fn passphrase_cycle_and_wrong_passphrase_exit_2() {
    let (_t, d) = setup();
    let o = cl(
        &d,
        &["encrypt", "data.txt", "--passphrase-file", "pass.txt"],
    );
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("work factor 18"));
    fs::write(d.join("wrong.txt"), "not it\n").unwrap();
    let o = cl(
        &d,
        &[
            "decrypt",
            "data.txt.age",
            "--passphrase-file",
            "wrong.txt",
            "-o",
            "out.txt",
        ],
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(!d.join("out.txt").exists());
    // Key file on a passphrase file: clear message, exit 2.
    let o = cl(
        &d,
        &[
            "decrypt",
            "data.txt.age",
            "-i",
            "id.agekey",
            "-o",
            "out.txt",
        ],
    );
    assert_eq!(o.status.code(), Some(2));
    assert!(text(&o).contains("passphrase"));
    assert!(leftovers(&d).is_empty());
}

#[test]
fn verify_expect_sha256() {
    let (_t, d) = setup();
    assert!(
        cl(&d, &["encrypt", "data.txt", "-R", "rec.txt"])
            .status
            .success()
    );
    let good = "0b4a0d6c0f3bd7ed5f3c45a9c8e98a5ba5d5d3aefa7a95ea8e3b3a4f6b7e0d11";
    let o = cl(
        &d,
        &[
            "verify",
            "data.txt.age",
            "-i",
            "id.agekey",
            "--expect-sha256",
            good,
        ],
    );
    assert_eq!(o.status.code(), Some(2), "a wrong expected hash must fail");
    // The real hash, taken from verify's own output.
    let o = cl(&d, &["verify", "data.txt.age", "-i", "id.agekey"]);
    let t = text(&o);
    let hash = t.split("sha256 ").nth(1).unwrap()[..64].to_owned();
    let o = cl(
        &d,
        &[
            "verify",
            "data.txt.age",
            "-i",
            "id.agekey",
            "--expect-sha256",
            &hash,
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
}

#[test]
fn existing_output_is_refused_and_untouched() {
    let (_t, d) = setup();
    fs::write(d.join("data.txt.age"), "precious").unwrap();
    let o = cl(&d, &["encrypt", "data.txt", "-R", "rec.txt"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o).contains("never overwrites"));
    assert_eq!(fs::read(d.join("data.txt.age")).unwrap(), b"precious");
    let o = cl(&d, &["keygen", "-o", "id.agekey"]);
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn damaged_files_exit_2_and_leave_nothing() {
    let (_t, d) = setup();
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 249) as u8).collect();
    fs::write(d.join("big.bin"), &big).unwrap();
    assert!(
        cl(&d, &["encrypt", "big.bin", "-R", "rec.txt"])
            .status
            .success()
    );
    let ct = fs::read(d.join("big.bin.age")).unwrap();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("flip-last", {
            let mut c = ct.clone();
            let n = c.len();
            c[n - 1] ^= 1;
            c
        }),
        ("flip-middle", {
            let mut c = ct.clone();
            let n = c.len();
            c[n / 2] ^= 0x40;
            c
        }),
        ("cut-chunk", ct[..ct.len() - 70_000].to_vec()),
        ("cut-16", ct[..ct.len() - 16].to_vec()),
        ("extra", {
            let mut c = ct.clone();
            c.extend_from_slice(b"junk");
            c
        }),
    ];
    for (name, bytes) in cases {
        let f = format!("{name}.age");
        fs::write(d.join(&f), bytes).unwrap();
        let out = format!("{name}.out");
        let o = cl(&d, &["decrypt", &f, "-i", "id.agekey", "-o", &out]);
        assert_eq!(o.status.code(), Some(2), "{name}: {}", text(&o));
        assert!(!d.join(&out).exists(), "{name}: plaintext published");
        let o = cl(&d, &["verify", &f, "-i", "id.agekey"]);
        assert_eq!(o.status.code(), Some(2), "{name} verify");
    }
    assert!(leftovers(&d).is_empty(), "{:?}", leftovers(&d));
}

#[test]
fn hostile_header_is_refused_quickly() {
    let (_t, d) = setup();
    let mut h = b"age-encryption.org/v1\n-> X25519 abc\n".to_vec();
    let line = format!("{}\n", "A".repeat(64));
    while h.len() < 2 << 20 {
        h.extend_from_slice(line.as_bytes());
    }
    h.extend_from_slice(b"--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n");
    fs::write(d.join("hostile.age"), &h).unwrap();
    let start = Instant::now();
    for cmd in [
        vec!["decrypt", "hostile.age", "-i", "id.agekey", "-o", "x"],
        vec!["verify", "hostile.age", "-i", "id.agekey"],
        vec!["inspect", "hostile.age"],
    ] {
        let o = cl(&d, &cmd);
        assert_eq!(o.status.code(), Some(2), "{cmd:?}: {}", text(&o));
        assert!(text(&o).contains("larger than"), "{}", text(&o));
    }
    // Without the guard, age 0.13.0 needed 44 s for a 2 MiB header like this.
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn not_age_files() {
    let (_t, d) = setup();
    for (name, body) in [
        ("empty.age", &b""[..]),
        ("text.age", b"hello\n"),
        ("v9.age", b"age-encryption.org/v9\n"),
    ] {
        fs::write(d.join(name), body).unwrap();
        let o = cl(&d, &["inspect", name]);
        assert_eq!(o.status.code(), Some(2), "{name}");
    }
}

#[test]
fn key_policy_messages() {
    let (_t, d) = setup();
    fs::write(
        d.join("classic.txt"),
        "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p\n",
    )
    .unwrap();
    let o = cl(&d, &["encrypt", "data.txt", "-R", "classic.txt"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o).contains("classic X25519"), "{}", text(&o));
    // Secret key given as a recipient.
    let o = cl(&d, &["encrypt", "data.txt", "-R", "id.agekey"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o).contains("SECRET"), "{}", text(&o));
    // Passphrase and recipients together.
    let o = cl(
        &d,
        &[
            "encrypt",
            "data.txt",
            "-R",
            "rec.txt",
            "--passphrase-file",
            "pass.txt",
        ],
    );
    assert_eq!(o.status.code(), Some(1), "usage errors are exit 1");
    // Work factor only with a passphrase, and in range.
    let o = cl(
        &d,
        &[
            "encrypt",
            "data.txt",
            "-R",
            "rec.txt",
            "--work-factor",
            "20",
        ],
    );
    assert_eq!(o.status.code(), Some(1));
    let o = cl(
        &d,
        &[
            "encrypt",
            "data.txt",
            "--passphrase-file",
            "pass.txt",
            "--work-factor",
            "23",
        ],
    );
    assert_eq!(o.status.code(), Some(1), "out of range");
    assert!(!d.join("data.txt.age").exists());
}

#[test]
fn passphrase_without_terminal_fails_cleanly() {
    let (_t, d) = setup();
    let o = cl(&d, &["encrypt", "data.txt", "--passphrase"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(!d.join("data.txt.age").exists());
}

#[test]
fn killed_mid_write_leaves_source_intact_and_no_output() {
    let (_t, d) = setup();
    // Large enough that encryption is still running when it is killed.
    let size: u64 = 768 << 20;
    {
        let f = fs::File::create(d.join("large.bin")).unwrap();
        f.set_len(size).unwrap();
    }
    let mut child = Command::new(bin())
        .args(["encrypt", "large.bin", "-R", "rec.txt"])
        .current_dir(&d)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // Wait until the temporary output has real data in it, then kill hard.
    let start = Instant::now();
    loop {
        let grown = leftovers(&d)
            .iter()
            .any(|p| fs::metadata(p).map(|m| m.len() > 1 << 20).unwrap_or(false));
        if grown {
            break;
        }
        if let Ok(Some(_)) = child.try_wait() {
            panic!("finished before it could be killed; use a larger file");
        }
        assert!(start.elapsed() < Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(5));
    }
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(
        !d.join("large.bin.age").exists(),
        "no output under the real name"
    );
    assert_eq!(
        fs::metadata(d.join("large.bin")).unwrap().len(),
        size,
        "source intact"
    );
    // A hard kill cannot clean up: the partial file stays and doctor names it.
    assert_eq!(leftovers(&d).len(), 1);
    let o = cl(&d, &["doctor"]);
    assert!(text(&o).contains("unfinished output"), "{}", text(&o));
    // From elsewhere, given the folder.
    let o = cl(d.parent().unwrap(), &["doctor", d.to_str().unwrap()]);
    assert!(text(&o).contains("unfinished output"), "{}", text(&o));
}

#[test]
fn demo_runs_and_leaves_nothing() {
    let (_t, d) = setup();
    let before = fs::read_dir(&d).unwrap().count();
    let o = cl(&d, &["demo"]);
    assert!(o.status.success(), "{}", text(&o));
    for want in [
        "authentication passed",
        "refused",
        "rejected, no file written",
    ] {
        assert!(text(&o).contains(want), "{want}: {}", text(&o));
    }
    assert!(
        !text(&o).contains('\u{1b}'),
        "no colour codes with NO_COLOR or a pipe"
    );
    assert_eq!(fs::read_dir(&d).unwrap().count(), before);
}

#[test]
fn no_command_without_a_terminal_prints_help() {
    let (_t, d) = setup();
    let o = cl(&d, &[]);
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o).contains("Usage"), "{}", text(&o));
}

#[test]
fn exit_codes_for_usage_help_and_bad_input() {
    let (_t, d) = setup();
    assert_eq!(cl(&d, &["--help"]).status.code(), Some(0));
    assert_eq!(cl(&d, &["--version"]).status.code(), Some(0));
    assert_eq!(
        cl(&d, &["encrypt", "data.txt", "--bogus"]).status.code(),
        Some(1)
    );
    assert_eq!(
        cl(&d, &["decrypt", "x.age"]).status.code(),
        Some(1),
        "no key given"
    );
    assert!(
        cl(&d, &["encrypt", "data.txt", "-R", "rec.txt"])
            .status
            .success()
    );
    let o = cl(
        &d,
        &[
            "verify",
            "data.txt.age",
            "-i",
            "id.agekey",
            "--expect-sha256",
            &format!("{}a", "€".repeat(21)),
        ],
    );
    assert_eq!(o.status.code(), Some(1), "no panic: {}", text(&o));
    let o = cl(
        &d,
        &[
            "decrypt",
            "data.txt.age",
            "-i",
            "AGE-SECRET-KEY-PQ-1QQQSECRETVALUE",
            "-o",
            "x",
        ],
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(
        !text(&o).contains("QQQSECRETVALUE"),
        "secret echoed: {}",
        text(&o)
    );
}

#[test]
fn utf16_passphrase_file_without_mark_is_refused() {
    let (_t, d) = setup();
    let mut b = Vec::new();
    for u in "pass\r\n".encode_utf16() {
        b.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(d.join("pw16.txt"), b).unwrap();
    let o = cl(
        &d,
        &["encrypt", "data.txt", "--passphrase-file", "pw16.txt"],
    );
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(!d.join("data.txt.age").exists());
}

#[test]
fn header_of_minimal_stanzas_is_handled_quickly() {
    // Under the size limit, but made of the smallest legal stanzas: age 0.13.0 on its
    // own needed 3.5 minutes for this. Plain and ASCII-armored with CRLF.
    let (_t, d) = setup();
    let mut h = b"age-encryption.org/v1\n".to_vec();
    while h.len() < 250 * 1024 {
        h.extend_from_slice(b"-> a\n\n");
    }
    h.extend_from_slice(b"--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n");
    h.extend_from_slice(&[0u8; 64]);
    fs::write(d.join("short.age"), &h).unwrap();
    let b64 = {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in h.chunks(3) {
            let n = (c[0] as u32) << 16
                | (*c.get(1).unwrap_or(&0) as u32) << 8
                | *c.get(2).unwrap_or(&0) as u32;
            for i in 0..4 {
                if i <= c.len() {
                    out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    };
    let mut armored = String::from("-----BEGIN AGE ENCRYPTED FILE-----\r\n");
    for line in b64.as_bytes().chunks(64) {
        armored.push_str(std::str::from_utf8(line).unwrap());
        armored.push_str("\r\n");
    }
    armored.push_str("-----END AGE ENCRYPTED FILE-----\r\n");
    fs::write(d.join("short.armored.age"), armored).unwrap();
    for f in ["short.age", "short.armored.age"] {
        let start = Instant::now();
        let o = cl(&d, &["verify", f, "-i", "id.agekey"]);
        assert_eq!(o.status.code(), Some(2), "{f}: {}", text(&o));
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{f}: {:?}",
            start.elapsed()
        );
    }
}

#[test]
fn a_hostile_header_cannot_write_to_the_terminal() {
    let (_t, d) = setup();
    let mac = "--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n0123456789abcdef0123456789abcdef";
    for stanza in [
        "\u{1b}]0;owned\u{7}\u{1b}[2J",
        "X25519 \u{1b}[31m",
        "\u{202e}live",
        "X25519  two-spaces",
        "X25519 cr\r",
    ] {
        let file = format!("age-encryption.org/v1\n-> {stanza}\n{mac}");
        fs::write(d.join("evil.age"), file).unwrap();
        let o = cl(&d, &["inspect", "evil.age"]);
        assert_eq!(o.status.code(), Some(2), "{stanza:?}: {}", text(&o));
        assert!(!text(&o).contains(['\u{1b}', '\u{202e}']), "{stanza:?}");
    }
}

#[test]
fn inspect_stays_short_whatever_the_header_says() {
    let (_t, d) = setup();
    let mut file = String::from("age-encryption.org/v1\n");
    for i in 0..5000 {
        file += &format!("-> kind{i}\n\n");
    }
    file += &format!(
        "-> {}\n\n--- {}\n0123456789",
        "a".repeat(9000),
        "A".repeat(43)
    );
    fs::write(d.join("many.age"), file).unwrap();
    let o = cl(&d, &["inspect", "many.age"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(
        text(&o).lines().count() < 80,
        "{}",
        text(&o).lines().count()
    );
    assert!(text(&o).lines().all(|l| l.len() < 200));
}

#[test]
fn protected_identity_full_cycle() {
    let (_t, d) = setup();
    let keygen = [
        "keygen",
        "-o",
        "safe.agekey",
        "--passphrase-file",
        "pass.txt",
    ];
    let o = cl(&d, &keygen);
    assert!(o.status.success(), "{}", text(&o));
    let file = fs::read(d.join("safe.agekey")).unwrap();
    assert!(!String::from_utf8_lossy(&file).contains("AGE-SECRET-KEY"));

    let unlock = ["--identity-passphrase-file", "pass.txt"];
    let with = |args: &[&str]| cl(&d, &[args, &unlock[..]].concat());
    let o = with(&["recipient", "safe.agekey"]);
    assert!(o.status.success(), "{}", text(&o));
    fs::write(d.join("safe.txt"), &o.stdout).unwrap();
    let o = with(&[
        "encrypt",
        "data.txt",
        "-R",
        "safe.txt",
        "--check-identity",
        "safe.agekey",
    ]);
    assert!(text(&o).contains("read back and decrypted"), "{}", text(&o));
    let o = with(&["verify", "data.txt.age", "-i", "safe.agekey"]);
    assert!(o.status.success(), "{}", text(&o));
    let o = with(&[
        "decrypt",
        "data.txt.age",
        "-i",
        "safe.agekey",
        "-o",
        "back.txt",
    ]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(
        fs::read(d.join("back.txt")).unwrap(),
        fs::read(d.join("data.txt")).unwrap()
    );

    // No passphrase, the wrong one, and one that nothing needs.
    let o = cl(&d, &["verify", "data.txt.age", "-i", "safe.agekey"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        text(&o).contains("use --identity-passphrase-file"),
        "{}",
        text(&o)
    );
    fs::write(d.join("wrong.txt"), "something else entirely\n").unwrap();
    let wrong = ["--identity-passphrase-file", "wrong.txt"];
    let o = cl(
        &d,
        &[&["verify", "data.txt.age", "-i", "safe.agekey"], &wrong[..]].concat(),
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(
        text(&o).contains("identity file safe.agekey: wrong passphrase"),
        "{}",
        text(&o)
    );
    for args in [
        &["recipient", "id.agekey"][..],
        &["encrypt", "data.txt", "-o", "x.age", "-R", "rec.txt"][..],
        &[
            "encrypt",
            "data.txt",
            "-o",
            "x.age",
            "--passphrase-file",
            "pass.txt",
        ][..],
        &["verify", "data.txt.age", "--passphrase-file", "pass.txt"][..],
    ] {
        let o = with(args);
        assert_eq!(o.status.code(), Some(1), "{args:?}");
        assert!(
            text(&o).contains("no identity file here is protected"),
            "{}",
            text(&o)
        );
    }
    assert!(!d.join("x.age").exists());
    assert!(leftovers(&d).is_empty());
}

#[test]
fn a_short_passphrase_gets_a_note() {
    let (_t, d) = setup();
    fs::write(d.join("short.txt"), "hunter2\n").unwrap();
    let o = cl(
        &d,
        &["encrypt", "data.txt", "--passphrase-file", "short.txt"],
    );
    assert!(
        o.status.success() && text(&o).contains("is short"),
        "{}",
        text(&o)
    );
    let o = cl(
        &d,
        &[
            "encrypt",
            "data.txt",
            "-o",
            "b",
            "--passphrase-file",
            "pass.txt",
        ],
    );
    assert!(
        o.status.success() && !text(&o).contains("is short"),
        "{}",
        text(&o)
    );
}

#[cfg(unix)]
#[test]
fn a_passphrase_file_others_can_read_gets_a_note() {
    use std::os::unix::fs::PermissionsExt;
    let (_t, d) = setup();
    for (mode, noted) in [(0o644, true), (0o600, false)] {
        fs::set_permissions(d.join("pass.txt"), fs::Permissions::from_mode(mode)).unwrap();
        let out = format!("{mode}.age");
        let o = cl(
            &d,
            &[
                "encrypt",
                "data.txt",
                "-o",
                &out,
                "--passphrase-file",
                "pass.txt",
            ],
        );
        assert!(o.status.success(), "{}", text(&o));
        assert_eq!(
            text(&o).contains("read by other users"),
            noted,
            "{}",
            text(&o)
        );
    }
}

#[cfg(unix)]
#[test]
fn odd_file_names_are_shown_harmlessly() {
    let (_t, d) = setup();
    let odd = "a\u{1b}[2J\nb\u{202e}.txt";
    fs::copy(d.join("data.txt"), d.join(odd)).unwrap();
    let encrypt = ["encrypt", odd, "-R", "rec.txt"];
    for ok in [true, false] {
        let o = cl(&d, &encrypt); // the second time: already exists
        assert_eq!(o.status.success(), ok);
        assert!(!text(&o).contains(['\u{1b}', '\u{202e}']), "{:?}", text(&o));
    }
}
