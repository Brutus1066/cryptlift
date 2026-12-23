//! The interactive menu: numbered choices, one line of input each, so it works the
//! same in PowerShell, cmd and any Linux or macOS shell.
//!
//! The menu only asks for paths and builds the same arguments a user would type;
//! the normal command code does all the work. Passphrases and keys are never asked
//! for here: the command prompts for them itself, without echo.

use std::io::{BufRead, Write};
use std::path::Path;

use anstream::{print, println};
use cryptlift::ui::{self, DIM, LABEL, LIME};

const ITEMS: [(&str, &str); 7] = [
    (
        "Encrypt",
        "a file or a folder, with a passphrase or for recipients",
    ),
    ("Decrypt", "recover authenticated content"),
    ("Make a key", "post-quantum identity, ML-KEM-768 + X25519"),
    (
        "Verify or inspect",
        "prove files open, or see which use classic keys",
    ),
    (
        "Change keys",
        "same content, new key or passphrase; keeps the old file",
    ),
    ("Move from ccrypt", "keeps the original .cpt untouched"),
    ("Doctor", "what works here, and unfinished files"),
];

/// Asks one question; `None` at end of input.
type Ask<'a> = dyn FnMut(&str) -> Option<String> + 'a;

fn ask_terminal(prompt: &str) -> Option<String> {
    print!("  {LABEL}{prompt}{LABEL:#} ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    match std::io::stdin().lock().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line.trim().to_string()),
    }
}

/// A typed or dragged-in path. Terminals write a dropped file in their own way: in
/// quotes, as `& 'C:\\My Files\\a.txt'` (PowerShell) or with `\\ ` for a space (macOS and
/// Linux). `~/` is expanded, and a leading `-` cannot be mistaken for an option.
fn clean_path(raw: &str, home: Option<&Path>) -> String {
    let mut s = raw.trim();
    s = s.strip_prefix("& ").unwrap_or(s).trim_start();
    let mut quoted = false;
    for q in ['"', '\''] {
        if s.len() >= 2 && s.starts_with(q) && s.ends_with(q) {
            s = &s[1..s.len() - 1];
            quoted = true;
        }
    }
    let plain = if cfg!(windows) || quoted || Path::new(s).exists() {
        s.to_string()
    } else {
        unescape(s)
    };
    match (plain.strip_prefix("~/"), home) {
        (Some(rest), Some(h)) => h.join(rest).to_string_lossy().into_owned(),
        _ if plain.starts_with('-') => format!("./{plain}"),
        _ => plain,
    }
}

/// `My\ Files` as a shell reads it.
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.extend(chars.next()),
            _ => out.push(c),
        }
    }
    out
}

/// A path the user must give; `None` when left empty or refused.
fn path(ask: &mut Ask, prompt: &str) -> Option<String> {
    optional_path(ask, prompt)?
}

/// A path that may be left empty: `Some(None)`. `None` stops the whole action, at the
/// end of input or when a secret key is pasted in place of a file name (it must
/// never reach the command line or an error message).
fn optional_path(ask: &mut Ask, prompt: &str) -> Option<Option<String>> {
    let raw = ask(prompt)?;
    if cryptlift::error::looks_like_secret_key(&raw) {
        ui::warn("that is a secret key itself; give the name of the file that holds it");
        return None;
    }
    let home = std::env::home_dir();
    let p = clean_path(&raw, home.as_deref());
    Some((!p.is_empty()).then_some(p))
}

/// Files or a folder to work on. Says whether it is a folder.
fn target(ask: &mut Ask, prompt: &str, args: &mut Vec<String>) -> Option<bool> {
    let file = path(ask, prompt)?;
    let is_folder = Path::new(&file).is_dir();
    args.push(file);
    if is_folder {
        args.push("--recursive".into());
    }
    Some(is_folder)
}

/// Where the result goes. A folder of files gets a folder of results.
fn result(ask: &mut Ask, is_folder: bool, default: &str, args: &mut Vec<String>) {
    let (prompt, option) = if is_folder {
        (
            "folder for the new files (Enter: beside the old ones) >".into(),
            "--out-dir",
        )
    } else {
        (format!("output (Enter for {default}) >"), "--output")
    };
    if let Some(o) = path(ask, &prompt) {
        args.push(format!("{option}={o}"));
    }
}

/// The key a new file is encrypted to. `passphrase` is the option that asks for one.
fn encryption_key(
    ask: &mut Ask,
    args: &mut Vec<String>,
    must_check: bool,
    passphrase: &str,
) -> Option<()> {
    let kind = ask("protect with [1] passphrase or [2] recipients >")?;
    match kind.as_str() {
        "1" => args.push(passphrase.into()),
        "2" => {
            let r = path(ask, "recipient (age1pq1...) or recipients file >")?;
            if r.starts_with("age1") {
                args.push(format!("--recipient={r}"));
            } else {
                args.push(format!("--recipients-file={r}"));
            }
            let prompt = if must_check {
                "identity file to check the new file with (required) >"
            } else {
                "identity file to check the new file with (Enter to skip) >"
            };
            match optional_path(ask, prompt)? {
                Some(id) => args.push(format!("--check-identity={id}")),
                None if must_check => return None,
                None => {}
            }
        }
        _ => return None,
    }
    Some(())
}

fn decryption_key(ask: &mut Ask, args: &mut Vec<String>) -> Option<()> {
    match optional_path(ask, "identity file (Enter for a passphrase) >")? {
        Some(id) => args.push(format!("--identity={id}")),
        None => args.push("--passphrase".into()),
    }
    Some(())
}

/// Turns one menu choice into command arguments; `None` means do nothing.
fn arguments(choice: usize, ask: &mut Ask) -> Option<Vec<String>> {
    let mut args: Vec<String> = vec!["cryptlift".into()];
    match choice {
        1 => {
            args.push("encrypt".into());
            let is_folder = target(ask, "file or folder to encrypt >", &mut args)?;
            encryption_key(ask, &mut args, false, "--passphrase")?;
            result(ask, is_folder, "FILE.age", &mut args);
        }
        2 => {
            args.push("decrypt".into());
            let is_folder = target(ask, "file or folder to decrypt >", &mut args)?;
            decryption_key(ask, &mut args)?;
            result(ask, is_folder, "the name without .age", &mut args);
        }
        3 => {
            let out = path(ask, "new identity file (Enter for identity.agekey) >")
                .unwrap_or_else(|| "identity.agekey".into());
            args.extend(["keygen".into(), format!("--output={out}")]);
            match ask("protect it with a passphrase? [Y/n] >")?.as_str() {
                "" | "y" | "Y" | "yes" => args.push("--passphrase".into()),
                "n" | "N" | "no" => {}
                _ => return None,
            }
        }
        4 => {
            let what = ask("[1] verify with a key or [2] inspect the header >")?;
            let cmd = match what.as_str() {
                "1" => "verify",
                "2" => "inspect",
                _ => return None,
            };
            args.push(cmd.into());
            target(ask, "age file or folder >", &mut args)?;
            if cmd == "verify" {
                decryption_key(ask, &mut args)?;
            }
        }
        5 => {
            args.push("rekey".into());
            let is_folder = target(ask, "age file or folder >", &mut args)?;
            println!("  {DIM}First the key that opens it now, then the new one.{DIM:#}");
            decryption_key(ask, &mut args)?;
            encryption_key(ask, &mut args, false, "--new-passphrase")?;
            let (prompt, option) = if is_folder {
                ("folder for the new files >", "--out-dir")
            } else {
                ("name of the new file >", "--output")
            };
            args.push(format!("{option}={}", path(ask, prompt)?));
        }
        6 => {
            args.push("migrate".into());
            let is_folder = target(ask, "ccrypt file (.cpt) or folder >", &mut args)?;
            encryption_key(ask, &mut args, true, "--passphrase")?;
            if !is_folder
                && let Some(h) = ask("SHA-256 of the original content (Enter if unknown) >")
                && !h.is_empty()
            {
                args.push(format!("--expect-sha256={h}"));
            }
        }
        7 => args.push("doctor".into()),
        _ => return None,
    }
    Some(args)
}

fn list() {
    for (i, (name, note)) in ITEMS.iter().enumerate() {
        println!("  {LIME}{:02}{LIME:#}  {name}", i + 1);
        println!("      {DIM}{note}{DIM:#}");
    }
    ui::rule();
    println!("  {LIME}[1-7]{LIME:#} select   {LIME}[d]{LIME:#} demo   {LIME}[q]{LIME:#} quit");
    println!();
}

/// Runs the menu until the user quits. `run` executes one set of arguments.
pub fn run(run: impl Fn(Vec<String>)) {
    ui::banner();
    loop {
        list();
        let Some(answer) = ask_terminal("choose >") else {
            break;
        };
        match answer.to_ascii_lowercase().as_str() {
            "q" => break,
            "d" => run(vec!["cryptlift".into(), "demo".into()]),
            other => match other.parse::<usize>() {
                Ok(6) if cfg!(windows) => ui::warn(
                    "ccrypt migration is not supported on Windows in this version; run it on Linux or macOS",
                ),
                Ok(n) if (1..=ITEMS.len()).contains(&n) => match arguments(n, &mut ask_terminal) {
                    Some(args) => run(args),
                    None => println!("  {DIM}Nothing done.{DIM:#}"),
                },
                _ => println!("  {DIM}Type a number from the list, d or q.{DIM:#}"),
            },
        }
        println!();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    /// Answers the questions in order and returns the arguments built.
    fn build(choice: usize, answers: &[&str]) -> Option<Vec<String>> {
        let mut it = answers.iter();
        arguments(choice, &mut |_| it.next().map(|s| s.to_string()))
    }

    #[test]
    fn every_path_through_the_menu_parses_as_a_command() {
        let t = tempfile::tempdir().unwrap();
        let folder = t.path().to_str().unwrap();
        let cases: [(usize, &[&str]); 18] = [
            (1, &["a.txt", "1", ""]),
            (1, &["a.txt", "2", "rec.txt", "id.agekey", "out.age"]),
            (1, &["-odd name", "2", "age1pq1abc", "", ""]),
            (1, &[folder, "1", "sealed"]),
            (2, &["a.age", "id.agekey", ""]),
            (2, &["a.age", "", "-out"]),
            (2, &[folder, "id.agekey", ""]),
            (3, &["", ""]),
            (3, &["my.agekey", "n"]),
            (4, &["1", "a.age", ""]),
            (4, &["2", "a.age"]),
            (4, &["2", folder]),
            (5, &["a.age", "", "1", "b.age"]),
            (5, &["a.age", "id.agekey", "2", "rec.txt", "", "b.age"]),
            (5, &[folder, "id.agekey", "1", "new"]),
            (6, &["a.cpt", "1", ""]),
            (6, &["a.cpt", "2", "rec.txt", "id.agekey", "a"]),
            (6, &[folder, "1"]),
        ];
        for (choice, answers) in cases {
            let args = build(choice, answers).unwrap_or_else(|| panic!("{choice} {answers:?}"));
            if let Err(e) = crate::Cli::try_parse_from(&args) {
                panic!("{args:?}: {e}");
            }
        }
        assert!(build(7, &[]).is_some());
        assert!(
            build(1, &[folder, "1", ""])
                .unwrap()
                .contains(&"--recursive".to_string())
        );
    }

    #[test]
    fn empty_or_wrong_answers_do_nothing() {
        assert!(build(1, &[""]).is_none(), "no file");
        assert!(build(1, &["a", "3"]).is_none(), "unknown key type");
        assert!(
            build(6, &["a.cpt", "2", "rec.txt", ""]).is_none(),
            "migration needs a check identity"
        );
        assert!(build(4, &["9"]).is_none());
        assert!(
            build(5, &["a.age", "", "1", ""]).is_none(),
            "the old file is kept, so the new one needs a name"
        );
        assert!(
            build(3, &["", "maybe"]).is_none(),
            "an unclear answer makes no key"
        );
        assert!(build(2, &[]).is_none(), "end of input");
        assert!(
            build(2, &["a.age", "AGE-SECRET-KEY-PQ-1QQQ"]).is_none(),
            "pasted secret key"
        );
        for answers in [
            &["a.txt", "2", "AGE-SECRET-KEY-PQ-1QQQ", ""][..],
            &["a.txt", "2", "rec.txt", "age-secret-key-pq-1qqq"][..],
        ] {
            assert!(build(1, answers).is_none(), "{answers:?}");
        }
    }

    #[test]
    fn dragged_paths_are_cleaned() {
        assert_eq!(
            clean_path("\"C:\\My Files\\a.txt\"", None),
            "C:\\My Files\\a.txt"
        );
        assert_eq!(clean_path("'/tmp/a b' ", None), "/tmp/a b");
        assert_eq!(
            clean_path("& 'C:\\My Files\\a.txt'", None),
            "C:\\My Files\\a.txt"
        );
        let home = Path::new("/home/u");
        assert_eq!(
            Path::new(&clean_path("~/a", Some(home))),
            Path::new("/home/u/a")
        );
        assert_eq!(unescape("/tmp/a\\ b\\(1\\).txt"), "/tmp/a b(1).txt");
        assert_eq!(clean_path("-x", None), "./-x");
        assert_eq!(clean_path("'", None), "'");
    }
}
