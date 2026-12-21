//! The interactive menu: numbered choices, one line of input each, so it works the
//! same in PowerShell, cmd and any Linux or macOS shell.
//!
//! The menu only asks for paths and builds the same arguments a user would type;
//! the normal command code does all the work. Passphrases and keys are never asked
//! for here: the command prompts for them itself, without echo.

use std::io::{BufRead, Write};

use anstream::{print, println};
use cryptlift::ui::{self, DIM, LABEL, LIME};

const ITEMS: [(&str, &str); 6] = [
    ("Encrypt a file", "passphrase or post-quantum recipients"),
    ("Decrypt a file", "recover authenticated content"),
    ("Generate PQ identity", "ML-KEM-768 + X25519"),
    ("Migrate legacy ccrypt", "keeps the original .cpt untouched"),
    ("Verify / inspect", "full authentication or header only"),
    ("Doctor", "backend and platform capabilities"),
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

/// A typed or dragged-in path: surrounding quotes are removed, `~/` is expanded,
/// and a leading `-` cannot be mistaken for an option.
fn clean_path(raw: &str, home: Option<&str>) -> String {
    let mut s = raw.trim();
    for q in ['"', '\''] {
        if s.len() >= 2 && s.starts_with(q) && s.ends_with(q) {
            s = &s[1..s.len() - 1];
        }
    }
    match (s.strip_prefix("~/"), home) {
        (Some(rest), Some(h)) => format!("{h}/{rest}"),
        _ if s.starts_with('-') => format!("./{s}"),
        _ => s.to_string(),
    }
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
    let home = std::env::var("HOME").ok();
    let p = clean_path(&raw, home.as_deref());
    Some((!p.is_empty()).then_some(p))
}

/// The key a new file is encrypted to.
fn encryption_key(ask: &mut Ask, args: &mut Vec<String>, must_check: bool) -> Option<()> {
    let kind = ask("protect with [1] passphrase or [2] recipients >")?;
    match kind.as_str() {
        "1" => args.push("--passphrase".into()),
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
            let file = path(ask, "file to encrypt >")?;
            args.extend(["encrypt".into(), file]);
            encryption_key(ask, &mut args, false)?;
            if let Some(o) = path(ask, "output (Enter for FILE.age) >") {
                args.push(format!("--output={o}"));
            }
        }
        2 => {
            let file = path(ask, "file to decrypt >")?;
            args.extend(["decrypt".into(), file]);
            decryption_key(ask, &mut args)?;
            if let Some(o) = path(ask, "output (Enter to drop .age from the name) >") {
                args.push(format!("--output={o}"));
            }
        }
        3 => {
            let out = path(ask, "new identity file (Enter for identity.agekey) >")
                .unwrap_or_else(|| "identity.agekey".into());
            args.extend(["keygen".into(), format!("--output={out}")]);
            match ask("protect it with a passphrase? [y/N] >")?.as_str() {
                "y" | "Y" | "yes" => args.push("--passphrase".into()),
                "" | "n" | "N" | "no" => {}
                _ => return None,
            }
        }
        4 => {
            let file = path(ask, "ccrypt file (.cpt) >")?;
            args.extend(["migrate".into(), file]);
            encryption_key(ask, &mut args, true)?;
            if let Some(h) = ask("SHA-256 of the original content (Enter if unknown) >")
                && !h.is_empty()
            {
                args.push(format!("--expect-sha256={h}"));
            }
        }
        5 => {
            let what = ask("[1] verify with a key or [2] inspect the header >")?;
            let cmd = match what.as_str() {
                "1" => "verify",
                "2" => "inspect",
                _ => return None,
            };
            let file = path(ask, "age file >")?;
            args.extend([cmd.into(), file]);
            if cmd == "verify" {
                decryption_key(ask, &mut args)?;
            }
        }
        6 => args.push("doctor".into()),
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
    println!("  {LIME}[1-6]{LIME:#} select   {LIME}[d]{LIME:#} demo   {LIME}[q]{LIME:#} quit");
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
                Ok(4) if cfg!(windows) => ui::warn(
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
        let cases: [(usize, &[&str]); 11] = [
            (1, &["a.txt", "1", ""]),
            (1, &["a.txt", "2", "rec.txt", "id.agekey", "out.age"]),
            (1, &["-odd name", "2", "age1pq1abc", "", ""]),
            (2, &["a.age", "id.agekey", ""]),
            (2, &["a.age", "", "-out"]),
            (3, &["", ""]),
            (3, &["my.agekey", "y"]),
            (4, &["a.cpt", "1", ""]),
            (4, &["a.cpt", "2", "rec.txt", "id.agekey", "a"]),
            (5, &["1", "a.age", ""]),
            (5, &["2", "a.age"]),
        ];
        for (choice, answers) in cases {
            let args = build(choice, answers).unwrap_or_else(|| panic!("{choice} {answers:?}"));
            if let Err(e) = crate::Cli::try_parse_from(&args) {
                panic!("{args:?}: {e}");
            }
        }
        assert!(build(6, &[]).is_some());
    }

    #[test]
    fn empty_or_wrong_answers_do_nothing() {
        assert!(build(1, &[""]).is_none(), "no file");
        assert!(build(1, &["a", "3"]).is_none(), "unknown key type");
        assert!(
            build(4, &["a.cpt", "2", "rec.txt", ""]).is_none(),
            "migration needs a check identity"
        );
        assert!(build(5, &["9"]).is_none());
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
        assert_eq!(clean_path("~/a", Some("/home/u")), "/home/u/a");
        assert_eq!(clean_path("-x", None), "./-x");
        assert_eq!(clean_path("'", None), "'");
    }
}
