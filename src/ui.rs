//! Terminal output in the green-on-dark Kindware look. Colour only when the stream
//! is a terminal and NO_COLOR is unset (handled by anstream). Secrets never pass
//! through here.

use anstream::{eprintln, println};
use anstyle::{AnsiColor, Style};

pub const LIME: Style = AnsiColor::BrightGreen.on_default().bold();
pub const DIM: Style = AnsiColor::BrightBlack.on_default();
pub const LABEL: Style = AnsiColor::Green.on_default();
const WARN: Style = AnsiColor::Yellow.on_default().bold();
const BAD: Style = AnsiColor::BrightRed.on_default().bold();

const WIDTH: usize = 62;

pub fn rule() {
    println!("{LABEL}{}{LABEL:#}", "─".repeat(WIDTH));
}

pub fn banner() {
    println!();
    for line in [
        r"   ___ _____   _____ _____ _    ___ ___ _____ ",
        r"  / __| _ \ \ / / _ \_   _| |  |_ _| __|_   _|",
        r" | (__|   /\ V /|  _/ | | | |__ | || _|  | |  ",
        r"  \___|_|_\ |_| |_|   |_| |____|___|_|   |_|  ",
    ] {
        println!("{LIME}{line}{LIME:#}");
    }
    println!();
    println!("  FILE ENCRYPTION / LOCAL FIRST");
    println!("  {DIM}KINDWARE.DEV  /  LAZYFROG{DIM:#}");
    rule();
}

pub fn title(t: &str, sub: &str) {
    println!();
    println!("{LIME}CRYPTLIFT / {t}{LIME:#}");
    if !sub.is_empty() {
        println!("{DIM}{sub}{DIM:#}");
    }
    rule();
}

/// A labelled value with an optional explanation on the line below it.
pub fn row(label: &str, value: &str, note: &str) {
    println!("  {LABEL}{label:<10}{LABEL:#} {value}");
    if !note.is_empty() {
        println!("             {DIM}{note}{DIM:#}");
    }
}

pub fn ok(msg: &str) {
    println!("  {LIME}OK{LIME:#}         {msg}");
}

pub fn warn(msg: &str) {
    eprintln!("  {WARN}NOTE{WARN:#}       {msg}");
}

pub fn error(msg: &str) {
    eprintln!("{BAD}error:{BAD:#} {msg}");
}

pub fn bytes(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    format!("{out} bytes")
}
