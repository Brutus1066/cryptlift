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

/// File names, and text from other programs, may hold escape codes or characters that
/// reverse the text around them. They are shown as a replacement character.
fn clean(text: &str, keep_lines: bool) -> String {
    let hidden = |c: char| {
        (c.is_control() && !(keep_lines && c == '\n'))
            || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    text.replace(hidden, "\u{fffd}")
}

/// A labelled value with an optional explanation on the line below it.
pub fn row(label: &str, value: &str, note: &str) {
    println!("  {LABEL}{label:<10}{LABEL:#} {}", clean(value, false));
    if !note.is_empty() {
        let note = clean(note, false);
        println!("             {DIM}{note}{DIM:#}");
    }
}

pub fn ok(msg: &str) {
    println!("  {LIME}OK{LIME:#}         {}", clean(msg, false));
}

/// A file that was not done.
pub fn fail(msg: &str) {
    eprintln!("  {BAD}FAILED{BAD:#}     {}", clean(msg, false));
}

/// One of many files with a word about it, marked when that word asks for attention.
pub fn mark(is_good: bool, word: &str, name: &str) {
    let style = if is_good { LIME } else { WARN };
    println!("  {style}{word:<13}{style:#} {}", clean(name, false));
}

/// Replaces the current line on standard error. Empty text clears it.
pub fn status(text: &str) {
    use std::io::Write;
    let mut out = anstream::stderr().lock();
    let _ = write!(out, "\r\x1b[K{DIM}{}{DIM:#}", clean(text, false));
    let _ = out.flush();
}

/// The end of a long name says more than its start.
pub fn shorten(name: &str, most: usize) -> String {
    let count = name.chars().count();
    if count <= most {
        return name.to_string();
    }
    let end: String = name.chars().skip(count + 3 - most).collect();
    format!("...{end}")
}

pub fn warn(msg: &str) {
    eprintln!("  {WARN}NOTE{WARN:#}       {}", clean(msg, false));
}

/// Something to know before answering a prompt. On standard error, like the prompt.
pub fn note(msg: &str) {
    eprintln!("  {DIM}{}{DIM:#}", clean(msg, false));
}

pub fn error(msg: &str) {
    eprintln!("{BAD}error:{BAD:#} {}", clean(msg, true));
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

/// A rounded size, for where the exact number does not matter.
pub fn size(n: u64) -> String {
    const UNITS: [&str; 5] = ["KB", "MB", "GB", "TB", "PB"];
    if n < 1000 {
        return format!("{n} B");
    }
    let mut value = n as f64 / 1000.0;
    let mut unit = 0;
    // 999.95 would be shown as 1000.0
    while value >= 999.95 && unit + 1 < UNITS.len() {
        value /= 1000.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_and_long_names() {
        for (n, text) in [
            (0, "0 B"),
            (999, "999 B"),
            (1000, "1.0 KB"),
            (999_949, "999.9 KB"),
            (999_950, "1.0 MB"),
            (2_147_483_648, "2.1 GB"),
        ] {
            assert_eq!(size(n), text);
        }
        assert_eq!(shorten("größe.txt", 9), "größe.txt");
        assert_eq!(shorten("0123456789.pdf", 10), "...789.pdf");
    }

    #[test]
    fn nothing_from_outside_reaches_the_terminal_raw() {
        let bad = "a\u{1b}[2J\u{9b}1m\r\u{202e}gpj\nb";
        assert_eq!(
            clean(bad, false),
            "a\u{fffd}[2J\u{fffd}1m\u{fffd}\u{fffd}gpj\u{fffd}b"
        );
        assert!(
            clean(bad, true).ends_with("gpj\nb"),
            "errors may have several lines"
        );
        assert_eq!(clean("größe 文件.age", false), "größe 文件.age");
    }
}
