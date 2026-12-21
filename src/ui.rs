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

#[cfg(test)]
mod tests {
    use super::*;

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
