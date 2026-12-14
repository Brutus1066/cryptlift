//! Terminal output. Colour only when the stream is a terminal and NO_COLOR is unset
//! (handled by anstream). Secrets never pass through here.

use anstream::{eprintln, println};
use anstyle::{AnsiColor, Style};

const LIME: Style = AnsiColor::BrightGreen.on_default().bold();
const DIM: Style = AnsiColor::BrightBlack.on_default();
const LABEL: Style = AnsiColor::Green.on_default();
const WARN: Style = AnsiColor::Yellow.on_default().bold();
const BAD: Style = AnsiColor::BrightRed.on_default().bold();

pub fn title(t: &str, sub: &str) {
    println!("{LIME}CRYPTLIFT{LIME:#} {DIM}/{DIM:#} {LIME}{t}{LIME:#}  {DIM}{sub}{DIM:#}");
}

pub fn row(label: &str, value: &str, note: &str) {
    if note.is_empty() {
        println!("  {LABEL}{label:<10}{LABEL:#} {value}");
    } else {
        println!("  {LABEL}{label:<10}{LABEL:#} {value}  {DIM}{note}{DIM:#}");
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
