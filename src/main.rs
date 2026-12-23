mod commands;
mod demo;
mod menu;

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

use clap::{Args, CommandFactory, Parser, Subcommand};

use cryptlift::backend::DecKey;
use cryptlift::error::{EXIT_ERROR, Error, Result};
use cryptlift::{keys, ui};

#[derive(Parser)]
#[command(
    name = "cryptlift",
    version,
    about = "File encryption with post-quantum age keys or a passphrase. Never overwrites; publishes only finished, checked files.",
    after_help = "Run without a command in a terminal for the menu.

Examples:
  cryptlift encrypt report.pdf --passphrase
  cryptlift encrypt Documents --recursive -R recipients.txt --out-dir Sealed
  cryptlift inspect Archive --recursive          (which files need a newer key?)
  cryptlift rekey Archive --recursive -i old.key -R recipients.txt --out-dir New
  pg_dump shop | cryptlift encrypt - -R recipients.txt -o shop.sql.age

Exit codes: 0 done, 1 a file could not be opened or is not what was expected,
2 not done (wrong usage, refused, read or write error), 130 cancelled.
https://kindware.dev"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Encrypt files, each to a new .age file
    #[command(after_help = "`-` as the only FILE reads standard input and needs -o.")]
    Encrypt {
        #[command(flatten)]
        what: What,
        #[command(flatten)]
        to: Whereto,
        #[command(flatten)]
        key: EncArgs,
        #[command(flatten)]
        check: CheckArgs,
        #[command(flatten)]
        unlock: UnlockArgs,
    },
    /// Decrypt .age files, each to a new file
    #[command(
        after_help = "-o - writes one file to standard output, after all of it has authenticated."
    )]
    Decrypt {
        #[command(flatten)]
        what: What,
        #[command(flatten)]
        to: Whereto,
        #[command(flatten)]
        key: DecArgs,
        #[command(flatten)]
        unlock: UnlockArgs,
    },
    /// Decrypt to nowhere: prove the key works and each whole file authenticates
    Verify {
        #[command(flatten)]
        what: What,
        #[command(flatten)]
        key: DecArgs,
        #[command(flatten)]
        unlock: UnlockArgs,
        /// Also require this SHA-256 of the decrypted content (one file)
        #[arg(long = "expect-sha256", value_name = "HEX")]
        expect_sha256: Option<String>,
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
    /// Show what the headers claim, and which files still use classic keys (no key needed)
    Inspect {
        #[command(flatten)]
        what: What,
        /// Exit with 1 when a file relies on a classic or unknown key
        #[arg(long = "require-pq")]
        require_pq: bool,
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
    /// Give .age files new keys or a new passphrase, as new files (the old ones are kept)
    Rekey {
        #[command(flatten)]
        what: What,
        #[command(flatten)]
        to: Whereto,
        #[command(flatten)]
        old: DecArgs,
        #[command(flatten)]
        new: NewArgs,
        #[command(flatten)]
        check: CheckArgs,
        #[command(flatten)]
        unlock: UnlockArgs,
    },
    /// Create a post-quantum identity (ML-KEM-768 + X25519) in a new file
    Keygen {
        /// Identity file to create. Never overwritten.
        #[arg(short, long)]
        output: PathBuf,
        /// Protect it with a passphrase, asked for on the terminal
        #[arg(short, long, conflicts_with = "passphrase_file")]
        passphrase: bool,
        /// Protect it with the passphrase on the first line of this file
        #[arg(long = "passphrase-file", value_name = "FILE")]
        passphrase_file: Option<PathBuf>,
    },
    /// Print the public recipient(s) of an identity file
    Recipient {
        identity: PathBuf,
        #[command(flatten)]
        unlock: UnlockArgs,
    },
    /// Move ccrypt .cpt files to new .age files (the .cpt files are kept)
    Migrate {
        #[command(flatten)]
        what: What,
        #[command(flatten)]
        to: Whereto,
        #[command(flatten)]
        key: EncArgs,
        #[command(flatten)]
        check: CheckArgs,
        #[command(flatten)]
        unlock: UnlockArgs,
        /// Read the old ccrypt key from the first line of this file (default: ask)
        #[arg(long = "ccrypt-key-file", value_name = "FILE")]
        ccrypt_key_file: Option<PathBuf>,
        /// Path to the ccrypt program (default: search PATH)
        #[arg(long = "ccrypt", value_name = "PATH")]
        ccrypt: Option<PathBuf>,
        /// Require this SHA-256 of the recovered content (from before the file
        /// was encrypted with ccrypt); the only way to prove the old file was intact
        #[arg(long = "expect-sha256", value_name = "HEX")]
        expect_sha256: Option<String>,
    },
    /// Show what this build and platform support, and unfinished files left in a folder
    Doctor {
        /// Folder to look in for unfinished `.cryptlift-*.partial` files
        #[arg(default_value = ".")]
        folder: PathBuf,
    },
    /// A full round with made-up data in a temporary folder
    Demo,
}

#[derive(Args)]
struct What {
    /// Files, or folders with --recursive
    #[arg(required = true, value_name = "FILE")]
    files: Vec<PathBuf>,
    /// Also work on what is in folders, at any depth. Links are not followed
    #[arg(long)]
    recursive: bool,
}

#[derive(Args)]
struct Whereto {
    /// Name of the new file, when there is one. Never overwritten.
    #[arg(short, long, value_name = "FILE", conflicts_with = "out_dir")]
    output: Option<PathBuf>,
    /// Put the new files in this folder, with the same subfolders (default: beside the old ones)
    #[arg(long = "out-dir", value_name = "FOLDER")]
    out_dir: Option<PathBuf>,
}

#[derive(Args)]
struct CheckArgs {
    /// Identity file that must open each new file before it is published
    #[arg(long = "check-identity", value_name = "FILE")]
    check_identity: Vec<PathBuf>,
    /// Passphrase mode: scrypt work factor 18-22 (default 18, as Go age; each
    /// step doubles time and memory: 18 = 256 MiB, 22 = 4 GiB to decrypt)
    #[arg(long = "work-factor", value_name = "N", value_parser = clap::value_parser!(u8).range(18..=22))]
    work_factor: Option<u8>,
}

#[derive(Args)]
#[group(required = true, multiple = true)]
struct EncArgs {
    /// Ask for a passphrase on the terminal
    #[arg(short, long, conflicts_with_all = ["passphrase_file", "recipient", "recipients_file"])]
    passphrase: bool,
    /// Read the passphrase from the first line of this file
    #[arg(long = "passphrase-file", value_name = "FILE", conflicts_with_all = ["recipient", "recipients_file"])]
    passphrase_file: Option<PathBuf>,
    /// Post-quantum recipient (age1pq1...); repeatable
    #[arg(short, long, value_name = "RECIPIENT")]
    recipient: Vec<String>,
    /// File of recipients, one per line; repeatable
    #[arg(short = 'R', long = "recipients-file", value_name = "FILE")]
    recipients_file: Vec<PathBuf>,
}

/// The new key of `rekey`. The plain passphrase options there mean the old one.
#[derive(Args)]
#[group(required = true, multiple = true)]
struct NewArgs {
    /// Ask for the new passphrase on the terminal
    #[arg(long, conflicts_with_all = ["new_passphrase_file", "recipient", "recipients_file"])]
    new_passphrase: bool,
    /// Read the new passphrase from the first line of this file
    #[arg(long = "new-passphrase-file", value_name = "FILE", conflicts_with_all = ["recipient", "recipients_file"])]
    new_passphrase_file: Option<PathBuf>,
    /// New post-quantum recipient (age1pq1...); repeatable
    #[arg(short, long, value_name = "RECIPIENT")]
    recipient: Vec<String>,
    /// File of new recipients, one per line; repeatable
    #[arg(short = 'R', long = "recipients-file", value_name = "FILE")]
    recipients_file: Vec<PathBuf>,
}

impl From<NewArgs> for EncArgs {
    fn from(n: NewArgs) -> Self {
        EncArgs {
            passphrase: n.new_passphrase,
            passphrase_file: n.new_passphrase_file,
            recipient: n.recipient,
            recipients_file: n.recipients_file,
        }
    }
}

#[derive(Args)]
struct UnlockArgs {
    /// For identity files protected with a passphrase: read it from the first line of
    /// this file (default: ask)
    #[arg(long = "identity-passphrase-file", value_name = "FILE")]
    identity_passphrase_file: Option<PathBuf>,
}

impl UnlockArgs {
    /// Runs `load` with a way to get the passphrase of a protected identity file.
    fn with<T>(&self, load: impl FnOnce(keys::Unlock) -> Result<T>) -> Result<T> {
        let mut used = false;
        let loaded = load(&mut |path| {
            used = true;
            match &self.identity_passphrase_file {
                Some(f) => commands::passphrase_file(f),
                None => {
                    ui::note(&format!("{} is protected", cryptlift::error::shown(path)));
                    keys::secret_from_terminal(
                        "Its passphrase: ",
                        false,
                        "--identity-passphrase-file",
                    )
                }
            }
        })?;
        if self.identity_passphrase_file.is_some() && !used {
            return Err(Error::Usage(
                "--identity-passphrase-file was given, but no identity file here is protected with a passphrase"
                    .into(),
            ));
        }
        Ok(loaded)
    }

    fn identities(&self, files: &[PathBuf]) -> Result<DecKey> {
        let ids = self.with(|unlock| keys::load_identities(files, unlock))?;
        for w in &ids.warnings {
            ui::warn(w);
        }
        Ok(DecKey::Identities(ids.list))
    }
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct DecArgs {
    /// Identity file; repeatable
    #[arg(short, long, value_name = "FILE")]
    identity: Vec<PathBuf>,
    /// Ask for the passphrase on the terminal
    #[arg(short, long)]
    passphrase: bool,
    /// Read the passphrase from the first line of this file
    #[arg(long = "passphrase-file", value_name = "FILE")]
    passphrase_file: Option<PathBuf>,
}

fn main() -> ExitCode {
    install_ctrl_c();
    let cli = Cli::parse();
    match cli.cmd {
        Some(cmd) => ExitCode::from(report(commands::run(cmd))),
        None if std::io::stdin().is_terminal() => {
            menu::run(|args| match Cli::try_parse_from(args) {
                Ok(Cli { cmd: Some(cmd) }) => {
                    report(commands::run(cmd));
                }
                Ok(Cli { cmd: None }) => {}
                Err(e) => ui::error(&e.to_string()),
            });
            ExitCode::SUCCESS
        }
        None => {
            let _ = Cli::command().print_help();
            ExitCode::from(EXIT_ERROR as u8)
        }
    }
}

/// Prints an error, if any, and returns the exit code.
fn report(result: Result<u8>) -> u8 {
    result.unwrap_or_else(|e| {
        ui::error(&e.to_string());
        e.exit_code() as u8
    })
}

static CANCEL: AtomicBool = AtomicBool::new(false);
static WORKING: AtomicBool = AtomicBool::new(false);

/// Ctrl-C during an operation asks it to stop: it removes its unfinished output and
/// exits 130. A second Ctrl-C, or one at a prompt or the menu, exits at once with 130
/// (an unfinished `.cryptlift-*.partial` file may then stay; `doctor` lists it).
fn install_ctrl_c() {
    let _ = ctrlc::set_handler(|| {
        if WORKING.load(Ordering::SeqCst) && !CANCEL.swap(true, Ordering::SeqCst) {
            anstream::eprintln!("\n  cancelling... (Ctrl-C again to stop at once)");
            return;
        }
        restore_echo();
        std::process::exit(cryptlift::error::EXIT_CANCELLED);
    });
}

/// A passphrase prompt turns terminal echo off; leaving mid-prompt must turn it back on.
fn restore_echo() {
    #[cfg(unix)]
    if let Ok(tty) = std::fs::File::open("/dev/tty") {
        let _ = std::process::Command::new("stty")
            .arg("echo")
            .stdin(tty)
            .status();
    }
}

/// Marks a cancellable operation (start it after any passphrase prompt).
struct Cancellable;

impl Cancellable {
    fn start() -> Self {
        CANCEL.store(false, Ordering::SeqCst);
        WORKING.store(true, Ordering::SeqCst);
        Cancellable
    }
}

impl Drop for Cancellable {
    fn drop(&mut self) {
        WORKING.store(false, Ordering::SeqCst);
    }
}

fn cancelled() -> bool {
    CANCEL.load(Ordering::SeqCst)
}
