mod demo;
mod menu;

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

use age::secrecy::{ExposeSecret, SecretString};
use clap::{Args, CommandFactory, Parser, Subcommand};

use cryptlift::backend::{DecKey, EncKey};
use cryptlift::error::{Error, Result};
use cryptlift::{inspect, keys, migrate, ops, txn, ui};

/// Shorter new passphrases get a note.
const SHORT_PASSPHRASE: usize = 12;
/// What `inspect` shows of a header with very many, or very long, stanza types.
const MAX_KINDS: usize = 16;
const MAX_TAG: usize = 64;

#[derive(Parser)]
#[command(
    name = "cryptlift",
    version,
    about = "File encryption with post-quantum age keys or a passphrase. Never overwrites; publishes only finished, checked files.",
    after_help = "Run without a command in a terminal for the menu.\nExit codes: 0 done, 1 error or refused, 2 could not decrypt / failed authentication, 130 cancelled.\nhttps://kindware.dev"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Encrypt one file to a new .age file
    Encrypt {
        file: PathBuf,
        /// Output file (default: FILE.age). Never overwritten.
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[command(flatten)]
        key: EncArgs,
        /// Identity file used to decrypt the new file again before publishing it
        #[arg(long = "check-identity", value_name = "FILE")]
        check_identity: Vec<PathBuf>,
        #[command(flatten)]
        unlock: UnlockArgs,
        /// Passphrase mode: scrypt work factor 18-22 (default 18, as Go age; each
        /// step doubles time and memory: 18 = 256 MiB, 22 = 4 GiB to decrypt)
        #[arg(long = "work-factor", value_name = "N", value_parser = clap::value_parser!(u8).range(18..=22))]
        work_factor: Option<u8>,
    },
    /// Decrypt one .age file to a new file
    Decrypt {
        file: PathBuf,
        /// Output file (default: FILE without .age). Never overwritten.
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[command(flatten)]
        key: DecArgs,
        #[command(flatten)]
        unlock: UnlockArgs,
    },
    /// Decrypt to nowhere: prove the key works and the whole file authenticates
    Verify {
        file: PathBuf,
        #[command(flatten)]
        key: DecArgs,
        #[command(flatten)]
        unlock: UnlockArgs,
        /// Also require this SHA-256 of the decrypted content
        #[arg(long = "expect-sha256", value_name = "HEX")]
        expect_sha256: Option<String>,
    },
    /// Show what an age file's header claims (not authenticated, no key needed)
    Inspect { file: PathBuf },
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
    /// Move one ccrypt .cpt file to a new .age file (the .cpt is kept)
    Migrate {
        /// The .cpt file
        file: PathBuf,
        /// Output file (default: FILE with .cpt replaced by .age). Never overwritten.
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[command(flatten)]
        key: EncArgs,
        /// Identity file that must open the new file before it is published
        /// (required with recipients)
        #[arg(long = "check-identity", value_name = "FILE")]
        check_identity: Vec<PathBuf>,
        #[command(flatten)]
        unlock: UnlockArgs,
        /// Passphrase mode: scrypt work factor 18-22 (default 18)
        #[arg(long = "work-factor", value_name = "N", value_parser = clap::value_parser!(u8).range(18..=22))]
        work_factor: Option<u8>,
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
                Some(f) => passphrase_file(f),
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
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            // Help and --version are not errors; every usage mistake is exit 1, so
            // exit 2 keeps meaning "could not decrypt or verify".
            return ExitCode::from(if e.use_stderr() { 1 } else { 0 });
        }
    };
    match cli.cmd {
        Some(cmd) => ExitCode::from(report(run(cmd))),
        None if std::io::stdin().is_terminal() => {
            menu::run(|args| match Cli::try_parse_from(args) {
                Ok(Cli { cmd: Some(cmd) }) => {
                    report(run(cmd));
                }
                Ok(Cli { cmd: None }) => {}
                Err(e) => ui::error(&e.to_string()),
            });
            ExitCode::SUCCESS
        }
        None => {
            let _ = Cli::command().print_help();
            ExitCode::from(1)
        }
    }
}

/// Prints an error, if any, and returns the exit code.
fn report(result: Result<()>) -> u8 {
    match result {
        Ok(()) => 0,
        Err(e) => {
            ui::error(&e.to_string());
            e.exit_code() as u8
        }
    }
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

/// Reads a passphrase file, with a note when other users can read it too.
fn passphrase_file(path: &Path) -> Result<SecretString> {
    let p = keys::passphrase_from_file(path)?;
    if let Some(w) = keys::loose_permissions(path) {
        ui::warn(&w);
    }
    Ok(p)
}

/// The passphrase for something new.
fn new_passphrase(file: Option<&Path>, prompt: &str) -> Result<SecretString> {
    let p = match file {
        Some(f) => passphrase_file(f)?,
        None => keys::secret_from_terminal(prompt, true, "--passphrase-file")?,
    };
    if p.expose_secret().chars().count() < SHORT_PASSPHRASE {
        ui::warn(
            "this passphrase is short, and whoever gets the file can keep guessing. Several random words are better",
        );
    }
    Ok(p)
}

fn dec_key(a: &DecArgs, unlock: &UnlockArgs) -> Result<DecKey> {
    if a.passphrase || a.passphrase_file.is_some() {
        // Says so if the option for identity files was given as well.
        unlock.with(|_| Ok(()))?;
    }
    if a.passphrase {
        let p = keys::secret_from_terminal("Passphrase: ", false, "--passphrase-file")?;
        return Ok(DecKey::Passphrase(p));
    }
    if let Some(f) = &a.passphrase_file {
        return Ok(DecKey::Passphrase(passphrase_file(f)?));
    }
    unlock.identities(&a.identity)
}

fn key_label(k: &DecKey) -> &'static str {
    match k {
        DecKey::Passphrase(_) => "passphrase",
        DecKey::Identities(_) => "identity file",
    }
}

/// Builds the encryption key from the options; the second value is the key used
/// for the self-check (always present in passphrase mode).
fn enc_key(
    key: &EncArgs,
    check_identity: &[PathBuf],
    unlock: &UnlockArgs,
    work_factor: Option<u8>,
    prompt: &str,
) -> Result<(EncKey, Option<DecKey>, String)> {
    if key.passphrase || key.passphrase_file.is_some() {
        if !check_identity.is_empty() {
            return Err(Error::Usage(
                "--check-identity is for recipient mode; passphrase files are always checked"
                    .into(),
            ));
        }
        unlock.with(|_| Ok(()))?;
        let p = new_passphrase(key.passphrase_file.as_deref(), prompt)?;
        let wf = work_factor.unwrap_or(cryptlift::backend::DEFAULT_WORK_FACTOR);
        return Ok((
            EncKey::Passphrase(p.clone(), wf),
            Some(DecKey::Passphrase(p)),
            format!("passphrase (scrypt, work factor {wf})"),
        ));
    }
    if work_factor.is_some() {
        return Err(Error::Usage(
            "--work-factor is only for passphrase mode".into(),
        ));
    }
    let rs = keys::load_recipients(&key.recipient, &key.recipients_file)?;
    let n = rs.len();
    let check = if check_identity.is_empty() {
        unlock.with(|_| Ok(()))?;
        None
    } else {
        Some(unlock.identities(check_identity)?)
    };
    Ok((
        EncKey::Recipients(rs),
        check,
        format!(
            "{n} post-quantum recipient{} (ML-KEM-768 + X25519)",
            if n == 1 { "" } else { "s" }
        ),
    ))
}

fn now() -> String {
    jiff::Timestamp::now()
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

fn run(cmd: Cmd) -> Result<()> {
    match cmd {
        Cmd::Encrypt {
            file,
            output,
            key,
            check_identity,
            unlock,
            work_factor,
        } => {
            let dest = output.unwrap_or_else(|| ops::default_encrypt_name(&file));
            txn::ensure_absent(&dest)?;
            let (ek, check, label) =
                enc_key(&key, &check_identity, &unlock, work_factor, "Passphrase: ")?;
            let _guard = Cancellable::start();
            let r = ops::encrypt_file(&file, &dest, &ek, check.as_ref(), &cancelled)?;
            ui::title("ENCRYPT", "");
            ui::row(
                "SOURCE",
                &file.display().to_string(),
                "read only, unchanged",
            );
            ui::row(
                "OUTPUT",
                &dest.display().to_string(),
                &ui::bytes(r.ciphertext_len),
            );
            ui::row("KEY", &label, "");
            ui::row(
                "CONTENT",
                &ui::bytes(r.plaintext.bytes),
                &format!("sha256 {}", r.plaintext.hex()),
            );
            if r.self_checked {
                ui::ok("new file read back and decrypted before publishing: same bytes");
            } else {
                ui::ok("written and published");
                ui::warn(
                    "not decrypted again (no identity given). Add --check-identity, or run `cryptlift verify` as a recipient",
                );
            }
            Ok(())
        }
        Cmd::Decrypt {
            file,
            output,
            key,
            unlock,
        } => {
            let dest = match output {
                Some(o) => o,
                None => ops::default_decrypt_name(&file)?,
            };
            txn::ensure_absent(&dest)?;
            inspect::precheck(&file)?;
            let dk = dec_key(&key, &unlock)?;
            let _guard = Cancellable::start();
            let s = ops::decrypt_file(&file, &dest, &dk, &cancelled)?;
            ui::title("DECRYPT", "");
            ui::row(
                "SOURCE",
                &file.display().to_string(),
                "read only, unchanged",
            );
            ui::row("OUTPUT", &dest.display().to_string(), &ui::bytes(s.bytes));
            ui::row("KEY", key_label(&dk), "");
            ui::row("SHA256", &s.hex(), "");
            ui::ok("every chunk authenticated to the end before the file was published");
            Ok(())
        }
        Cmd::Verify {
            file,
            key,
            unlock,
            expect_sha256,
        } => {
            let expect = expect_sha256
                .as_deref()
                .map(ops::parse_sha256)
                .transpose()?;
            let h = inspect::precheck(&file)?;
            let dk = dec_key(&key, &unlock)?;
            let _guard = Cancellable::start();
            let s = ops::verify_file(&file, &dk, &cancelled)?;
            ui::title("VERIFY", "");
            ui::row("FILE", &file.display().to_string(), "read only");
            ui::row(
                "FORMAT",
                "age v1",
                if h.armored { "ASCII armor" } else { "binary" },
            );
            ui::row("KEY", key_label(&dk), "opened the file key");
            ui::row(
                "CONTENT",
                &ui::bytes(s.bytes),
                &format!("sha256 {}", s.hex()),
            );
            if let Some(e) = expect {
                if e != s.sha256 {
                    return Err(Error::Decrypt(
                        "the content authenticated, but its SHA-256 is not the expected one".into(),
                    ));
                }
                ui::ok("SHA-256 matches the expected value");
            }
            ui::ok("authentication passed for every chunk, through the end of the file");
            Ok(())
        }
        Cmd::Inspect { file } => {
            let i = inspect::inspect(&file)?;
            ui::title("INSPECT", "header only, NOT authenticated");
            ui::row("FILE", &file.display().to_string(), &ui::bytes(i.file_len));
            ui::row(
                "FORMAT",
                "age v1",
                if i.header.armored {
                    "ASCII armor"
                } else {
                    "binary"
                },
            );
            let kinds = i.counts();
            for (tag, n) in kinds.iter().take(MAX_KINDS) {
                let short: String = tag.chars().take(MAX_TAG).collect();
                let more = if short.len() < tag.len() { "..." } else { "" };
                ui::row(
                    "STANZA",
                    &format!("{n} x {short}{more}"),
                    inspect::describe(tag),
                );
            }
            if kinds.len() > MAX_KINDS {
                ui::row(
                    "",
                    &format!("and {} more kinds", kinds.len() - MAX_KINDS),
                    "",
                );
            }
            match i.estimated_plaintext {
                Some(n) => ui::row(
                    "CONTENT",
                    &format!("about {}", ui::bytes(n)),
                    "from the file size",
                ),
                None if !i.header.armored => {
                    ui::warn("the file size does not fit an age payload: probably cut short")
                }
                None => {}
            }
            if i.all_post_quantum() {
                ui::row("POLICY", "post-quantum only", "as claimed by the header");
            }
            ui::warn(
                "anyone can write a header; run `cryptlift verify` with the key to prove the file",
            );
            Ok(())
        }
        Cmd::Keygen {
            output,
            passphrase,
            passphrase_file,
        } => {
            txn::ensure_absent(&output)?;
            let protect = if passphrase || passphrase_file.is_some() {
                let prompt = "Passphrase for the new identity: ";
                Some(new_passphrase(passphrase_file.as_deref(), prompt)?)
            } else {
                None
            };
            let public = ops::keygen(&output, &now(), protect.as_ref())?;
            ui::title("KEYGEN", "ML-KEM-768 + X25519");
            ui::row(
                "IDENTITY",
                &output.display().to_string(),
                if protect.is_some() {
                    "protected with the passphrase: keep both, back it up"
                } else {
                    "secret: keep it, back it up"
                },
            );
            ui::row("PUBLIC", &public, "share this one");
            ui::warn(if protect.is_some() {
                "if this identity file or its passphrase is lost, files encrypted to it cannot be recovered by anyone"
            } else {
                "if this identity file is lost, files encrypted to it cannot be recovered by anyone"
            });
            if cfg!(windows) && protect.is_none() {
                ui::warn(
                    "on Windows the file gets its folder's permissions: keep it in a folder only you can read, or use --passphrase",
                );
            }
            Ok(())
        }
        Cmd::Recipient { identity, unlock } => {
            let (list, classic) = unlock.with(|u| keys::recipients_of(&identity, u))?;
            for r in &list {
                anstream::println!("{r}");
            }
            if classic > 0 {
                ui::warn(&format!(
                    "{classic} classic X25519 identit{} skipped: CryptLift does not encrypt to classic keys",
                    if classic == 1 { "y" } else { "ies" }
                ));
            }
            if list.is_empty() {
                return Err(Error::Usage(
                    "no post-quantum identities in that file".into(),
                ));
            }
            Ok(())
        }
        Cmd::Migrate {
            file,
            output,
            key,
            check_identity,
            unlock,
            work_factor,
            ccrypt_key_file,
            ccrypt,
            expect_sha256,
        } => {
            if cfg!(windows) {
                return Err(Error::Usage(
                    "ccrypt migration is not supported on Windows in this version (not tested there); \
                     run it on Linux or macOS"
                        .into(),
                ));
            }
            let expect = expect_sha256
                .as_deref()
                .map(ops::parse_sha256)
                .transpose()?;
            let dest = match output {
                Some(o) => o,
                None => migrate::default_name(&file)?,
            };
            txn::ensure_absent(&dest)?;
            let cc = migrate::find(ccrypt.as_deref())?;
            if !key.passphrase && key.passphrase_file.is_none() && check_identity.is_empty() {
                return Err(Error::Usage(
                    "migration must prove the new file opens before it is published: add --check-identity \
                     with the identity file of one recipient"
                        .into(),
                ));
            }
            let legacy = match &ccrypt_key_file {
                Some(f) => passphrase_file(f)?,
                None => keys::secret_from_terminal("Old ccrypt key: ", false, "--ccrypt-key-file")?,
            };
            let (ek, check, label) = enc_key(
                &key,
                &check_identity,
                &unlock,
                work_factor,
                "New passphrase: ",
            )?;
            let check = check.expect("checked above: passphrase or --check-identity");
            let _guard = Cancellable::start();
            let r = migrate::migrate(&cc, &file, &dest, &legacy, &ek, &check, expect, &cancelled)?;
            ui::title("MIGRATION", "ccrypt to age");
            ui::row(
                "SOURCE",
                &file.display().to_string(),
                "original kept, unchanged",
            );
            ui::row(
                "TARGET",
                &dest.display().to_string(),
                &ui::bytes(r.ciphertext_len),
            );
            ui::row("KEY", &label, "");
            let tested = if cc.version == migrate::TESTED_VERSION {
                "tested version"
            } else {
                "NOT the tested version (1.11)"
            };
            ui::row(
                "CCRYPT",
                &format!("{} {}", cc.path.display(), cc.version),
                tested,
            );
            ui::row(
                "STEP 1",
                "old stream recovered",
                &format!(
                    "{}, sha256 {}",
                    ui::bytes(r.plaintext.bytes),
                    r.plaintext.hex()
                ),
            );
            ui::row(
                "STEP 2",
                "new file authenticated",
                "read back and decrypted",
            );
            ui::row("STEP 3", "recovered bytes match", "published");
            match r.expected_matched {
                Some(true) => {
                    ui::ok("content matches the SHA-256 you supplied: the old file was intact")
                }
                _ => ui::warn(
                    "old file integrity: UNKNOWN. ccrypt has no authentication, so a damaged .cpt gives wrong \
                     bytes without an error. Check the content, or rerun with --expect-sha256 if you have the hash",
                ),
            }
            Ok(())
        }
        Cmd::Doctor { folder } => {
            doctor(&folder);
            Ok(())
        }
        Cmd::Demo => demo::run(&now()),
    }
}

fn doctor(folder: &Path) {
    ui::title("DOCTOR", "");
    ui::row("VERSION", env!("CARGO_PKG_VERSION"), "");
    ui::row(
        "BACKEND",
        "age 0.13.0 (Rust)",
        "encrypts: post-quantum + passphrase; decrypts also classic X25519",
    );
    ui::row(
        "PLATFORM",
        &format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
        "",
    );
    let publish = if cfg!(target_os = "linux") {
        "renameat2 RENAME_NOREPLACE (hard link fallback)"
    } else if cfg!(target_os = "macos") {
        "renamex_np RENAME_EXCL"
    } else if cfg!(windows) {
        "MoveFileExW without replace"
    } else {
        "hard link"
    };
    ui::row("PUBLISH", publish, "never replaces an existing name");
    let term = std::io::IsTerminal::is_terminal(&std::io::stdin());
    ui::row(
        "TERMINAL",
        if term { "yes" } else { "no" },
        if term {
            "passphrase prompts work"
        } else {
            "use --passphrase-file"
        },
    );
    match migrate::find(None) {
        Ok(cc) if cfg!(windows) => ui::row(
            "CCRYPT",
            &cc.version,
            "found, but migration is not supported on Windows yet",
        ),
        Ok(cc) => ui::row(
            "CCRYPT",
            &format!("{} {}", cc.path.display(), cc.version),
            if cc.version == migrate::TESTED_VERSION {
                "migration ready (tested version)"
            } else {
                "migration ready; tested with 1.11"
            },
        ),
        Err(_) => ui::row("CCRYPT", "not found", "only needed for `migrate`"),
    }
    let left = txn::leftovers(folder);
    if left.is_empty() {
        ui::row("LEFTOVERS", &format!("none in {}", folder.display()), "");
    } else {
        for p in left {
            ui::warn(&format!(
                "unfinished output from an interrupted run: {} (may hold plaintext; delete it)",
                p.display()
            ));
        }
    }
}
