//! What each command does: reads the options, calls the library and says what happened.

use std::cell::Cell;
use std::fs;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use age::secrecy::{ExposeSecret, SecretString};
use serde_json::json;

use cryptlift::backend::{DEFAULT_WORK_FACTOR, DecKey, EncKey};
use cryptlift::batch::{self, Found, Job, Pick};
use cryptlift::error::{EXIT_DECRYPT, EXIT_ERROR, Error, Result, shown};
use cryptlift::ops::{self, EncryptReport, Step, Watch};
use cryptlift::{inspect, keys, migrate, txn, ui};

use crate::{
    Cancellable, CheckArgs, Cmd, DecArgs, EncArgs, UnlockArgs, What, Whereto, cancelled, demo,
};

/// Shorter new passphrases get a note.
const SHORT_PASSPHRASE: usize = 12;
/// What `inspect` shows of a header with very many, or very long, stanza types.
const MAX_KINDS: usize = 16;
const MAX_TAG: usize = 64;

/// Reads a passphrase file, with a note when other users can read it too.
pub fn passphrase_file(path: &Path) -> Result<SecretString> {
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

fn dec_key(a: &DecArgs, unlock: &UnlockArgs, prompt: &str) -> Result<DecKey> {
    if a.passphrase || a.passphrase_file.is_some() {
        // Says so if the option for identity files was given as well.
        unlock.with(|_| Ok(()))?;
    }
    if a.passphrase {
        let p = keys::secret_from_terminal(prompt, false, "--passphrase-file")?;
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
    check: &CheckArgs,
    unlock: &UnlockArgs,
    prompt: &str,
) -> Result<(EncKey, Option<DecKey>, String)> {
    if key.passphrase || key.passphrase_file.is_some() {
        if !check.check_identity.is_empty() {
            return Err(Error::Usage(
                "--check-identity is for recipient mode; passphrase files are always checked"
                    .into(),
            ));
        }
        unlock.with(|_| Ok(()))?;
        let p = new_passphrase(key.passphrase_file.as_deref(), prompt)?;
        let wf = check.work_factor.unwrap_or(DEFAULT_WORK_FACTOR);
        return Ok((
            EncKey::Passphrase(p.clone(), wf),
            Some(DecKey::Passphrase(p)),
            format!("passphrase (scrypt, work factor {wf})"),
        ));
    }
    if check.work_factor.is_some() {
        return Err(Error::Usage(
            "--work-factor is only for passphrase mode".into(),
        ));
    }
    let rs = keys::load_recipients(&key.recipient, &key.recipients_file)?;
    let n = rs.len();
    let check_key = if check.check_identity.is_empty() {
        unlock.with(|_| Ok(()))?;
        None
    } else {
        Some(unlock.identities(&check.check_identity)?)
    };
    Ok((
        EncKey::Recipients(rs),
        check_key,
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

/// Runs one command and returns the exit code.
pub fn run(cmd: Cmd) -> Result<u8> {
    match cmd {
        Cmd::Encrypt {
            what,
            to,
            key,
            check,
            unlock,
        } => encrypt(&what, &to, &key, &check, &unlock),
        Cmd::Decrypt {
            what,
            to,
            key,
            unlock,
        } => decrypt(&what, &to, &key, &unlock),
        Cmd::Verify {
            what,
            key,
            unlock,
            expect_sha256,
            json,
        } => verify(&what, &key, &unlock, expect_sha256.as_deref(), json),
        Cmd::Inspect {
            what,
            require_pq,
            json,
        } => look(&what, require_pq, json),
        Cmd::Rekey {
            what,
            to,
            old,
            new,
            check,
            unlock,
        } => rekey(&what, &to, &old, &new.into(), &check, &unlock),
        Cmd::Keygen {
            output,
            passphrase,
            passphrase_file,
        } => keygen(&output, passphrase, passphrase_file.as_deref()),
        Cmd::Recipient { identity, unlock } => recipient(&identity, &unlock),
        Cmd::Migrate {
            what,
            to,
            key,
            check,
            unlock,
            ccrypt_key_file,
            ccrypt,
            expect_sha256,
        } => move_ccrypt(
            &what,
            &to,
            &key,
            &check,
            &unlock,
            ccrypt_key_file.as_deref(),
            ccrypt.as_deref(),
            expect_sha256.as_deref(),
        ),
        Cmd::Doctor { folder } => {
            doctor(&folder);
            Ok(0)
        }
        Cmd::Demo => demo::run(&now()).map(|()| 0),
    }
}

/// `-`: standard input or output.
fn is_stream(path: &Path) -> bool {
    path.as_os_str() == "-"
}

/// One line on the terminal that says how far a long operation is. Nothing when standard
/// error goes elsewhere, and nothing for small files.
struct Meter {
    name: String,
    total: Option<u64>,
    is_terminal: bool,
    last: Cell<Instant>,
    is_shown: Cell<bool>,
}

impl Meter {
    const EVERY: Duration = Duration::from_millis(300);
    const SMALL: u64 = 16 << 20;

    fn tick(&self, step: Step, done: u64) {
        if self.total.is_some_and(|t| t < Self::SMALL) || done == 0 {
            return;
        }
        if !self.is_terminal || self.last.get().elapsed() < Self::EVERY {
            return;
        }
        self.last.set(Instant::now());
        self.is_shown.set(true);
        let verb = match step {
            Step::Encrypt => "encrypting",
            Step::Decrypt => "decrypting",
            Step::Check => "checking",
        };
        let far = match self.total {
            // An encrypted file is a little larger than its content.
            Some(total) => format!(
                "{} of {} ({}%)",
                ui::size(done.min(total)),
                ui::size(total),
                u128::from(done.min(total)) * 100 / u128::from(total)
            ),
            None => ui::size(done),
        };
        ui::status(&format!("{verb} {}  {far}", self.name));
    }
}

impl Drop for Meter {
    fn drop(&mut self) {
        if self.is_shown.get() {
            ui::status("");
        }
    }
}

/// Runs `work` with a progress line for `path`, and stops it on Ctrl-C.
fn watched<T>(path: &Path, work: impl FnOnce(Watch) -> Result<T>) -> Result<T> {
    let meter = Meter {
        name: ui::shorten(&path.file_name().unwrap_or_default().to_string_lossy(), 32),
        total: fs::metadata(path).ok().map(|m| m.len()),
        is_terminal: std::io::stderr().is_terminal(),
        last: Cell::new(Instant::now()),
        is_shown: Cell::new(false),
    };
    work(&|step, done| {
        meter.tick(step, done);
        cancelled()
    })
}

/// What happened to many files.
#[derive(Default)]
struct Tally {
    done: usize,
    bytes: u64,
    /// The result was already there.
    skipped: usize,
    links: usize,
    /// Could not be opened, or not what was expected.
    bad: usize,
    /// Not done for another reason.
    failed: usize,
}

impl Tally {
    fn new(found: &Found) -> Self {
        for why in &found.unread {
            ui::fail(why);
        }
        Tally {
            links: found.links,
            failed: found.unread.len(),
            ..Tally::default()
        }
    }

    fn fail(&mut self, path: &Path, e: &Error) {
        match e {
            Error::Decrypt(_) => self.bad += 1,
            _ => self.failed += 1,
        }
        let (path, why) = (shown(path), e.to_string());
        // Many messages name the file themselves.
        if why.contains(&path) {
            ui::fail(&why);
        } else {
            ui::fail(&format!("{path}: {why}"));
        }
    }

    fn code(&self) -> u8 {
        match (self.bad, self.failed) {
            (0, 0) => 0,
            (0, _) => EXIT_ERROR as u8,
            _ => EXIT_DECRYPT as u8,
        }
    }

    fn show(&self) {
        ui::rule();
        ui::row("DONE", &files(self.done), &ui::bytes(self.bytes));
        if self.skipped > 0 {
            ui::row(
                "SKIPPED",
                &files(self.skipped),
                "the new file was already there; it was not looked into",
            );
        }
        if self.links > 0 {
            ui::row("LINKS", &self.links.to_string(), "not followed");
        }
        if self.bad + self.failed > 0 {
            ui::fail(&format!("{} not done", self.bad + self.failed));
        }
    }
}

fn files(n: usize) -> String {
    format!("{n} file{}", if n == 1 { "" } else { "s" })
}

/// What a command that makes new files has to do.
struct Plan {
    jobs: Vec<Job>,
    /// `None` for a single file, which is reported in full.
    tally: Option<Tally>,
}

/// Finds the files and names the results. Results that are there already stop a single
/// file; of many files they are left out, so that a run can be repeated.
fn plan(what: &What, to: &Whereto, pick: Pick, name: fn(&Path) -> Result<PathBuf>) -> Result<Plan> {
    if what.files.iter().any(|f| is_stream(f)) {
        return Err(Error::Usage(
            "standard input (-) works with `encrypt` only, as the only file and with -o; \
             a file whose name is - can be given as ./-"
                .into(),
        ));
    }
    let found = batch::find(&what.files, what.recursive, pick, to.out_dir.as_deref())?;
    let output = to.output.as_deref();
    let mut jobs = batch::jobs(&found.files, output, to.out_dir.as_deref(), name)?;
    if !found.many {
        for job in &jobs {
            if job.dest.is_dir() && output.is_some() {
                let dest = shown(&job.dest);
                return Err(Error::Refused(format!(
                    "{dest} is a folder; to put the new file in it, use --out-dir {dest}"
                )));
            }
            txn::ensure_absent(&job.dest)?;
        }
        return Ok(Plan { jobs, tally: None });
    }
    let mut tally = Tally::new(&found);
    jobs.retain(|job| {
        let Ok(there) = fs::symlink_metadata(&job.dest) else {
            return true;
        };
        let source = fs::metadata(&job.source).and_then(|m| m.modified());
        if matches!((source, there.modified()), (Ok(s), Ok(d)) if s > d) {
            tally.failed += 1;
            ui::fail(&format!(
                "{} is newer than {}, which was not replaced; move the old one away first",
                shown(&job.source),
                shown(&job.dest)
            ));
        } else {
            tally.skipped += 1;
        }
        false
    });
    Ok(Plan {
        jobs,
        tally: Some(tally),
    })
}

/// Makes the subfolders that a new file in `--out-dir` needs.
fn make_room(job: &Job, to: &Whereto) -> Result<()> {
    match job.dest.parent() {
        Some(dir) if to.out_dir.is_some() => {
            fs::create_dir_all(dir).map_err(|e| Error::io_path("create the folder", dir, e))
        }
        _ => Ok(()),
    }
}

/// Does many jobs one after the other. A file that fails does not stop the others; its
/// result is not published and it is named. `work` returns the content's size.
fn each(
    title: &str,
    plan: &Plan,
    mut tally: Tally,
    to: &Whereto,
    work: impl Fn(&Job) -> Result<u64>,
) -> Result<u8> {
    ui::title(title, &files(plan.jobs.len()));
    let mut stopped = false;
    for job in &plan.jobs {
        if cancelled() {
            stopped = true;
            break;
        }
        match make_room(job, to).and_then(|()| work(job)) {
            Ok(bytes) => {
                tally.done += 1;
                tally.bytes += bytes;
                ui::ok(&format!("{}  ({})", shown(&job.dest), ui::size(bytes)));
            }
            Err(Error::Cancelled) => {
                stopped = true;
                break;
            }
            Err(e) => tally.fail(&job.source, &e),
        }
    }
    tally.show();
    if stopped {
        return Err(Error::Cancelled);
    }
    Ok(tally.code())
}

/// When there is nothing left to do, nobody should be asked for a key.
fn nothing_left(title: &str, tally: &Tally) -> u8 {
    ui::title(title, "nothing to do");
    tally.show();
    tally.code()
}

fn source_row(path: &Path) {
    ui::row(
        "SOURCE",
        &path.display().to_string(),
        "read only, unchanged",
    );
}

/// The rows about a new encrypted file.
fn new_file_rows(dest: &Path, label: &str, r: &EncryptReport) {
    ui::row(
        "OUTPUT",
        &dest.display().to_string(),
        &ui::bytes(r.ciphertext_len),
    );
    ui::row("KEY", label, "");
    ui::row(
        "CONTENT",
        &ui::bytes(r.plaintext.bytes),
        &format!("sha256 {}", r.plaintext.hex()),
    );
    if r.self_checked {
        ui::ok("new file read back and decrypted before publishing: same bytes");
    } else {
        ui::ok("written and published");
        unchecked_note();
    }
}

fn unchecked_note() {
    ui::warn(
        "not decrypted again (no identity given). Add --check-identity, or run `cryptlift verify` as a recipient",
    );
}

fn encrypt(
    what: &What,
    to: &Whereto,
    key: &EncArgs,
    check: &CheckArgs,
    unlock: &UnlockArgs,
) -> Result<u8> {
    if to.output.as_deref().is_some_and(is_stream) {
        return Err(Error::Usage(
            "encrypt does not write to standard output: the new file is checked before it gets its name. Give a file with -o"
                .into(),
        ));
    }
    if let [only] = what.files.as_slice()
        && is_stream(only)
    {
        return encrypt_stdin(to, key, check, unlock);
    }
    let mut plan = plan(what, to, Pick::Plain, |p| Ok(ops::default_encrypt_name(p)))?;
    if let (Some(tally), []) = (&plan.tally, plan.jobs.as_slice()) {
        return Ok(nothing_left("ENCRYPT", tally));
    }
    let (ek, dk, label) = enc_key(key, check, unlock, "Passphrase: ")?;
    let _guard = Cancellable::start();
    let work = |job: &Job| {
        watched(&job.source, |w| {
            ops::encrypt_file(&job.source, &job.dest, &ek, dk.as_ref(), w)
        })
    };
    if let Some(tally) = plan.tally.take() {
        let code = each("ENCRYPT", &plan, tally, to, |job| {
            work(job).map(|r| r.plaintext.bytes)
        })?;
        ui::row("KEY", &label, "");
        if dk.is_none() {
            unchecked_note();
        }
        return Ok(code);
    }
    for job in &plan.jobs {
        make_room(job, to)?;
        let r = work(job)?;
        ui::title("ENCRYPT", "");
        source_row(&job.source);
        new_file_rows(&job.dest, &label, &r);
    }
    Ok(0)
}

fn encrypt_stdin(
    to: &Whereto,
    key: &EncArgs,
    check: &CheckArgs,
    unlock: &UnlockArgs,
) -> Result<u8> {
    let Some(dest) = &to.output else {
        return Err(Error::Usage(
            "standard input has no name; give the new file one with -o".into(),
        ));
    };
    if std::io::stdin().is_terminal() {
        return Err(Error::Usage(
            "`-` reads what another program sends, and nothing is connected; name a file instead"
                .into(),
        ));
    }
    txn::ensure_absent(dest)?;
    let (ek, dk, label) = enc_key(key, check, unlock, "Passphrase: ")?;
    let _guard = Cancellable::start();
    let r = watched(Path::new("standard input"), |w| {
        ops::encrypt_stream(std::io::stdin().lock(), dest, &ek, dk.as_ref(), w)
    })?;
    ui::title("ENCRYPT", "");
    ui::row(
        "SOURCE",
        "standard input",
        "to its end; whether the other program finished well is not known here",
    );
    new_file_rows(dest, &label, &r);
    Ok(0)
}

fn decrypt(what: &What, to: &Whereto, key: &DecArgs, unlock: &UnlockArgs) -> Result<u8> {
    if to.output.as_deref().is_some_and(is_stream) {
        return decrypt_stdout(what, key, unlock);
    }
    let mut plan = plan(what, to, Pick::Age, ops::default_decrypt_name)?;
    if let (Some(tally), []) = (&plan.tally, plan.jobs.as_slice()) {
        return Ok(nothing_left("DECRYPT", tally));
    }
    if let (None, [job]) = (&plan.tally, plan.jobs.as_slice()) {
        inspect::precheck(&job.source)?;
    }
    let dk = dec_key(key, unlock, "Passphrase: ")?;
    let _guard = Cancellable::start();
    let work = |job: &Job| {
        watched(&job.source, |w| {
            ops::decrypt_file(&job.source, &job.dest, &dk, w)
        })
    };
    if let Some(tally) = plan.tally.take() {
        return each("DECRYPT", &plan, tally, to, |job| {
            work(job).map(|s| s.bytes)
        });
    }
    for job in &plan.jobs {
        make_room(job, to)?;
        let s = work(job)?;
        ui::title("DECRYPT", "");
        source_row(&job.source);
        ui::row(
            "OUTPUT",
            &job.dest.display().to_string(),
            &ui::bytes(s.bytes),
        );
        ui::row("KEY", key_label(&dk), "");
        ui::row("SHA256", &s.hex(), "");
        ui::ok("every chunk authenticated to the end before the file was published");
    }
    Ok(0)
}

/// Only the content goes to standard output; everything else is on standard error.
fn decrypt_stdout(what: &What, key: &DecArgs, unlock: &UnlockArgs) -> Result<u8> {
    let [file] = what.files.as_slice() else {
        return Err(Error::Usage("-o - works with one file".into()));
    };
    if std::io::stdout().is_terminal() {
        return Err(Error::Refused(
            "standard output is the terminal, and a file's content can hold codes that change it. \
             Send it to another program, or give a file with -o"
                .into(),
        ));
    }
    inspect::precheck(file)?;
    let dk = dec_key(key, unlock, "Passphrase: ")?;
    let _guard = Cancellable::start();
    watched(file, |w| {
        ops::decrypt_to(file, &dk, std::io::stdout().lock(), w)
    })?;
    Ok(0)
}

fn verify(
    what: &What,
    key: &DecArgs,
    unlock: &UnlockArgs,
    expect: Option<&str>,
    as_json: bool,
) -> Result<u8> {
    let expect = expect.map(ops::parse_sha256).transpose()?;
    let found = batch::find(&what.files, what.recursive, Pick::Age, None)?;
    if expect.is_some() && found.many {
        return Err(Error::Usage("--expect-sha256 is for one file".into()));
    }
    let one = (!found.many).then(|| &found.files[0].path);
    let header = one.map(|f| inspect::precheck(f)).transpose();
    // A single damaged file is known before any key is asked for.
    if !as_json && let Err(e) = header {
        return Err(e);
    }
    let dk = dec_key(key, unlock, "Passphrase: ")?;
    let _guard = Cancellable::start();
    let check = |path: &Path| {
        let s = watched(path, |w| ops::verify_file(path, &dk, w))?;
        match expect {
            Some(e) if e != s.sha256 => Err(Error::Decrypt(format!(
                "the content authenticated, but its SHA-256 ({}) is not the expected one",
                s.hex()
            ))),
            _ => Ok(s),
        }
    };
    if as_json {
        // The messages about folders go to standard error.
        let mut tally = Tally::new(&found);
        let mut list = Vec::new();
        for f in &found.files {
            let file = f.path.to_string_lossy();
            match check(&f.path) {
                Ok(s) => list.push(
                    json!({"file": file, "result": "ok", "bytes": s.bytes, "sha256": s.hex()}),
                ),
                Err(Error::Cancelled) => return Err(Error::Cancelled),
                Err(e) => {
                    let result = if matches!(e, Error::Decrypt(_)) {
                        tally.bad += 1;
                        "failed"
                    } else {
                        tally.failed += 1;
                        "not_checked"
                    };
                    list.push(json!({"file": file, "result": result, "why": e.to_string()}));
                }
            }
        }
        print_json(&list.into())?;
        return Ok(tally.code());
    }
    if let Some(path) = one {
        let s = check(path)?;
        ui::title("VERIFY", "");
        ui::row("FILE", &path.display().to_string(), "read only");
        let armored = matches!(header, Ok(Some(h)) if h.armored);
        ui::row(
            "FORMAT",
            "age v1",
            if armored { "ASCII armor" } else { "binary" },
        );
        ui::row("KEY", key_label(&dk), "opened the file key");
        ui::row(
            "CONTENT",
            &ui::bytes(s.bytes),
            &format!("sha256 {}", s.hex()),
        );
        if expect.is_some() {
            ui::ok("SHA-256 matches the expected value");
        }
        ui::ok("authentication passed for every chunk, through the end of the file");
        return Ok(0);
    }
    ui::title("VERIFY", &files(found.files.len()));
    let mut tally = Tally::new(&found);
    for f in &found.files {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        match check(&f.path) {
            Ok(s) => {
                tally.done += 1;
                tally.bytes += s.bytes;
                ui::ok(&format!("{}  ({})", shown(&f.path), ui::size(s.bytes)));
            }
            Err(Error::Cancelled) => return Err(Error::Cancelled),
            Err(e) => tally.fail(&f.path, &e),
        }
    }
    tally.show();
    Ok(tally.code())
}

fn print_json(value: &serde_json::Value) -> Result<()> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{value:#}")
        .and_then(|()| out.flush())
        .map_err(|e| Error::io("write the output", e))
}

fn look(what: &What, require_pq: bool, as_json: bool) -> Result<u8> {
    let found = batch::find(&what.files, what.recursive, Pick::Age, None)?;
    if !found.many && !as_json {
        let i = inspect::inspect(&found.files[0].path)?;
        show_header(&found.files[0].path, &i);
        if require_pq && !i.is_quantum_safe() {
            return Err(Error::Decrypt(
                "this file relies on a key that is not post-quantum".into(),
            ));
        }
        return Ok(0);
    }
    if !as_json {
        ui::title("INSPECT", "headers only, NOT authenticated");
    }
    let mut tally = Tally::new(&found);
    let mut list = Vec::new();
    let mut kinds = std::collections::BTreeMap::new();
    let (mut unsafe_files, mut stuck) = (0, 0);
    for f in &found.files {
        let i = match inspect::inspect(&f.path) {
            Ok(i) => i,
            Err(e) if as_json => {
                match e {
                    Error::Decrypt(_) => tally.bad += 1,
                    _ => tally.failed += 1,
                }
                list.push(json!({"file": f.path.to_string_lossy(), "why": e.to_string()}));
                continue;
            }
            Err(e) => {
                tally.fail(&f.path, &e);
                continue;
            }
        };
        let kind = i.protection();
        *kinds.entry(kind).or_insert(0usize) += 1;
        unsafe_files += usize::from(!i.is_quantum_safe());
        stuck += usize::from(!i.is_quantum_safe() && !i.can_be_moved());
        if as_json {
            list.push(json!({
                "file": f.path.to_string_lossy(),
                "size": i.file_len,
                "armored": i.header.armored,
                "protection": kind.replace([' ', '-'], "_"),
                "quantum_safe": i.is_quantum_safe(),
                "recipients": i.counts(),
                "content_size": i.estimated_plaintext,
            }));
        } else {
            ui::mark(i.is_quantum_safe(), kind, &shown(&f.path));
        }
    }
    if as_json {
        print_json(&list.into())?;
    } else {
        ui::rule();
        for (kind, n) in kinds {
            ui::row(&files(n), kind, "");
        }
        if tally.links > 0 {
            ui::row("LINKS", &tally.links.to_string(), "not followed");
        }
        if tally.bad + tally.failed > 0 {
            ui::fail(&format!("{} could not be read", tally.bad + tally.failed));
        }
        if unsafe_files > stuck {
            ui::warn(
                "whoever copies a file with a classic key today may open it once quantum computers can. \
                 `cryptlift rekey` gives it a post-quantum key; copies made before stay as they are",
            );
        }
        if stuck > 0 {
            ui::warn(&format!(
                "{} not post-quantum and made for keys CryptLift cannot open, such as SSH keys: \
                 decrypt with age, then encrypt here",
                files(stuck)
            ));
        }
    }
    if require_pq {
        tally.bad += unsafe_files;
    }
    Ok(tally.code())
}

fn show_header(file: &Path, i: &inspect::Inspection) {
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
    } else if !i.is_quantum_safe() {
        ui::row(
            "POLICY",
            "not post-quantum",
            if i.can_be_moved() {
                "`cryptlift rekey` gives the content a post-quantum key"
            } else {
                "CryptLift cannot open it; decrypt it with age, then encrypt it here"
            },
        );
    }
    ui::warn("anyone can write a header; run `cryptlift verify` with the key to prove the file");
}

fn rekey(
    what: &What,
    to: &Whereto,
    old: &DecArgs,
    new: &EncArgs,
    check: &CheckArgs,
    unlock: &UnlockArgs,
) -> Result<u8> {
    if to.output.is_none() && to.out_dir.is_none() {
        return Err(Error::Usage(
            "say where the new file goes, because the old one is kept: -o FILE or --out-dir FOLDER"
                .into(),
        ));
    }
    let mut plan = plan(what, to, Pick::Age, |p| Ok(p.to_path_buf()))?;
    if let (Some(tally), []) = (&plan.tally, plan.jobs.as_slice()) {
        return Ok(nothing_left("REKEY", tally));
    }
    if let (None, [job]) = (&plan.tally, plan.jobs.as_slice()) {
        inspect::precheck(&job.source)?;
    }
    let old_key = dec_key(old, unlock, "Old passphrase: ")?;
    let (ek, dk, label) = enc_key(new, check, unlock, "New passphrase: ")?;
    let _guard = Cancellable::start();
    let work = |job: &Job| {
        watched(&job.source, |w| {
            ops::rekey_file(&job.source, &job.dest, &old_key, &ek, dk.as_ref(), w)
        })
    };
    let kept = "the old files still open with the old key; delete them yourself once you are sure";
    if let Some(tally) = plan.tally.take() {
        let code = each("REKEY", &plan, tally, to, |job| {
            work(job).map(|r| r.plaintext.bytes)
        })?;
        ui::row("NEW KEY", &label, "");
        if dk.is_none() {
            unchecked_note();
        }
        ui::warn(kept);
        return Ok(code);
    }
    for job in &plan.jobs {
        make_room(job, to)?;
        let r = work(job)?;
        ui::title("REKEY", "same content, new key");
        ui::row(
            "SOURCE",
            &job.source.display().to_string(),
            "authenticated to its end; kept, unchanged",
        );
        new_file_rows(&job.dest, &label, &r);
        ui::warn(kept);
    }
    Ok(0)
}

fn keygen(output: &Path, passphrase: bool, passphrase_file: Option<&Path>) -> Result<u8> {
    txn::ensure_absent(output)?;
    let protect = if passphrase || passphrase_file.is_some() {
        let prompt = "Passphrase for the new identity: ";
        Some(new_passphrase(passphrase_file, prompt)?)
    } else {
        None
    };
    let public = ops::keygen(output, &now(), protect.as_ref())?;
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
    Ok(0)
}

fn recipient(identity: &Path, unlock: &UnlockArgs) -> Result<u8> {
    let (list, classic) = unlock.with(|u| keys::recipients_of(identity, u))?;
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
    Ok(0)
}

const INTEGRITY_UNKNOWN: &str = "old file integrity: UNKNOWN. ccrypt has no authentication, so a damaged .cpt gives wrong \
     bytes without an error. Check the content, or migrate the file again with --expect-sha256 if you have the hash";

#[allow(clippy::too_many_arguments)]
fn move_ccrypt(
    what: &What,
    to: &Whereto,
    key: &EncArgs,
    check: &CheckArgs,
    unlock: &UnlockArgs,
    ccrypt_key_file: Option<&Path>,
    ccrypt: Option<&Path>,
    expect_sha256: Option<&str>,
) -> Result<u8> {
    if cfg!(windows) {
        return Err(Error::Usage(
            "ccrypt migration is not supported on Windows in this version (not tested there); \
             run it on Linux or macOS"
                .into(),
        ));
    }
    let expect = expect_sha256.map(ops::parse_sha256).transpose()?;
    let mut plan = plan(what, to, Pick::Ccrypt, migrate::default_name)?;
    if expect.is_some() && plan.tally.is_some() {
        return Err(Error::Usage("--expect-sha256 is for one file".into()));
    }
    if let (Some(tally), []) = (&plan.tally, plan.jobs.as_slice()) {
        return Ok(nothing_left("MIGRATION", tally));
    }
    let cc = migrate::find(ccrypt)?;
    if !key.passphrase && key.passphrase_file.is_none() && check.check_identity.is_empty() {
        return Err(Error::Usage(
            "migration must prove the new file opens before it is published: add --check-identity \
             with the identity file of one recipient"
                .into(),
        ));
    }
    let legacy = match ccrypt_key_file {
        Some(f) => passphrase_file(f)?,
        None => keys::secret_from_terminal("Old ccrypt key: ", false, "--ccrypt-key-file")?,
    };
    let (ek, dk, label) = enc_key(key, check, unlock, "New passphrase: ")?;
    let dk = dk.expect("checked above: passphrase or --check-identity");
    let _guard = Cancellable::start();
    let work = |job: &Job| {
        watched(&job.source, |w| {
            migrate::migrate(&cc, &job.source, &job.dest, &legacy, &ek, &dk, expect, w)
        })
    };
    let ccrypt_row = || {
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
    };
    if let Some(tally) = plan.tally.take() {
        let code = each("MIGRATION", &plan, tally, to, |job| {
            work(job).map(|r| r.plaintext.bytes)
        })?;
        ui::row("KEY", &label, "each new file was read back and decrypted");
        ccrypt_row();
        ui::warn(INTEGRITY_UNKNOWN);
        return Ok(code);
    }
    for job in &plan.jobs {
        make_room(job, to)?;
        let r = work(job)?;
        ui::title("MIGRATION", "ccrypt to age");
        ui::row(
            "SOURCE",
            &job.source.display().to_string(),
            "original kept, unchanged",
        );
        ui::row(
            "TARGET",
            &job.dest.display().to_string(),
            &ui::bytes(r.ciphertext_len),
        );
        ui::row("KEY", &label, "");
        ccrypt_row();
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
            _ => ui::warn(INTEGRITY_UNKNOWN),
        }
    }
    Ok(0)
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
