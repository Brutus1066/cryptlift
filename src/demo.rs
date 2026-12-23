//! `cryptlift demo`: a full round with made-up data in a temporary folder that is
//! removed afterwards. Uses the same functions as the real commands.

use std::fs;
use std::path::Path;

use cryptlift::backend::{DecKey, EncKey};
use cryptlift::error::{Error, Result};
use cryptlift::{inspect, keys, ops, ui};

const SAMPLE: &str = "Quarterly report (made-up demo data).\n";

pub fn run(now: &str) -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::io("create a temporary folder", e))?;
    let d = dir.path();
    let identity = d.join("identity.agekey");
    let source = d.join("report.txt");
    let sealed = d.join("report.txt.age");
    let never = |_: ops::Step, _: u64| false;

    let public = ops::keygen(&identity, now, None)?;
    let data = SAMPLE.repeat(2000);
    fs::write(&source, &data).map_err(|e| Error::io_path("write", &source, e))?;

    let ek = EncKey::Recipients(vec![keys::parse_recipient(&public).map_err(Error::Usage)?]);
    let no_passphrase = &mut |_: &Path| Err(Error::Usage("the demo key has no passphrase".into()));
    let dk = DecKey::Identities(
        keys::load_identities(std::slice::from_ref(&identity), no_passphrase)?.list,
    );

    ui::title(
        "DEMO",
        "made-up data, in a temporary folder that is removed afterwards",
    );
    let r = ops::encrypt_file(&source, &sealed, &ek, Some(&dk), &never)?;
    ui::row(
        "KEYGEN",
        "new post-quantum identity",
        &format!("{}...", &public[..28]),
    );
    ui::row(
        "ENCRYPT",
        "report.txt  ->  report.txt.age",
        &format!(
            "{} in, {} out, decrypted again before publishing",
            ui::bytes(r.plaintext.bytes),
            ui::bytes(r.ciphertext_len)
        ),
    );

    let i = inspect::inspect(&sealed)?;
    ui::row(
        "INSPECT",
        "mlkem768x25519",
        if i.all_post_quantum() {
            "header claims post-quantum recipients only"
        } else {
            "header only, not authenticated"
        },
    );

    let s = ops::verify_file(&sealed, &dk, &never)?;
    ui::row(
        "VERIFY",
        "authentication passed",
        &format!("sha256 {}", s.hex()),
    );

    let new_identity = d.join("new.agekey");
    let new_public = ops::keygen(&new_identity, now, None)?;
    let new_ek = EncKey::Recipients(vec![
        keys::parse_recipient(&new_public).map_err(Error::Usage)?,
    ]);
    let new_dk = DecKey::Identities(keys::load_identities(&[new_identity], no_passphrase)?.list);
    let moved = d.join("new.age");
    let m = ops::rekey_file(&sealed, &moved, &dk, &new_ek, Some(&new_dk), &never)?;
    if m.plaintext != s || ops::verify_file(&moved, &dk, &never).is_ok() {
        return Err(Error::Refused("demo: the key was not changed".into()));
    }
    ui::row(
        "REKEY",
        "same content, new key",
        "the old key does not open the new file; the old file is kept",
    );

    let again = ops::encrypt_file(&source, &sealed, &ek, None, &never);
    if let Err(Error::Refused(_)) = again {
        ui::row("OVERWRITE", "refused", "an existing file is never replaced");
    } else {
        return Err(Error::Refused(
            "demo: an existing file was not refused".into(),
        ));
    }

    let mut damaged = fs::read(&sealed).map_err(|e| Error::io_path("read", &sealed, e))?;
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    let bad = d.join("damaged.age");
    fs::write(&bad, damaged).map_err(|e| Error::io_path("write", &bad, e))?;
    let out = d.join("damaged.txt");
    match ops::decrypt_file(&bad, &out, &dk, &never) {
        Err(Error::Decrypt(why)) if !out.exists() => {
            ui::row(
                "DAMAGED",
                "one bit changed: rejected, no file written",
                &why,
            );
        }
        _ => {
            return Err(Error::Refused(
                "demo: a damaged file was not rejected".into(),
            ));
        }
    }
    println!();
    ui::ok("done; the temporary folder and its demo key are removed");
    Ok(())
}
