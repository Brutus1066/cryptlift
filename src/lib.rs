//! CryptLift: careful file encryption on top of the `age` crate.
//!
//! All cryptography comes from `age` (format: <https://c2sp.org/age>). CryptLift
//! adds the file handling around it: no overwrites, private temporary output,
//! publishing only after success, a self-check, and bounded header parsing.

pub mod backend;
pub mod batch;
pub mod error;
pub mod inspect;
pub mod keys;
pub mod migrate;
pub mod ops;
pub mod txn;
pub mod ui;
