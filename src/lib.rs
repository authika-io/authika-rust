//! Client for Authika's synthetic loopback issuer and administration example.
//!
//! [`Client`] verifies sign-ins and [`Admin`] manages the records of one realm.
//! Both are limited to fictional identities on the local machine.
#![warn(clippy::all)]

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;

mod admin;
mod contract;
mod http;
mod keys;
mod login;

pub use admin::{Admin, AdminError, Entry, Page, Record, Records};
pub use contract::{SPEC_DIGEST, SPEC_VERSION};
pub use login::{Client, Error, Identity, Login};

#[cfg(test)]
mod tests;
