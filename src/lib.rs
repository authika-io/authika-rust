//! Backend SDK for Authika.
//!
//! [`Client`] verifies sign-ins of one realm. [`Admin`] manages the records of one realm
//! in the local administration example. The `async` feature adds both for Tokio,
//! and the `axum` feature adds sign-in routes.
#![warn(clippy::all)]

#[cfg(all(doctest, feature = "axum"))]
#[doc = include_str!("../README.md")]
struct Readme;

mod admin;
#[cfg(feature = "async")]
pub mod asynchronous;
#[cfg(feature = "axum")]
pub mod axum;
mod contract;
mod expiring;
mod flow;
mod http;
mod keys;
mod login;
mod machine;
mod sender;

pub use admin::{Admin, AdminBuilder, AdminError, Entry, Page, Record, Records};
pub use contract::{SPEC_DIGEST, SPEC_VERSION};
pub use flow::{
    MemoryStore, Pending, SavedSession, Session, SignIn, SignInBuilder, Start, TransactionStore,
};
pub use login::{Client, ClientBuilder, Error, Identity, Login};
pub use machine::{Inspection, Inspector, ServiceTokens};

#[cfg(test)]
mod tests;
