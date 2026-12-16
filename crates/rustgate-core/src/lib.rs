// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Shared types and utilities for the rustgate workspace.
//!
//! This crate provides the foundational types used across all rustgate crates:
//! [`identity::Identity`] for client authentication, [`message::RoutableMessage`]
//! for the internal message envelope, [`error`] types, [`audit`] logging, and
//! [`protocol`] framing definitions. No crate in the workspace depends on
//! anything above `rustgate-core`.
//!
//! # Error handling
//!
//! [`error::RustgateError`] is the boundary aggregator wrapping
//! [`error::TransportError`] / [`error::ConfigError`] / [`std::io::Error`].
//! It is the return type used inside the `rustgate-core` /
//! `rustgate-transport` / `rustgate-websocket` slice via the
//! [`error::Result`] alias. Other library crates (`rustgate-http`,
//! `rustgate-mqtt`, `rustgate-enrollment`, `rustgate-mavlink`,
//! `rustgate-stanag4586`, `rustgate-asterix`, `rustgate-cot`,
//! `rustgate-authz`, `rustgate-proto`, `rustgate-client`) define their
//! own typed `*Error` enums — [`error::RustgateError`] is **not**
//! automatically constructed from those per-crate types. Binary callers
//! in `rustgate-server` propagate every error via `?` and surface them
//! through `anyhow::Error` at the orchestration layer.

pub mod air_gap;
pub mod audit;
pub mod b64;
pub mod callbacks;
pub mod classification;
pub mod codec;
pub mod config;
pub mod constants;
pub mod crypto;
pub mod egress;
pub mod entity;
pub mod error;
pub mod identity;
pub mod masking;
pub mod message;
pub mod net;
pub mod peer_id;
#[cfg(feature = "pem")]
pub mod pem;
pub mod protocol;
pub mod revocation;
pub mod sanitize;
pub mod secrets;
pub mod tasks;
pub mod temp_files;
#[cfg(feature = "tls-provider")]
pub mod tls_provider;
pub mod traceparent;
pub mod url;

pub use crypto::{HmacError, hmac_sha256_tag, hmac_sha256_verify};
pub use identity::AttrValue;
pub use masking::hash_cn;
pub use peer_id::{PeerId, ServerName};
pub use sanitize::sanitize_for_log;
pub use secrets::{SecretFileError, SecretFileOpts, read_secret_file};
pub use traceparent::{MAX_TRACESTATE_BYTES, ParseTraceparentError, TraceContext};
