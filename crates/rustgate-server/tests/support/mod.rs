// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Helpers for the tests that run the `rustgate` binary.
//!
//! These tests start the server on port 0 and read the port the OS gave it
//! from the server's log. Picking a free port first, releasing it and
//! passing it on would let a test running in parallel bind it in between,
//! and the client would then reach that test's server instead.
//!
//! The "listening" lines are info-level and the binary's log filter comes
//! from `RUST_LOG`, so every test using [`bound_port`] must start the binary
//! with `.env("RUST_LOG", "info")`. Without it, running the suite with
//! `RUST_LOG=warn` (or any level above info) exported hides the line and
//! `bound_port` times out.

use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};

/// The port a running server logged with `message`, such as `"listening"`
/// for the main listener or `"enrollment server listening"`. Waits up to
/// 20 s for the line, then fails with the log.
pub async fn bound_port(log: &Path, message: &str) -> u16 {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let text = std::fs::read_to_string(log).unwrap_or_default();
        if let Some(addr) = bound_addr(&text, message) {
            return addr.port();
        }
        assert!(
            Instant::now() < deadline,
            "server never logged {message:?} with its address; log:\n{text}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The `addr` field of the first JSON log line whose message is `message`.
fn bound_addr(log: &str, message: &str) -> Option<SocketAddr> {
    log.lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|event| event["fields"]["message"] == message)
        .and_then(|event| event["fields"]["addr"].as_str()?.parse().ok())
}
