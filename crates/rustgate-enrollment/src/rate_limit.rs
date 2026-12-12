// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! The callback the signing endpoints fire when the per-IP rate limiter
//! refuses a request. Re-exported as `server::RateLimitCallback`.

rustgate_core::on_callback!(
    /// Callback fired when a CSR signing request is rejected by the
    /// per-IP rate limiter. Wired by the server binary to a Prometheus
    /// counter; left unset in tests and embedders that do not need it.
    pub RateLimitCallback
);
