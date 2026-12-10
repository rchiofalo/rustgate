// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

#![no_main]
#![allow(clippy::panic, clippy::unwrap_used)]

//! Fuzz the obligation application pipeline.
//!
//! `rustgate_router::obligations::apply_obligations` takes an
//! authz decision's obligation list and mutates the outbound
//! [`RoutableMessage`] in place: [`Obligation::MaskPoint`] zeros the
//! CoT coordinates via `strip_coordinates` (with fail-closed recovery
//! for XML-intent malformed input), [`Obligation::MaskPayload`]
//! replaces the body entirely, and the audit-only variants
//! (`TagClassified`, `AuditExtended`) are no-ops at the data plane.
//!
//! The fuzzer exercises:
//!
//! - arbitrary [`RoutableMessage`] shapes — the `Arbitrary` impl in
//!   `rustgate-core` (behind the `fuzz` feature) generates identities
//!   with random CNs, all four `Destination` variants, every
//!   `MessageType`, and payloads up to 1 KiB of random bytes.
//! - arbitrary obligation lists of length 0..=8 — mapping fuzz bytes
//!   onto the eight concrete `Obligation` variants. Empty and
//!   repeated-same-variant lists are both in scope.
//! - the MAVLink obligation path (ADR 0040), by relabelling half the
//!   inputs with `source_protocol = "mavlink"`.
//! - the `MaskPoint` → CoT parse path in aggregate: the XML-intent
//!   fast-path is triggered by any payload starting with `<` after
//!   whitespace, which the `Arbitrary` impl will produce occasionally.
//!
//! This target complements `cot_mask_strip_coordinates.rs`: that one
//! exercises the masker on raw bytes, this one drives it through the
//! same dispatch wrapper the router uses on every per-recipient copy.
//!
//! A safety invariant this target enforces via assertion: after
//! `apply_obligations` runs with `MaskPayload` anywhere in the list,
//! the payload **must** be empty. A regression that skipped
//! `MaskPayload` because a preceding obligation succeeded first would
//! leak the original body to a recipient whose decision carried the
//! strongest masking flag.

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use rustgate_authz::Obligation;
use rustgate_core::message::RoutableMessage;
use rustgate_router::obligations::{ObligationError, UnknownObligationPolicy, apply_obligations};

/// Fuzz input envelope: a `RoutableMessage` plus raw bytes that are
/// mapped to an obligation list. Using `Vec<u8>` (rather than
/// `Vec<ObligationIndex>`) keeps the `arbitrary` surface stable against
/// future `Obligation` variant additions — adding a variant just widens
/// the modulo. Each byte maps to one of the eight concrete variants.
#[derive(Debug, Arbitrary)]
struct Input {
    msg: RoutableMessage,
    obligation_bytes: Vec<u8>,
}

fn map_obligation(byte: u8) -> Obligation {
    // `Obligation` is `#[non_exhaustive]` — stale-transport vs.
    // new-policy skew exercises the `other => …` arm in
    // `apply_obligations`, but we cannot *construct* a future variant
    // from this side of the boundary. Every variant reachable by normal
    // policy evaluation is covered.
    match byte % 8 {
        0 => Obligation::MaskPoint,
        1 => Obligation::MaskPayload,
        2 => Obligation::TagClassified,
        3 => Obligation::AuditExtended,
        4 => Obligation::MaskCommand,
        5 => Obligation::StripPii,
        6 => Obligation::DegradePosition {
            precision_meters: 1000,
        },
        _ => Obligation::InjectMarking {
            marking: "//TEST".to_string(),
        },
    }
}

fuzz_target!(|input: Input| {
    let Input {
        mut msg,
        obligation_bytes,
    } = input;

    // Cap the obligation list at 8 entries. Real policies emit at most
    // a handful; an unbounded list would burn fuzzer cycles on
    // `apply_obligations`'s loop without exercising new code paths.
    let obligations: Vec<Obligation> = obligation_bytes
        .iter()
        .take(8)
        .map(|b| map_obligation(*b))
        .collect();

    // `Metadata::arbitrary` never picks "mavlink", so route half the
    // inputs through the MAVLink obligation path (ADR 0040) explicitly.
    if obligation_bytes.first().is_some_and(|b| b & 0x80 != 0) {
        msg.metadata.source_protocol = "mavlink".to_string();
    }
    let is_mavlink = msg.metadata.source_protocol == "mavlink";
    let has_mask_payload = obligations.contains(&Obligation::MaskPayload);

    // Known variants only, so the only error is a MAVLink frame an
    // obligation withholds (ADR 0040). Anything else guards against a
    // known variant accidentally returning Err.
    let result = apply_obligations(
        &mut msg,
        &obligations,
        UnknownObligationPolicy::FailClosed,
    );
    match result {
        Ok(()) => {}
        Err(ObligationError::Withheld { .. }) if is_mavlink => return,
        Err(e) => panic!("apply_obligations returned Err for a known-variant-only list: {e:?}"),
    }

    // Invariant: `MaskPayload` is the strongest masking obligation. If it
    // appears anywhere in the list, the delivered payload is empty, or
    // for MAVLink the zeroed v1 HEARTBEAT placeholder (17 bytes, MSG_ID
    // 0). A regression that short-circuited on `MaskPoint` (or skipped
    // `MaskPayload` after `MaskPoint` succeeded) would leak the body.
    if has_mask_payload {
        if is_mavlink {
            assert!(
                msg.payload.len() == 17 && msg.payload[0] == 0xFE && msg.payload[5] == 0,
                "MaskPayload on MAVLink left a non-HEARTBEAT payload: {:?}",
                msg.payload
            );
            assert!(
                msg.payload[6..15].iter().all(|&b| b == 0),
                "MaskPayload placeholder carries payload bytes"
            );
        } else {
            assert!(
                msg.payload.is_empty(),
                "MaskPayload left non-empty payload of {} bytes",
                msg.payload.len()
            );
        }
    }
});
