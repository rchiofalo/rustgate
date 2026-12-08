// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Checks `rustgate_mavlink::crc_extra` against the official MAVLink
//! dialect definitions (the `mavlink` crate, a dev-dependency only).
//!
//! The production table is a static, reviewed subset of the
//! `ardupilotmega` dialect: it decides which message types the router
//! passes, so it deliberately leaves messages out (see the `crc_extra`
//! module docs). This test keeps every row honest: each ID must exist in
//! the official dialect with the same `crc_extra`. A `mavlink` update
//! that changes a message fails here with the row to fix.

use mavlink::Message;
use mavlink::dialects::ardupilotmega::MavMessage;

/// Highest MAVLink v2 message ID (24 bits on the wire).
const MAX_MSG_ID: u32 = 0x00FF_FFFF;

/// The official dialect's `crc_extra` for `id`, or `None` if the
/// dialect has no such message. `MavMessage::extra_crc` alone returns
/// `0` for unknown IDs, so membership is checked first.
fn official(id: u32) -> Option<(u8, &'static str)> {
    MavMessage::default_message_from_id(id).map(|m| (MavMessage::extra_crc(id), m.message_name()))
}

#[test]
fn every_row_matches_the_official_dialect() {
    let mut problems = Vec::new();
    let mut rows = 0usize;
    for id in 0..=MAX_MSG_ID {
        let Some(ours) = rustgate_mavlink::crc_extra(id) else {
            continue;
        };
        rows += 1;
        match official(id) {
            Some((theirs, _)) if theirs == ours => {}
            Some((theirs, name)) => {
                problems.push(format!(
                    "change: ({id}, {theirs}), // {name} (table has {ours})"
                ));
            }
            None => problems.push(format!(
                "remove: ({id}, {ours}) is not in the official dialect"
            )),
        }
    }
    assert!(
        problems.is_empty(),
        "crc_extra.rs MSG_ID_TABLE differs from the official ardupilotmega dialect:\n{}",
        problems.join("\n")
    );
    assert!(rows > 0, "the table resolved no message IDs");
}

/// Prints every message of the official dialect in `crc_extra.rs`
/// format, for picking rows to add.
#[test]
#[ignore = "generator, run by hand"]
fn print_table() {
    for id in 0..=MAX_MSG_ID {
        if let Some((extra, name)) = official(id) {
            println!("    ({id}, {extra}), // {name}");
        }
    }
}
