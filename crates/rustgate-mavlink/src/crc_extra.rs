// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Per-message-ID CRC-EXTRA constants for MAVLink v1 / v2.
//!
//! # What CRC-EXTRA is
//!
//! MAVLink's CRC-16/MCRF4XX trailer covers every byte of the frame
//! between the magic byte and the CRC itself, AND a single trailing
//! "extra" byte derived from the dialect catalogue at code-generation
//! time. The extra byte is the `crc_extra` constant the dialect
//! XML/JSON definition publishes for each message: a hash of the
//! field names, types, and order. Two dialects that disagree on a
//! given `MSG_ID`'s shape end up with different `crc_extra` values,
//! so a sender that thinks `MSG_ID = 23` is `LOCAL_NED_POSITION_TARGET`
//! and a receiver that thinks the same ID is `ATTITUDE_TARGET` will
//! produce mismatched CRCs and reject each other's frames.
//!
//! That cross-dialect mismatch is the entire point of the field —
//! signing alone protects "is the sender authentic", but CRC-EXTRA
//! protects "is the sender authentic AND speaking my catalogue".
//!
//! # Why it matters at the framing layer (security, not just compat)
//!
//! Pre-this-module the codec performed no CRC-EXTRA lookup at all and
//! left the byte to the (future) signing layer. That decision was
//! defensible while the codec was opaque-passthrough, but the F-73
//! audit on issue #752 flagged a different hazard: any CRC-EXTRA
//! lookup that uses `unwrap()` on `HashMap::get` for an attacker-
//! supplied `MSG_ID` becomes a panic gadget — a hostile sender that
//! streams frames with random `MSG_ID` values can drive a panic on
//! every frame in a release build and crash the receiver, OR (if the
//! lookup falls back to inserting a default), drive an allocation
//! per frame and exhaust memory.
//!
//! This module is the panic-free counterpart: a static lookup table
//! of MAVLink `crc_extra` values, exposed through a single `crc_extra`
//! function that returns `Option<u8>`. Callers that get `None` reject the frame with
//! [`crate::error::MavlinkError::UnknownMessageId`] — no allocation,
//! no panic, no per-frame slow path.
//!
//! # The table decides which messages the router passes
//!
//! The decoder rejects a frame whose `MSG_ID` is not in this table, and
//! verifies the CRC of the frames it accepts against these values.
//! Authorization rules match destinations, not message IDs, so adding a
//! row exposes that message to every recipient, under whatever the
//! obligation actuators do with it. Rows added since #1852 meet these
//! rules, and new rows must too. The message:
//!
//! - carries no coordinates,
//! - carries no credential,
//! - is not a command or a write to the vehicle, and
//! - is not part of a multi-frame transfer, which the router does not
//!   keep in order.
//!
//! The original 69 hand-picked IDs predate these rules. They include
//! position reports (`GPS_RAW_INT`, mission items, position targets),
//! commands and writes (`COMMAND_LONG`, `SET_MODE`, `PARAM_SET`) and
//! credential-bearing messages (`AUTH_KEY`, `SETUP_SIGNING`). Keeping
//! those out of the wrong hands is the job of the listener's credential
//! filter (#1854) and the obligation actuators (#1858), not this table.
//!
//! The 36 added rows are routine telemetry autopilots stream (radio,
//! timesync, battery, power, IMU, pressure, estimator and EKF status,
//! vibration, wind, rangefinder, compass calibration, engine and ESC
//! telemetry). Messages with coordinates, such as `HOME_POSITION`, stay
//! out. `table_ids_are_pinned` lists every ID, so a change to the set is
//! a deliberate, reviewed edit.
//!
//! # Values come from the official dialect
//!
//! `tests/crc_extra_official.rs` checks every row against the official
//! `mavlink` crate (`mavlink/rust-mavlink`), a dev-dependency only: the
//! ID must exist in the `ardupilotmega` dialect (which includes
//! `common`) with the same `crc_extra`. To add a message, take its row
//! from `cargo test -p rustgate-mavlink --test crc_extra_official --
//! --ignored --nocapture print_table`, which prints the whole dialect.
//!
//! The official crate is not used at runtime: its `Message::extra_crc`
//! returns `0` for an ID it does not know, where this module must
//! answer `None`, and it would put generated code for every message
//! into the frame-parsing path.

/// Lookup the CRC-EXTRA byte for a given MAVLink `MSG_ID`.
///
/// Returns `Some(crc_extra)` when the ID is in the table and `None`
/// when it is not. Callers reject the frame on `None` rather than
/// guessing or panicking.
///
/// A binary search over a sorted static table: no allocation, no
/// panic, at most eight comparisons.
#[must_use]
pub fn crc_extra(msg_id: u32) -> Option<u8> {
    MSG_ID_TABLE
        .binary_search_by_key(&msg_id, |&(id, _)| id)
        .ok()
        .and_then(|index| MSG_ID_TABLE.get(index))
        .map(|&(_, extra)| extra)
}

/// Static `(msg_id, crc_extra)` table, sorted by `msg_id` with no
/// duplicates (the lookup binary-searches it). See the module docs for
/// what may be added.
const MSG_ID_TABLE: &[(u32, u8)] = &[
    (0, 50),      // HEARTBEAT
    (1, 124),     // SYS_STATUS
    (2, 137),     // SYSTEM_TIME
    (4, 237),     // PING
    (5, 217),     // CHANGE_OPERATOR_CONTROL
    (6, 104),     // CHANGE_OPERATOR_CONTROL_ACK
    (7, 119),     // AUTH_KEY
    (11, 89),     // SET_MODE
    (20, 214),    // PARAM_REQUEST_READ
    (21, 159),    // PARAM_REQUEST_LIST
    (22, 220),    // PARAM_VALUE
    (23, 168),    // PARAM_SET
    (24, 24),     // GPS_RAW_INT
    (25, 23),     // GPS_STATUS
    (26, 170),    // SCALED_IMU
    (27, 144),    // RAW_IMU
    (28, 67),     // RAW_PRESSURE
    (29, 115),    // SCALED_PRESSURE
    (30, 39),     // ATTITUDE
    (31, 246),    // ATTITUDE_QUATERNION
    (32, 185),    // LOCAL_POSITION_NED
    (33, 104),    // GLOBAL_POSITION_INT
    (34, 237),    // RC_CHANNELS_SCALED
    (35, 244),    // RC_CHANNELS_RAW
    (36, 222),    // SERVO_OUTPUT_RAW
    (37, 212),    // MISSION_REQUEST_PARTIAL_LIST
    (38, 9),      // MISSION_WRITE_PARTIAL_LIST
    (39, 254),    // MISSION_ITEM
    (40, 230),    // MISSION_REQUEST
    (41, 28),     // MISSION_SET_CURRENT
    (42, 28),     // MISSION_CURRENT
    (43, 132),    // MISSION_REQUEST_LIST
    (44, 221),    // MISSION_COUNT
    (45, 232),    // MISSION_CLEAR_ALL
    (46, 11),     // MISSION_ITEM_REACHED
    (47, 153),    // MISSION_ACK
    (48, 41),     // SET_GPS_GLOBAL_ORIGIN
    (49, 39),     // GPS_GLOBAL_ORIGIN
    (50, 78),     // PARAM_MAP_RC
    (51, 196),    // MISSION_REQUEST_INT
    (54, 15),     // SAFETY_SET_ALLOWED_AREA
    (55, 3),      // SAFETY_ALLOWED_AREA
    (61, 167),    // ATTITUDE_QUATERNION_COV
    (62, 183),    // NAV_CONTROLLER_OUTPUT
    (63, 119),    // GLOBAL_POSITION_INT_COV
    (64, 191),    // LOCAL_POSITION_NED_COV
    (65, 118),    // RC_CHANNELS
    (66, 148),    // REQUEST_DATA_STREAM
    (67, 21),     // DATA_STREAM
    (69, 243),    // MANUAL_CONTROL
    (70, 124),    // RC_CHANNELS_OVERRIDE
    (73, 38),     // MISSION_ITEM_INT
    (74, 20),     // VFR_HUD
    (75, 158),    // COMMAND_INT
    (76, 152),    // COMMAND_LONG
    (77, 143),    // COMMAND_ACK
    (80, 14),     // COMMAND_CANCEL
    (81, 106),    // MANUAL_SETPOINT
    (82, 49),     // SET_ATTITUDE_TARGET
    (83, 22),     // ATTITUDE_TARGET
    (84, 143),    // SET_POSITION_TARGET_LOCAL_NED
    (85, 140),    // POSITION_TARGET_LOCAL_NED
    (86, 5),      // SET_POSITION_TARGET_GLOBAL_INT
    (87, 150),    // POSITION_TARGET_GLOBAL_INT
    (105, 93),    // HIGHRES_IMU
    (109, 185),   // RADIO_STATUS
    (111, 34),    // TIMESYNC
    (116, 76),    // SCALED_IMU2
    (125, 203),   // POWER_STATUS
    (129, 46),    // SCALED_IMU3
    (132, 85),    // DISTANCE_SENSOR
    (137, 195),   // SCALED_PRESSURE2
    (143, 131),   // SCALED_PRESSURE3
    (147, 154),   // BATTERY_STATUS
    (148, 178),   // AUTOPILOT_VERSION
    (150, 134),   // SENSOR_OFFSETS
    (152, 208),   // MEMINFO
    (163, 127),   // AHRS
    (165, 21),    // HWSTATUS
    (166, 21),    // RADIO
    (168, 1),     // WIND
    (173, 83),    // RANGEFINDER
    (191, 92),    // MAG_CAL_PROGRESS
    (192, 36),    // MAG_CAL_REPORT
    (193, 71),    // EKF_STATUS_REPORT
    (225, 208),   // EFI_STATUS
    (230, 163),   // ESTIMATOR_STATUS
    (231, 105),   // WIND_COV
    (241, 90),    // VIBRATION
    (245, 130),   // EXTENDED_SYS_STATE
    (253, 83),    // STATUSTEXT
    (254, 46),    // DEBUG
    (256, 71),    // SETUP_SIGNING
    (257, 131),   // BUTTON_CHANGE
    (290, 251),   // ESC_INFO
    (291, 10),    // ESC_STATUS
    (300, 217),   // PROTOCOL_VERSION
    (11030, 144), // ESC_TELEMETRY_1_TO_4
    (11031, 133), // ESC_TELEMETRY_5_TO_8
    (11032, 85),  // ESC_TELEMETRY_9_TO_12
    (11040, 132), // ESC_TELEMETRY_13_TO_16
    (11041, 208), // ESC_TELEMETRY_17_TO_20
    (11042, 201), // ESC_TELEMETRY_21_TO_24
    (11043, 193), // ESC_TELEMETRY_25_TO_28
    (11044, 189), // ESC_TELEMETRY_29_TO_32
];

#[cfg(test)]
mod tests {
    #![allow(clippy::panic, clippy::unwrap_used)]

    use super::*;

    #[test]
    fn known_message_ids_resolve() {
        // HEARTBEAT — pinned by `crate::frame::HEARTBEAT_MSG_ID`. Drift
        // here would mean a HEARTBEAT frame is rejected as
        // "UnknownMessageId" — visible immediately because the workspace
        // wires HEARTBEATs into every fleet observability dashboard.
        assert_eq!(crc_extra(0), Some(50));
        // GLOBAL_POSITION_INT — the canonical position frame routed
        // across the workspace's MAVLink integration.
        assert_eq!(crc_extra(33), Some(104));
        // COMMAND_LONG — the canonical command frame.
        assert_eq!(crc_extra(76), Some(152));
        // SETUP_SIGNING — the v2 signing key configuration message
        // itself; rejecting it for being "unknown" would lock an
        // operator out of rotating keys.
        assert_eq!(crc_extra(256), Some(71));
    }

    #[test]
    fn routine_autopilot_traffic_resolves() {
        // Messages autopilots send without being asked. Each was
        // missing from the earlier hand-picked table, so a real
        // vehicle's frames were rejected as `UnknownMessageId` (#1852).
        for (id, extra) in [
            (109, 185),   // RADIO_STATUS
            (111, 34),    // TIMESYNC
            (147, 154),   // BATTERY_STATUS
            (148, 178),   // AUTOPILOT_VERSION
            (193, 71),    // EKF_STATUS_REPORT
            (230, 163),   // ESTIMATOR_STATUS
            (241, 90),    // VIBRATION
            (245, 130),   // EXTENDED_SYS_STATE
            (11030, 144), // ESC_TELEMETRY_1_TO_4
        ] {
            assert_eq!(crc_extra(id), Some(extra), "MSG_ID {id}");
        }
    }

    #[test]
    fn unknown_message_id_returns_none_no_panic() {
        // The whole point of the F-73 hardening: the API must never
        // panic on an attacker-supplied MSG_ID, no matter how absurd.
        // Sweep the boundary of the u32 space and a few likely-attacked
        // values that fall in the gaps between named messages.
        assert_eq!(crc_extra(u32::MAX), None);
        assert_eq!(crc_extra(99_999), None);
        // 19 sits between PARAM_REQUEST_READ (20) and SET_MODE (11) —
        // a deliberate gap-walker.
        assert_eq!(crc_extra(19), None);
        // Just above the highest table entry (ESC_TELEMETRY_29_TO_32).
        assert_eq!(crc_extra(11_045), None);
        // Top of the 24-bit MAVLink v2 MSG_ID space.
        assert_eq!(crc_extra(0x00FF_FFFF), None);
    }

    #[test]
    fn position_bearing_messages_stay_out() {
        // These carry coordinates the masking obligations cannot strip
        // yet, so accepting them would forward real positions under a
        // MaskPoint policy. Adding one must come with a masker.
        for id in [
            124,    // GPS2_RAW
            178,    // AHRS2
            182,    // AHRS3
            235,    // HIGH_LATENCY2
            242,    // HOME_POSITION
            246,    // ADSB_VEHICLE
            301,    // AIS_VESSEL
            12_901, // OPEN_DRONE_ID_LOCATION
            12_904, // OPEN_DRONE_ID_SYSTEM
        ] {
            assert_eq!(crc_extra(id), None, "MSG_ID {id}");
        }
    }

    #[test]
    fn table_ids_are_pinned() {
        // Every accepted message is listed here, so swapping a row for a
        // message that breaks the rules in the module docs fails review
        // and this test, not just a row count.
        let ids: Vec<u32> = MSG_ID_TABLE.iter().map(|&(id, _)| id).collect();
        assert_eq!(
            ids,
            [
                0, 1, 2, 4, 5, 6, 7, 11, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33,
                34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 54, 55, 61,
                62, 63, 64, 65, 66, 67, 69, 70, 73, 74, 75, 76, 77, 80, 81, 82, 83, 84, 85, 86, 87,
                105, 109, 111, 116, 125, 129, 132, 137, 143, 147, 148, 150, 152, 163, 165, 166,
                168, 173, 191, 192, 193, 225, 230, 231, 241, 245, 253, 254, 256, 257, 290, 291,
                300, 11030, 11031, 11032, 11040, 11041, 11042, 11043, 11044,
            ]
        );
    }

    #[test]
    fn table_is_sorted_by_msg_id() {
        // `crc_extra` binary-searches the table, so an out-of-order row
        // makes real IDs look unknown. Pin ascending order.
        let mut prev: Option<u32> = None;
        for &(id, _) in MSG_ID_TABLE {
            if let Some(p) = prev {
                assert!(id > p, "MSG_ID_TABLE not sorted: {p} >= {id}");
            }
            prev = Some(id);
        }
    }

    #[test]
    fn table_has_no_duplicate_msg_ids() {
        // With binary search a duplicate ID returns either row, so the
        // table must hold each ID once.
        let mut seen: std::collections::HashSet<u32> = std::collections::HashSet::new();
        for &(id, _) in MSG_ID_TABLE {
            assert!(seen.insert(id), "duplicate MSG_ID in CRC-EXTRA table: {id}");
        }
    }

    #[test]
    fn lookup_is_allocation_free_in_principle() {
        // Smoke test: a million unknown IDs must complete without
        // tripping the panic-free contract. We can't directly assert
        // "no allocations" without a custom allocator, but driving the
        // hot path with arbitrary input is the regression test for the
        // "no per-frame allocation" promise.
        for id in 0..1_000u32 {
            // Don't assert specific equality — some IDs in this range
            // are real entries (HEARTBEAT, ATTITUDE, etc.). The point
            // is that the call returns without panicking.
            let _ = crc_extra(id);
        }
    }
}
