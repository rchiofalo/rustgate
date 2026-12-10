// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! MAVLink-specific actuators for the authz obligation chain (ADR 0020 §7).
//!
//! The router's Policy Enforcement Point applies authz obligations to a
//! message before egress. For CoT/XML payloads the redaction obligations
//! (`MaskPoint`, `MaskPayload`) are actuated by `rustgate-cot`; for
//! MAVLink frames they are actuated here, on the binary wire form:
//!
//! - **`MaskPoint`** → [`mask_position`] zeroes the position, altitude,
//!   velocity and heading fields of a `GLOBAL_POSITION_INT` (MSG_ID 33)
//!   frame. The router withholds any other frame that
//!   [`carries_position`] (ADR 0040).
//! - **`MaskPayload`** → [`mask_as_heartbeat`] replaces the frame with a
//!   benign zeroed `HEARTBEAT` (MSG_ID 0), preserving only the system /
//!   component IDs so the recipient still sees a live-but-contentless
//!   presence ping.
//! - **`MaskCommand`** (new in ADR 0020) → the PEP withholds frames that
//!   [`is_command_frame`] classifies as commands or vehicle input.
//! - **`DegradePosition`** and **`StripPii`** → the PEP uses
//!   [`carries_position`] and [`carries_identity`] to withhold frames it
//!   cannot reduce or strip (ADR 0040).
//!
//! # Fail closed (ADR 0040)
//!
//! [`CLASSIFIED`] records, for every message the decoder accepts,
//! whether it carries a position, is a command, or carries identity or
//! free text. A message that is not in it, and a frame whose header does
//! not parse, is treated as all three, so an obligation never forwards
//! a frame it knows nothing about.
//!
//! # CRC discipline
//!
//! Masking mutates the payload, so [`mask_position`] recomputes the
//! frame's CRC-16/MCRF4XX trailer and [`mask_as_heartbeat`] computes a
//! fresh one — the emitted frame is always CRC-valid. Any v2 signature
//! trailer the input carried is left in place but is now stale. rustgate
//! never sends MAVLink back onto a MAVLink link: frames go to sessions and
//! egress sinks (TLS, WebSocket, MQTT, NATS, HTTP) as opaque payloads,
//! where neither CRC nor signature is consulted. A consumer that relayed
//! them onto a MAVLink link would have to re-sign them.

use bytes::Bytes;

use crate::crc::crc16_mcrf4xx;
use crate::crc_extra::crc_extra;
use crate::entity::GLOBAL_POSITION_INT_MSG_ID;
use crate::frame::{HEARTBEAT_MSG_ID, MAVLINK_V1_MAGIC, MAVLINK_V2_MAGIC};

/// `COMMAND_LONG` — MSG_ID 76. Carries a commanded action with up to
/// seven float parameters (arm/disarm, takeoff, mode change, …).
pub const COMMAND_LONG_MSG_ID: u32 = 76;

/// `COMMAND_INT` — MSG_ID 75. Like `COMMAND_LONG` but with scaled-integer
/// position parameters.
pub const COMMAND_INT_MSG_ID: u32 = 75;

/// `MANUAL_CONTROL` — MSG_ID 69. Direct joystick / stick-input control.
pub const MANUAL_CONTROL_MSG_ID: u32 = 69;

/// v2 header size: STX + LEN + INCOMPAT + COMPAT + SEQ + SYSID + COMPID + MSGID(3).
const V2_HEADER_LEN: usize = 10;
/// v1 header size: STX + LEN + SEQ + SYSID + COMPID + MSGID.
const V1_HEADER_LEN: usize = 6;
/// CRC-16/MCRF4XX trailer size.
const CRC_LEN: usize = 2;

/// HEARTBEAT payload size on the wire (custom_mode u32, type, autopilot,
/// base_mode, system_status, mavlink_version).
const HEARTBEAT_PAYLOAD_LEN: usize = 9;

/// GLOBAL_POSITION_INT fields masked under the position obligations:
/// `lat`, `lon`, `alt`, `relative_alt` (four `i32`), then `vx`, `vy`, `vz`
/// and `hdg` (four `u16`/`i16`), starting at payload offset 4 after
/// `time_boot_ms`. Velocity and heading are masked too: with a known
/// starting point they are enough to dead-reckon the position (ADR 0040).
const GPI_POSITION_OFFSET: usize = 4;
const GPI_POSITION_LEN: usize = 24;
/// Payload offset of GLOBAL_POSITION_INT's `hdg` (u16, centidegrees).
const GPI_HDG_OFFSET: usize = 26;

/// A minimal parsed view of a MAVLink frame header, enough to locate the
/// message ID and the CRC.
struct Header {
    system_id: u8,
    component_id: u8,
    msg_id: u32,
    payload_offset: usize,
    wire_payload_len: usize,
}

impl Header {
    /// Byte offset of the 2-byte CRC trailer.
    fn crc_offset(&self) -> usize {
        self.payload_offset + self.wire_payload_len
    }
}

/// Parse just enough of a frame header to find the message ID and CRC.
///
/// Returns `None` for an unrecognised magic byte or a frame shorter than
/// its own declared length (CRC trailer must be present).
fn parse_header(frame: &[u8]) -> Option<Header> {
    let (payload_offset, system_id, component_id, msg_id) = match frame.first().copied()? {
        MAVLINK_V1_MAGIC => {
            if frame.len() < V1_HEADER_LEN {
                return None;
            }
            (V1_HEADER_LEN, frame[3], frame[4], u32::from(frame[5]))
        }
        MAVLINK_V2_MAGIC => {
            if frame.len() < V2_HEADER_LEN {
                return None;
            }
            let msg_id =
                u32::from(frame[7]) | (u32::from(frame[8]) << 8) | (u32::from(frame[9]) << 16);
            (V2_HEADER_LEN, frame[5], frame[6], msg_id)
        }
        _ => return None,
    };

    let wire_payload_len = usize::from(frame[1]);
    let header = Header {
        system_id,
        component_id,
        msg_id,
        payload_offset,
        wire_payload_len,
    };
    // The CRC trailer must fit within the frame.
    if frame.len() < header.crc_offset() + CRC_LEN {
        return None;
    }
    Some(header)
}

/// The message carries a position, or what reconstructs one: latitude
/// and longitude, local x / y, altitude or height (including barometric
/// pressure), or velocity (ADR 0040). Attitude and heading alone do not
/// count.
const POSITION: u8 = 1;
/// The message asks the vehicle to do or send something or changes its
/// state (commands, mode and parameter writes, mission transfer,
/// setpoints, requests), or is input a vehicle acts on when it receives
/// it: sensor, battery, time, radio and engine readings, a position to
/// follow, heartbeats (the GCS-loss failsafe) and acknowledgements. A
/// recipient under `MaskCommand` may relay frames to a vehicle, so these
/// count as commands (ADR 0040). `PING` does not.
const COMMAND: u8 = 2;
/// The message carries an operator or device identity, a credential, or
/// free text.
const IDENTITY: u8 = 4;
/// What an unclassified message, or a frame that does not parse, is
/// assumed to carry.
const UNCLASSIFIED: u8 = POSITION | COMMAND | IDENTITY;

/// Classification of every MAVLink message the decoder accepts, sorted
/// by message ID (ADR 0040). Each row's flags say what an obligation
/// would have to remove; `0` is plain telemetry. It holds exactly the IDs
/// in the `crc_extra` table; a test fails if the decoder accepts an
/// unclassified message.
pub const CLASSIFIED: &[(u32, u8)] = &[
    (0, COMMAND),                         // HEARTBEAT
    (1, 0),                               // SYS_STATUS
    (2, COMMAND),                         // SYSTEM_TIME
    (4, 0),                               // PING
    (5, COMMAND | IDENTITY),              // CHANGE_OPERATOR_CONTROL (passkey)
    (6, 0),                               // CHANGE_OPERATOR_CONTROL_ACK
    (7, COMMAND | IDENTITY),              // AUTH_KEY
    (11, COMMAND),                        // SET_MODE
    (20, COMMAND),                        // PARAM_REQUEST_READ
    (21, COMMAND),                        // PARAM_REQUEST_LIST
    (22, 0),                              // PARAM_VALUE
    (23, COMMAND),                        // PARAM_SET
    (24, POSITION),                       // GPS_RAW_INT
    (25, 0),                              // GPS_STATUS (satellite sky positions only)
    (26, 0),                              // SCALED_IMU
    (27, 0),                              // RAW_IMU
    (28, POSITION),                       // RAW_PRESSURE (pressure gives altitude)
    (29, POSITION),                       // SCALED_PRESSURE (pressure gives altitude)
    (30, 0),                              // ATTITUDE
    (31, 0),                              // ATTITUDE_QUATERNION
    (32, POSITION),                       // LOCAL_POSITION_NED
    (33, POSITION | COMMAND), // GLOBAL_POSITION_INT (masked in place; followed by vehicles)
    (34, 0),                  // RC_CHANNELS_SCALED
    (35, 0),                  // RC_CHANNELS_RAW
    (36, 0),                  // SERVO_OUTPUT_RAW
    (37, COMMAND),            // MISSION_REQUEST_PARTIAL_LIST
    (38, COMMAND),            // MISSION_WRITE_PARTIAL_LIST
    (39, POSITION | COMMAND), // MISSION_ITEM
    (40, COMMAND),            // MISSION_REQUEST
    (41, COMMAND),            // MISSION_SET_CURRENT
    (42, 0),                  // MISSION_CURRENT
    (43, COMMAND),            // MISSION_REQUEST_LIST
    (44, COMMAND),            // MISSION_COUNT
    (45, COMMAND),            // MISSION_CLEAR_ALL
    (46, 0),                  // MISSION_ITEM_REACHED
    (47, COMMAND),            // MISSION_ACK
    (48, POSITION | COMMAND), // SET_GPS_GLOBAL_ORIGIN
    (49, POSITION),           // GPS_GLOBAL_ORIGIN
    (50, COMMAND),            // PARAM_MAP_RC
    (51, COMMAND),            // MISSION_REQUEST_INT
    (54, POSITION | COMMAND), // SAFETY_SET_ALLOWED_AREA
    (55, POSITION),           // SAFETY_ALLOWED_AREA
    (61, 0),                  // ATTITUDE_QUATERNION_COV
    (62, POSITION),           // NAV_CONTROLLER_OUTPUT
    (63, POSITION),           // GLOBAL_POSITION_INT_COV
    (64, POSITION),           // LOCAL_POSITION_NED_COV
    (65, 0),                  // RC_CHANNELS
    (66, COMMAND),            // REQUEST_DATA_STREAM
    (67, 0),                  // DATA_STREAM
    (69, COMMAND),            // MANUAL_CONTROL
    (70, COMMAND),            // RC_CHANNELS_OVERRIDE
    (73, POSITION | COMMAND), // MISSION_ITEM_INT
    (74, POSITION),           // VFR_HUD
    (75, POSITION | COMMAND), // COMMAND_INT
    (76, POSITION | COMMAND), // COMMAND_LONG (params can be coordinates)
    (77, COMMAND),            // COMMAND_ACK
    (80, COMMAND),            // COMMAND_CANCEL
    (81, COMMAND),            // MANUAL_SETPOINT
    (82, COMMAND),            // SET_ATTITUDE_TARGET
    (83, 0),                  // ATTITUDE_TARGET
    (84, POSITION | COMMAND), // SET_POSITION_TARGET_LOCAL_NED
    (85, POSITION),           // POSITION_TARGET_LOCAL_NED
    (86, POSITION | COMMAND), // SET_POSITION_TARGET_GLOBAL_INT
    (87, POSITION),           // POSITION_TARGET_GLOBAL_INT
    (105, POSITION),          // HIGHRES_IMU
    (109, COMMAND),           // RADIO_STATUS
    (111, COMMAND),           // TIMESYNC
    (116, 0),                 // SCALED_IMU2
    (125, 0),                 // POWER_STATUS
    (129, 0),                 // SCALED_IMU3
    (132, POSITION | COMMAND), // DISTANCE_SENSOR
    (137, POSITION),          // SCALED_PRESSURE2 (pressure gives altitude)
    (143, POSITION),          // SCALED_PRESSURE3 (pressure gives altitude)
    (147, COMMAND),           // BATTERY_STATUS
    (148, IDENTITY),          // AUTOPILOT_VERSION (hardware serial)
    (150, POSITION),          // SENSOR_OFFSETS (raw pressure)
    (152, 0),                 // MEMINFO
    (163, 0),                 // AHRS
    (165, 0),                 // HWSTATUS
    (166, COMMAND),           // RADIO
    (168, 0),                 // WIND
    (173, POSITION | COMMAND), // RANGEFINDER
    (191, 0),                 // MAG_CAL_PROGRESS
    (192, 0),                 // MAG_CAL_REPORT
    (193, 0),                 // EKF_STATUS_REPORT
    (225, POSITION | COMMAND), // EFI_STATUS (ambient pressure)
    (230, 0),                 // ESTIMATOR_STATUS
    (231, POSITION),          // WIND_COV
    (241, 0),                 // VIBRATION
    (245, 0),                 // EXTENDED_SYS_STATE
    (253, IDENTITY),          // STATUSTEXT (free text)
    (254, POSITION | COMMAND | IDENTITY), // DEBUG (free-form, consumed by some autopilots)
    (256, COMMAND | IDENTITY), // SETUP_SIGNING (signing key)
    (257, 0),                 // BUTTON_CHANGE
    (290, 0),                 // ESC_INFO
    (291, 0),                 // ESC_STATUS
    (300, 0),                 // PROTOCOL_VERSION
    (11030, 0),               // ESC_TELEMETRY_1_TO_4
    (11031, 0),               // ESC_TELEMETRY_5_TO_8
    (11032, 0),               // ESC_TELEMETRY_9_TO_12
    (11040, 0),               // ESC_TELEMETRY_13_TO_16
    (11041, 0),               // ESC_TELEMETRY_17_TO_20
    (11042, 0),               // ESC_TELEMETRY_21_TO_24
    (11043, 0),               // ESC_TELEMETRY_25_TO_28
    (11044, 0),               // ESC_TELEMETRY_29_TO_32
];

/// The classification of `msg_id`, or `None` if it is not in
/// [`CLASSIFIED`].
#[must_use]
pub fn classification(msg_id: u32) -> Option<u8> {
    CLASSIFIED
        .binary_search_by_key(&msg_id, |&(id, _)| id)
        .ok()
        .and_then(|index| CLASSIFIED.get(index))
        .map(|&(_, flags)| flags)
}

/// The flags of `frame`'s message, failing closed to [`UNCLASSIFIED`]
/// for an unknown message or a header that does not parse.
fn frame_flags(frame: &[u8]) -> u8 {
    parse_header(frame)
        .and_then(|h| classification(h.msg_id))
        .unwrap_or(UNCLASSIFIED)
}

/// Whether `frame` may carry a position, so `MaskPoint` and
/// `DegradePosition` must not forward it as is. `true` for an
/// unclassified message or an unparseable frame.
#[must_use]
pub fn carries_position(frame: &[u8]) -> bool {
    frame_flags(frame) & POSITION != 0
}

/// Whether `frame` is a command the `MaskCommand` obligation must refuse
/// to forward: anything other than classified telemetry, including an
/// unclassified message or an unparseable frame (ADR 0040).
#[must_use]
pub fn is_command_frame(frame: &[u8]) -> bool {
    frame_flags(frame) & COMMAND != 0
}

/// Whether `frame` may carry an operator or device identity, a
/// credential, or free text, so `StripPii` must not forward it as is.
/// `true` for an unclassified message or an unparseable frame.
#[must_use]
pub fn carries_identity(frame: &[u8]) -> bool {
    frame_flags(frame) & IDENTITY != 0
}

/// The message ID of `frame`, if its header parses.
#[must_use]
pub fn frame_msg_id(frame: &[u8]) -> Option<u32> {
    parse_header(frame).map(|h| h.msg_id)
}

/// Zero the position fields of a `GLOBAL_POSITION_INT` frame and recompute
/// its CRC.
///
/// Returns `Some(masked_frame)` when `frame` is a parseable
/// `GLOBAL_POSITION_INT` (MSG_ID 33); the returned frame has `lat`,
/// `lon`, `alt`, `relative_alt`, `vx`, `vy`, `vz` and `hdg` zeroed and a
/// freshly computed CRC-16/MCRF4XX trailer. Returns `None` when the frame is not a
/// position report (nothing to mask) or cannot be parsed — the caller
/// then decides from [`carries_position`] whether to forward or withhold
/// the frame.
#[must_use]
pub fn mask_position(frame: &[u8]) -> Option<Bytes> {
    let header = parse_header(frame)?;
    if header.msg_id != GLOBAL_POSITION_INT_MSG_ID {
        return None;
    }
    let extra = crc_extra(GLOBAL_POSITION_INT_MSG_ID)?;

    let mut buf = frame.to_vec();
    // Zero whichever of the 24 masked bytes are actually present. MAVLink
    // v2 may truncate trailing zero bytes, so the on-wire payload can be
    // shorter than the full struct; any absent field is already zero.
    let start = header.payload_offset + GPI_POSITION_OFFSET;
    let end = (start + GPI_POSITION_LEN).min(header.crc_offset());
    if start < end {
        buf[start..end].fill(0);
    }
    // `hdg` 0 means north; the spec's "unknown" value is UINT16_MAX, so a
    // recipient can tell a masked heading from a real one.
    let hdg = header.payload_offset + GPI_HDG_OFFSET;
    if let Some(field) = buf.get_mut(hdg..hdg + 2)
        && hdg + 2 <= header.crc_offset()
    {
        field.copy_from_slice(&u16::MAX.to_le_bytes());
    }

    // Recompute the CRC over LEN..end-of-payload + crc_extra.
    let crc = crc16_mcrf4xx(&buf[1..header.crc_offset()], extra);
    let crc_at = header.crc_offset();
    buf[crc_at] = (crc & 0xFF) as u8;
    buf[crc_at + 1] = (crc >> 8) as u8;

    Some(Bytes::from(buf))
}

/// Build a benign zeroed `HEARTBEAT` (MSG_ID 0) frame that replaces a
/// redacted payload.
///
/// The emitted frame is a well-formed MAVLink **v1** HEARTBEAT: a
/// universally understood presence ping with a zeroed payload and a valid
/// CRC. The originating frame's system and component IDs are preserved so
/// a fleet view still attributes the heartbeat to the right vehicle; if
/// the input cannot be parsed, IDs default to 0. v1 is chosen so the
/// placeholder carries no signature obligations of its own.
#[must_use]
pub fn mask_as_heartbeat(frame: &[u8]) -> Bytes {
    let (system_id, component_id) = parse_header(frame)
        .map(|h| (h.system_id, h.component_id))
        .unwrap_or((0, 0));

    // crc_extra(0) is always present (HEARTBEAT is pinned in the table);
    // fall back defensively to 50 (the spec value) if it were ever absent.
    let extra = crc_extra(HEARTBEAT_MSG_ID).unwrap_or(50);

    let mut buf = Vec::with_capacity(V1_HEADER_LEN + HEARTBEAT_PAYLOAD_LEN + CRC_LEN);
    buf.push(MAVLINK_V1_MAGIC); // STX
    buf.push(HEARTBEAT_PAYLOAD_LEN as u8); // LEN
    buf.push(0); // SEQ
    buf.push(system_id); // SYSID
    buf.push(component_id); // COMPID
    buf.push(HEARTBEAT_MSG_ID as u8); // MSGID
    buf.extend(std::iter::repeat_n(0u8, HEARTBEAT_PAYLOAD_LEN)); // zeroed payload

    let crc = crc16_mcrf4xx(&buf[1..], extra);
    buf.push((crc & 0xFF) as u8);
    buf.push((crc >> 8) as u8);

    Bytes::from(buf)
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, unused_results)]
mod tests {
    use super::*;

    /// Build a CRC-valid v2 GLOBAL_POSITION_INT frame with the given
    /// position values (unsigned, no signature trailer).
    fn gpi_frame(lat: i32, lon: i32, alt: i32) -> Vec<u8> {
        let mut payload = vec![0u8; 28];
        payload[0..4].copy_from_slice(&1234u32.to_le_bytes()); // time_boot_ms
        payload[4..8].copy_from_slice(&lat.to_le_bytes());
        payload[8..12].copy_from_slice(&lon.to_le_bytes());
        payload[12..16].copy_from_slice(&alt.to_le_bytes());
        payload[16..20].copy_from_slice(&77i32.to_le_bytes()); // relative_alt
        payload[20..28].copy_from_slice(&[0xD2, 0x04, 0x2E, 0xFB, 0x05, 0x00, 0x28, 0x23]); // vx vy vz hdg

        let mut buf = vec![
            MAVLINK_V2_MAGIC,
            payload.len() as u8, // LEN
            0,                   // INCOMPAT
            0,                   // COMPAT
            0,                   // SEQ
            7,                   // SYSID
            1,                   // COMPID
            (GLOBAL_POSITION_INT_MSG_ID & 0xFF) as u8,
            0,
            0,
        ];
        buf.extend_from_slice(&payload);
        let extra = crc_extra(GLOBAL_POSITION_INT_MSG_ID).unwrap();
        let crc = crc16_mcrf4xx(&buf[1..], extra);
        buf.push((crc & 0xFF) as u8);
        buf.push((crc >> 8) as u8);
        buf
    }

    fn cmd_frame(msg_id: u32) -> Vec<u8> {
        let mut buf = vec![
            MAVLINK_V2_MAGIC,
            0, // LEN (truncated to zero payload)
            0,
            0,
            0,
            3,
            1,
            (msg_id & 0xFF) as u8,
            ((msg_id >> 8) & 0xFF) as u8,
            ((msg_id >> 16) & 0xFF) as u8,
        ];
        buf.extend_from_slice(&[0, 0]); // CRC (opaque for these tests)
        buf
    }

    #[test]
    fn is_command_frame_recognises_actuation_ids() {
        assert!(is_command_frame(&cmd_frame(COMMAND_LONG_MSG_ID)));
        assert!(is_command_frame(&cmd_frame(COMMAND_INT_MSG_ID)));
        assert!(is_command_frame(&cmd_frame(MANUAL_CONTROL_MSG_ID)));
        // ADR 0040: writes and setpoints are commands too.
        assert!(is_command_frame(&cmd_frame(11))); // SET_MODE
        assert!(is_command_frame(&cmd_frame(23))); // PARAM_SET
        assert!(is_command_frame(&cmd_frame(86))); // SET_POSITION_TARGET_GLOBAL_INT
    }

    #[test]
    fn is_command_frame_false_for_telemetry() {
        assert!(!is_command_frame(&cmd_frame(30))); // ATTITUDE
        assert!(!is_command_frame(&cmd_frame(241))); // VIBRATION
        assert!(!is_command_frame(&cmd_frame(193))); // EKF_STATUS_REPORT
    }

    #[test]
    fn vehicle_inputs_are_commands() {
        // ADR 0040: a vehicle acts on these when it receives them, so a
        // MaskCommand recipient that relays frames could inject them.
        for id in [
            0,   // HEARTBEAT (GCS-loss failsafe)
            2,   // SYSTEM_TIME
            33,  // GLOBAL_POSITION_INT (follow mode)
            77,  // COMMAND_ACK
            109, // RADIO_STATUS (stream throttling)
            111, // TIMESYNC
            132, // DISTANCE_SENSOR
            147, // BATTERY_STATUS
            225, // EFI_STATUS
        ] {
            assert!(is_command_frame(&cmd_frame(id)), "MSG_ID {id}");
        }
    }

    #[test]
    fn unknown_and_unparseable_frames_fail_closed() {
        // ADR 0040: an obligation never forwards a frame it cannot
        // classify.
        for frame in [
            cmd_frame(1_000_000), // unclassified message
            vec![0x00, 0x01, 0x02],
            vec![],
            vec![MAVLINK_V2_MAGIC, 0x09, 0x00, 0x00, 0x00, 0x01, 0x01], // truncated
        ] {
            assert!(is_command_frame(&frame), "{frame:?}");
            assert!(carries_position(&frame), "{frame:?}");
            assert!(carries_identity(&frame), "{frame:?}");
        }
    }

    #[test]
    fn classification_spot_checks() {
        assert!(!carries_position(&cmd_frame(HEARTBEAT_MSG_ID)));
        assert!(!carries_identity(&cmd_frame(HEARTBEAT_MSG_ID)));
        assert!(carries_position(&cmd_frame(24))); // GPS_RAW_INT
        assert!(carries_position(&cmd_frame(73))); // MISSION_ITEM_INT
        assert!(carries_position(&cmd_frame(74))); // VFR_HUD: altitude, ground speed
        assert!(carries_position(&cmd_frame(105))); // HIGHRES_IMU: pressure altitude
        assert!(carries_position(&cmd_frame(29))); // SCALED_PRESSURE
        assert!(!carries_position(&cmd_frame(30))); // ATTITUDE: heading alone
        assert!(carries_identity(&cmd_frame(253))); // STATUSTEXT
        assert!(carries_identity(&cmd_frame(148))); // AUTOPILOT_VERSION
        assert!(!carries_identity(&cmd_frame(24)));
    }

    #[test]
    fn classified_table_is_sorted_and_unique() {
        // `classification` binary-searches the table.
        for pair in CLASSIFIED.windows(2) {
            assert!(pair[0].0 < pair[1].0, "not sorted at {}", pair[1].0);
        }
    }

    #[test]
    fn every_message_the_decoder_accepts_is_classified() {
        // A message added to the CRC_EXTRA table must be classified
        // here too, so the decision about what each obligation removes
        // is made when the message is let in. Every message in the
        // official dialects has an ID below 65536.
        let missing: Vec<u32> = (0..=u32::from(u16::MAX))
            .filter(|&id| crc_extra(id).is_some() && classification(id).is_none())
            .collect();
        assert!(missing.is_empty(), "unclassified MSG_IDs: {missing:?}");
    }

    #[test]
    fn mask_position_zeroes_coordinates_and_keeps_crc_valid() {
        let frame = gpi_frame(377_000_000, -1_223_000_000, 100_000);
        let masked = mask_position(&frame).expect("position frame should mask");

        let header = parse_header(&masked).unwrap();
        let p = header.payload_offset;
        // time_boot_ms preserved.
        assert_eq!(&masked[p..p + 4], &1234u32.to_le_bytes());
        // lat/lon/alt/relative_alt and vx/vy/vz zeroed, hdg set to the
        // spec's "unknown" value.
        assert_eq!(&masked[p + 4..p + 26], &[0u8; 22]);
        assert_eq!(&masked[p + 26..p + 28], &[0xFF, 0xFF]);

        // CRC re-validates.
        let extra = crc_extra(GLOBAL_POSITION_INT_MSG_ID).unwrap();
        let crc = crc16_mcrf4xx(&masked[1..header.crc_offset()], extra);
        assert_eq!(masked[header.crc_offset()], (crc & 0xFF) as u8);
        assert_eq!(masked[header.crc_offset() + 1], (crc >> 8) as u8);
    }

    #[test]
    fn mask_position_returns_none_for_non_position_frame() {
        assert!(mask_position(&cmd_frame(COMMAND_LONG_MSG_ID)).is_none());
        assert!(mask_position(&[0xFD, 0x00]).is_none());
    }

    #[test]
    fn mask_as_heartbeat_is_a_valid_v1_heartbeat() {
        let frame = gpi_frame(1, 2, 3);
        let hb = mask_as_heartbeat(&frame);

        assert_eq!(hb[0], MAVLINK_V1_MAGIC);
        let header = parse_header(&hb).unwrap();
        assert_eq!(header.msg_id, HEARTBEAT_MSG_ID);
        // sys/comp preserved from the source frame.
        assert_eq!(header.system_id, 7);
        assert_eq!(header.component_id, 1);
        // payload zeroed.
        assert_eq!(
            &hb[6..6 + HEARTBEAT_PAYLOAD_LEN],
            &[0u8; HEARTBEAT_PAYLOAD_LEN]
        );
        // CRC valid.
        let extra = crc_extra(HEARTBEAT_MSG_ID).unwrap();
        let crc = crc16_mcrf4xx(&hb[1..header.crc_offset()], extra);
        assert_eq!(hb[header.crc_offset()], (crc & 0xFF) as u8);
        assert_eq!(hb[header.crc_offset() + 1], (crc >> 8) as u8);
    }

    #[test]
    fn mask_as_heartbeat_defaults_ids_for_unparseable_input() {
        let hb = mask_as_heartbeat(&[0x00, 0x01]);
        let header = parse_header(&hb).unwrap();
        assert_eq!(header.system_id, 0);
        assert_eq!(header.component_id, 0);
        assert_eq!(header.msg_id, HEARTBEAT_MSG_ID);
    }

    #[test]
    fn crc16_is_deterministic_and_nonzero() {
        let a = crc16_mcrf4xx(
            b"\x09\x00\x07\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            50,
        );
        let b = crc16_mcrf4xx(
            b"\x09\x00\x07\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            50,
        );
        assert_eq!(a, b);
        // A different extra byte yields a different CRC.
        assert_ne!(
            a,
            crc16_mcrf4xx(
                b"\x09\x00\x07\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
                51
            )
        );
    }
}
