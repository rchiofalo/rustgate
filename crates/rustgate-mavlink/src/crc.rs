// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! CRC-16/MCRF4XX, the MAVLink frame checksum.
//!
//! Shared by the frame decoder, which verifies every frame's trailer
//! (#1856), and the obligation actuators, which recompute it after
//! masking a payload.

/// Fold one byte into a running CRC-16/MCRF4XX.
fn accumulate(crc: u16, byte: u8) -> u16 {
    let mut tmp = byte ^ (crc as u8);
    tmp ^= tmp << 4;
    let tmp = u16::from(tmp);
    (crc >> 8) ^ (tmp << 8) ^ (tmp << 3) ^ (tmp >> 4)
}

/// CRC-16/MCRF4XX over `data`, finishing with the per-message
/// `crc_extra` byte.
///
/// Matches the reference `crc_accumulate` from the MAVLink C library and
/// pymavlink: init `0xFFFF`, reflected, no final XOR. For a frame,
/// `data` runs from the `LEN` byte to the end of the payload; the magic
/// byte is not covered.
#[must_use]
pub fn crc16_mcrf4xx(data: &[u8], extra: u8) -> u16 {
    let crc = data.iter().fold(0xFFFF, |crc, &b| accumulate(crc, b));
    accumulate(crc, extra)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_crc16_mcrf4xx_check_value() {
        // The catalogue check value for CRC-16/MCRF4XX is 0x6F91 over
        // "123456789". `crc16_mcrf4xx` always folds in a CRC-EXTRA byte,
        // so check the unextended accumulation directly.
        let crc = b"123456789"
            .iter()
            .fold(0xFFFF, |crc, &b| accumulate(crc, b));
        assert_eq!(crc, 0x6F91);
    }

    #[test]
    fn extra_byte_is_folded_in_last() {
        let base = b"\x09\x00\x00"
            .iter()
            .fold(0xFFFF, |c, &b| accumulate(c, b));
        assert_eq!(crc16_mcrf4xx(b"\x09\x00\x00", 50), accumulate(base, 50));
        assert_ne!(
            crc16_mcrf4xx(b"\x09\x00\x00", 50),
            crc16_mcrf4xx(b"\x09\x00\x00", 51)
        );
    }
}
