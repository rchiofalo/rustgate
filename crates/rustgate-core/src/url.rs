// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Strict percent-decoding for URL path segments and query values.
//!
//! HTTP handlers that pull identifiers out of a request URL (a peer CN
//! from a path segment, a client UID from a query string) must decode
//! them the same way every time, and must refuse input that does not
//! decode cleanly rather than look something up under a garbled key.
//!
//! Both decoders here:
//!
//! - turn every `%XX` escape (hex digits in either case) into the byte
//!   `0xXX`;
//! - reject an escape that is truncated (`%`, `%A` at the end of the
//!   input) or carries a non-hex digit (`%GG`, `%4Z`) with
//!   [`UrlDecodeError::InvalidEscape`];
//! - collect the decoded **bytes** and require the result to be valid
//!   UTF-8, so `%C3%A9` decodes to `é` and a lone `%FF` is rejected with
//!   [`UrlDecodeError::InvalidUtf8`].
//!
//! They differ only on `+`. RFC 3986 gives `+` no special meaning, so
//! [`decode_path_segment`] keeps it as a literal plus. The
//! `application/x-www-form-urlencoded` rules that query strings follow
//! encode a space as `+`, so [`decode_query_value`] maps it to a space.
//!
//! Decoded values are still untrusted: `%0A` and `%00` decode to control
//! characters, which these functions deliberately pass through. Run a
//! decoded value through [`crate::sanitize::sanitize_for_log`] (or a
//! [`crate::masking`] helper) before it reaches a log line.
//!
//! The implementation is hand-written rather than pulled from the
//! `percent-encoding` crate because that crate's decoder passes an
//! invalid escape through verbatim instead of reporting it, and the
//! strict variant is a few lines of code.

/// Why a URL component could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UrlDecodeError {
    /// A `%` was not followed by two hex digits.
    #[error("invalid percent-escape at byte offset {offset}")]
    InvalidEscape {
        /// Byte offset of the offending `%` in the encoded input.
        offset: usize,
    },
    /// The decoded bytes are not valid UTF-8.
    #[error("decoded URL component is not valid UTF-8")]
    InvalidUtf8,
}

/// Decode one percent-encoded URL path segment.
///
/// `+` is kept as a literal plus sign (RFC 3986 path rules). An encoded
/// `/` (`%2F`) decodes to `/`; callers that split a path on `/` must do
/// so before decoding.
///
/// # Errors
///
/// [`UrlDecodeError::InvalidEscape`] for a truncated or non-hex escape,
/// [`UrlDecodeError::InvalidUtf8`] if the decoded bytes are not UTF-8.
pub fn decode_path_segment(input: &str) -> Result<String, UrlDecodeError> {
    decode(input, false)
}

/// Decode one percent-encoded query-string value.
///
/// `+` decodes to a space (`application/x-www-form-urlencoded` rules).
/// Callers split the query on `&` and `=` before decoding.
///
/// # Errors
///
/// [`UrlDecodeError::InvalidEscape`] for a truncated or non-hex escape,
/// [`UrlDecodeError::InvalidUtf8`] if the decoded bytes are not UTF-8.
pub fn decode_query_value(input: &str) -> Result<String, UrlDecodeError> {
    decode(input, true)
}

fn decode(input: &str, plus_as_space: bool) -> Result<String, UrlDecodeError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'%' => {
                let hi = bytes.get(i + 1).copied().and_then(hex_value);
                let lo = bytes.get(i + 2).copied().and_then(hex_value);
                let (Some(hi), Some(lo)) = (hi, lo) else {
                    return Err(UrlDecodeError::InvalidEscape { offset: i });
                };
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            _ => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| UrlDecodeError::InvalidUtf8)
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn plain_ascii_passes_through() {
        for decode in [decode_path_segment, decode_query_value] {
            assert_eq!(decode("abc-123.xyz_~").unwrap(), "abc-123.xyz_~");
            assert_eq!(decode("").unwrap(), "");
        }
    }

    #[test]
    fn percent_escapes_decode_in_either_case() {
        for decode in [decode_path_segment, decode_query_value] {
            assert_eq!(decode("a%20b").unwrap(), "a b");
            assert_eq!(decode("a%2Fb").unwrap(), "a/b");
            assert_eq!(decode("a%2fb").unwrap(), "a/b");
            assert_eq!(decode("host%3A9001").unwrap(), "host:9001");
            assert_eq!(decode("%48%65%6C%6c%6F").unwrap(), "Hello");
        }
    }

    /// Multi-byte escapes are assembled into one code point, not pushed
    /// byte-by-byte as Latin-1 (`%C3%A9` used to come out as `Ã©`).
    #[test]
    fn utf8_escapes_decode_to_one_code_point() {
        for decode in [decode_path_segment, decode_query_value] {
            assert_eq!(decode("caf%C3%A9").unwrap(), "café");
            assert_eq!(decode("%E2%82%AC").unwrap(), "\u{20AC}");
            assert_eq!(decode("%F0%9F%9B%B0").unwrap(), "\u{1F6F0}");
        }
    }

    /// Raw (unescaped) non-ASCII in the input survives unchanged.
    #[test]
    fn raw_non_ascii_passes_through() {
        for decode in [decode_path_segment, decode_query_value] {
            assert_eq!(decode("café").unwrap(), "café");
            assert_eq!(decode("Zürich%20CA").unwrap(), "Zürich CA");
        }
    }

    #[test]
    fn plus_is_literal_in_path_segments() {
        assert_eq!(decode_path_segment("a+b").unwrap(), "a+b");
        assert_eq!(decode_path_segment("a%2Bb").unwrap(), "a+b");
    }

    #[test]
    fn plus_is_space_in_query_values() {
        assert_eq!(decode_query_value("a+b+c").unwrap(), "a b c");
        // An escaped plus is still a literal plus.
        assert_eq!(decode_query_value("a%2Bb").unwrap(), "a+b");
    }

    #[test]
    fn invalid_or_truncated_escapes_are_rejected() {
        for decode in [decode_path_segment, decode_query_value] {
            for (input, offset) in [
                ("%GG", 0),
                ("%ZZ", 0),
                ("x%4Z", 1),
                ("ab%G4", 2),
                ("prefix%", 6),
                ("%A", 0),
                ("abc%2", 3),
                ("ok%20then%", 9),
                ("%%41", 0),
            ] {
                assert_eq!(
                    decode(input),
                    Err(UrlDecodeError::InvalidEscape { offset }),
                    "{input:?} must be rejected"
                );
            }
        }
    }

    #[test]
    fn invalid_utf8_is_rejected() {
        for decode in [decode_path_segment, decode_query_value] {
            for input in ["%FF", "%C3", "caf%C3", "%C3%28", "%80", "%ED%A0%80"] {
                assert_eq!(
                    decode(input),
                    Err(UrlDecodeError::InvalidUtf8),
                    "{input:?} must be rejected"
                );
            }
        }
    }

    /// Control characters are valid UTF-8 and are not this module's
    /// concern; callers sanitize before logging.
    #[test]
    fn control_characters_pass_through_for_the_caller_to_sanitize() {
        assert_eq!(decode_query_value("%00").unwrap(), "\0");
        assert_eq!(decode_query_value("a%0D%0Ab").unwrap(), "a\r\nb");
    }

    #[test]
    fn error_messages_name_the_problem() {
        assert_eq!(
            UrlDecodeError::InvalidEscape { offset: 4 }.to_string(),
            "invalid percent-escape at byte offset 4"
        );
        assert_eq!(
            UrlDecodeError::InvalidUtf8.to_string(),
            "decoded URL component is not valid UTF-8"
        );
    }
}
