// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Shared utilities for building HTTP responses and parsing query parameters.

use bytes::Bytes;
use http_body_util::Full;
use hyper::{Response, StatusCode};
use rustgate_core::url::{UrlDecodeError, decode_query_value};

/// Redact absolute filesystem paths from a client-facing error string.
///
/// Enrollment errors can embed filesystem paths verbatim (an `io::Error`
/// from a failed DB read/rename carries the path, and `serde_json::Error`
/// can carry file context), which would leak deployment topology to any
/// client that can trigger the error (F-149, #1526). This replaces every
/// run that looks like an absolute path — a leading `/` or a Windows
/// `C:\`-style drive prefix followed by non-whitespace path characters —
/// with the literal token `<path>`.
///
/// **Split-surface policy:** apply this only at the client-facing HTTP
/// response boundary. Server-side `tracing` log lines keep the full,
/// unredacted error so operators retain the path for triage.
pub(crate) fn redact_paths(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // A path segment starts at a `/` (Unix) or a `<drive>:\` prefix
        // (Windows). We only treat `/` as a path start when it is at the
        // beginning of a token (preceded by whitespace, a quote, or the
        // string start) so ordinary prose slashes (e.g. "and/or") are not
        // clobbered.
        let prev_is_boundary = i == 0
            || matches!(
                bytes[i - 1],
                b' ' | b'\t' | b'\n' | b'\r' | b'"' | b'\'' | b'(' | b'[' | b'`'
            );
        let unix_path = bytes[i] == b'/' && prev_is_boundary;
        let win_path = prev_is_boundary
            && bytes[i].is_ascii_alphabetic()
            && i + 2 < bytes.len()
            && bytes[i + 1] == b':'
            && (bytes[i + 2] == b'\\' || bytes[i + 2] == b'/');

        if unix_path || win_path {
            out.push_str("<path>");
            // Consume the whole path run: any non-whitespace, non-quote
            // character is treated as part of the path.
            while i < bytes.len()
                && !matches!(
                    bytes[i],
                    b' ' | b'\t' | b'\n' | b'\r' | b'"' | b'\'' | b')' | b']' | b'`'
                )
            {
                i += 1;
            }
        } else {
            // Push the current UTF-8 character intact. `input` is valid
            // UTF-8, so advance by the full code point width.
            let ch_len = utf8_char_len(bytes[i]);
            let end = (i + ch_len).min(bytes.len());
            out.push_str(&input[i..end]);
            i = end;
        }
    }
    out
}

/// Byte-length of the UTF-8 code point whose leading byte is `b`.
fn utf8_char_len(b: u8) -> usize {
    if b < 0x80 {
        1
    } else if b >> 5 == 0b110 {
        2
    } else if b >> 4 == 0b1110 {
        3
    } else if b >> 3 == 0b11110 {
        4
    } else {
        // Continuation or invalid leading byte — advance one to make
        // progress; `input` being valid UTF-8 means this arm is only hit
        // defensively.
        1
    }
}

/// Build an HTTP response with the given status, content type, and body.
pub(crate) fn build_response(
    status: StatusCode,
    content_type: &str,
    body: Bytes,
) -> Response<Full<Bytes>> {
    let mut builder = Response::builder().status(status);
    if !content_type.is_empty() {
        builder = builder.header("Content-Type", content_type);
    }
    builder
        .body(Full::new(body))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::from("internal error"))))
}

/// Extract a named parameter from a URL query string.
///
/// Returns `Ok(None)` when the key is absent (or appears only without an
/// `=`), `Ok(Some(value))` with the value decoded by
/// [`decode_query_value`] (`%XX` escapes, `+` as space, UTF-8), and
/// `Err` when the first pair carrying `key` does not decode. Keeping
/// "missing" and "malformed" apart matters: several handlers treat a
/// missing parameter as "no filter" or "use the default", and a
/// malformed value must not quietly take that path. Callers answer
/// `Err` with [`malformed_param_response`].
///
/// Only the value is decoded; `key` is matched against the raw key bytes.
pub(crate) fn extract_param(query: &str, key: &str) -> Result<Option<String>, UrlDecodeError> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return decode_query_value(v).map(Some);
        }
    }
    Ok(None)
}

/// 400 response for a query parameter whose value is not valid
/// percent-encoded UTF-8.
///
/// `name` is the parameter name the handler looked up (a fixed string),
/// never the client-supplied value.
pub(crate) fn malformed_param_response(name: &str) -> Response<Full<Bytes>> {
    build_response(
        StatusCode::BAD_REQUEST,
        "text/plain",
        Bytes::from(format!("malformed {name} parameter")),
    )
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A Unix absolute path embedded in an error string is replaced by
    /// `<path>` and no `/`-rooted fragment survives (F-149, #1526). This
    /// is the core split-surface contract: the client-facing copy must
    /// never carry deployment topology.
    #[test]
    fn redact_paths_replaces_unix_absolute_path() {
        let msg = "failed to rename /var/lib/rustgate/revocations.tmp";
        let out = redact_paths(msg);
        assert_eq!(out, "failed to rename <path>");
        assert!(
            !out.contains('/'),
            "no path separator may survive redaction: {out}"
        );
    }

    /// The path token that opens a quoted or parenthesised context is
    /// redacted but the surrounding punctuation is preserved, so
    /// `(os error 2)`-style trailers stay intact.
    #[test]
    fn redact_paths_preserves_trailing_punctuation() {
        let msg = "No such file or directory (/etc/rustgate/db.json) (os error 2)";
        let out = redact_paths(msg);
        assert_eq!(out, "No such file or directory (<path>) (os error 2)");
        assert!(!out.contains('/'), "no `/` may remain: {out}");
    }

    /// A Windows drive-letter path is redacted too — the helper must not
    /// be Unix-only, since operators may run on either platform.
    #[test]
    fn redact_paths_replaces_windows_drive_path() {
        let msg = r"cannot open C:\ProgramData\rustgate\db.json for writing";
        let out = redact_paths(msg);
        assert_eq!(out, "cannot open <path> for writing");
        assert!(!out.contains('\\'), "no backslash may remain: {out}");
    }

    /// A prose slash mid-word (e.g. "and/or", "key/value") is NOT a path
    /// and must be left untouched — only token-initial `/` runs are
    /// redacted. Over-redacting benign text would garble error messages.
    #[test]
    fn redact_paths_leaves_prose_slashes_intact() {
        let msg = "expected key/value pair and/or a trailing comma";
        assert_eq!(redact_paths(msg), msg);
    }

    /// Multi-byte UTF-8 in the surrounding text round-trips intact — the
    /// helper walks code points, not bytes, so it must not corrupt
    /// non-ASCII characters while redacting an embedded path.
    #[test]
    fn redact_paths_preserves_multibyte_utf8() {
        let msg = "erreur en écrivant /srv/données/db.json — réessayez";
        let out = redact_paths(msg);
        assert_eq!(out, "erreur en écrivant <path> — réessayez");
        assert!(!out.contains('/'));
    }

    /// A string with no path is returned unchanged.
    #[test]
    fn redact_paths_noop_on_pathless_input() {
        let msg = "serial must be hex characters only";
        assert_eq!(redact_paths(msg), msg);
    }

    #[test]
    fn extract_param_decodes_encoded_values() {
        let query = "clientUID=alpha%20bravo&name=test%2Fuser";
        assert_eq!(
            extract_param(query, "clientUID"),
            Ok(Some("alpha bravo".to_string()))
        );
        assert_eq!(
            extract_param(query, "name"),
            Ok(Some("test/user".to_string()))
        );
    }

    #[test]
    fn extract_param_returns_none_for_missing_key() {
        assert_eq!(extract_param("a=1&b=2", "c"), Ok(None));
    }

    /// Pin `build_response`'s end-to-end shape: the status, Content-Type
    /// header, and body bytes must all round-trip exactly as given, with
    /// no transformations applied. `build_response` is called from every
    /// enrollment handler (`handle_tls_config`, `handle_sign_client_v1`,
    /// `handle_sign_client_v2`, `handle_revoke`, CRL + EST endpoints) so
    /// a silent regression — say, defaulting the Content-Type when the
    /// caller passed one, or wrapping the body in additional framing —
    /// would break every API response at once. We assert all three
    /// contract points explicitly.
    #[tokio::test]
    async fn build_response_sets_status_content_type_and_body_exactly() {
        use http_body_util::BodyExt;
        let body_bytes = Bytes::from_static(b"hello-world");
        let resp = build_response(
            StatusCode::IM_A_TEAPOT,
            "application/json",
            body_bytes.clone(),
        );
        assert_eq!(
            resp.status(),
            StatusCode::IM_A_TEAPOT,
            "status code must round-trip verbatim — a regression that remapped status would break 4xx/5xx signalling"
        );
        assert_eq!(
            resp.headers()
                .get("Content-Type")
                .and_then(|v| v.to_str().ok()),
            Some("application/json"),
            "Content-Type header must carry the caller's value unchanged"
        );
        let collected = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            collected, body_bytes,
            "body bytes must round-trip — no transformation"
        );
    }

    /// Pin the `content_type.is_empty()` early-skip branch in the
    /// builder. The helper deliberately omits the Content-Type header
    /// when the caller passes `""` so PKCS#12 / binary content-negotiated
    /// responses (where the caller sets Content-Type elsewhere, or wants
    /// hyper's default) do not get a spurious empty header slammed on.
    /// A regression that dropped the guard would produce
    /// `Content-Type: ` in every such response and fail downstream
    /// strict-header-parsing clients.
    #[test]
    fn build_response_with_empty_content_type_omits_header() {
        let resp = build_response(
            StatusCode::OK,
            "",
            Bytes::from_static(b"raw-bytes-no-content-type"),
        );
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            resp.headers().get("Content-Type").is_none(),
            "empty content_type must skip the header — got {:?}",
            resp.headers().get("Content-Type")
        );
    }

    /// Pin `extract_param` on a malformed query pair with no `=`:
    /// `split_once('=')` finds no separator, so the pair is silently
    /// skipped rather than matching on just the key name. The
    /// critical property is that a bare `"clientUID"` token (no
    /// equals, no value) does NOT match a `key = "clientUID"` lookup
    /// and silently return `Some("")` — that would let an
    /// unauthenticated client lie about their UID without actually
    /// transmitting it. The test both exercises the standalone
    /// malformed-query case and the mixed-with-valid case to pin
    /// that one malformed pair does not poison the iterator and
    /// prevent later valid pairs from being found.
    #[test]
    fn extract_param_skips_malformed_pair_without_equals() {
        assert_eq!(
            extract_param("clientUID", "clientUID"),
            Ok(None),
            "bare key with no = must not match — security contract"
        );
        assert_eq!(
            extract_param("clientUID&name=alice", "name"),
            Ok(Some("alice".to_string())),
            "malformed pair must be skipped, not halt iteration"
        );
    }

    /// Pin `extract_param`'s first-match semantics for duplicate
    /// keys. The lookup returns at the first pair whose key matches, so
    /// `"a=1&a=2"` yields `Some("1")`. The contract is neutral on
    /// whether last-wins or first-wins semantics are "correct" for
    /// HTTP (the spec is silent), but pinning the current behaviour
    /// keeps the semantics stable across refactors so operators
    /// never get surprised by a silent flip — two identical
    /// `clientUID` fields from a buggy client must always resolve
    /// the same way.
    #[test]
    fn extract_param_returns_first_match_on_duplicate_keys() {
        assert_eq!(
            extract_param("clientUID=first&clientUID=second", "clientUID"),
            Ok(Some("first".to_string())),
            "duplicate keys must resolve to first occurrence"
        );
    }

    /// The value is decoded as UTF-8 with `+` as a space, so a non-ASCII
    /// `clientUID` arrives intact instead of as Latin-1 mojibake.
    #[test]
    fn extract_param_decodes_utf8_and_plus() {
        assert_eq!(
            extract_param("clientUID=caf%C3%A9+unit", "clientUID"),
            Ok(Some("café unit".to_string()))
        );
    }

    /// A malformed value is an error, not a decoded-garbage string and
    /// not `None`: handlers that default a missing parameter must not
    /// silently default a malformed one. The first matching pair decides,
    /// so a later well-formed duplicate cannot launder a malformed one.
    #[test]
    fn extract_param_reports_malformed_value() {
        for query in [
            "hash=%GG",
            "hash=abc%",
            "hash=%4Z",
            "hash=%FF",
            "hash=%GG&hash=ok",
        ] {
            assert!(
                extract_param(query, "hash").is_err(),
                "{query:?} must be reported as malformed"
            );
        }
    }

    /// A malformed value under a different key does not affect the
    /// lookup: only the requested parameter is decoded.
    #[test]
    fn extract_param_ignores_malformed_value_of_other_keys() {
        assert_eq!(
            extract_param("other=%GG&hash=abc", "hash"),
            Ok(Some("abc".to_string()))
        );
    }

    #[test]
    fn malformed_param_response_is_400_naming_the_parameter() {
        let resp = malformed_param_response("hash");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            resp.headers()
                .get("Content-Type")
                .and_then(|v| v.to_str().ok()),
            Some("text/plain")
        );
    }

    /// Pin that `extract_param` key matching is exact, not a prefix
    /// or substring match — `"clientUID"` must NOT match a lookup
    /// for `"client"`, and `"clientUIDExtended"` must NOT match a
    /// lookup for `"clientUID"`. The implementation uses `k == key`
    /// which is strict string equality; a regression to
    /// `k.starts_with(key)` or `k.contains(key)` would turn every
    /// query parameter into an attacker-controlled prefix and let a
    /// spoofed `clientUIDFake=…` value satisfy a `clientUID` probe.
    #[test]
    fn extract_param_requires_exact_key_match_not_prefix_or_substring() {
        // Lookup for "client" must not match "clientUID=…"
        assert_eq!(
            extract_param("clientUID=xyz", "client"),
            Ok(None),
            "prefix of real key must not match"
        );
        // Lookup for "clientUID" must not match "clientUIDExtended=…"
        assert_eq!(
            extract_param("clientUIDExtended=evil", "clientUID"),
            Ok(None),
            "extended-name key must not satisfy exact lookup"
        );
        // Lookup for "UID" must not match "clientUID=…"
        assert_eq!(
            extract_param("clientUID=xyz", "UID"),
            Ok(None),
            "suffix of real key must not match"
        );
    }

    /// Pin the empty-query and empty-key defensive edges:
    /// - `""` yields a single empty pair, which fails `split_once('=')`
    ///   and is skipped → `None`.
    /// - `"=value"` yields key=`""`, value=`"value"` — a lookup for
    ///   `""` matches and returns `Some("value")`. This is an edge
    ///   that could surprise callers but pinning it keeps the
    ///   behaviour stable.
    #[test]
    fn extract_param_handles_empty_query_and_empty_key() {
        assert_eq!(
            extract_param("", "anything"),
            Ok(None),
            "empty query must return None for any key"
        );
        assert_eq!(
            extract_param("=orphan", ""),
            Ok(Some("orphan".to_string())),
            "empty key matches an orphan `=value` pair — pin the current edge"
        );
    }
}
