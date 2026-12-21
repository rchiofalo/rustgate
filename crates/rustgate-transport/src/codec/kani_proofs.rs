// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Kani proofs for the framing codecs.
//!
//! The codecs split raw bytes from untrusted peers into frames, so a slip in
//! their length arithmetic can panic a connection task or misplace a frame
//! boundary. Unit tests and fuzz targets sample inputs; Kani checks a proof
//! for every input up to a small size and every codec setting. See "Proofs
//! (Kani)" in CONTRIBUTING.md.
//!
//! The XML codec is not here: its nested scans are too costly to prove even
//! for five bytes, so it relies on its unit tests and fuzz target.
//!
//! A panic, an arithmetic overflow or an out-of-bounds access anywhere in a
//! proof fails it, in addition to what it asserts.

use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering::Relaxed;

use super::*;

/// Longest input tried, except where a proof says otherwise. It holds the
/// widest header, a frame and part of the next one. The cost of a proof
/// grows quickly with it.
const MAX_INPUT: usize = 8;

/// The most a codec may ask `BytesMut::reserve` for at the moment.
static RESERVE_CAP: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Stands in for `BytesMut::reserve`, whose reallocation is too costly to
/// model. Reserving never changes a buffer's contents, so the proofs lose
/// nothing but the allocation itself, and gain a check of its size. Buffers
/// that a proof writes to need their capacity up front.
fn checked_reserve(_: &mut BytesMut, additional: usize) {
    assert!(additional <= RESERVE_CAP.load(Relaxed));
}

/// Stands in for the formatting of error messages, which is also costly.
fn no_format(_: std::fmt::Arguments<'_>) -> String {
    String::new()
}

/// Decodes once, and checks that the codec reserves at most `cap` bytes.
fn decode<D>(codec: &mut D, src: &mut BytesMut, cap: usize) -> Result<Option<BytesMut>, io::Error>
where
    D: Decoder<Item = BytesMut, Error = io::Error>,
{
    RESERVE_CAP.store(cap, Relaxed);
    let result = codec.decode(src);
    RESERVE_CAP.store(usize::MAX, Relaxed);
    result
}

/// Up to `N` arbitrary bytes.
struct Input<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> Input<N> {
    fn any() -> Self {
        Self {
            bytes: kani::any(),
            len: kani::any_where(|len| *len <= N),
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// A buffer holding the first `len` bytes, with room for the rest.
    fn buffer(&self, len: usize) -> BytesMut {
        let mut buf = BytesMut::with_capacity(N);
        buf.extend_from_slice(&self.as_slice()[..len]);
        buf
    }
}

fn any_header_size() -> HeaderSize {
    match kani::any::<u8>() % 3 {
        0 => HeaderSize::One,
        1 => HeaderSize::Two,
        _ => HeaderSize::Four,
    }
}

/// Asserts that `a` and `b` hold the same bytes. Comparing one arbitrary
/// position covers all of them, and is cheaper than a loop.
fn assert_same(a: &[u8], b: &[u8]) {
    assert!(a.len() == b.len());
    let i: usize = kani::any();
    if i < a.len() {
        assert!(a[i] == b[i]);
    }
}

/// What a big-endian length field says.
fn be_value(field: &[u8]) -> usize {
    field
        .iter()
        .fold(0, |value, &b| (value << 8) | usize::from(b))
}

// Length-prefixed

#[kani::proof]
#[kani::unwind(10)]
#[kani::stub(BytesMut::reserve, checked_reserve)]
#[kani::stub(std::fmt::format, no_format)]
fn length_prefixed_decode() {
    let header_size = any_header_size();
    let max = kani::any();
    let mut codec = LengthPrefixedCodec::new(header_size).with_max_frame_size(max);
    let input = Input::<MAX_INPUT>::any();
    let mut src = input.buffer(input.len);
    let result = decode(&mut codec, &mut src, max);

    let input = input.as_slice();
    let h = header_size.byte_count();
    if input.len() < h {
        assert!(matches!(result, Ok(None)));
        assert_same(&src, input);
        return;
    }
    let len = be_value(&input[..h]);
    let body = &input[h..];
    match result {
        Err(_) => assert!(len > max),
        Ok(None) => {
            assert!(len <= max && body.len() < len);
            assert!(codec.pending_len == Some(len));
            assert_same(&src, body);
        }
        Ok(Some(frame)) => {
            assert!(len <= max && codec.pending_len.is_none());
            assert_same(&frame, &body[..len]);
            assert_same(&src, &body[len..]);
        }
    }
}

/// A stream that arrives in two reads gives the same first result as one
/// that arrives at once. Only this codec keeps state between calls: the
/// others leave the buffer alone until they return a frame, which their
/// `decode` proofs check.
#[kani::proof]
#[kani::unwind(10)]
#[kani::stub(BytesMut::reserve, checked_reserve)]
#[kani::stub(std::fmt::format, no_format)]
fn length_prefixed_two_reads() {
    let header_size = any_header_size();
    let max = kani::any();
    let new_codec = || LengthPrefixedCodec::new(header_size).with_max_frame_size(max);
    let input = Input::<6>::any();
    let mut at_once = input.buffer(input.len);
    let expected = new_codec().decode(&mut at_once);

    let cut = kani::any_where(|cut| *cut <= input.len);
    let mut src = input.buffer(cut);
    let mut codec = new_codec();
    let mut result = codec.decode(&mut src);
    let mut unread = &input.as_slice()[cut..];
    if matches!(result, Ok(None)) {
        src.extend_from_slice(unread);
        unread = &[];
        result = codec.decode(&mut src);
    }

    match (expected, result) {
        (Ok(Some(expected)), Ok(Some(frame))) => {
            assert_same(&expected, &frame);
            assert!(at_once.len() == src.len() + unread.len());
        }
        (Ok(None), Ok(None)) | (Err(_), Err(_)) => {}
        _ => unreachable!("the reads change the result"),
    }
}

#[kani::proof]
#[kani::unwind(10)]
#[kani::stub(BytesMut::reserve, checked_reserve)]
#[kani::stub(std::fmt::format, no_format)]
fn length_prefixed_round_trip() {
    let max = kani::any();
    let mut codec = LengthPrefixedCodec::new(any_header_size()).with_max_frame_size(max);
    let payload = Input::<4>::any();
    let mut wire = BytesMut::with_capacity(8);
    let encoded = codec.encode(payload.buffer(payload.len), &mut wire);
    assert!(encoded.is_ok() == (payload.len <= max));
    if encoded.is_ok() {
        match codec.decode(&mut wire) {
            Ok(Some(frame)) => assert_same(&frame, payload.as_slice()),
            _ => unreachable!("an encoded frame does not decode"),
        }
        assert!(wire.is_empty());
    }
}

// Varint-delimited

/// What the varint at the front of `bytes` says: its size and full value,
/// which can exceed 64 bits. `None` if none of the first ten bytes ends it.
fn varint_value(bytes: &[u8]) -> Option<(usize, u128)> {
    let mut value = 0;
    for (i, &b) in bytes.iter().take(10).enumerate() {
        value |= u128::from(b & 0x7F) << (7 * i);
        if b & 0x80 == 0 {
            return Some((i + 1, value));
        }
    }
    None
}

// 11 bytes: the longest prefix, and one more.
#[kani::proof]
#[kani::unwind(12)]
#[kani::stub(BytesMut::reserve, checked_reserve)]
#[kani::stub(std::fmt::format, no_format)]
fn varint_decode() {
    let max: usize = kani::any();
    let mut codec = VarintDelimitedCodec::new().with_max_frame_size(max);
    let max = max.min(MAX_FRAME_SIZE);
    let input = Input::<11>::any();
    let mut src = input.buffer(input.len);
    let result = decode(&mut codec, &mut src, max);

    let input = input.as_slice();
    let Some((h, len)) = varint_value(input) else {
        if input.len() < 10 {
            assert!(matches!(result, Ok(None)));
            assert_same(&src, input);
        } else {
            assert!(result.is_err());
        }
        return;
    };
    let body = &input[h..];
    match result {
        Err(_) => assert!(len > max as u128),
        Ok(None) => {
            assert!(len <= max as u128 && (body.len() as u128) < len);
            assert_same(&src, input);
        }
        Ok(Some(frame)) => {
            assert!(len <= max as u128);
            assert_same(&frame, &body[..len as usize]);
            assert_same(&src, &body[len as usize..]);
        }
    }
}

/// Payloads this short have a one-byte prefix; a unit test covers longer
/// prefixes.
#[kani::proof]
#[kani::unwind(12)]
#[kani::stub(BytesMut::reserve, checked_reserve)]
#[kani::stub(std::fmt::format, no_format)]
fn varint_round_trip() {
    let max: usize = kani::any();
    let mut codec = VarintDelimitedCodec::new().with_max_frame_size(max);
    let payload = Input::<4>::any();
    let mut wire = BytesMut::with_capacity(8);
    let encoded = codec.encode(payload.buffer(payload.len), &mut wire);
    assert!(encoded.is_ok() == (payload.len <= max));
    if encoded.is_ok() {
        match codec.decode(&mut wire) {
            Ok(Some(frame)) => assert_same(&frame, payload.as_slice()),
            _ => unreachable!("an encoded frame does not decode"),
        }
        assert!(wire.is_empty());
    }
}

// Length inside a fixed header

#[kani::proof]
#[kani::unwind(10)]
#[kani::stub(BytesMut::reserve, checked_reserve)]
#[kani::stub(std::fmt::format, no_format)]
fn header_length_decode() {
    // Any settings, including a length field outside the header (#1552).
    let (header_len, offset): (usize, usize) = (kani::any(), kani::any());
    let length_size = any_header_size();
    let max: usize = kani::any();
    let mut codec =
        HeaderLengthCodec::new(header_len, offset, length_size).with_max_frame_size(max);
    let max = max.min(MAX_FRAME_SIZE);
    let input = Input::<MAX_INPUT>::any();
    let mut src = input.buffer(input.len);
    let result = decode(&mut codec, &mut src, max);

    let input = input.as_slice();
    if input.len() < header_len {
        assert!(matches!(result, Ok(None)));
        assert_same(&src, input);
        return;
    }
    let field = offset
        .checked_add(length_size.byte_count())
        .and_then(|end| input[..header_len].get(offset..end));
    let Some(field) = field else {
        assert!(result.is_err());
        return;
    };
    let len = be_value(field);
    match result {
        Err(_) => assert!(len > max),
        Ok(None) => {
            assert!(len <= max && input.len() < header_len + len);
            assert_same(&src, input);
        }
        Ok(Some(frame)) => {
            assert!(len <= max);
            assert_same(&frame, &input[..header_len + len]);
            assert_same(&src, &input[header_len + len..]);
        }
    }
}

// Line-delimited

#[kani::proof]
#[kani::unwind(10)]
#[kani::stub(BytesMut::reserve, checked_reserve)]
#[kani::stub(std::fmt::format, no_format)]
fn line_decode() {
    let input = Input::<MAX_INPUT>::any();
    let mut src = input.buffer(input.len);
    let result = decode(&mut LineDelimitedCodec::new(), &mut src, 0);

    let input = input.as_slice();
    match (input.iter().position(|&b| b == b'\n'), result) {
        (Some(end), Ok(Some(line))) => {
            let text = &input[..end];
            assert_same(&line, text.strip_suffix(b"\r").unwrap_or(text));
            assert_same(&src, &input[end + 1..]);
        }
        (None, Ok(None)) => assert_same(&src, input),
        _ => unreachable!("a line is found if and only if there is one"),
    }
}
