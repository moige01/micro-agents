//! Streaming `ma_sec_*` Sentinel Token scrubbing that survives Port `5004` frame boundaries.

use ma_core::domain::scrub_sentinel_tokens;

/// Byte prefix shared by every `ma_sec_*` Sentinel Token.
const SENTINEL_PREFIX: &[u8] = b"ma_sec_";

/// Longest `ma_sec_*` run (`1 KiB`) held back before it is redacted whole.
///
/// Real Sentinel Tokens are a few dozen bytes, so a longer run is redacted immediately instead of
/// buffering guest output without bound.
const MAX_CARRY_BYTES: usize = 1024;

/// Scrubs Sentinel Tokens from one log stream, holding back a token split across chunks.
#[derive(Debug, Default)]
pub(crate) struct SentinelCarry {
    carry: Vec<u8>,
    in_token: bool,
}

impl SentinelCarry {
    /// Feeds the next chunk and returns the scrubbed text that is safe to emit now.
    pub(crate) fn push(&mut self, bytes: &[u8]) -> String {
        let mut bytes = bytes;
        if self.in_token {
            let skip = bytes.iter().take_while(|b| is_token_byte(**b)).count();
            bytes = &bytes[skip..];
            if bytes.is_empty() {
                return String::new();
            }
            self.in_token = false;
        }
        self.carry.extend_from_slice(bytes);
        let mut split = safe_split(&self.carry);
        if self.carry.len() - split > MAX_CARRY_BYTES {
            self.in_token = ends_inside_token(&self.carry);
            split = self.carry.len();
        }
        let emit: Vec<u8> = self.carry.drain(..split).collect();
        render(&emit)
    }

    /// Releases and scrubs every byte still held back; call once the stream ends.
    pub(crate) fn finish(&mut self) -> String {
        self.in_token = false;
        render(&std::mem::take(&mut self.carry))
    }
}

fn render(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    scrub_sentinel_tokens(&String::from_utf8_lossy(bytes))
}

const fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn prefix_positions(buf: &[u8]) -> impl Iterator<Item = usize> + '_ {
    buf.windows(SENTINEL_PREFIX.len())
        .enumerate()
        .filter(|(_, w)| *w == SENTINEL_PREFIX)
        .map(|(i, _)| i)
}

fn ends_inside_token(buf: &[u8]) -> bool {
    prefix_positions(buf).any(|start| {
        buf[start + SENTINEL_PREFIX.len()..]
            .iter()
            .all(|b| is_token_byte(*b))
    })
}

/// Number of leading bytes of `buf` that can be scrubbed and emitted without splitting a token.
fn safe_split(buf: &[u8]) -> usize {
    let len = buf.len();
    let run = buf.iter().rev().take_while(|b| is_token_byte(**b)).count();
    let run_start = len - run;
    let mut split = prefix_positions(&buf[run_start..]).next().map_or_else(
        || {
            len - (1..SENTINEL_PREFIX.len())
                .rev()
                .find(|&k| buf.ends_with(&SENTINEL_PREFIX[..k]))
                .unwrap_or(0)
        },
        |p| run_start + p,
    );
    split = split.min(len - incomplete_utf8_tail(buf));
    while split > 0 && split < len && (buf[split] & 0b1100_0000) == 0b1000_0000 {
        split -= 1;
    }
    split
}

/// Length of a trailing UTF-8 sequence in `buf` that still misses continuation bytes.
fn incomplete_utf8_tail(buf: &[u8]) -> usize {
    for back in 1..=buf.len().min(3) {
        let b = buf[buf.len() - back];
        if b & 0b1100_0000 == 0b1000_0000 {
            continue;
        }
        let needed = match b {
            0xF0.. => 4,
            0xE0.. => 3,
            0xC0.. => 2,
            _ => 1,
        };
        return if needed > back { back } else { 0 };
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(chunks: &[&[u8]]) -> String {
        let mut carry = SentinelCarry::default();
        let mut out = String::new();
        for chunk in chunks {
            out.push_str(&carry.push(chunk));
        }
        out.push_str(&carry.finish());
        out
    }

    #[test]
    fn token_split_across_chunks_is_scrubbed() {
        assert_eq!(
            run(&[b"key=ma_se", b"c_abc", b"123 done\n"]),
            "key=[REDACTED_SENTINEL] done\n"
        );
    }

    #[test]
    fn complete_lines_are_not_held_back() {
        let mut carry = SentinelCarry::default();
        assert_eq!(carry.push(b"plain line\n"), "plain line\n");
    }

    #[test]
    fn multibyte_char_split_across_chunks_survives() {
        assert_eq!(run(&[&[b'a', 0xC3], &[0xA9, b'b']]), "a\u{e9}b");
    }

    #[test]
    fn oversized_token_is_redacted_without_leaking_its_tail() {
        let mut first = b"ma_sec_".to_vec();
        first.extend(std::iter::repeat_n(b'a', 4096));
        assert_eq!(run(&[&first, b"bbbb tail"]), "[REDACTED_SENTINEL] tail");
    }
}
