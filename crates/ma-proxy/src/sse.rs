//! Zero-buffer passive SSE and JSON LLM token usage observer.
//!
//! Extracts Anthropic and OpenAI-compatible numeric token counters incrementally from streaming
//! proxy responses without storing raw prompt or completion bodies.

use std::fmt::{self, Debug, Formatter};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Maximum single SSE or JSON line inspected in memory (64 KiB).
const MAX_LINE_BYTES: usize = 64 * 1024;

/// Aggregated passively observed LLM token usage counters for an Invocation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmTokenUsage {
    /// Prompt / input token count.
    pub input_tokens: u64,
    /// Completion / output token count.
    pub output_tokens: u64,
    /// Cached input tokens read (when reported by provider).
    pub cache_read_tokens: u64,
    /// Cached input tokens created (when reported by provider).
    pub cache_creation_tokens: u64,
}

/// Thread-safe accumulator aggregating [`LlmTokenUsage`] across all responses for a Sandbox.
#[derive(Debug, Default)]
pub struct LlmUsageAccumulator {
    input: AtomicU64,
    output: AtomicU64,
    cache_read: AtomicU64,
    cache_creation: AtomicU64,
}

impl LlmUsageAccumulator {
    /// Creates an empty [`LlmUsageAccumulator`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a completed response's token counts into the running totals.
    pub fn add(&self, usage: LlmTokenUsage) {
        self.input.fetch_add(usage.input_tokens, Ordering::Relaxed);
        self.output
            .fetch_add(usage.output_tokens, Ordering::Relaxed);
        self.cache_read
            .fetch_add(usage.cache_read_tokens, Ordering::Relaxed);
        self.cache_creation
            .fetch_add(usage.cache_creation_tokens, Ordering::Relaxed);
    }

    /// Returns a point-in-time snapshot of accumulated token counts.
    #[must_use]
    pub fn snapshot(&self) -> LlmTokenUsage {
        LlmTokenUsage {
            input_tokens: self.input.load(Ordering::Relaxed),
            output_tokens: self.output.load(Ordering::Relaxed),
            cache_read_tokens: self.cache_read.load(Ordering::Relaxed),
            cache_creation_tokens: self.cache_creation.load(Ordering::Relaxed),
        }
    }
}

/// Per-response incremental SSE / JSON parser feeding observed token counts into an
/// [`LlmUsageAccumulator`] without retaining prompt or completion content.
pub struct LlmUsageStreamObserver {
    accumulator: Arc<LlmUsageAccumulator>,
    line_buf: Vec<u8>,
    line_overflow: bool,
    current: LlmTokenUsage,
    committed: bool,
}

impl Debug for LlmUsageStreamObserver {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("LlmUsageStreamObserver")
            .field("current", &self.current)
            .field("committed", &self.committed)
            .finish_non_exhaustive()
    }
}

impl Drop for LlmUsageStreamObserver {
    fn drop(&mut self) {
        self.finish();
    }
}

impl LlmUsageStreamObserver {
    /// Creates a new stream observer bound to `accumulator`.
    #[must_use]
    pub fn new(accumulator: Arc<LlmUsageAccumulator>) -> Self {
        Self {
            accumulator,
            line_buf: Vec::new(),
            line_overflow: false,
            current: LlmTokenUsage::default(),
            committed: false,
        }
    }

    /// Feeds the next raw response body chunk without buffering the full body.
    pub fn observe_chunk(&mut self, chunk: &[u8]) {
        for &byte in chunk {
            if byte == b'\n' {
                if !self.line_overflow {
                    self.process_line();
                }
                self.line_buf.clear();
                self.line_overflow = false;
            } else if !self.line_overflow {
                if self.line_buf.len() < MAX_LINE_BYTES {
                    self.line_buf.push(byte);
                } else {
                    self.line_buf.clear();
                    self.line_overflow = true;
                }
            }
        }
    }

    /// Flushes any trailing line and commits this response's token counts once to the accumulator.
    pub fn finish(&mut self) {
        if self.committed {
            return;
        }
        if !self.line_overflow && !self.line_buf.is_empty() {
            self.process_line();
        }
        self.line_buf.clear();
        self.line_overflow = false;
        self.committed = true;
        self.accumulator.add(self.current);
    }

    /// Returns the token counts observed so far for this single HTTP response.
    #[must_use]
    pub const fn current_usage(&self) -> LlmTokenUsage {
        self.current
    }

    fn process_line(&mut self) {
        let Ok(line) = std::str::from_utf8(&self.line_buf) else {
            return;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }

        let json_str = if let Some(rest) = trimmed.strip_prefix("data:") {
            rest.trim()
        } else if trimmed.starts_with('{') {
            trimmed
        } else {
            return;
        };

        if json_str == "[DONE]" || !json_str.starts_with('{') {
            return;
        }
        if !json_str.contains("\"usage\"") {
            return;
        }

        let Ok(val) = serde_json::from_str::<Value>(json_str) else {
            return;
        };

        // Top-level `usage` (Anthropic message_delta & non-streaming, OpenAI chat/completions)
        if let Some(usage) = val.get("usage") {
            self.extract_usage_object(usage);
        }
        // Nested `message.usage` (Anthropic SSE `message_start`)
        if let Some(usage) = val.get("message").and_then(|m| m.get("usage")) {
            self.extract_usage_object(usage);
        }
        // Nested `response.usage` (OpenAI Responses API `response.completed`)
        if let Some(usage) = val.get("response").and_then(|r| r.get("usage")) {
            self.extract_usage_object(usage);
        }
    }

    fn extract_usage_object(&mut self, usage: &Value) {
        let Some(map) = usage.as_object() else {
            return;
        };
        if let Some(n) = map
            .get("input_tokens")
            .or_else(|| map.get("prompt_tokens"))
            .and_then(Value::as_u64)
        {
            self.current.input_tokens = self.current.input_tokens.max(n);
        }
        if let Some(n) = map
            .get("output_tokens")
            .or_else(|| map.get("completion_tokens"))
            .and_then(Value::as_u64)
        {
            self.current.output_tokens = self.current.output_tokens.max(n);
        }
        if let Some(n) = map.get("cache_read_input_tokens").and_then(Value::as_u64) {
            self.current.cache_read_tokens = self.current.cache_read_tokens.max(n);
        }
        if let Some(n) = map
            .get("cache_creation_input_tokens")
            .and_then(Value::as_u64)
        {
            self.current.cache_creation_tokens = self.current.cache_creation_tokens.max(n);
        }
    }
}
