//! Dual-source LLM token telemetry, discrepancy detection, and optional USD cost estimation.
//!
//! Reconciles primary `cli_profile` stdout token reports against passive Credential Proxy
//! SSE/JSON token counters (`LlmUsageSource::CliProfile -> CredentialProxy -> None`), flags
//! divergences exceeding [`DISCREPANCY_THRESHOLD`] (`25%`), and never retains raw LLM prompt or
//! completion bodies.

use std::collections::BTreeMap;

use ma_core::manifest::CliProfile;
use ma_proxy::sse::LlmTokenUsage;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Relative discrepancy threshold (`25%`) above which CLI vs. proxy counts are flagged.
pub const DISCREPANCY_THRESHOLD: f64 = 0.25;

/// Denominator (`1_000_000`) converting per-million token USD prices into per-token cost.
const TOKENS_PER_MILLION: f64 = 1_000_000.0;

/// Authoritative source chosen when recording an Invocation's LLM token usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmUsageSource {
    /// Parsed directly from the host `cli_profile` stdout envelope.
    CliProfile,
    /// Fallback observed passively by the host Credential Proxy SSE/JSON stream observer.
    CredentialProxy,
    /// Neither source observed any LLM token counts.
    None,
}

/// Operator-configured per-model token pricing in USD per one million tokens.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct ModelPrice {
    /// Cost in USD per `1,000,000` uncached input tokens.
    pub input_per_1m_usd: f64,
    /// Cost in USD per `1,000,000` output tokens.
    pub output_per_1m_usd: f64,
    /// Cost in USD per `1,000,000` cache-read input tokens.
    #[serde(default)]
    pub cache_read_per_1m_usd: f64,
    /// Cost in USD per `1,000,000` cache-creation input tokens.
    #[serde(default)]
    pub cache_creation_per_1m_usd: f64,
}

impl ModelPrice {
    /// Estimates total USD cost for `usage` using this model's configured token rates.
    #[must_use]
    pub fn estimate_cost_usd(&self, usage: LlmTokenUsage) -> f64 {
        #[expect(
            clippy::cast_precision_loss,
            reason = "token counts converted to f64 for USD cost estimation"
        )]
        let input = (usage.input_tokens as f64) * self.input_per_1m_usd / TOKENS_PER_MILLION;
        #[expect(
            clippy::cast_precision_loss,
            reason = "token counts converted to f64 for USD cost estimation"
        )]
        let output = (usage.output_tokens as f64) * self.output_per_1m_usd / TOKENS_PER_MILLION;
        #[expect(
            clippy::cast_precision_loss,
            reason = "token counts converted to f64 for USD cost estimation"
        )]
        let cache_read =
            (usage.cache_read_tokens as f64) * self.cache_read_per_1m_usd / TOKENS_PER_MILLION;
        #[expect(
            clippy::cast_precision_loss,
            reason = "token counts converted to f64 for USD cost estimation"
        )]
        let cache_creation = (usage.cache_creation_tokens as f64) * self.cache_creation_per_1m_usd
            / TOKENS_PER_MILLION;

        input + output + cache_read + cache_creation
    }
}

/// Operator-configured lookup table mapping model identifiers (or prefixes) to [`ModelPrice`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PriceTable {
    models: BTreeMap<String, ModelPrice>,
}

impl PriceTable {
    /// Creates an empty [`PriceTable`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or updates the [`ModelPrice`] for `model_pattern`.
    pub fn insert(&mut self, model_pattern: impl Into<String>, price: ModelPrice) {
        self.models.insert(model_pattern.into(), price);
    }

    /// Resolves the [`ModelPrice`] for `model`, checking exact match first and longest prefix match second.
    #[must_use]
    pub fn lookup(&self, model: &str) -> Option<&ModelPrice> {
        if let Some(exact) = self.models.get(model) {
            return Some(exact);
        }
        self.models
            .iter()
            .filter(|(prefix, _)| model.starts_with(prefix.as_str()))
            .max_by_key(|(prefix, _)| prefix.len())
            .map(|(_, price)| price)
    }
}

/// Token report extracted from a host `cli_profile` stdout JSON envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliLlmUsageReport {
    /// Reported model identifier when present in the CLI envelope.
    pub model: Option<String>,
    /// Numeric token counts reported by the CLI.
    pub usage: LlmTokenUsage,
}

/// Reconciled per-Invocation LLM token telemetry summary (strictly numeric, zero prompt/completion text).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmUsageSummary {
    /// Authoritative telemetry source selected (`cli_profile`, `credential_proxy`, or `none`).
    pub source: LlmUsageSource,
    /// Optional model name associated with this usage summary.
    pub model: Option<String>,
    /// Input / prompt tokens.
    pub input_tokens: u64,
    /// Output / completion tokens.
    pub output_tokens: u64,
    /// Cache-read input tokens.
    pub cache_read_tokens: u64,
    /// Cache-creation input tokens.
    pub cache_creation_tokens: u64,
    /// Sum of all token counters.
    pub total_tokens: u64,
    /// `true` when both sources reported non-zero totals that diverged by more than `25%`.
    pub discrepancy_detected: bool,
    /// Relative discrepancy ratio `|cli - proxy| / max(cli, proxy)` when both sources reported counts.
    pub discrepancy_ratio: Option<f64>,
    /// Optional estimated cost in USD when a matching [`ModelPrice`] is configured.
    pub estimated_cost_usd: Option<f64>,
}

/// Reconciles `cli_profile` and passive `CredentialProxy` token usage counts into an [`LlmUsageSummary`].
#[must_use]
pub fn reconcile_llm_usage(
    cli_profile: Option<LlmTokenUsage>,
    proxy: Option<LlmTokenUsage>,
    model: Option<&str>,
    price_table: Option<&PriceTable>,
) -> LlmUsageSummary {
    let cli_valid = cli_profile.filter(|u| total_tokens(*u) > 0);
    let proxy_valid = proxy.filter(|u| total_tokens(*u) > 0);

    let (source, chosen) = match (cli_valid, proxy_valid) {
        (Some(cli), _) => (LlmUsageSource::CliProfile, cli),
        (None, Some(prx)) => (LlmUsageSource::CredentialProxy, prx),
        (None, None) => (LlmUsageSource::None, LlmTokenUsage::default()),
    };

    let discrepancy_ratio = match (cli_valid, proxy_valid) {
        (Some(cli), Some(prx)) => {
            let cli_total = total_tokens(cli);
            let prx_total = total_tokens(prx);
            let denom = cli_total.max(prx_total);
            if denom == 0 {
                None
            } else {
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "relative discrepancy ratio only needs floating-point precision"
                )]
                let ratio = (cli_total.abs_diff(prx_total) as f64) / (denom as f64);
                Some(ratio)
            }
        }
        _ => None,
    };

    let discrepancy_detected = discrepancy_ratio.is_some_and(|r| r > DISCREPANCY_THRESHOLD);

    let estimated_cost_usd = match (source, model, price_table) {
        (LlmUsageSource::None, _, _) | (_, None, _) | (_, _, None) => None,
        (_, Some(model_name), Some(table)) => table
            .lookup(model_name)
            .map(|price| price.estimate_cost_usd(chosen)),
    };

    LlmUsageSummary {
        source,
        model: model.map(ToOwned::to_owned),
        input_tokens: chosen.input_tokens,
        output_tokens: chosen.output_tokens,
        cache_read_tokens: chosen.cache_read_tokens,
        cache_creation_tokens: chosen.cache_creation_tokens,
        total_tokens: total_tokens(chosen),
        discrepancy_detected,
        discrepancy_ratio,
        estimated_cost_usd,
    }
}

/// Extracts numeric LLM token counts from coding agent CLI stdout JSON or NDJSON envelopes.
///
/// Strictly extracts only numeric token counters and the optional model identifier; ignores
/// raw prompt, message, and completion text.
#[must_use]
pub fn extract_cli_llm_usage(profile: CliProfile, raw_stdout: &str) -> Option<CliLlmUsageReport> {
    if matches!(profile, CliProfile::Custom) {
        return None;
    }
    let trimmed = raw_stdout.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Ok(val) = serde_json::from_str::<Value>(trimmed)
        && let Some(report) = extract_usage_from_value(&val)
    {
        return Some(report);
    }

    // Scan NDJSON lines from the end for streaming CLI envelopes.
    let mut best_model: Option<String> = None;
    let mut accumulated = LlmTokenUsage::default();
    let mut found = false;

    for line in trimmed.lines() {
        let candidate = line.trim();
        if !candidate.starts_with('{') {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(candidate) else {
            continue;
        };
        if let Some(report) = extract_usage_from_value(&val) {
            if report.model.is_some() {
                best_model = report.model;
            }
            accumulated.input_tokens = accumulated.input_tokens.max(report.usage.input_tokens);
            accumulated.output_tokens = accumulated.output_tokens.max(report.usage.output_tokens);
            accumulated.cache_read_tokens = accumulated
                .cache_read_tokens
                .max(report.usage.cache_read_tokens);
            accumulated.cache_creation_tokens = accumulated
                .cache_creation_tokens
                .max(report.usage.cache_creation_tokens);
            found = true;
        }
    }

    (found && total_tokens(accumulated) > 0).then_some(CliLlmUsageReport {
        model: best_model,
        usage: accumulated,
    })
}

/// Returns the total token count across input, output, cache-read, and cache-creation fields.
#[must_use]
pub const fn total_tokens(usage: LlmTokenUsage) -> u64 {
    usage
        .input_tokens
        .saturating_add(usage.output_tokens)
        .saturating_add(usage.cache_read_tokens)
        .saturating_add(usage.cache_creation_tokens)
}

fn extract_usage_from_value(val: &Value) -> Option<CliLlmUsageReport> {
    let model = val
        .get("model")
        .or_else(|| val.get("message").and_then(|m| m.get("model")))
        .or_else(|| val.get("response").and_then(|r| r.get("model")))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let usage_obj = val
        .get("usage")
        .or_else(|| val.get("message").and_then(|m| m.get("usage")))
        .or_else(|| val.get("response").and_then(|r| r.get("usage")))?;

    let map = usage_obj.as_object()?;
    let usage = LlmTokenUsage {
        input_tokens: map
            .get("input_tokens")
            .or_else(|| map.get("prompt_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(0),
        output_tokens: map
            .get("output_tokens")
            .or_else(|| map.get("completion_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(0),
        cache_read_tokens: map
            .get("cache_read_input_tokens")
            .or_else(|| map.get("cache_read_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(0),
        cache_creation_tokens: map
            .get("cache_creation_input_tokens")
            .or_else(|| map.get("cache_creation_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(0),
    };

    if total_tokens(usage) == 0 {
        return None;
    }

    Some(CliLlmUsageReport { model, usage })
}
