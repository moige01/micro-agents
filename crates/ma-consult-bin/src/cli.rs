//! `clap` CLI subcommands (`mcp`, `list`, `sync`, `async`, `cancel`, `fetch`) for `ma-consult`.

use std::fs;
use std::io::{BufRead, Write};
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use serde_json::{Value, json};

use crate::client::{
    AsyncInvokeParams, AsyncOutcome, CancelOutcome, ConsultClient, FetchOutcome, SyncInvokeParams,
    SyncOutcome,
};
use crate::error::ClientError;
use crate::mcp::run_mcp_server;
use crate::transport::VsockStreamFactory;

/// Guest inter-agent Consultation helper speaking CBOR over `virtio-vsock` Port `5003`.
#[derive(Debug, Parser)]
#[command(name = "ma-consult", version, about)]
pub struct Cli {
    /// Consultation command to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Supported `ma-consult` subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Start the JSON-RPC 2.0 MCP `stdio` server exposing `consult_<agent>` and `dispatch_<agent>`.
    Mcp,
    /// List authorized Consultation targets and their input schemas as JSON.
    List,
    /// Invoke an authorized specialist Micro Agent synchronously and print its structured JSON reply.
    Sync {
        /// Authorized Consultation target name (from `ma-consult list`).
        agent: String,
        /// JSON payload string, `@path/to/file.json`, or `-` for stdin.
        #[arg(long)]
        input: String,
        /// Optional file(s) streamed into the callee's read-only `/run/inputs/*`.
        #[arg(long = "attach")]
        attach: Vec<PathBuf>,
        /// Optional timeout hint (e.g. `30s`, `2m`, or milliseconds integer).
        #[arg(long)]
        timeout: Option<String>,
        /// Optional parent-scoped idempotency key for transient retry deduplication.
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Dispatch a detached asynchronous Consultation under the current Flow Run.
    Async {
        /// Authorized Consultation target name.
        agent: String,
        /// JSON payload string, `@path/to/file.json`, or `-` for stdin.
        #[arg(long)]
        input: String,
        /// Optional file(s) streamed into the callee's read-only `/run/inputs/*`.
        #[arg(long = "attach")]
        attach: Vec<PathBuf>,
        /// Optional parent-scoped idempotency key for transient retry deduplication.
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
    },
    /// Cancel an in-flight child Consultation Invocation by ID.
    Cancel {
        /// Child Invocation identifier (`inv_...`).
        invocation_id: String,
    },
    /// Download a callee Artifact into `/run/consultations/<invocation_id>/artifacts/`.
    Fetch {
        /// Producing child Invocation identifier (`inv_...`).
        invocation_id: String,
        /// Artifact identifier or relative artifact name.
        artifact_name: String,
        /// Destination directory (defaults to `/run/consultations/<invocation_id>/artifacts`).
        #[arg(long = "out-dir")]
        out_dir: Option<PathBuf>,
    },
}

/// Executes a parsed [`Cli`] command using `factory`, `stdin_reader`, and `stdout_writer`,
/// returning the suggested process exit code (`0` on success, `1` on structured non-fatal error).
///
/// # Errors
///
/// Returns [`ClientError`] on local I/O, argument parsing, transport, or protocol failures.
pub fn run_cli<F, R, W>(
    cli: &Cli,
    factory: &F,
    mut stdin_reader: R,
    mut stdout_writer: W,
) -> Result<i32, ClientError>
where
    F: VsockStreamFactory + ?Sized,
    R: BufRead,
    W: Write,
{
    match &cli.command {
        Command::Mcp => {
            run_mcp_server(factory, stdin_reader, stdout_writer)?;
            Ok(0)
        }
        Command::List => run_list(factory, &mut stdout_writer),
        Command::Sync {
            agent,
            input,
            attach,
            timeout,
            idempotency_key,
        } => {
            let input_json = resolve_input_json(input, &mut stdin_reader)?;
            let timeout_ms = timeout.as_deref().map(parse_timeout_ms).transpose()?;
            run_sync(
                factory,
                &SyncInvokeParams {
                    target: agent.clone(),
                    input_json,
                    attachments: attach.clone(),
                    timeout_ms,
                    idempotency_key: idempotency_key.clone(),
                },
                &mut stdout_writer,
            )
        }
        Command::Async {
            agent,
            input,
            attach,
            idempotency_key,
        } => {
            let input_json = resolve_input_json(input, &mut stdin_reader)?;
            run_async(
                factory,
                &AsyncInvokeParams {
                    target: agent.clone(),
                    input_json,
                    attachments: attach.clone(),
                    idempotency_key: idempotency_key.clone(),
                },
                &mut stdout_writer,
            )
        }
        Command::Cancel { invocation_id } => run_cancel(factory, invocation_id, &mut stdout_writer),
        Command::Fetch {
            invocation_id,
            artifact_name,
            out_dir,
        } => run_fetch(
            factory,
            invocation_id,
            artifact_name,
            out_dir.as_ref(),
            &mut stdout_writer,
        ),
    }
}

fn run_list<F, W>(factory: &F, stdout_writer: &mut W) -> Result<i32, ClientError>
where
    F: VsockStreamFactory + ?Sized,
    W: Write,
{
    let client = ConsultClient::new(factory);
    let targets = client.list_targets()?;
    let serialized = serde_json::to_string_pretty(&targets)
        .map_err(|err| ClientError::protocol(format!("failed serializing targets JSON: {err}")))?;
    writeln!(stdout_writer, "{serialized}")?;
    stdout_writer.flush()?;
    Ok(0)
}

fn run_sync<F, W>(
    factory: &F,
    params: &SyncInvokeParams,
    stdout_writer: &mut W,
) -> Result<i32, ClientError>
where
    F: VsockStreamFactory + ?Sized,
    W: Write,
{
    let client = ConsultClient::new(factory);
    match client.invoke_sync(params)? {
        SyncOutcome::Ok {
            invocation_id,
            output,
            artifacts,
        } => {
            write_json(
                stdout_writer,
                &json!({
                    "status": "ok",
                    "invocation_id": invocation_id,
                    "output": output,
                    "artifacts": artifacts
                }),
            )?;
            Ok(0)
        }
        SyncOutcome::Error {
            code,
            message,
            retryable,
            invocation_id,
        } => {
            write_error_json(
                stdout_writer,
                &code,
                &message,
                retryable,
                invocation_id.as_deref(),
            )?;
            Ok(1)
        }
    }
}

fn run_async<F, W>(
    factory: &F,
    params: &AsyncInvokeParams,
    stdout_writer: &mut W,
) -> Result<i32, ClientError>
where
    F: VsockStreamFactory + ?Sized,
    W: Write,
{
    let client = ConsultClient::new(factory);
    match client.invoke_async(params)? {
        AsyncOutcome::Accepted { invocation_id } => {
            write_json(
                stdout_writer,
                &json!({
                    "status": "accepted",
                    "invocation_id": invocation_id
                }),
            )?;
            Ok(0)
        }
        AsyncOutcome::Error {
            code,
            message,
            retryable,
            invocation_id,
        } => {
            write_error_json(
                stdout_writer,
                &code,
                &message,
                retryable,
                invocation_id.as_deref(),
            )?;
            Ok(1)
        }
    }
}

fn run_cancel<F, W>(
    factory: &F,
    invocation_id: &str,
    stdout_writer: &mut W,
) -> Result<i32, ClientError>
where
    F: VsockStreamFactory + ?Sized,
    W: Write,
{
    let client = ConsultClient::new(factory);
    match client.cancel(invocation_id)? {
        CancelOutcome::Cancelled { invocation_id } => {
            write_json(
                stdout_writer,
                &json!({
                    "status": "cancelled",
                    "invocation_id": invocation_id
                }),
            )?;
            Ok(0)
        }
        CancelOutcome::Error {
            code,
            message,
            retryable,
            invocation_id,
        } => {
            write_error_json(
                stdout_writer,
                &code,
                &message,
                retryable,
                invocation_id.as_deref(),
            )?;
            Ok(1)
        }
    }
}

fn run_fetch<F, W>(
    factory: &F,
    invocation_id: &str,
    artifact_name: &str,
    out_dir: Option<&PathBuf>,
    stdout_writer: &mut W,
) -> Result<i32, ClientError>
where
    F: VsockStreamFactory + ?Sized,
    W: Write,
{
    let dest_dir = out_dir
        .cloned()
        .unwrap_or_else(|| PathBuf::from(format!("/run/consultations/{invocation_id}/artifacts")));
    let client = ConsultClient::new(factory);
    match client.fetch_artifact(invocation_id, artifact_name, &dest_dir)? {
        FetchOutcome::Fetched(art) => {
            write_json(
                stdout_writer,
                &json!({
                    "status": "ok",
                    "invocation_id": art.invocation_id,
                    "artifact_id": art.artifact_id,
                    "name": art.name,
                    "content_type": art.content_type,
                    "path": art.path,
                    "size_bytes": art.size_bytes,
                    "sha256": art.sha256
                }),
            )?;
            Ok(0)
        }
        FetchOutcome::Error {
            code,
            message,
            retryable,
            invocation_id,
        } => {
            write_error_json(
                stdout_writer,
                &code,
                &message,
                retryable,
                invocation_id.as_deref(),
            )?;
            Ok(1)
        }
    }
}

fn resolve_input_json<R: BufRead>(raw: &str, stdin_reader: &mut R) -> Result<String, ClientError> {
    let text = if raw == "-" {
        let mut buf = String::new();
        stdin_reader.read_to_string(&mut buf)?;
        buf
    } else if let Some(path) = raw.strip_prefix('@') {
        fs::read_to_string(path).map_err(|err| {
            ClientError::invalid_input(format!("failed reading input file '{path}': {err}"))
        })?
    } else {
        raw.to_owned()
    };

    let parsed: Value = serde_json::from_str(&text)
        .map_err(|err| ClientError::invalid_input(format!("--input is not valid JSON: {err}")))?;
    serde_json::to_string(&parsed)
        .map_err(|err| ClientError::invalid_input(format!("failed encoding JSON input: {err}")))
}

fn parse_timeout_ms(raw: &str) -> Result<u64, ClientError> {
    let trimmed = raw.trim();
    if let Ok(ms) = trimmed.parse::<u64>() {
        return Ok(ms);
    }
    let dur = humantime::parse_duration(trimmed)
        .map_err(|err| ClientError::invalid_input(format!("invalid --timeout '{raw}': {err}")))?;
    u64::try_from(dur.as_millis()).map_err(|_overflow| {
        ClientError::invalid_input(format!("--timeout '{raw}' overflows milliseconds"))
    })
}

fn write_error_json<W: Write>(
    writer: &mut W,
    code: &str,
    message: &str,
    retryable: bool,
    invocation_id: Option<&str>,
) -> Result<(), ClientError> {
    write_json(
        writer,
        &json!({
            "status": "error",
            "code": code,
            "message": message,
            "retryable": retryable,
            "invocation_id": invocation_id
        }),
    )
}

fn write_json<W: Write>(writer: &mut W, value: &Value) -> Result<(), ClientError> {
    let serialized = serde_json::to_string(value)
        .map_err(|err| ClientError::protocol(format!("failed serializing JSON output: {err}")))?;
    writeln!(writer, "{serialized}")?;
    writer.flush()?;
    Ok(())
}
