//! Pure `std::io` Port `5003` Consultation CBOR client (zero async runtime dependencies).

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use ma_proto::{
    ConsultArtifactDescriptor, ConsultRequest, ConsultResponse, ConsultTarget, MAX_CHUNK_LEN,
    MAX_CONSULT_FRAME_LEN, read_frame_limited, validate_relative_wire_path, write_frame_limited,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::ClientError;
use crate::transport::{ConsultStream, VsockStreamFactory};

/// Parameters for a synchronous Port `5003` Consultation (`InvokeSync`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncInvokeParams {
    /// Authorized target binding name.
    pub target: String,
    /// JSON-encoded callee input payload.
    pub input_json: String,
    /// Optional local files streamed via `--attach` into callee `/run/inputs/*`.
    pub attachments: Vec<PathBuf>,
    /// Optional caller timeout hint in milliseconds.
    pub timeout_ms: Option<u64>,
    /// Optional parent-scoped idempotency key.
    pub idempotency_key: Option<String>,
}

/// Parameters for an asynchronous Port `5003` Consultation (`InvokeAsync`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsyncInvokeParams {
    /// Authorized target binding name.
    pub target: String,
    /// JSON-encoded callee input payload.
    pub input_json: String,
    /// Optional local files streamed via `--attach` into callee `/run/inputs/*`.
    pub attachments: Vec<PathBuf>,
    /// Optional parent-scoped idempotency key.
    pub idempotency_key: Option<String>,
}

/// Structured result of [`ConsultClient::invoke_sync`].
#[derive(Debug, Clone, PartialEq)]
pub enum SyncOutcome {
    /// Callee succeeded with validated structured JSON output and optional Artifact descriptors.
    Ok {
        /// Child Invocation identifier.
        invocation_id: String,
        /// Validated JSON output payload.
        output: Value,
        /// Harvested Artifact descriptors downloadable via `FetchArtifact`.
        artifacts: Vec<ConsultArtifactDescriptor>,
    },
    /// Structured non-fatal error returned by the Host Router without crashing the caller.
    Error {
        /// Machine-readable error code.
        code: String,
        /// Human-readable diagnostic message.
        message: String,
        /// Whether the caller may retry.
        retryable: bool,
        /// Child Invocation identifier if one was created.
        invocation_id: Option<String>,
    },
}

/// Structured result of [`ConsultClient::invoke_async`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AsyncOutcome {
    /// Detached child Invocation accepted under the current Flow Run.
    Accepted {
        /// Newly minted child Invocation identifier.
        invocation_id: String,
    },
    /// Structured non-fatal error returned by the Host Router.
    Error {
        /// Machine-readable error code.
        code: String,
        /// Human-readable diagnostic message.
        message: String,
        /// Whether the caller may retry.
        retryable: bool,
        /// Child Invocation identifier if one was created.
        invocation_id: Option<String>,
    },
}

/// Structured result of [`ConsultClient::cancel`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelOutcome {
    /// Cancellation acknowledged by the Host Router.
    Cancelled {
        /// Target Invocation identifier.
        invocation_id: String,
    },
    /// Structured error returned by the Host Router.
    Error {
        /// Machine-readable error code.
        code: String,
        /// Human-readable diagnostic message.
        message: String,
        /// Whether the caller may retry.
        retryable: bool,
        /// Target Invocation identifier if available.
        invocation_id: Option<String>,
    },
}

/// Metadata describing a callee Artifact downloaded via [`ConsultClient::fetch_artifact`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchedArtifact {
    /// Producing child Invocation identifier.
    pub invocation_id: String,
    /// Persisted Artifact identifier (`art_...`).
    pub artifact_id: String,
    /// Safe relative Artifact name.
    pub name: String,
    /// MIME media type.
    pub content_type: String,
    /// Destination path written on disk.
    pub path: PathBuf,
    /// Verified payload byte count.
    pub size_bytes: u64,
    /// Verified lowercase hex SHA-256 digest.
    pub sha256: String,
}

/// Result of [`ConsultClient::fetch_artifact`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchOutcome {
    /// Artifact streamed, verified, and written atomically to disk.
    Fetched(FetchedArtifact),
    /// Structured error returned by the Host Router.
    Error {
        /// Machine-readable error code.
        code: String,
        /// Human-readable diagnostic message.
        message: String,
        /// Whether the caller may retry.
        retryable: bool,
        /// Target Invocation identifier if available.
        invocation_id: Option<String>,
    },
}

/// Synchronous Port `5003` Consultation RPC client backed by any [`VsockStreamFactory`].
#[derive(Debug)]
pub struct ConsultClient<'a, F: VsockStreamFactory + ?Sized> {
    factory: &'a F,
}

impl<'a, F: VsockStreamFactory + ?Sized> ConsultClient<'a, F> {
    /// Wraps `factory` in a synchronous [`ConsultClient`].
    #[must_use]
    pub const fn new(factory: &'a F) -> Self {
        Self { factory }
    }

    /// Queries authorized Consultation targets and their exact `input_schema`s via `ListTargets`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on transport, framing, or unexpected response errors.
    pub fn list_targets(&self) -> Result<Vec<ConsultTarget>, ClientError> {
        let mut stream = self.factory.connect()?;
        write_frame_limited(
            &mut stream,
            &ConsultRequest::ListTargets,
            MAX_CONSULT_FRAME_LEN,
        )?;
        let resp: ConsultResponse = read_frame_limited(&mut stream, MAX_CONSULT_FRAME_LEN)?;
        match resp {
            ConsultResponse::Targets { targets } => Ok(targets),
            ConsultResponse::Error { code, message, .. } => Err(ClientError::protocol(format!(
                "ListTargets failed ({code}): {message}"
            ))),
            other => Err(ClientError::protocol(format!(
                "unexpected response to ListTargets: {other:?}"
            ))),
        }
    }

    /// Invokes a Consultation target synchronously (`InvokeSync`), streaming optional `--attach`
    /// files in bounded `256 KiB` CBOR chunks.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on local attachment read errors, transport errors, or malformed frames.
    pub fn invoke_sync(&self, params: &SyncInvokeParams) -> Result<SyncOutcome, ClientError> {
        let attachment_count = u32::try_from(params.attachments.len())
            .map_err(|_overflow| ClientError::invalid_input("too many attachment files"))?;
        let wire_names = attachment_wire_names(&params.attachments)?;
        let mut stream = self.factory.connect()?;

        write_frame_limited(
            &mut stream,
            &ConsultRequest::InvokeSync {
                target: params.target.clone(),
                input_json: params.input_json.clone(),
                idempotency_key: params.idempotency_key.clone(),
                timeout_ms: params.timeout_ms,
                attachment_count,
            },
            MAX_CONSULT_FRAME_LEN,
        )?;

        stream_attachments(&mut stream, &params.attachments, &wire_names)?;

        let resp: ConsultResponse = read_frame_limited(&mut stream, MAX_CONSULT_FRAME_LEN)?;
        match resp {
            ConsultResponse::SyncResult {
                invocation_id,
                output_json,
                artifacts,
            } => {
                let output: Value = serde_json::from_str(&output_json).map_err(|err| {
                    ClientError::protocol(format!("callee output_json is not valid JSON: {err}"))
                })?;
                Ok(SyncOutcome::Ok {
                    invocation_id,
                    output,
                    artifacts,
                })
            }
            ConsultResponse::Error {
                code,
                message,
                retryable,
                invocation_id,
            } => Ok(SyncOutcome::Error {
                code,
                message,
                retryable,
                invocation_id,
            }),
            other => Err(ClientError::protocol(format!(
                "unexpected response to InvokeSync: {other:?}"
            ))),
        }
    }

    /// Dispatches a detached Consultation under the current Flow Run (`InvokeAsync`).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on local attachment read errors, transport errors, or malformed frames.
    pub fn invoke_async(&self, params: &AsyncInvokeParams) -> Result<AsyncOutcome, ClientError> {
        let attachment_count = u32::try_from(params.attachments.len())
            .map_err(|_overflow| ClientError::invalid_input("too many attachment files"))?;
        let wire_names = attachment_wire_names(&params.attachments)?;
        let mut stream = self.factory.connect()?;

        write_frame_limited(
            &mut stream,
            &ConsultRequest::InvokeAsync {
                target: params.target.clone(),
                input_json: params.input_json.clone(),
                idempotency_key: params.idempotency_key.clone(),
                attachment_count,
            },
            MAX_CONSULT_FRAME_LEN,
        )?;

        stream_attachments(&mut stream, &params.attachments, &wire_names)?;

        let resp: ConsultResponse = read_frame_limited(&mut stream, MAX_CONSULT_FRAME_LEN)?;
        match resp {
            ConsultResponse::AsyncAccepted { invocation_id } => {
                Ok(AsyncOutcome::Accepted { invocation_id })
            }
            ConsultResponse::Error {
                code,
                message,
                retryable,
                invocation_id,
            } => Ok(AsyncOutcome::Error {
                code,
                message,
                retryable,
                invocation_id,
            }),
            other => Err(ClientError::protocol(format!(
                "unexpected response to InvokeAsync: {other:?}"
            ))),
        }
    }

    /// Requests cancellation of an in-flight child Consultation (`Cancel`).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on transport or framing errors.
    pub fn cancel(&self, invocation_id: &str) -> Result<CancelOutcome, ClientError> {
        let mut stream = self.factory.connect()?;
        write_frame_limited(
            &mut stream,
            &ConsultRequest::Cancel {
                invocation_id: invocation_id.to_owned(),
            },
            MAX_CONSULT_FRAME_LEN,
        )?;
        let resp: ConsultResponse = read_frame_limited(&mut stream, MAX_CONSULT_FRAME_LEN)?;
        match resp {
            ConsultResponse::Cancelled { invocation_id } => {
                Ok(CancelOutcome::Cancelled { invocation_id })
            }
            ConsultResponse::Error {
                code,
                message,
                retryable,
                invocation_id,
            } => Ok(CancelOutcome::Error {
                code,
                message,
                retryable,
                invocation_id,
            }),
            other => Err(ClientError::protocol(format!(
                "unexpected response to Cancel: {other:?}"
            ))),
        }
    }

    /// Downloads a callee Artifact via `FetchArtifact`, verifying its SHA-256 checksum and writing
    /// it atomically inside `out_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on transport, framing, path-safety, I/O, or SHA-256 verification errors.
    pub fn fetch_artifact(
        &self,
        invocation_id: &str,
        artifact_name: &str,
        out_dir: &Path,
    ) -> Result<FetchOutcome, ClientError> {
        let mut stream = self.factory.connect()?;
        write_frame_limited(
            &mut stream,
            &ConsultRequest::FetchArtifact {
                invocation_id: invocation_id.to_owned(),
                artifact_id: artifact_name.to_owned(),
            },
            MAX_CONSULT_FRAME_LEN,
        )?;

        let first: ConsultResponse = read_frame_limited(&mut stream, MAX_CONSULT_FRAME_LEN)?;
        let (artifact_id, name, content_type, declared_size, declared_sha) = match first {
            ConsultResponse::ArtifactStart {
                artifact_id,
                name,
                content_type,
                size_bytes,
                sha256,
            } => (artifact_id, name, content_type, size_bytes, sha256),
            ConsultResponse::Error {
                code,
                message,
                retryable,
                invocation_id,
            } => {
                return Ok(FetchOutcome::Error {
                    code,
                    message,
                    retryable,
                    invocation_id,
                });
            }
            other => {
                return Err(ClientError::protocol(format!(
                    "unexpected response to FetchArtifact: {other:?}"
                )));
            }
        };

        validate_relative_wire_path(&name)?;
        let mut dest = out_dir.to_path_buf();
        for seg in name.split('/') {
            dest.push(seg);
        }
        let parent = dest.parent().ok_or_else(|| {
            ClientError::invalid_input(format!(
                "destination '{}' has no parent dir",
                dest.display()
            ))
        })?;
        fs::create_dir_all(parent)?;

        let tmp_path = parent.join(format!(".tmp.fetch.{artifact_id}"));
        let (size_bytes, sha256) = match receive_artifact_to_file(
            &mut stream,
            &tmp_path,
            &name,
            declared_size,
            &declared_sha,
        ) {
            Ok(ok) => ok,
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
        };

        fs::rename(&tmp_path, &dest)?;

        Ok(FetchOutcome::Fetched(FetchedArtifact {
            invocation_id: invocation_id.to_owned(),
            artifact_id,
            name,
            content_type,
            path: dest,
            size_bytes,
            sha256,
        }))
    }
}

fn receive_artifact_to_file(
    stream: &mut Box<dyn ConsultStream>,
    tmp_path: &Path,
    name: &str,
    declared_size: u64,
    declared_sha: &str,
) -> Result<(u64, String), ClientError> {
    let mut file = File::create(tmp_path)?;
    let mut hasher = Sha256::new();
    let mut received: u64 = 0;

    loop {
        let frame: ConsultResponse = read_frame_limited(&mut *stream, MAX_CONSULT_FRAME_LEN)?;
        match frame {
            ConsultResponse::ArtifactChunk { data } => {
                received = received.saturating_add(data.len() as u64);
                hasher.update(&data);
                file.write_all(&data)?;
            }
            ConsultResponse::ArtifactEnd { sha256: end_sha } => {
                file.sync_all()?;
                let actual_sha = hex::encode(hasher.finalize());
                if received != declared_size {
                    return Err(ClientError::protocol(format!(
                        "artifact '{name}' declared {declared_size} bytes, received {received}"
                    )));
                }
                if actual_sha != declared_sha || actual_sha != end_sha {
                    return Err(ClientError::checksum_mismatch(declared_sha, actual_sha));
                }
                return Ok((received, actual_sha));
            }
            ConsultResponse::Error { code, message, .. } => {
                return Err(ClientError::protocol(format!(
                    "FetchArtifact interrupted ({code}): {message}"
                )));
            }
            other => {
                return Err(ClientError::protocol(format!(
                    "unexpected frame during FetchArtifact: {other:?}"
                )));
            }
        }
    }
}

/// Checks every `--attach` path before anything is sent and returns its wire name, which is the
/// file name staged under `/run/inputs/`; two attachments with the same file name are rejected.
fn attachment_wire_names(attachments: &[PathBuf]) -> Result<Vec<&str>, ClientError> {
    let mut seen = HashSet::with_capacity(attachments.len());
    attachments
        .iter()
        .map(|path| {
            let file_name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
                ClientError::invalid_input(format!(
                    "attachment '{}' has invalid filename",
                    path.display()
                ))
            })?;
            validate_relative_wire_path(file_name)?;
            if !seen.insert(file_name) {
                return Err(ClientError::invalid_input(format!(
                    "attachment '{}' repeats the file name '{file_name}'",
                    path.display()
                )));
            }
            Ok(file_name)
        })
        .collect()
}

fn stream_attachments(
    stream: &mut Box<dyn ConsultStream>,
    attachments: &[PathBuf],
    wire_names: &[&str],
) -> Result<(), ClientError> {
    let mut chunk_buf = vec![0_u8; MAX_CHUNK_LEN];
    for (path, file_name) in attachments.iter().zip(wire_names) {
        let meta = fs::metadata(path).map_err(|err| {
            ClientError::invalid_input(format!(
                "failed reading attachment '{}': {err}",
                path.display()
            ))
        })?;
        if !meta.is_file() {
            return Err(ClientError::invalid_input(format!(
                "attachment '{}' is not a regular file",
                path.display()
            )));
        }

        write_frame_limited(
            &mut *stream,
            &ConsultRequest::AttachStart {
                path: (*file_name).to_owned(),
                size_bytes: meta.len(),
            },
            MAX_CONSULT_FRAME_LEN,
        )?;

        let mut file = File::open(path)?;
        let mut hasher = Sha256::new();
        loop {
            let n = file.read(&mut chunk_buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&chunk_buf[..n]);
            write_frame_limited(
                &mut *stream,
                &ConsultRequest::AttachChunk {
                    data: chunk_buf[..n].to_vec(),
                },
                MAX_CONSULT_FRAME_LEN,
            )?;
        }

        let sha256 = hex::encode(hasher.finalize());
        write_frame_limited(
            &mut *stream,
            &ConsultRequest::AttachEnd { sha256 },
            MAX_CONSULT_FRAME_LEN,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoHost;

    impl VsockStreamFactory for NoHost {
        fn connect(&self) -> Result<Box<dyn ConsultStream>, ClientError> {
            panic!("attachment validation must fail before connecting to the host");
        }
    }

    #[test]
    fn attachments_sharing_a_file_name_are_rejected_before_connecting() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("a").join("notes.txt");
        let second = dir.path().join("b").join("notes.txt");
        for path in [&first, &second] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"x").unwrap();
        }

        let err = ConsultClient::new(&NoHost)
            .invoke_sync(&SyncInvokeParams {
                target: "sheriff".to_owned(),
                input_json: "{}".to_owned(),
                attachments: vec![first, second],
                timeout_ms: None,
                idempotency_key: None,
            })
            .unwrap_err();

        assert!(err.is_invalid_input(), "{err}");
    }
}
