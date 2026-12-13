//! Host Port `5003` Consultation Router enforcing identity, policies, budgets, dedup,
//! stream-EOF cancellation, bounded attachment/artifact transfers, and async draining.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::{self, Debug, Formatter};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use bytes::Bytes;
use chrono::Utc;
use dashmap::DashMap;
use ma_core::domain::{InvocationRecord, InvocationStatus, PhaseTimings};
use ma_core::ids::{FlowRunId, InvocationId};
use ma_core::manifest::{FlowManifest, InheritWorkspace, ManifestBundle};
use ma_core::traits::{AsyncStream, ObjectStore, SandboxHandle, StateStore};
use ma_proto::{
    ConsultRequest, ConsultResponse, MAX_CHUNK_LEN, MAX_CONSULT_FRAME_LEN, PORT_CONSULT,
    read_frame_limited_async, validate_relative_wire_path, write_frame_limited_async,
};
use ma_workspace::workspace::WorkspaceLease;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::error::ConsultError;
use crate::executor::{CalleeExecutor, CalleeLaunchRequest, CalleeOutcome, StagedAttachment};
use crate::policy::{
    AuthorizedTarget, ConsultMode, EffectiveConsultationPolicy, MAX_ATTACH_FILES,
    MAX_ATTACH_SINGLE_FILE_BYTES, MAX_ATTACH_TOTAL_BYTES,
};

/// Most Port `5003` streams served at once for one caller sandbox; further connections wait in the
/// vsock backlog. Leaves room for list, fetch and cancel calls beside the in-flight consultations.
const MAX_CONCURRENT_STREAMS_PER_CALLER: usize = 16;
/// Longest wait for a caller's request or attachment frame, so an idle stream cannot pin a task.
const CONSULT_FRAME_TIMEOUT: Duration = Duration::from_secs(30);

/// Host-bound identity and policy context tied strictly to one caller Sandbox's Port `5003` socket.
#[derive(Debug, Clone)]
pub struct CallerContext {
    /// Owning Flow Run identifier.
    pub flow_run_id: FlowRunId,
    /// Calling Invocation identifier.
    pub invocation_id: InvocationId,
    /// 1-based attempt number of the calling Invocation.
    pub attempt: u32,
    /// Calling Micro Agent name.
    pub agent_name: String,
    /// Lineage of agent names leading to and including this caller (`["code-reviewer"]`).
    pub call_chain: Vec<String>,
    /// Current consultation nesting depth (`0` for root Flow step).
    pub depth: u32,
    /// Monotonic deadline when the calling Invocation times out (used for timeout clamping).
    pub deadline: Instant,
    /// Optional ref-counted Workspace lease cloned zero-copy for `inherit_workspace: read_only_base`.
    pub workspace_lease: Option<WorkspaceLease>,
    /// Optional raw host RO Workspace block path if no [`WorkspaceLease`] is attached.
    pub workspace_block_path: Option<PathBuf>,
    /// Effective two-layer Consultation policy computed for this caller.
    pub policy: EffectiveConsultationPolicy,
    /// Active immutable manifest bundle pinned by the Flow Run.
    pub bundle: Arc<ManifestBundle>,
    /// Active Flow manifest pinned by the Flow Run.
    pub flow: Arc<FlowManifest>,
    /// Cancellation token cancelled if the calling Invocation or Flow Run is cancelled.
    pub parent_cancel: CancellationToken,
}

/// Summary returned by [`ConsultationRouter::drain_async_for_flow_run`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrainSummary {
    /// Total detached `async` Consultations awaited to completion.
    pub completed: usize,
    /// Number of `async` Consultations that succeeded.
    pub succeeded: usize,
    /// Number of `async` Consultations that failed (non-fatal to parent/Flow Run).
    pub failed: usize,
    /// Number of `async` Consultations that were cancelled.
    pub cancelled: usize,
}

/// Hierarchical parent-to-child Invocation lineage node reconstructed for `inspect_flow_run`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CallTreeNode {
    /// Persisted Invocation record.
    pub invocation: InvocationRecord,
    /// Agent call chain leading to and including this node.
    pub call_chain: Vec<String>,
    /// Direct child Consultation nodes ordered by creation timestamp.
    pub children: Vec<CallTreeNode>,
}

/// Reconstructs the full parent-to-child Consultation call tree from flat SQLite Invocation rows.
#[must_use]
pub fn build_call_tree(invocations: &[InvocationRecord]) -> Vec<CallTreeNode> {
    let by_id: HashMap<&InvocationId, &InvocationRecord> =
        invocations.iter().map(|inv| (&inv.id, inv)).collect();
    let mut children_map: HashMap<&InvocationId, Vec<&InvocationRecord>> = HashMap::new();
    let mut roots: Vec<&InvocationRecord> = Vec::new();

    for inv in invocations {
        match &inv.parent_invocation_id {
            Some(parent_id) if by_id.contains_key(parent_id) => {
                children_map.entry(parent_id).or_default().push(inv);
            }
            _ => roots.push(inv),
        }
    }

    roots.sort_by_key(|inv| inv.created_at);
    roots
        .into_iter()
        .map(|root| build_subtree(root, &children_map, Vec::new()))
        .collect()
}

fn build_subtree(
    node: &InvocationRecord,
    children_map: &HashMap<&InvocationId, Vec<&InvocationRecord>>,
    mut chain: Vec<String>,
) -> CallTreeNode {
    chain.push(node.agent_name.clone());
    let mut direct_children = children_map.get(&node.id).cloned().unwrap_or_default();
    direct_children.sort_by_key(|inv| inv.created_at);
    let children = direct_children
        .into_iter()
        .map(|child| build_subtree(child, children_map, chain.clone()))
        .collect();
    CallTreeNode {
        invocation: node.clone(),
        call_chain: chain,
        children,
    }
}

#[derive(Clone)]
enum IdempotencyEntry {
    InFlight(watch::Receiver<Option<ConsultResponse>>),
    Completed(ConsultResponse),
}

#[derive(Default)]
struct InvocationBudgetState {
    total_calls: u32,
    in_flight: u32,
    idempotency: HashMap<String, IdempotencyEntry>,
    spawned_children: HashSet<InvocationId>,
}

struct ActiveChild {
    parent_invocation_id: InvocationId,
    parent_attempt: u32,
    cancel: CancellationToken,
}

struct AsyncTaskEntry {
    parent_invocation_id: InvocationId,
    parent_attempt: u32,
    cancel: CancellationToken,
    handle: JoinHandle<AsyncChildOutcome>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AsyncChildOutcome {
    Succeeded,
    Failed,
    Cancelled,
}

#[derive(Default)]
struct FlowRunConsultState {
    total_calls: u32,
    active_children: HashMap<InvocationId, ActiveChild>,
    async_tasks: Vec<AsyncTaskEntry>,
    call_chains: BTreeMap<InvocationId, Vec<String>>,
}

struct RouterInner {
    state: Arc<dyn StateStore>,
    objects: Arc<dyn ObjectStore>,
    executor: Arc<dyn CalleeExecutor>,
    per_invocation: DashMap<InvocationId, Arc<Mutex<InvocationBudgetState>>>,
    per_flow_run: DashMap<FlowRunId, Arc<Mutex<FlowRunConsultState>>>,
}

#[derive(Clone)]
pub(crate) struct WeakRouter(Weak<RouterInner>);

impl WeakRouter {
    pub(crate) fn upgrade(&self) -> Option<ConsultationRouter> {
        self.0.upgrade().map(|inner| ConsultationRouter { inner })
    }
}

/// Host Port `5003` Consultation Router handling concurrent Guest-to-Host CBOR streams.
#[derive(Clone)]
pub struct ConsultationRouter {
    inner: Arc<RouterInner>,
}

impl Debug for ConsultationRouter {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsultationRouter")
            .field("active_invocations", &self.inner.per_invocation.len())
            .field("active_flow_runs", &self.inner.per_flow_run.len())
            .finish_non_exhaustive()
    }
}

impl ConsultationRouter {
    /// Creates a new [`ConsultationRouter`] backed by `state`, `objects`, and `executor`.
    #[must_use]
    pub fn new(
        state: Arc<dyn StateStore>,
        objects: Arc<dyn ObjectStore>,
        executor: Arc<dyn CalleeExecutor>,
    ) -> Self {
        Self {
            inner: Arc::new(RouterInner {
                state,
                objects,
                executor,
                per_invocation: DashMap::new(),
                per_flow_run: DashMap::new(),
            }),
        }
    }

    pub(crate) fn downgrade(&self) -> WeakRouter {
        WeakRouter(Arc::downgrade(&self.inner))
    }

    /// Accepts Port `5003` streams from `handle` for `caller` until `stop_accept` is cancelled
    /// or the sandbox closes Port `5003`.
    ///
    /// When `caller.policy.is_empty()`, every incoming stream is immediately dropped without
    /// reading any frame. At most `16` streams are served concurrently per caller.
    pub async fn accept_loop(
        &self,
        handle: Arc<dyn SandboxHandle>,
        caller: CallerContext,
        stop_accept: CancellationToken,
    ) {
        let stream_slots = Arc::new(Semaphore::new(MAX_CONCURRENT_STREAMS_PER_CALLER));
        loop {
            let slot = tokio::select! {
                () = stop_accept.cancelled() => break,
                slot = Arc::clone(&stream_slots).acquire_owned() => match slot {
                    Ok(slot) => slot,
                    Err(_closed) => break,
                },
            };
            let stream = tokio::select! {
                () = stop_accept.cancelled() => break,
                accepted = handle.accept_port(PORT_CONSULT) => match accepted {
                    Ok(s) => s,
                    Err(_) => break,
                },
            };
            if caller.policy.is_empty() {
                drop(stream);
                continue;
            }
            let router = self.clone();
            let ctx = caller.clone();
            tokio::spawn(async move {
                let _slot = slot;
                router.handle_stream(ctx, stream).await;
            });
        }
    }

    /// Serves a single Guest-to-Host Port `5003` Consultation RPC stream bound to `caller`.
    ///
    /// Immediately closes the stream when `caller.policy` authorizes zero consultation targets.
    pub async fn handle_stream(&self, caller: CallerContext, mut stream: Box<dyn AsyncStream>) {
        if caller.policy.is_empty() {
            let _ = stream.shutdown().await;
            return;
        }

        let first_frame = tokio::time::timeout(
            CONSULT_FRAME_TIMEOUT,
            read_frame_limited_async::<_, ConsultRequest>(&mut stream, MAX_CONSULT_FRAME_LEN),
        )
        .await;
        let request = match first_frame {
            Ok(Ok(req)) => req,
            Ok(Err(err)) => {
                if !err.is_eof() {
                    let resp = ConsultError::from(err).to_wire_response(None);
                    let _ =
                        write_frame_limited_async(&mut stream, &resp, MAX_CONSULT_FRAME_LEN).await;
                }
                let _ = stream.shutdown().await;
                return;
            }
            Err(_elapsed) => {
                let _ = stream.shutdown().await;
                return;
            }
        };

        match request {
            ConsultRequest::ListTargets => {
                let resp = ConsultResponse::Targets {
                    targets: caller.policy.wire_targets(),
                };
                let _ = write_frame_limited_async(&mut stream, &resp, MAX_CONSULT_FRAME_LEN).await;
            }
            ConsultRequest::InvokeSync {
                target,
                input_json,
                idempotency_key,
                timeout_ms,
                attachment_count,
            } => {
                self.handle_invoke_sync(
                    caller,
                    stream,
                    target,
                    input_json,
                    idempotency_key,
                    timeout_ms,
                    attachment_count,
                )
                .await;
                return;
            }
            ConsultRequest::InvokeAsync {
                target,
                input_json,
                idempotency_key,
                attachment_count,
            } => {
                let resp = self
                    .handle_invoke_async(
                        &caller,
                        &mut stream,
                        &target,
                        &input_json,
                        idempotency_key,
                        attachment_count,
                    )
                    .await;
                let _ = write_frame_limited_async(&mut stream, &resp, MAX_CONSULT_FRAME_LEN).await;
            }
            ConsultRequest::Cancel { invocation_id } => {
                let resp = self.handle_cancel(&caller, &invocation_id);
                let _ = write_frame_limited_async(&mut stream, &resp, MAX_CONSULT_FRAME_LEN).await;
            }
            ConsultRequest::FetchArtifact {
                invocation_id,
                artifact_id,
            } => {
                self.handle_fetch_artifact(&caller, &mut stream, &invocation_id, &artifact_id)
                    .await;
            }
            ConsultRequest::AttachStart { .. }
            | ConsultRequest::AttachChunk { .. }
            | ConsultRequest::AttachEnd { .. } => {
                let resp = ConsultError::protocol("unexpected attachment frame outside invoke")
                    .to_wire_response(None);
                let _ = write_frame_limited_async(&mut stream, &resp, MAX_CONSULT_FRAME_LEN).await;
            }
        }

        let _ = stream.shutdown().await;
    }

    /// Awaits completion of all detached `async` Consultations belonging to `flow_run_id` before
    /// the Flow Run transitions to a terminal state.
    ///
    /// Never fails the Flow Run when an `async` child fails; returns aggregate outcome counts.
    pub async fn drain_async_for_flow_run(&self, flow_run_id: &FlowRunId) -> DrainSummary {
        let mut summary = DrainSummary::default();
        loop {
            let batch: Vec<AsyncTaskEntry> = {
                let Some(flow_lock) = self.inner.per_flow_run.get(flow_run_id) else {
                    break;
                };
                let mut state = flow_lock.lock();
                std::mem::take(&mut state.async_tasks)
            };
            if batch.is_empty() {
                break;
            }
            for entry in batch {
                let outcome = match entry.handle.await {
                    Ok(o) => o,
                    Err(_) => AsyncChildOutcome::Failed,
                };
                summary.completed += 1;
                match outcome {
                    AsyncChildOutcome::Succeeded => summary.succeeded += 1,
                    AsyncChildOutcome::Failed => summary.failed += 1,
                    AsyncChildOutcome::Cancelled => summary.cancelled += 1,
                }
            }
        }
        summary
    }

    /// Cancels and awaits cleanup of all in-flight `async` Consultations spawned by
    /// `(parent_invocation_id, attempt)` — called when a failed parent step retries.
    pub async fn cancel_async_for_parent_attempt(
        &self,
        flow_run_id: &FlowRunId,
        parent_invocation_id: &InvocationId,
        attempt: u32,
    ) -> usize {
        let matching: Vec<AsyncTaskEntry> = {
            let Some(flow_lock) = self.inner.per_flow_run.get(flow_run_id) else {
                return 0;
            };
            let mut state = flow_lock.lock();
            for child in state.active_children.values() {
                if &child.parent_invocation_id == parent_invocation_id
                    && child.parent_attempt == attempt
                {
                    child.cancel.cancel();
                }
            }
            let mut to_cancel = Vec::new();
            let mut remaining = Vec::new();
            for entry in state.async_tasks.drain(..) {
                if &entry.parent_invocation_id == parent_invocation_id
                    && entry.parent_attempt == attempt
                {
                    entry.cancel.cancel();
                    to_cancel.push(entry);
                } else {
                    remaining.push(entry);
                }
            }
            state.async_tasks = remaining;
            to_cancel
        };

        let cancelled_count = matching.len();
        for entry in matching {
            let _ = entry.handle.await;
        }
        cancelled_count
    }

    /// Returns recorded in-memory `call_chain` lineage for a child Consultation Invocation.
    #[must_use]
    pub fn call_chain_for(
        &self,
        flow_run_id: &FlowRunId,
        invocation_id: &InvocationId,
    ) -> Option<Vec<String>> {
        self.inner
            .per_flow_run
            .get(flow_run_id)
            .and_then(|lock| lock.lock().call_chains.get(invocation_id).cloned())
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "orchestrates validation, dedup, budget guard, attachment receive, EOF-cancel select, and response write"
    )]
    async fn handle_invoke_sync(
        &self,
        caller: CallerContext,
        mut stream: Box<dyn AsyncStream>,
        target_name: String,
        input_json_raw: String,
        idempotency_key: Option<String>,
        timeout_ms: Option<u64>,
        attachment_count: u32,
    ) {
        // Authorization and budget come before attachments, so an unauthorized or over-budget
        // caller cannot make the host buffer attachment payloads.
        let validated = match validate_invocation(
            &caller,
            &target_name,
            ConsultMode::Sync,
            &input_json_raw,
            timeout_ms,
        ) {
            Ok(v) => v,
            Err(err) => {
                let resp = err.to_wire_response(None);
                let _ = write_frame_limited_async(&mut stream, &resp, MAX_CONSULT_FRAME_LEN).await;
                let _ = stream.shutdown().await;
                return;
            }
        };

        // Check parent-scoped idempotency deduplication before consuming budget!
        let idem_tx = match self
            .check_or_register_idempotency(&caller.invocation_id, idempotency_key.as_deref())
        {
            IdempotencyLookup::Cached(resp) => {
                let resp = match read_attachments(&mut stream, attachment_count).await {
                    Ok(_duplicate) => resp,
                    Err(err) => err.to_wire_response(None),
                };
                let _ = write_frame_limited_async(&mut stream, &resp, MAX_CONSULT_FRAME_LEN).await;
                let _ = stream.shutdown().await;
                return;
            }
            IdempotencyLookup::WaitInFlight(mut rx) => {
                if let Err(err) = read_attachments(&mut stream, attachment_count).await {
                    let resp = err.to_wire_response(None);
                    let _ =
                        write_frame_limited_async(&mut stream, &resp, MAX_CONSULT_FRAME_LEN).await;
                    let _ = stream.shutdown().await;
                    return;
                }
                let (mut read_half, mut write_half) = tokio::io::split(stream);
                let mut eof_buf = [0_u8; 1];
                let wait_fut = async {
                    loop {
                        if let Some(resp) = rx.borrow().clone() {
                            return Some(resp);
                        }
                        if rx.changed().await.is_err() {
                            return None;
                        }
                    }
                };
                tokio::pin!(wait_fut);
                let resp = tokio::select! {
                    maybe_resp = &mut wait_fut => maybe_resp,
                    _ = read_half.read(&mut eof_buf) => None,
                };
                if let Some(resp) = resp {
                    let _ =
                        write_frame_limited_async(&mut write_half, &resp, MAX_CONSULT_FRAME_LEN)
                            .await;
                }
                let _ = write_half.shutdown().await;
                return;
            }
            IdempotencyLookup::Proceed(tx) => tx,
        };

        let child_id = InvocationId::new();
        let child_cancel = caller.parent_cancel.child_token();

        let _budget_guard = match self.reserve_budget(
            &caller,
            &child_id,
            child_cancel.clone(),
            &validated.call_chain,
        ) {
            Ok(guard) => guard,
            Err(err) => {
                self.clear_idempotency_on_abort(
                    &caller.invocation_id,
                    idempotency_key.as_deref(),
                    idem_tx,
                );
                let resp = err.to_wire_response(None);
                let _ = write_frame_limited_async(&mut stream, &resp, MAX_CONSULT_FRAME_LEN).await;
                let _ = stream.shutdown().await;
                return;
            }
        };

        let attachments = match read_attachments(&mut stream, attachment_count).await {
            Ok(list) => list,
            Err(err) => {
                self.clear_idempotency_on_abort(
                    &caller.invocation_id,
                    idempotency_key.as_deref(),
                    idem_tx,
                );
                let resp = err.to_wire_response(None);
                let _ = write_frame_limited_async(&mut stream, &resp, MAX_CONSULT_FRAME_LEN).await;
                let _ = stream.shutdown().await;
                return;
            }
        };

        let launch_req = build_launch_request(
            &caller,
            child_id.clone(),
            ConsultMode::Sync,
            validated,
            attachments,
            child_cancel.clone(),
        );

        let (mut read_half, mut write_half) = tokio::io::split(stream);
        let exec_fut = self.inner.executor.execute(launch_req);
        tokio::pin!(exec_fut);

        let mut eof_buf = [0_u8; 1];
        let (outcome, client_disconnected) = tokio::select! {
            outcome = &mut exec_fut => (outcome, false),
            read_res = read_half.read(&mut eof_buf) => {
                // Stream EOF / read error immediately cascades cancellation to child Invocation!
                let _ = read_res;
                child_cancel.cancel();
                let outcome = exec_fut.await;
                (outcome, true)
            }
        };

        let resp = outcome_to_sync_response(outcome);
        self.finalize_idempotency(
            &caller.invocation_id,
            idempotency_key.as_deref(),
            idem_tx,
            &resp,
        );

        if !client_disconnected {
            let _ = write_frame_limited_async(&mut write_half, &resp, MAX_CONSULT_FRAME_LEN).await;
        }
        let _ = write_half.shutdown().await;
    }

    #[expect(
        clippy::too_many_lines,
        reason = "orders validation, dedup, budget guard and attachment receive before detaching the child"
    )]
    async fn handle_invoke_async(
        &self,
        caller: &CallerContext,
        stream: &mut Box<dyn AsyncStream>,
        target_name: &str,
        input_json_raw: &str,
        idempotency_key: Option<String>,
        attachment_count: u32,
    ) -> ConsultResponse {
        // Authorization and budget come before attachments, as in `handle_invoke_sync`.
        let validated = match validate_invocation(
            caller,
            target_name,
            ConsultMode::Async,
            input_json_raw,
            None,
        ) {
            Ok(v) => v,
            Err(err) => return err.to_wire_response(None),
        };

        let idem_tx = match self
            .check_or_register_idempotency(&caller.invocation_id, idempotency_key.as_deref())
        {
            IdempotencyLookup::Cached(resp) => {
                return match read_attachments(stream, attachment_count).await {
                    Ok(_duplicate) => resp,
                    Err(err) => err.to_wire_response(None),
                };
            }
            IdempotencyLookup::WaitInFlight(mut rx) => {
                if let Err(err) = read_attachments(stream, attachment_count).await {
                    return err.to_wire_response(None);
                }
                loop {
                    if let Some(resp) = rx.borrow().clone() {
                        return resp;
                    }
                    if rx.changed().await.is_err() {
                        return ConsultError::backend("in-flight deduplicated call aborted")
                            .to_wire_response(None);
                    }
                }
            }
            IdempotencyLookup::Proceed(tx) => tx,
        };

        let child_id = InvocationId::new();
        let child_cancel = caller.parent_cancel.child_token();

        let budget_guard = match self.reserve_budget(
            caller,
            &child_id,
            child_cancel.clone(),
            &validated.call_chain,
        ) {
            Ok(guard) => guard,
            Err(err) => {
                self.clear_idempotency_on_abort(
                    &caller.invocation_id,
                    idempotency_key.as_deref(),
                    idem_tx,
                );
                return err.to_wire_response(None);
            }
        };

        let attachments = match read_attachments(stream, attachment_count).await {
            Ok(list) => list,
            Err(err) => {
                self.clear_idempotency_on_abort(
                    &caller.invocation_id,
                    idempotency_key.as_deref(),
                    idem_tx,
                );
                return err.to_wire_response(None);
            }
        };

        // Persist initial queued lineage row before returning AsyncAccepted.
        if let Err(err) = self
            .inner
            .state
            .upsert_invocation(queued_async_record(caller, &child_id, &validated))
            .await
        {
            warn!(invocation_id = %child_id, error = %err, "failed persisting queued async consultation");
        }

        let launch_req = build_launch_request(
            caller,
            child_id.clone(),
            ConsultMode::Async,
            validated,
            attachments,
            child_cancel.clone(),
        );

        let executor = Arc::clone(&self.inner.executor);
        let handle = tokio::spawn(async move {
            let _guard = budget_guard;
            match executor.execute(launch_req).await {
                CalleeOutcome::Succeeded { .. } => AsyncChildOutcome::Succeeded,
                CalleeOutcome::Failed { .. } => AsyncChildOutcome::Failed,
                CalleeOutcome::Cancelled { .. } => AsyncChildOutcome::Cancelled,
            }
        });

        let flow_lock = self.flow_state(&caller.flow_run_id);
        flow_lock.lock().async_tasks.push(AsyncTaskEntry {
            parent_invocation_id: caller.invocation_id.clone(),
            parent_attempt: caller.attempt,
            cancel: child_cancel,
            handle,
        });

        let resp = ConsultResponse::AsyncAccepted {
            invocation_id: child_id.as_str().to_owned(),
        };
        self.finalize_idempotency(
            &caller.invocation_id,
            idempotency_key.as_deref(),
            idem_tx,
            &resp,
        );
        resp
    }

    fn handle_cancel(&self, caller: &CallerContext, raw_invocation_id: &str) -> ConsultResponse {
        let Ok(target_id) = InvocationId::from_str(raw_invocation_id) else {
            return ConsultError::invalid_input(format!(
                "invalid invocation_id '{raw_invocation_id}'"
            ))
            .to_wire_response(None);
        };

        let Some(flow_lock) = self.inner.per_flow_run.get(&caller.flow_run_id) else {
            return ConsultError::not_found(format!("invocation '{target_id}' not found"))
                .to_wire_response(Some(raw_invocation_id.to_owned()));
        };

        let guard = flow_lock.lock();
        let Some(active) = guard.active_children.get(&target_id) else {
            return ConsultError::not_found(format!(
                "invocation '{target_id}' is not an active child"
            ))
            .to_wire_response(Some(raw_invocation_id.to_owned()));
        };

        if active.parent_invocation_id != caller.invocation_id {
            return ConsultError::unauthorized(format!(
                "caller '{}' cannot cancel invocation '{target_id}'",
                caller.invocation_id
            ))
            .to_wire_response(Some(raw_invocation_id.to_owned()));
        }

        active.cancel.cancel();
        ConsultResponse::Cancelled {
            invocation_id: target_id.as_str().to_owned(),
        }
    }

    async fn handle_fetch_artifact(
        &self,
        caller: &CallerContext,
        stream: &mut Box<dyn AsyncStream>,
        raw_invocation_id: &str,
        artifact_selector: &str,
    ) {
        let Ok(target_id) = InvocationId::from_str(raw_invocation_id) else {
            let resp =
                ConsultError::invalid_input(format!("invalid invocation_id '{raw_invocation_id}'"))
                    .to_wire_response(None);
            let _ = write_frame_limited_async(stream, &resp, MAX_CONSULT_FRAME_LEN).await;
            return;
        };

        // Verify caller owns this child invocation (via in-memory index or SQLite lineage).
        let authorized = self.caller_owns_child(caller, &target_id).await;
        if !authorized {
            let resp = ConsultError::unauthorized(format!(
                "caller '{}' cannot fetch artifacts from invocation '{target_id}'",
                caller.invocation_id
            ))
            .to_wire_response(Some(raw_invocation_id.to_owned()));
            let _ = write_frame_limited_async(stream, &resp, MAX_CONSULT_FRAME_LEN).await;
            return;
        }

        let artifacts = match self
            .inner
            .state
            .list_artifacts_for_run(&caller.flow_run_id)
            .await
        {
            Ok(list) => list,
            Err(err) => {
                let resp =
                    ConsultError::from(err).to_wire_response(Some(raw_invocation_id.to_owned()));
                let _ = write_frame_limited_async(stream, &resp, MAX_CONSULT_FRAME_LEN).await;
                return;
            }
        };

        let found = artifacts.into_iter().find(|art| {
            art.invocation_id == target_id
                && (art.id.as_str() == artifact_selector
                    || art.path == artifact_selector
                    || art.path.strip_prefix("artifacts/") == Some(artifact_selector))
        });

        let Some(art) = found else {
            let resp = ConsultError::not_found(format!(
                "artifact '{artifact_selector}' not found for invocation '{target_id}'"
            ))
            .to_wire_response(Some(raw_invocation_id.to_owned()));
            let _ = write_frame_limited_async(stream, &resp, MAX_CONSULT_FRAME_LEN).await;
            return;
        };

        let payload = match self.inner.objects.get(&art.object_key).await {
            Ok(bytes) => bytes,
            Err(err) => {
                let resp =
                    ConsultError::from(err).to_wire_response(Some(raw_invocation_id.to_owned()));
                let _ = write_frame_limited_async(stream, &resp, MAX_CONSULT_FRAME_LEN).await;
                return;
            }
        };

        let name = art
            .path
            .strip_prefix("artifacts/")
            .unwrap_or(&art.path)
            .to_owned();
        let start = ConsultResponse::ArtifactStart {
            artifact_id: art.id.as_str().to_owned(),
            name,
            content_type: art.content_type,
            size_bytes: payload.len() as u64,
            sha256: art.sha256.clone(),
        };
        if write_frame_limited_async(&mut *stream, &start, MAX_CONSULT_FRAME_LEN)
            .await
            .is_err()
        {
            return;
        }

        for chunk in payload.chunks(MAX_CHUNK_LEN) {
            let frame = ConsultResponse::ArtifactChunk {
                data: chunk.to_vec(),
            };
            if write_frame_limited_async(&mut *stream, &frame, MAX_CONSULT_FRAME_LEN)
                .await
                .is_err()
            {
                return;
            }
        }

        let end = ConsultResponse::ArtifactEnd { sha256: art.sha256 };
        let _ = write_frame_limited_async(&mut *stream, &end, MAX_CONSULT_FRAME_LEN).await;
    }

    async fn caller_owns_child(&self, caller: &CallerContext, child_id: &InvocationId) -> bool {
        if let Some(inv_lock) = self.inner.per_invocation.get(&caller.invocation_id)
            && inv_lock.lock().spawned_children.contains(child_id)
        {
            return true;
        }
        if let Ok(Some(inv)) = self.inner.state.get_invocation(child_id).await {
            return inv.flow_run_id == caller.flow_run_id
                && inv.parent_invocation_id.as_ref() == Some(&caller.invocation_id);
        }
        false
    }

    fn invocation_state(&self, id: &InvocationId) -> Arc<Mutex<InvocationBudgetState>> {
        self.inner
            .per_invocation
            .entry(id.clone())
            .or_insert_with(|| Arc::new(Mutex::new(InvocationBudgetState::default())))
            .clone()
    }

    fn flow_state(&self, id: &FlowRunId) -> Arc<Mutex<FlowRunConsultState>> {
        self.inner
            .per_flow_run
            .entry(id.clone())
            .or_insert_with(|| Arc::new(Mutex::new(FlowRunConsultState::default())))
            .clone()
    }

    fn check_or_register_idempotency(
        &self,
        parent_id: &InvocationId,
        key: Option<&str>,
    ) -> IdempotencyLookup {
        let Some(key) = key else {
            return IdempotencyLookup::Proceed(None);
        };
        let inv_lock = self.invocation_state(parent_id);
        let mut guard = inv_lock.lock();
        if let Some(existing) = guard.idempotency.get(key) {
            return match existing {
                IdempotencyEntry::Completed(resp) => IdempotencyLookup::Cached(resp.clone()),
                IdempotencyEntry::InFlight(rx) => IdempotencyLookup::WaitInFlight(rx.clone()),
            };
        }
        let (tx, rx) = watch::channel(None);
        guard
            .idempotency
            .insert(key.to_owned(), IdempotencyEntry::InFlight(rx));
        IdempotencyLookup::Proceed(Some(tx))
    }

    fn finalize_idempotency(
        &self,
        parent_id: &InvocationId,
        key: Option<&str>,
        tx: Option<watch::Sender<Option<ConsultResponse>>>,
        resp: &ConsultResponse,
    ) {
        let Some(key) = key else {
            return;
        };
        let should_cache = !matches!(
            resp,
            ConsultResponse::Error {
                retryable, code, ..
            } if *retryable || code == "cancelled"
        );
        let inv_lock = self.invocation_state(parent_id);
        let mut guard = inv_lock.lock();
        if should_cache {
            guard
                .idempotency
                .insert(key.to_owned(), IdempotencyEntry::Completed(resp.clone()));
        } else {
            guard.idempotency.remove(key);
        }
        drop(guard);
        if let Some(sender) = tx {
            let _ = sender.send(Some(resp.clone()));
        }
    }

    fn clear_idempotency_on_abort(
        &self,
        parent_id: &InvocationId,
        key: Option<&str>,
        tx: Option<watch::Sender<Option<ConsultResponse>>>,
    ) {
        if let Some(key) = key {
            let inv_lock = self.invocation_state(parent_id);
            inv_lock.lock().idempotency.remove(key);
        }
        drop(tx);
    }

    fn reserve_budget(
        &self,
        caller: &CallerContext,
        child_id: &InvocationId,
        child_cancel: CancellationToken,
        call_chain: &[String],
    ) -> Result<BudgetGuard, ConsultError> {
        let limits = caller.policy.limits();
        let inv_lock = self.invocation_state(&caller.invocation_id);
        let flow_lock = self.flow_state(&caller.flow_run_id);

        // Lock in consistent order: inv_lock -> flow_lock (prevents deadlocks).
        let mut inv_guard = inv_lock.lock();
        if inv_guard.in_flight >= limits.max_concurrent_per_invocation {
            return Err(ConsultError::concurrency_limit_exceeded(
                inv_guard.in_flight,
                limits.max_concurrent_per_invocation,
            ));
        }
        if inv_guard.total_calls >= limits.max_per_invocation {
            return Err(ConsultError::invocation_budget_exceeded(
                inv_guard.total_calls,
                limits.max_per_invocation,
            ));
        }

        let mut flow_guard = flow_lock.lock();
        if flow_guard.total_calls >= limits.max_per_flow_run {
            return Err(ConsultError::flow_run_budget_exceeded(
                flow_guard.total_calls,
                limits.max_per_flow_run,
            ));
        }

        inv_guard.total_calls += 1;
        inv_guard.in_flight += 1;
        inv_guard.spawned_children.insert(child_id.clone());

        flow_guard.total_calls += 1;
        flow_guard.active_children.insert(
            child_id.clone(),
            ActiveChild {
                parent_invocation_id: caller.invocation_id.clone(),
                parent_attempt: caller.attempt,
                cancel: child_cancel,
            },
        );
        flow_guard
            .call_chains
            .insert(child_id.clone(), call_chain.to_vec());

        Ok(BudgetGuard {
            inv_lock: Arc::clone(&inv_lock),
            flow_lock: Arc::clone(&flow_lock),
            child_id: child_id.clone(),
        })
    }
}

enum IdempotencyLookup {
    Cached(ConsultResponse),
    WaitInFlight(watch::Receiver<Option<ConsultResponse>>),
    Proceed(Option<watch::Sender<Option<ConsultResponse>>>),
}

struct BudgetGuard {
    inv_lock: Arc<Mutex<InvocationBudgetState>>,
    flow_lock: Arc<Mutex<FlowRunConsultState>>,
    child_id: InvocationId,
}

impl Drop for BudgetGuard {
    fn drop(&mut self) {
        let mut inv = self.inv_lock.lock();
        inv.in_flight = inv.in_flight.saturating_sub(1);
        drop(inv);
        let mut flow = self.flow_lock.lock();
        flow.active_children.remove(&self.child_id);
    }
}

fn queued_async_record(
    caller: &CallerContext,
    child_id: &InvocationId,
    validated: &ValidatedInvocation,
) -> InvocationRecord {
    InvocationRecord {
        id: child_id.clone(),
        flow_run_id: caller.flow_run_id.clone(),
        parent_invocation_id: Some(caller.invocation_id.clone()),
        step_id: validated.target.binding_name.clone(),
        agent_name: validated.target.callee.name.clone(),
        agent_version: validated.target.callee.version.clone(),
        sandbox_id: None,
        attempt: 1,
        status: InvocationStatus::Queued,
        input_json: validated.input_json.clone(),
        output_json: None,
        exit_code: None,
        signal: None,
        failure_class: None,
        failure_code: None,
        error_message: None,
        phase_timings: PhaseTimings::default(),
        diagnostic_bundle_key: None,
        llm_usage: None,
        created_at: Utc::now(),
        started_at: None,
        finished_at: None,
    }
}

struct ValidatedInvocation {
    target: AuthorizedTarget,
    input_json: Value,
    timeout: Duration,
    call_chain: Vec<String>,
    child_depth: u32,
}

fn validate_invocation(
    caller: &CallerContext,
    target_name: &str,
    mode: ConsultMode,
    input_json_raw: &str,
    timeout_hint_ms: Option<u64>,
) -> Result<ValidatedInvocation, ConsultError> {
    let Some(target) = caller.policy.target(target_name).cloned() else {
        return Err(ConsultError::unauthorized(format!(
            "target '{target_name}' is not authorized for caller '{}'",
            caller.agent_name
        )));
    };

    if !target.allows_mode(mode) {
        return Err(ConsultError::mode_not_allowed(format!(
            "target '{target_name}' does not allow mode '{}'",
            mode.as_str()
        )));
    }

    // Runtime cycle rejection (A -> A, A -> B -> A).
    if caller
        .call_chain
        .iter()
        .any(|name| name == &target.callee.name)
    {
        let mut cycle = caller.call_chain.clone();
        cycle.push(target.callee.name.clone());
        return Err(ConsultError::cycle_detected(cycle.join(" -> ")));
    }

    // Nesting depth enforcement (max_depth).
    let child_depth = caller.depth.saturating_add(1);
    let max_depth = caller.policy.limits().max_depth;
    if child_depth > max_depth {
        return Err(ConsultError::depth_exceeded(child_depth, max_depth));
    }

    let input_json: Value = serde_json::from_str(input_json_raw).map_err(|err| {
        ConsultError::invalid_input(format!("consultation input is not valid JSON: {err}"))
    })?;
    caller.policy.validate_input(&target, &input_json)?;

    let parent_remaining = caller
        .deadline
        .checked_duration_since(Instant::now())
        .unwrap_or(Duration::ZERO);
    let Some(timeout) =
        caller
            .policy
            .compute_effective_timeout(&target, timeout_hint_ms, parent_remaining)
    else {
        return Err(ConsultError::timeout_exceeded(
            "parent remaining time or caller timeout hint is zero",
        ));
    };

    let mut call_chain = caller.call_chain.clone();
    call_chain.push(target.callee.name.clone());

    Ok(ValidatedInvocation {
        target,
        input_json,
        timeout,
        call_chain,
        child_depth,
    })
}

fn build_launch_request(
    caller: &CallerContext,
    child_id: InvocationId,
    mode: ConsultMode,
    validated: ValidatedInvocation,
    attachments: Vec<StagedAttachment>,
    cancel: CancellationToken,
) -> CalleeLaunchRequest {
    let nested_policy = EffectiveConsultationPolicy::resolve_for_nested_callee(
        &caller.bundle,
        &caller.flow,
        &validated.target.callee,
        validated.child_depth,
    );

    let (workspace_lease, workspace_block_path) = match validated.target.inherit_workspace {
        InheritWorkspace::ReadOnlyBase => (
            caller.workspace_lease.clone(),
            caller.workspace_block_path.clone(),
        ),
        InheritWorkspace::None => (None, None),
    };

    CalleeLaunchRequest {
        invocation_id: child_id,
        flow_run_id: caller.flow_run_id.clone(),
        parent_invocation_id: caller.invocation_id.clone(),
        call_chain: validated.call_chain,
        depth: validated.child_depth,
        target: validated.target,
        mode,
        input_json: validated.input_json,
        attachments,
        timeout: validated.timeout,
        workspace_lease,
        workspace_block_path,
        nested_policy,
        bundle: Arc::clone(&caller.bundle),
        flow: Arc::clone(&caller.flow),
        cancel,
    }
}

fn outcome_to_sync_response(outcome: CalleeOutcome) -> ConsultResponse {
    match outcome {
        CalleeOutcome::Succeeded {
            invocation_id,
            output_json,
            artifacts,
        } => ConsultResponse::SyncResult {
            invocation_id: invocation_id.as_str().to_owned(),
            output_json: serde_json::to_string(&output_json).unwrap_or_else(|_| "{}".to_owned()),
            artifacts,
        },
        CalleeOutcome::Failed {
            invocation_id,
            code,
            message,
            retryable,
            ..
        } => ConsultResponse::Error {
            code,
            message,
            retryable,
            invocation_id: Some(invocation_id.as_str().to_owned()),
        },
        CalleeOutcome::Cancelled { invocation_id } => ConsultResponse::Error {
            code: "cancelled".to_owned(),
            message: "consultation cancelled".to_owned(),
            retryable: false,
            invocation_id: Some(invocation_id.as_str().to_owned()),
        },
    }
}

async fn read_attachment_frame(
    stream: &mut Box<dyn AsyncStream>,
) -> Result<ConsultRequest, ConsultError> {
    tokio::time::timeout(
        CONSULT_FRAME_TIMEOUT,
        read_frame_limited_async(&mut *stream, MAX_CONSULT_FRAME_LEN),
    )
    .await
    .map_err(|_elapsed| {
        ConsultError::invalid_attachment(format!(
            "no attachment frame arrived within {CONSULT_FRAME_TIMEOUT:?}"
        ))
    })?
    .map_err(ConsultError::from)
}

async fn read_attachments(
    stream: &mut Box<dyn AsyncStream>,
    attachment_count: u32,
) -> Result<Vec<StagedAttachment>, ConsultError> {
    if attachment_count == 0 {
        return Ok(Vec::new());
    }
    if attachment_count > MAX_ATTACH_FILES {
        return Err(ConsultError::attachment_quota_exceeded(format!(
            "attachment count {attachment_count} exceeds maximum {MAX_ATTACH_FILES}"
        )));
    }

    let mut attachments = Vec::with_capacity(attachment_count as usize);
    let mut staged_paths = HashSet::with_capacity(attachment_count as usize);
    let mut total_bytes: u64 = 0;

    for _ in 0..attachment_count {
        let start_frame = read_attachment_frame(stream).await?;
        let (raw_path, declared_size) = match start_frame {
            ConsultRequest::AttachStart { path, size_bytes } => (path, size_bytes),
            other => {
                return Err(ConsultError::invalid_attachment(format!(
                    "expected AttachStart, got {other:?}"
                )));
            }
        };

        validate_relative_wire_path(&raw_path)?;
        let staged_rel = crate::executor::inputs_relative_path(&raw_path);
        validate_relative_wire_path(&staged_rel)?;
        if !staged_paths.insert(staged_rel.clone()) {
            return Err(ConsultError::invalid_attachment(format!(
                "attachment '{raw_path}' is sent more than once"
            )));
        }
        if declared_size > MAX_ATTACH_SINGLE_FILE_BYTES {
            return Err(ConsultError::attachment_quota_exceeded(format!(
                "attachment '{raw_path}' size {declared_size} exceeds 32 MiB ceiling"
            )));
        }

        let mut buf = Vec::new();
        let mut hasher = Sha256::new();

        loop {
            match read_attachment_frame(stream).await? {
                ConsultRequest::AttachChunk { data } => {
                    if data.len() > MAX_CHUNK_LEN {
                        return Err(ConsultError::invalid_attachment(format!(
                            "attachment chunk {} exceeds MAX_CHUNK_LEN ({MAX_CHUNK_LEN})",
                            data.len()
                        )));
                    }
                    let new_file_len = (buf.len() as u64).saturating_add(data.len() as u64);
                    if new_file_len > MAX_ATTACH_SINGLE_FILE_BYTES {
                        return Err(ConsultError::attachment_quota_exceeded(format!(
                            "attachment '{raw_path}' exceeded 32 MiB ceiling"
                        )));
                    }
                    total_bytes = total_bytes.saturating_add(data.len() as u64);
                    if total_bytes > MAX_ATTACH_TOTAL_BYTES {
                        return Err(ConsultError::attachment_quota_exceeded(
                            "total attachment payload exceeded 64 MiB ceiling",
                        ));
                    }
                    hasher.update(&data);
                    buf.extend_from_slice(&data);
                }
                ConsultRequest::AttachEnd { sha256 } => {
                    if buf.len() as u64 != declared_size {
                        return Err(ConsultError::invalid_attachment(format!(
                            "attachment '{raw_path}' declared {declared_size} bytes, received {}",
                            buf.len()
                        )));
                    }
                    let actual_sha = hex::encode(hasher.finalize());
                    if actual_sha != sha256 {
                        return Err(ConsultError::invalid_attachment(format!(
                            "attachment '{raw_path}' SHA-256 mismatch: expected {sha256}, got {actual_sha}"
                        )));
                    }
                    attachments.push(StagedAttachment {
                        relative_path: staged_rel,
                        bytes: Bytes::from(buf),
                        sha256: actual_sha,
                    });
                    break;
                }
                other => {
                    return Err(ConsultError::invalid_attachment(format!(
                        "expected AttachChunk or AttachEnd, got {other:?}"
                    )));
                }
            }
        }
    }

    Ok(attachments)
}
