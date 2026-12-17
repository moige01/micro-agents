//! Modal state machines and nested field targets for the manifest TUI.

use std::collections::{BTreeMap, BTreeSet};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ma_core::manifest::{
    ActionApproval, AgentConsultDecl, AgentManifest, BackoffKind, CliProfile, ConcurrencyConfig,
    ConcurrencyConflict, ConsultationLimits, EgressPolicy, FlowConsultationBinding, FlowManifest,
    FlowStep, FlowTriggerBinding, InheritWorkspace, OutputMode, RetryPolicy, SecretBinding,
    StepKind, TriggerManifest, TriggerMode, WorkspaceSource, WorkspaceSpec,
};
use ma_core::validate::{validate_json_schema, validate_prompt_template, validate_semver_version};
use serde_json::Value as JsonValue;

use crate::cli::manifest::{
    ManifestDiagnostic, starter_agent, starter_flow, starter_trigger, validate_safe_slug,
};

pub(crate) const TRIGGER_CONNECTORS: [&str; 4] = ["github", "gitlab", "http", "cron"];
pub(crate) const TRIGGER_MODES: [TriggerMode; 3] = [
    TriggerMode::Push,
    TriggerMode::Poll,
    TriggerMode::PushOrPoll,
];
pub(crate) const CLI_PROFILES: [CliProfile; 4] = [
    CliProfile::Claude,
    CliProfile::Codex,
    CliProfile::Opencode,
    CliProfile::Custom,
];
pub(crate) const OUTPUT_MODES: [OutputMode; 2] = [OutputMode::File, OutputMode::StdoutJson];
pub(crate) const CONCURRENCY_CONFLICTS: [ConcurrencyConflict; 3] = [
    ConcurrencyConflict::CancelInProgress,
    ConcurrencyConflict::Queue,
    ConcurrencyConflict::Allow,
];
pub(crate) const CONSULT_MODES: [&str; 2] = ["sync", "async"];
/// Number of lines shown per viewport in `MultilineModal` before scrolling.
const MULTILINE_VIEWPORT_ROWS: usize = 16;
/// Row counts in `StepEditorModal` matching `render_step_editor_modal`:
/// 6 common fields (`id`..`retries.backoff`) + 5 invocation fields or 7 action fields.
const STEP_COMMON_ROW_COUNT: usize = 6;
const STEP_INVOCATION_ROW_COUNT: usize = 11;
const STEP_ACTION_ROW_COUNT: usize = 13;
/// Total rows rendered by `render_workspace_modal` (`enabled` + 14 `WorkspaceSpec` fields).
const WORKSPACE_ROW_COUNT: usize = 15;

/// Identifies which manifest or nested modal field a child modal edits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FieldTarget {
    TriggerName,
    TriggerConnector,
    TriggerMode,
    TriggerWebhookCred,
    TriggerPollCred,
    TriggerPollInterval,
    TriggerSchedule,
    TriggerRepos,
    TriggerEvents,
    AgentName,
    AgentVersion,
    AgentDescription,
    AgentImage,
    AgentVcpus,
    AgentMemoryMib,
    AgentScratchMib,
    AgentTimeout,
    AgentCliProfile,
    AgentOutputMode,
    AgentCliCommand,
    AgentCliArgs,
    AgentCliWorkdir,
    AgentSecrets,
    AgentSecretsSlot,
    AgentSecretsEnv,
    AgentEgressAllow,
    AgentConsults,
    AgentInputSchema,
    AgentOutputSchema,
    AgentPromptTemplate,
    FlowName,
    FlowTriggers,
    FlowConcurrency,
    FlowFailFast,
    FlowLimits,
    FlowConsultations,
    FlowSteps,
    StepId,
    StepKind,
    StepDependsOn,
    StepWhen,
    StepAgent,
    StepRetriesMax,
    StepRetriesBackoff,
    StepAllowConsult,
    StepSecrets,
    StepWorkspace,
    StepInputs,
    StepConnector,
    StepCapability,
    StepCredential,
    StepCredentialByConnector,
    StepApproval,
    StepTarget,
    StepParams,
    WorkspaceEnabled,
    WorkspaceSource,
    WorkspaceConnector,
    WorkspaceCredential,
    WorkspaceCredByConnector,
    WorkspaceRepo,
    WorkspaceCloneUrl,
    WorkspaceHeadSha,
    WorkspaceBaseSha,
    WorkspacePath,
    WorkspaceMode,
    WorkspaceDepth,
    WorkspaceSubmodules,
    WorkspaceLfs,
    WorkspaceSparsePaths,
    ConcurrencyEnabled,
    ConcurrencyGroup,
    ConcurrencyOnConflict,
    LimitsEnabled,
    LimitsMaxDepth,
    LimitsMaxPerInv,
    LimitsMaxConcurrent,
    LimitsMaxPerFlow,
    AgentEnvMap,
    MapPairKey,
    MapPairValue,
    NewFlowInitialAgent,
    FlowTriggerFilter(usize),
    FlowTriggerRef(usize),
    FlowTriggerAdd,
    AgentConsultAgent(usize),
    AgentConsultAdd,
    AgentConsultModes(usize),
    FlowConsultName { original: Option<String> },
    FlowConsultAgent(String),
    FlowConsultModes(String),
    FlowConsultInherit(String),
    FlowConsultTimeout(String),
    FlowConsultRetries(String),
    FlowConsultSecrets(String),
    FlowConsultEgress(String),
}

/// Text parsing & validation rule applied when submitting [`TextEditModal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TextRule {
    Slug,
    Semver,
    OptionalDuration,
    RequiredDuration,
    PositiveU32,
    PositiveU64,
    OptionalU32,
    ZeroOrU32,
    OptionalString,
    PlainString,
    CommaList,
}

/// Multiline editor syntax mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MultilineKind {
    JsonSchema,
    MiniJinja,
}

/// Target of a confirmation-gated delete modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeleteKind {
    Trigger,
    Agent,
    Flow,
    BrokenTrigger,
    BrokenAgent,
    BrokenFlow,
}

#[derive(Debug, Clone)]
pub(crate) struct NewTriggerForm {
    pub name: String,
    pub connector_idx: usize,
    pub mode_idx: usize,
    pub focus_idx: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct NewAgentForm {
    pub name: String,
    pub version: String,
    pub profile_idx: usize,
    pub output_mode_idx: usize,
    pub image: String,
    pub image_choices: Vec<String>,
    pub image_idx: usize,
    pub focus_idx: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct NewFlowForm {
    pub name: String,
    pub trigger_choices: Vec<String>,
    pub trigger_idx: usize,
    pub agent_choices: Vec<String>,
    pub agent_idx: usize,
    pub focus_idx: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct TextEditModal {
    pub target: FieldTarget,
    pub title: String,
    pub rule: TextRule,
    pub buffer: String,
    pub cursor: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct MultilineModal {
    pub target: FieldTarget,
    pub title: String,
    pub kind: MultilineKind,
    pub lines: Vec<String>,
    pub row: usize,
    pub col: usize,
    pub scroll: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ChoicePickerModal {
    pub target: FieldTarget,
    pub title: String,
    pub choices: Vec<String>,
    pub selected: usize,
    pub allow_custom: bool,
    pub allow_clear: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct MultiPickerModal {
    pub target: FieldTarget,
    pub title: String,
    pub options: Vec<String>,
    pub checked: BTreeSet<String>,
    pub selected: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct StringMapModal {
    pub target: FieldTarget,
    pub title: String,
    pub entries: BTreeMap<String, String>,
    pub selected: usize,
    pub key_suggestions: Vec<String>,
    pub value_suggestions: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct SecretSlotsModal {
    pub entries: BTreeMap<String, SecretBinding>,
    pub selected: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct AgentConsultsModal {
    pub items: Vec<AgentConsultDecl>,
    pub selected: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct FlowTriggersModal {
    pub items: Vec<FlowTriggerBinding>,
    pub selected: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct FlowConsultationsModal {
    pub entries: BTreeMap<String, FlowConsultationBinding>,
    pub selected: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct FlowStepsModal {
    pub steps: Vec<FlowStep>,
    pub selected: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct StepEditorModal {
    pub index: usize,
    pub step: FlowStep,
    pub all_step_ids: Vec<String>,
    pub flow_consultation_names: Vec<String>,
    pub selected_row: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct WorkspaceModal {
    pub workspace: Option<WorkspaceSpec>,
    pub selected_row: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct ConcurrencyModal {
    pub config: Option<ConcurrencyConfig>,
    pub selected_row: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct LimitsModal {
    pub limits: Option<ConsultationLimits>,
    pub selected_row: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct ConfirmDeleteModal {
    pub kind: DeleteKind,
    pub index: usize,
    pub label: String,
}

#[derive(Debug, Clone)]
pub(crate) struct MapPairForm {
    pub original_key: Option<String>,
    pub key: String,
    pub value: String,
    pub focus_idx: usize,
    pub key_suggestions: Vec<String>,
    pub value_suggestions: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct SecretSlotForm {
    pub original_slot: Option<String>,
    pub slot: String,
    pub env: String,
    pub focus_idx: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ValidationDetailModal {
    pub diagnostic: ManifestDiagnostic,
    pub scroll: u16,
}

/// Active modal dialog on the stack.
#[derive(Debug, Clone)]
pub(crate) enum Modal {
    NewTrigger(NewTriggerForm),
    NewAgent(NewAgentForm),
    NewFlow(NewFlowForm),
    TextEdit(TextEditModal),
    MultilineEdit(MultilineModal),
    ChoicePicker(ChoicePickerModal),
    MultiPicker(MultiPickerModal),
    StringMap(StringMapModal),
    MapPair(MapPairForm),
    SecretSlots(SecretSlotsModal),
    SecretSlotForm(SecretSlotForm),
    AgentConsults(AgentConsultsModal),
    FlowTriggers(FlowTriggersModal),
    FlowConsultations(FlowConsultationsModal),
    FlowSteps(FlowStepsModal),
    StepEditor(Box<StepEditorModal>),
    WorkspaceEditor(WorkspaceModal),
    ConcurrencyEditor(ConcurrencyModal),
    LimitsEditor(LimitsModal),
    ValidationDetail(ValidationDetailModal),
    ConfirmDelete(ConfirmDeleteModal),
    ConfirmSaveWarnings { quit_after_save: bool },
    ConfirmQuitDirty,
}

/// Output produced when a modal closes and commits back to its parent or the session bundle.
#[derive(Debug, Clone)]
pub(crate) enum ModalOutcome {
    None,
    Pop,
    CommitText {
        target: FieldTarget,
        value: String,
    },
    CommitJson {
        target: FieldTarget,
        value: JsonValue,
    },
    CommitChoice {
        target: FieldTarget,
        value: Option<String>,
    },
    CommitMulti {
        target: FieldTarget,
        values: Vec<String>,
    },
    CommitStringMap {
        target: FieldTarget,
        map: BTreeMap<String, String>,
    },
    CommitMapPair {
        original_key: Option<String>,
        key: String,
        value: String,
    },
    CommitSecretSlots(BTreeMap<String, SecretBinding>),
    CommitSecretSlot {
        original_slot: Option<String>,
        slot: String,
        env: String,
    },
    CommitAgentConsults(Vec<AgentConsultDecl>),
    CommitFlowTriggers(Vec<FlowTriggerBinding>),
    CommitFlowConsultations(BTreeMap<String, FlowConsultationBinding>),
    CommitFlowSteps(Vec<FlowStep>),
    CommitStep {
        index: usize,
        step: FlowStep,
    },
    CommitWorkspace(Option<WorkspaceSpec>),
    CommitConcurrency(Option<ConcurrencyConfig>),
    CommitLimits(Option<ConsultationLimits>),
    CreateTrigger(TriggerManifest),
    CreateAgent(AgentManifest),
    CreateFlow(FlowManifest),
    ConfirmDelete(ConfirmDeleteModal),
    ConfirmSave {
        quit_after_save: bool,
    },
    SaveAndQuit,
    DiscardAndQuit,
    Push(Modal),
    /// Pops the current modal and pushes its replacement (e.g. `ChoicePicker` -> custom `TextEdit`).
    ReplaceTop(Modal),
}

/// Formats a [`TriggerMode`] as its canonical YAML string.
#[must_use]
pub(crate) const fn trigger_mode_str(mode: TriggerMode) -> &'static str {
    match mode {
        TriggerMode::Push => "push",
        TriggerMode::Poll => "poll",
        TriggerMode::PushOrPoll => "push_or_poll",
    }
}

/// Formats a [`CliProfile`] as its canonical YAML string.
#[must_use]
pub(crate) const fn cli_profile_str(profile: CliProfile) -> &'static str {
    match profile {
        CliProfile::Claude => "claude",
        CliProfile::Codex => "codex",
        CliProfile::Opencode => "opencode",
        CliProfile::Custom => "custom",
    }
}

/// Formats an [`OutputMode`] as its canonical YAML string.
#[must_use]
pub(crate) const fn output_mode_str(mode: OutputMode) -> &'static str {
    match mode {
        OutputMode::File => "file",
        OutputMode::StdoutJson => "stdout_json",
    }
}

/// Formats a [`ConcurrencyConflict`] as its canonical YAML string.
#[must_use]
pub(crate) const fn conflict_str(conflict: ConcurrencyConflict) -> &'static str {
    match conflict {
        ConcurrencyConflict::CancelInProgress => "cancel_in_progress",
        ConcurrencyConflict::Queue => "queue",
        ConcurrencyConflict::Allow => "allow",
    }
}

/// Formats a [`StepKind`] as its canonical YAML string.
#[must_use]
pub(crate) const fn step_kind_str(kind: StepKind) -> &'static str {
    match kind {
        StepKind::Invocation => "invocation",
        StepKind::Action => "action",
    }
}

/// Formats an [`ActionApproval`] as its canonical YAML string.
#[must_use]
pub(crate) const fn approval_str(approval: ActionApproval) -> &'static str {
    match approval {
        ActionApproval::Auto => "auto",
        ActionApproval::RequireHuman => "require_human",
        ActionApproval::DryRun => "dry_run",
    }
}

/// Formats a [`BackoffKind`] as its canonical YAML string.
#[must_use]
pub(crate) const fn backoff_str(backoff: BackoffKind) -> &'static str {
    match backoff {
        BackoffKind::Fixed => "fixed",
        BackoffKind::Exponential => "exponential",
    }
}

/// Formats an [`InheritWorkspace`] as its canonical YAML string.
#[must_use]
pub(crate) const fn inherit_workspace_str(mode: InheritWorkspace) -> &'static str {
    match mode {
        InheritWorkspace::None => "none",
        InheritWorkspace::ReadOnlyBase => "read_only_base",
    }
}

pub(crate) fn shift_idx(current: usize, len: usize, delta: isize) -> usize {
    if len == 0 {
        return 0;
    }
    if delta < 0 {
        current.saturating_sub(delta.unsigned_abs())
    } else {
        (current + delta.cast_unsigned()).min(len - 1)
    }
}

pub(crate) fn wrap_prev(current: usize, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    if current == 0 { len - 1 } else { current - 1 }
}

pub(crate) fn parse_comma_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

pub(crate) fn char_to_byte_idx(s: &str, char_idx: usize) -> usize {
    s.char_indices()
        .nth(char_idx)
        .map_or(s.len(), |(byte_idx, _)| byte_idx)
}

pub(crate) fn apply_single_line_key(buffer: &mut String, cursor: &mut usize, key: KeyEvent) {
    let char_len = buffer.chars().count();
    *cursor = (*cursor).min(char_len);
    match key.code {
        KeyCode::Left => *cursor = cursor.saturating_sub(1),
        KeyCode::Right => *cursor = (*cursor + 1).min(char_len),
        KeyCode::Home => *cursor = 0,
        KeyCode::End => *cursor = char_len,
        KeyCode::Backspace if *cursor > 0 => {
            let remove_at = *cursor - 1;
            let byte_idx = char_to_byte_idx(buffer, remove_at);
            buffer.remove(byte_idx);
            *cursor = remove_at;
        }
        KeyCode::Delete if *cursor < char_len => {
            let byte_idx = char_to_byte_idx(buffer, *cursor);
            buffer.remove(byte_idx);
        }
        KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
            let byte_idx = char_to_byte_idx(buffer, *cursor);
            buffer.insert(byte_idx, c);
            *cursor += 1;
        }
        _ => {}
    }
}

pub(crate) fn handle_new_trigger_key(form: &mut NewTriggerForm, key: KeyEvent) -> ModalOutcome {
    const FIELD_COUNT: usize = 4;
    if key.code == KeyCode::Esc {
        return ModalOutcome::Pop;
    }
    if key.code == KeyCode::Char('s') && key.modifiers.contains(KeyModifiers::CONTROL) {
        return submit_new_trigger(form);
    }
    match key.code {
        KeyCode::Tab | KeyCode::Down => form.focus_idx = (form.focus_idx + 1) % FIELD_COUNT,
        KeyCode::BackTab | KeyCode::Up => form.focus_idx = wrap_prev(form.focus_idx, FIELD_COUNT),
        KeyCode::Enter => {
            if form.focus_idx == 3 || !form.name.trim().is_empty() {
                return submit_new_trigger(form);
            }
            form.focus_idx = (form.focus_idx + 1) % FIELD_COUNT;
        }
        KeyCode::Left if form.focus_idx == 1 => cycle_new_trigger_connector(form, false),
        KeyCode::Right | KeyCode::Char(' ') if form.focus_idx == 1 => {
            cycle_new_trigger_connector(form, true);
        }
        KeyCode::Left if form.focus_idx == 2 => cycle_new_trigger_mode(form, false),
        KeyCode::Right | KeyCode::Char(' ') if form.focus_idx == 2 => {
            cycle_new_trigger_mode(form, true);
        }
        _ if form.focus_idx == 0 => {
            let mut cursor = form.name.chars().count();
            apply_single_line_key(&mut form.name, &mut cursor, key);
            form.error = None;
        }
        _ => {}
    }
    ModalOutcome::None
}

fn cycle_new_trigger_connector(form: &mut NewTriggerForm, forward: bool) {
    form.connector_idx = if forward {
        (form.connector_idx + 1) % TRIGGER_CONNECTORS.len()
    } else {
        wrap_prev(form.connector_idx, TRIGGER_CONNECTORS.len())
    };
    if TRIGGER_CONNECTORS[form.connector_idx] == "http" {
        form.mode_idx = 0;
    }
}

fn cycle_new_trigger_mode(form: &mut NewTriggerForm, forward: bool) {
    if TRIGGER_CONNECTORS[form.connector_idx] == "http" {
        form.mode_idx = 0;
    } else if forward {
        form.mode_idx = (form.mode_idx + 1) % TRIGGER_MODES.len();
    } else {
        form.mode_idx = wrap_prev(form.mode_idx, TRIGGER_MODES.len());
    }
}

fn submit_new_trigger(form: &mut NewTriggerForm) -> ModalOutcome {
    let name = form.name.trim();
    if let Err(reason) = validate_safe_slug(name, "trigger name") {
        form.error = Some(reason);
        return ModalOutcome::None;
    }
    let connector = TRIGGER_CONNECTORS[form.connector_idx];
    let mode = TRIGGER_MODES[form.mode_idx];
    ModalOutcome::CreateTrigger(starter_trigger(name, connector, mode))
}

pub(crate) fn handle_new_agent_key(form: &mut NewAgentForm, key: KeyEvent) -> ModalOutcome {
    const FIELD_COUNT: usize = 6;
    if key.code == KeyCode::Esc {
        return ModalOutcome::Pop;
    }
    if key.code == KeyCode::Char('s') && key.modifiers.contains(KeyModifiers::CONTROL) {
        return submit_new_agent(form);
    }
    match key.code {
        KeyCode::Tab | KeyCode::Down => form.focus_idx = (form.focus_idx + 1) % FIELD_COUNT,
        KeyCode::BackTab | KeyCode::Up => form.focus_idx = wrap_prev(form.focus_idx, FIELD_COUNT),
        KeyCode::Enter => {
            if form.focus_idx == 5 || !form.name.trim().is_empty() {
                return submit_new_agent(form);
            }
            form.focus_idx = (form.focus_idx + 1) % FIELD_COUNT;
        }
        KeyCode::Left if form.focus_idx == 2 => {
            form.profile_idx = wrap_prev(form.profile_idx, CLI_PROFILES.len());
        }
        KeyCode::Right | KeyCode::Char(' ') if form.focus_idx == 2 => {
            form.profile_idx = (form.profile_idx + 1) % CLI_PROFILES.len();
        }
        KeyCode::Left if form.focus_idx == 3 => {
            form.output_mode_idx = wrap_prev(form.output_mode_idx, OUTPUT_MODES.len());
        }
        KeyCode::Right | KeyCode::Char(' ') if form.focus_idx == 3 => {
            form.output_mode_idx = (form.output_mode_idx + 1) % OUTPUT_MODES.len();
        }
        KeyCode::Left if form.focus_idx == 4 && !form.image_choices.is_empty() => {
            form.image_idx = wrap_prev(form.image_idx, form.image_choices.len());
            form.image = form.image_choices[form.image_idx].clone();
        }
        KeyCode::Right if form.focus_idx == 4 && !form.image_choices.is_empty() => {
            form.image_idx = (form.image_idx + 1) % form.image_choices.len();
            form.image = form.image_choices[form.image_idx].clone();
        }
        _ if form.focus_idx == 0 => {
            let mut cursor = form.name.chars().count();
            apply_single_line_key(&mut form.name, &mut cursor, key);
            form.error = None;
        }
        _ if form.focus_idx == 1 => {
            let mut cursor = form.version.chars().count();
            apply_single_line_key(&mut form.version, &mut cursor, key);
            form.error = None;
        }
        _ if form.focus_idx == 4 => {
            let mut cursor = form.image.chars().count();
            apply_single_line_key(&mut form.image, &mut cursor, key);
            form.error = None;
        }
        _ => {}
    }
    ModalOutcome::None
}

fn submit_new_agent(form: &mut NewAgentForm) -> ModalOutcome {
    let name = form.name.trim();
    if let Err(reason) = validate_safe_slug(name, "agent name") {
        form.error = Some(reason);
        return ModalOutcome::None;
    }
    let version = form.version.trim();
    if let Err(err) = validate_safe_semver(version) {
        form.error = Some(err);
        return ModalOutcome::None;
    }
    let image = form.image.trim();
    if image.is_empty() {
        form.error = Some("image reference must not be empty".to_owned());
        return ModalOutcome::None;
    }
    let profile = CLI_PROFILES[form.profile_idx];
    let output_mode = OUTPUT_MODES[form.output_mode_idx];
    ModalOutcome::CreateAgent(starter_agent(name, version, profile, output_mode, image))
}

pub(crate) fn handle_new_flow_key(form: &mut NewFlowForm, key: KeyEvent) -> ModalOutcome {
    const FIELD_COUNT: usize = 4;
    if key.code == KeyCode::Esc {
        return ModalOutcome::Pop;
    }
    if key.code == KeyCode::Char('s') && key.modifiers.contains(KeyModifiers::CONTROL) {
        return submit_new_flow(form);
    }
    match key.code {
        KeyCode::Tab | KeyCode::Down => form.focus_idx = (form.focus_idx + 1) % FIELD_COUNT,
        KeyCode::BackTab | KeyCode::Up => form.focus_idx = wrap_prev(form.focus_idx, FIELD_COUNT),
        KeyCode::Enter => {
            if form.focus_idx == 3 || !form.name.trim().is_empty() {
                return submit_new_flow(form);
            }
            form.focus_idx = (form.focus_idx + 1) % FIELD_COUNT;
        }
        KeyCode::Left if form.focus_idx == 1 && !form.trigger_choices.is_empty() => {
            form.trigger_idx = wrap_prev(form.trigger_idx, form.trigger_choices.len());
        }
        KeyCode::Right | KeyCode::Char(' ')
            if form.focus_idx == 1 && !form.trigger_choices.is_empty() =>
        {
            form.trigger_idx = (form.trigger_idx + 1) % form.trigger_choices.len();
        }
        KeyCode::Left if form.focus_idx == 2 && !form.agent_choices.is_empty() => {
            form.agent_idx = wrap_prev(form.agent_idx, form.agent_choices.len());
        }
        KeyCode::Right | KeyCode::Char(' ')
            if form.focus_idx == 2 && !form.agent_choices.is_empty() =>
        {
            form.agent_idx = (form.agent_idx + 1) % form.agent_choices.len();
        }
        _ if form.focus_idx == 0 => {
            let mut cursor = form.name.chars().count();
            apply_single_line_key(&mut form.name, &mut cursor, key);
            form.error = None;
        }
        _ => {}
    }
    ModalOutcome::None
}

fn submit_new_flow(form: &mut NewFlowForm) -> ModalOutcome {
    let name = form.name.trim();
    if let Err(reason) = validate_safe_slug(name, "flow name") {
        form.error = Some(reason);
        return ModalOutcome::None;
    }
    let mut flow = starter_flow(name);
    if let Some(trig) = form.trigger_choices.get(form.trigger_idx)
        && trig != "(none)"
    {
        flow.triggers.push(FlowTriggerBinding {
            trigger_ref: trig.clone(),
            filter: None,
        });
    }
    if let Some(agent_ref) = form.agent_choices.get(form.agent_idx)
        && agent_ref != "(none)"
        && let Some(step) = flow.steps.first_mut()
    {
        step.agent = Some(agent_ref.clone());
    }
    ModalOutcome::CreateFlow(flow)
}

pub(crate) fn handle_text_edit_key(modal: &mut TextEditModal, key: KeyEvent) -> ModalOutcome {
    if key.code == KeyCode::Esc {
        return ModalOutcome::Pop;
    }
    if key.code == KeyCode::Enter
        || (key.code == KeyCode::Char('s') && key.modifiers.contains(KeyModifiers::CONTROL))
    {
        let trimmed = modal.buffer.trim();
        if let Err(err) = validate_text_rule(modal.rule, trimmed) {
            modal.error = Some(err);
            return ModalOutcome::None;
        }
        return ModalOutcome::CommitText {
            target: modal.target.clone(),
            value: trimmed.to_owned(),
        };
    }
    apply_single_line_key(&mut modal.buffer, &mut modal.cursor, key);
    modal.error = None;
    ModalOutcome::None
}

fn validate_safe_semver(val: &str) -> Result<(), String> {
    validate_semver_version(val).map_err(|err| format!("invalid semver '{val}': {err}"))?;
    if val.contains("..") || val.contains('/') || val.contains('\\') {
        return Err(format!(
            "semver '{val}' must not contain '..' or path separators"
        ));
    }
    Ok(())
}

fn validate_text_rule(rule: TextRule, val: &str) -> Result<(), String> {
    match rule {
        TextRule::Slug => validate_safe_slug(val, "value"),
        TextRule::Semver => validate_safe_semver(val),
        TextRule::OptionalDuration => {
            if val.is_empty() {
                Ok(())
            } else {
                humantime::parse_duration(val)
                    .map(|_| ())
                    .map_err(|err| format!("invalid duration '{val}': {err}"))
            }
        }
        TextRule::RequiredDuration => humantime::parse_duration(val)
            .map(|_| ())
            .map_err(|err| format!("invalid duration '{val}': {err}")),
        TextRule::PositiveU32 => val
            .parse::<u32>()
            .map_err(|err| format!("invalid integer '{val}': {err}"))
            .and_then(|n| {
                if n == 0 {
                    Err("value must be greater than zero".to_owned())
                } else {
                    Ok(())
                }
            }),
        TextRule::PositiveU64 => val
            .parse::<u64>()
            .map_err(|err| format!("invalid integer '{val}': {err}"))
            .and_then(|n| {
                if n == 0 {
                    Err("value must be greater than zero".to_owned())
                } else {
                    Ok(())
                }
            }),
        TextRule::OptionalU32 => {
            if val.is_empty() {
                Ok(())
            } else {
                val.parse::<u32>()
                    .map(|_| ())
                    .map_err(|err| format!("invalid integer '{val}': {err}"))
            }
        }
        TextRule::ZeroOrU32 => val
            .parse::<u32>()
            .map(|_| ())
            .map_err(|err| format!("invalid integer '{val}': {err}")),
        TextRule::OptionalString | TextRule::PlainString | TextRule::CommaList => Ok(()),
    }
}

pub(crate) fn handle_multiline_key(modal: &mut MultilineModal, key: KeyEvent) -> ModalOutcome {
    if key.code == KeyCode::Esc {
        return ModalOutcome::Pop;
    }
    if key.code == KeyCode::Char('s') && key.modifiers.contains(KeyModifiers::CONTROL) {
        return submit_multiline(modal);
    }

    if modal.lines.is_empty() {
        modal.lines.push(String::new());
    }
    let row = modal.row.min(modal.lines.len() - 1);
    modal.row = row;
    let line_chars = modal.lines[row].chars().count();
    modal.col = modal.col.min(line_chars);

    apply_multiline_edit_key(modal, row, line_chars, key);

    if modal.row < modal.scroll {
        modal.scroll = modal.row;
    } else if modal.row >= modal.scroll + MULTILINE_VIEWPORT_ROWS {
        modal.scroll = modal.row - (MULTILINE_VIEWPORT_ROWS - 1);
    }
    modal.error = None;
    ModalOutcome::None
}

pub(crate) fn validate_multiline_draft(
    target: &FieldTarget,
    kind: MultilineKind,
    raw: &str,
) -> Result<ModalOutcome, String> {
    match kind {
        MultilineKind::JsonSchema => {
            let val = serde_json::from_str::<JsonValue>(raw)
                .map_err(|err| format!("invalid JSON: {err}"))?;
            validate_json_schema(&val)
                .map_err(|err| format!("invalid JSON Schema Draft 2020-12: {err}"))?;
            Ok(ModalOutcome::CommitJson {
                target: target.clone(),
                value: val,
            })
        }
        MultilineKind::MiniJinja => {
            validate_prompt_template(raw)
                .map_err(|err| format!("invalid MiniJinja template: {err}"))?;
            Ok(ModalOutcome::CommitText {
                target: target.clone(),
                value: raw.to_owned(),
            })
        }
    }
}

fn submit_multiline(modal: &mut MultilineModal) -> ModalOutcome {
    let full = modal.lines.join("\n");
    match validate_multiline_draft(&modal.target, modal.kind, &full) {
        Ok(outcome) => outcome,
        Err(err) => {
            modal.error = Some(err);
            ModalOutcome::None
        }
    }
}

fn apply_multiline_edit_key(
    modal: &mut MultilineModal,
    row: usize,
    line_chars: usize,
    key: KeyEvent,
) {
    match key.code {
        KeyCode::Up if modal.row > 0 => {
            modal.row -= 1;
            let len = modal.lines[modal.row].chars().count();
            modal.col = modal.col.min(len);
        }
        KeyCode::Down if modal.row + 1 < modal.lines.len() => {
            modal.row += 1;
            let len = modal.lines[modal.row].chars().count();
            modal.col = modal.col.min(len);
        }
        KeyCode::Left => {
            if modal.col > 0 {
                modal.col -= 1;
            } else if modal.row > 0 {
                modal.row -= 1;
                modal.col = modal.lines[modal.row].chars().count();
            }
        }
        KeyCode::Right => {
            if modal.col < line_chars {
                modal.col += 1;
            } else if modal.row + 1 < modal.lines.len() {
                modal.row += 1;
                modal.col = 0;
            }
        }
        KeyCode::Home => modal.col = 0,
        KeyCode::End => modal.col = line_chars,
        KeyCode::Enter => {
            let split_byte = char_to_byte_idx(&modal.lines[row], modal.col);
            let tail = modal.lines[row].split_off(split_byte);
            modal.lines.insert(row + 1, tail);
            modal.row += 1;
            modal.col = 0;
        }
        KeyCode::Backspace => {
            if modal.col > 0 {
                let remove_at = modal.col - 1;
                let byte_idx = char_to_byte_idx(&modal.lines[row], remove_at);
                modal.lines[row].remove(byte_idx);
                modal.col = remove_at;
            } else if row > 0 {
                let tail = modal.lines.remove(row);
                modal.row -= 1;
                modal.col = modal.lines[modal.row].chars().count();
                modal.lines[modal.row].push_str(&tail);
            }
        }
        KeyCode::Delete => {
            if modal.col < line_chars {
                let byte_idx = char_to_byte_idx(&modal.lines[row], modal.col);
                modal.lines[row].remove(byte_idx);
            } else if row + 1 < modal.lines.len() {
                let next = modal.lines.remove(row + 1);
                modal.lines[row].push_str(&next);
            }
        }
        KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
            let byte_idx = char_to_byte_idx(&modal.lines[row], modal.col);
            modal.lines[row].insert(byte_idx, c);
            modal.col += 1;
        }
        _ => {}
    }
}

pub(crate) fn handle_choice_picker_key(
    modal: &mut ChoicePickerModal,
    key: KeyEvent,
) -> ModalOutcome {
    let mut total = modal.choices.len();
    let clear_idx = modal.allow_clear.then(|| {
        let idx = total;
        total += 1;
        idx
    });
    let custom_idx = modal.allow_custom.then(|| {
        let idx = total;
        total += 1;
        idx
    });

    match key.code {
        KeyCode::Esc => ModalOutcome::Pop,
        KeyCode::Up | KeyCode::Char('k') => {
            modal.selected = shift_idx(modal.selected, total, -1);
            ModalOutcome::None
        }
        KeyCode::Down | KeyCode::Char('j') => {
            modal.selected = shift_idx(modal.selected, total, 1);
            ModalOutcome::None
        }
        KeyCode::Enter => {
            if Some(modal.selected) == clear_idx {
                return ModalOutcome::CommitChoice {
                    target: modal.target.clone(),
                    value: None,
                };
            }
            if Some(modal.selected) == custom_idx {
                return ModalOutcome::ReplaceTop(Modal::TextEdit(TextEditModal {
                    target: modal.target.clone(),
                    title: format!("{} (custom)", modal.title),
                    rule: TextRule::PlainString,
                    buffer: String::new(),
                    cursor: 0,
                    error: None,
                }));
            }
            if let Some(choice) = modal.choices.get(modal.selected) {
                return ModalOutcome::CommitChoice {
                    target: modal.target.clone(),
                    value: Some(choice.clone()),
                };
            }
            ModalOutcome::Pop
        }
        _ => ModalOutcome::None,
    }
}

pub(crate) fn handle_multi_picker_key(modal: &mut MultiPickerModal, key: KeyEvent) -> ModalOutcome {
    match key.code {
        KeyCode::Esc => ModalOutcome::Pop,
        KeyCode::Up | KeyCode::Char('k') => {
            modal.selected = shift_idx(modal.selected, modal.options.len(), -1);
            ModalOutcome::None
        }
        KeyCode::Down | KeyCode::Char('j') => {
            modal.selected = shift_idx(modal.selected, modal.options.len(), 1);
            ModalOutcome::None
        }
        KeyCode::Char(' ') => {
            if let Some(opt) = modal.options.get(modal.selected)
                && !modal.checked.remove(opt)
            {
                modal.checked.insert(opt.clone());
            }
            ModalOutcome::None
        }
        KeyCode::Enter => ModalOutcome::CommitMulti {
            target: modal.target.clone(),
            values: modal.checked.iter().cloned().collect(),
        },
        _ => ModalOutcome::None,
    }
}

pub(crate) fn handle_string_map_key(modal: &mut StringMapModal, key: KeyEvent) -> ModalOutcome {
    let keys: Vec<String> = modal.entries.keys().cloned().collect();
    match key.code {
        KeyCode::Esc => ModalOutcome::CommitStringMap {
            target: modal.target.clone(),
            map: modal.entries.clone(),
        },
        KeyCode::Up | KeyCode::Char('k') => {
            modal.selected = shift_idx(modal.selected, keys.len(), -1);
            ModalOutcome::None
        }
        KeyCode::Down | KeyCode::Char('j') => {
            modal.selected = shift_idx(modal.selected, keys.len(), 1);
            ModalOutcome::None
        }
        KeyCode::Char('a') => ModalOutcome::Push(Modal::MapPair(MapPairForm {
            original_key: None,
            key: String::new(),
            value: String::new(),
            focus_idx: 0,
            key_suggestions: modal.key_suggestions.clone(),
            value_suggestions: modal.value_suggestions.clone(),
            error: None,
        })),
        KeyCode::Enter | KeyCode::Char('e') => {
            if let Some(k) = keys.get(modal.selected)
                && let Some(v) = modal.entries.get(k)
            {
                return ModalOutcome::Push(Modal::MapPair(MapPairForm {
                    original_key: Some(k.clone()),
                    key: k.clone(),
                    value: v.clone(),
                    focus_idx: 1,
                    key_suggestions: modal.key_suggestions.clone(),
                    value_suggestions: modal.value_suggestions.clone(),
                    error: None,
                }));
            }
            ModalOutcome::None
        }
        KeyCode::Char('d') | KeyCode::Backspace => {
            if let Some(k) = keys.get(modal.selected) {
                modal.entries.remove(k);
                let new_len = modal.entries.len();
                modal.selected = modal.selected.min(new_len.saturating_sub(1));
            }
            ModalOutcome::None
        }
        _ => ModalOutcome::None,
    }
}

pub(crate) fn handle_map_pair_key(form: &mut MapPairForm, key: KeyEvent) -> ModalOutcome {
    const FIELD_COUNT: usize = 3;
    if key.code == KeyCode::Esc {
        return ModalOutcome::Pop;
    }
    if key.code == KeyCode::Char('s') && key.modifiers.contains(KeyModifiers::CONTROL) {
        return submit_map_pair(form);
    }
    match key.code {
        KeyCode::Tab | KeyCode::Down => form.focus_idx = (form.focus_idx + 1) % FIELD_COUNT,
        KeyCode::BackTab | KeyCode::Up => form.focus_idx = wrap_prev(form.focus_idx, FIELD_COUNT),
        KeyCode::Enter => {
            if form.focus_idx == 2 || (!form.key.trim().is_empty() && !form.value.trim().is_empty())
            {
                return submit_map_pair(form);
            }
            form.focus_idx = (form.focus_idx + 1) % FIELD_COUNT;
        }
        KeyCode::Left if form.focus_idx == 0 && !form.key_suggestions.is_empty() => {
            cycle_suggestion(&mut form.key, &form.key_suggestions, -1);
        }
        KeyCode::Right if form.focus_idx == 0 && !form.key_suggestions.is_empty() => {
            cycle_suggestion(&mut form.key, &form.key_suggestions, 1);
        }
        KeyCode::Left if form.focus_idx == 1 && !form.value_suggestions.is_empty() => {
            cycle_suggestion(&mut form.value, &form.value_suggestions, -1);
        }
        KeyCode::Right if form.focus_idx == 1 && !form.value_suggestions.is_empty() => {
            cycle_suggestion(&mut form.value, &form.value_suggestions, 1);
        }
        _ if form.focus_idx == 0 => {
            let mut cursor = form.key.chars().count();
            apply_single_line_key(&mut form.key, &mut cursor, key);
            form.error = None;
        }
        _ if form.focus_idx == 1 => {
            let mut cursor = form.value.chars().count();
            apply_single_line_key(&mut form.value, &mut cursor, key);
            form.error = None;
        }
        _ => {}
    }
    ModalOutcome::None
}

fn cycle_suggestion(field: &mut String, suggestions: &[String], delta: isize) {
    if suggestions.is_empty() {
        return;
    }
    let idx = suggestions.iter().position(|s| s == field);
    let next = match idx {
        Some(i) if delta < 0 => wrap_prev(i, suggestions.len()),
        Some(i) => (i + 1) % suggestions.len(),
        None => 0,
    };
    field.clone_from(&suggestions[next]);
}

fn submit_map_pair(form: &mut MapPairForm) -> ModalOutcome {
    let k = form.key.trim();
    if k.is_empty() {
        form.error = Some("key must not be empty".to_owned());
        return ModalOutcome::None;
    }
    ModalOutcome::CommitMapPair {
        original_key: form.original_key.clone(),
        key: k.to_owned(),
        value: form.value.trim().to_owned(),
    }
}

pub(crate) fn handle_secret_slots_key(modal: &mut SecretSlotsModal, key: KeyEvent) -> ModalOutcome {
    let keys: Vec<String> = modal.entries.keys().cloned().collect();
    match key.code {
        KeyCode::Esc => ModalOutcome::CommitSecretSlots(modal.entries.clone()),
        KeyCode::Up | KeyCode::Char('k') => {
            modal.selected = shift_idx(modal.selected, keys.len(), -1);
            ModalOutcome::None
        }
        KeyCode::Down | KeyCode::Char('j') => {
            modal.selected = shift_idx(modal.selected, keys.len(), 1);
            ModalOutcome::None
        }
        KeyCode::Char('a') => ModalOutcome::Push(Modal::SecretSlotForm(SecretSlotForm {
            original_slot: None,
            slot: String::new(),
            env: String::new(),
            focus_idx: 0,
            error: None,
        })),
        KeyCode::Enter | KeyCode::Char('e') => {
            if let Some(slot) = keys.get(modal.selected)
                && let Some(binding) = modal.entries.get(slot)
            {
                return ModalOutcome::Push(Modal::SecretSlotForm(SecretSlotForm {
                    original_slot: Some(slot.clone()),
                    slot: slot.clone(),
                    env: binding.env.clone(),
                    focus_idx: 1,
                    error: None,
                }));
            }
            ModalOutcome::None
        }
        KeyCode::Char('d') | KeyCode::Backspace => {
            if let Some(slot) = keys.get(modal.selected) {
                modal.entries.remove(slot);
                modal.selected = modal.selected.min(modal.entries.len().saturating_sub(1));
            }
            ModalOutcome::None
        }
        _ => ModalOutcome::None,
    }
}

pub(crate) fn handle_secret_slot_form_key(
    form: &mut SecretSlotForm,
    key: KeyEvent,
) -> ModalOutcome {
    const FIELD_COUNT: usize = 3;
    if key.code == KeyCode::Esc {
        return ModalOutcome::Pop;
    }
    if key.code == KeyCode::Char('s') && key.modifiers.contains(KeyModifiers::CONTROL) {
        return submit_secret_slot(form);
    }
    match key.code {
        KeyCode::Tab | KeyCode::Down => form.focus_idx = (form.focus_idx + 1) % FIELD_COUNT,
        KeyCode::BackTab | KeyCode::Up => form.focus_idx = wrap_prev(form.focus_idx, FIELD_COUNT),
        KeyCode::Enter => {
            if form.focus_idx == 2 || (!form.slot.trim().is_empty() && !form.env.trim().is_empty())
            {
                return submit_secret_slot(form);
            }
            form.focus_idx = (form.focus_idx + 1) % FIELD_COUNT;
        }
        _ if form.focus_idx == 0 => {
            let mut cursor = form.slot.chars().count();
            apply_single_line_key(&mut form.slot, &mut cursor, key);
            form.error = None;
        }
        _ if form.focus_idx == 1 => {
            let mut cursor = form.env.chars().count();
            apply_single_line_key(&mut form.env, &mut cursor, key);
            form.error = None;
        }
        _ => {}
    }
    ModalOutcome::None
}

fn submit_secret_slot(form: &mut SecretSlotForm) -> ModalOutcome {
    let slot = form.slot.trim();
    let env = form.env.trim();
    if slot.is_empty() || env.is_empty() {
        form.error = Some("both slot name and guest env var are required".to_owned());
        return ModalOutcome::None;
    }
    ModalOutcome::CommitSecretSlot {
        original_slot: form.original_slot.clone(),
        slot: slot.to_owned(),
        env: env.to_owned(),
    }
}

pub(crate) fn handle_agent_consults_key(
    modal: &mut AgentConsultsModal,
    key: KeyEvent,
    agent_choices: Vec<String>,
) -> ModalOutcome {
    match key.code {
        KeyCode::Esc => ModalOutcome::CommitAgentConsults(modal.items.clone()),
        KeyCode::Up | KeyCode::Char('k') => {
            modal.selected = shift_idx(modal.selected, modal.items.len(), -1);
            ModalOutcome::None
        }
        KeyCode::Down | KeyCode::Char('j') => {
            modal.selected = shift_idx(modal.selected, modal.items.len(), 1);
            ModalOutcome::None
        }
        KeyCode::Char('a') => ModalOutcome::Push(Modal::ChoicePicker(ChoicePickerModal {
            target: FieldTarget::AgentConsultAdd,
            title: "Select Consult Agent".to_owned(),
            choices: agent_choices,
            selected: 0,
            allow_custom: true,
            allow_clear: false,
        })),
        KeyCode::Enter => {
            if !modal.items.is_empty() {
                return ModalOutcome::Push(Modal::ChoicePicker(ChoicePickerModal {
                    target: FieldTarget::AgentConsultAgent(modal.selected),
                    title: "Select Consult Agent".to_owned(),
                    choices: agent_choices,
                    selected: 0,
                    allow_custom: true,
                    allow_clear: false,
                }));
            }
            ModalOutcome::None
        }
        KeyCode::Char('m') => {
            if let Some(item) = modal.items.get(modal.selected) {
                return ModalOutcome::Push(Modal::MultiPicker(MultiPickerModal {
                    target: FieldTarget::AgentConsultModes(modal.selected),
                    title: "Permitted Consultation Modes".to_owned(),
                    options: CONSULT_MODES.iter().map(|s| (*s).to_owned()).collect(),
                    checked: item.modes.iter().cloned().collect(),
                    selected: 0,
                }));
            }
            ModalOutcome::None
        }
        KeyCode::Char('d') | KeyCode::Backspace => {
            if !modal.items.is_empty() {
                modal.items.remove(modal.selected);
                modal.selected = modal.selected.min(modal.items.len().saturating_sub(1));
            }
            ModalOutcome::None
        }
        _ => ModalOutcome::None,
    }
}

pub(crate) fn handle_flow_triggers_key(
    modal: &mut FlowTriggersModal,
    key: KeyEvent,
    trigger_choices: Vec<String>,
) -> ModalOutcome {
    match key.code {
        KeyCode::Esc => ModalOutcome::CommitFlowTriggers(modal.items.clone()),
        KeyCode::Up | KeyCode::Char('k') => {
            modal.selected = shift_idx(modal.selected, modal.items.len(), -1);
            ModalOutcome::None
        }
        KeyCode::Down | KeyCode::Char('j') => {
            modal.selected = shift_idx(modal.selected, modal.items.len(), 1);
            ModalOutcome::None
        }
        KeyCode::Char('a') => ModalOutcome::Push(Modal::ChoicePicker(ChoicePickerModal {
            target: FieldTarget::FlowTriggerAdd,
            title: "Select Flow Trigger".to_owned(),
            choices: trigger_choices,
            selected: 0,
            allow_custom: true,
            allow_clear: false,
        })),
        KeyCode::Enter => {
            if !modal.items.is_empty() {
                return ModalOutcome::Push(Modal::ChoicePicker(ChoicePickerModal {
                    target: FieldTarget::FlowTriggerRef(modal.selected),
                    title: "Select Flow Trigger".to_owned(),
                    choices: trigger_choices,
                    selected: 0,
                    allow_custom: true,
                    allow_clear: false,
                }));
            }
            ModalOutcome::None
        }
        KeyCode::Char('f') => {
            if let Some(item) = modal.items.get(modal.selected) {
                let buf = item.filter.clone().unwrap_or_default();
                let cursor = buf.chars().count();
                return ModalOutcome::Push(Modal::TextEdit(TextEditModal {
                    target: FieldTarget::FlowTriggerFilter(modal.selected),
                    title: format!("CEL Filter for '{}'", item.trigger_ref),
                    rule: TextRule::OptionalString,
                    buffer: buf,
                    cursor,
                    error: None,
                }));
            }
            ModalOutcome::None
        }
        KeyCode::Char('d') | KeyCode::Backspace => {
            if !modal.items.is_empty() {
                modal.items.remove(modal.selected);
                modal.selected = modal.selected.min(modal.items.len().saturating_sub(1));
            }
            ModalOutcome::None
        }
        _ => ModalOutcome::None,
    }
}

pub(crate) fn handle_flow_consultations_key(
    modal: &mut FlowConsultationsModal,
    key: KeyEvent,
    agent_choices: Vec<String>,
    cred_choices: Vec<String>,
) -> ModalOutcome {
    let keys: Vec<String> = modal.entries.keys().cloned().collect();
    match key.code {
        KeyCode::Esc => ModalOutcome::CommitFlowConsultations(modal.entries.clone()),
        KeyCode::Up | KeyCode::Char('k') => {
            modal.selected = shift_idx(modal.selected, keys.len(), -1);
            ModalOutcome::None
        }
        KeyCode::Down | KeyCode::Char('j') => {
            modal.selected = shift_idx(modal.selected, keys.len(), 1);
            ModalOutcome::None
        }
        KeyCode::Char('a') => ModalOutcome::Push(Modal::TextEdit(TextEditModal {
            target: FieldTarget::FlowConsultName { original: None },
            title: "New Consultation Binding Name".to_owned(),
            rule: TextRule::Slug,
            buffer: String::new(),
            cursor: 0,
            error: None,
        })),
        KeyCode::Char('n') => {
            if let Some(name) = keys.get(modal.selected) {
                return push_text_edit(
                    FieldTarget::FlowConsultName {
                        original: Some(name.clone()),
                    },
                    &format!("Rename Consultation '{name}'"),
                    TextRule::Slug,
                    name,
                );
            }
            ModalOutcome::None
        }
        KeyCode::Char('d') | KeyCode::Backspace => {
            if let Some(name) = keys.get(modal.selected) {
                modal.entries.remove(name);
                modal.selected = modal.selected.min(modal.entries.len().saturating_sub(1));
            }
            ModalOutcome::None
        }
        other => {
            let Some(name) = keys.get(modal.selected) else {
                return ModalOutcome::None;
            };
            let Some(b) = modal.entries.get(name) else {
                return ModalOutcome::None;
            };
            open_flow_consult_field(name, b, other, agent_choices, cred_choices)
        }
    }
}

fn open_flow_consult_field(
    name: &str,
    b: &FlowConsultationBinding,
    code: KeyCode,
    agent_choices: Vec<String>,
    cred_choices: Vec<String>,
) -> ModalOutcome {
    match code {
        KeyCode::Enter => ModalOutcome::Push(Modal::ChoicePicker(ChoicePickerModal {
            target: FieldTarget::FlowConsultAgent(name.to_owned()),
            title: format!("Select Agent for consultation '{name}'"),
            choices: agent_choices,
            selected: 0,
            allow_custom: true,
            allow_clear: false,
        })),
        KeyCode::Char('m') => ModalOutcome::Push(Modal::MultiPicker(MultiPickerModal {
            target: FieldTarget::FlowConsultModes(name.to_owned()),
            title: format!("Modes for '{name}'"),
            options: CONSULT_MODES.iter().map(|s| (*s).to_owned()).collect(),
            checked: b.modes.iter().cloned().collect(),
            selected: 0,
        })),
        KeyCode::Char('w') => ModalOutcome::Push(Modal::ChoicePicker(ChoicePickerModal {
            target: FieldTarget::FlowConsultInherit(name.to_owned()),
            title: format!("Inherit Workspace for '{name}'"),
            choices: vec!["none".to_owned(), "read_only_base".to_owned()],
            selected: 0,
            allow_custom: false,
            allow_clear: false,
        })),
        KeyCode::Char('t') => {
            let buf = b
                .timeout
                .map(|d| humantime::format_duration(d).to_string())
                .unwrap_or_default();
            push_text_edit(
                FieldTarget::FlowConsultTimeout(name.to_owned()),
                &format!("Timeout for '{name}' (blank = none)"),
                TextRule::OptionalDuration,
                &buf,
            )
        }
        KeyCode::Char('r') => push_text_edit(
            FieldTarget::FlowConsultRetries(name.to_owned()),
            &format!("Retries for '{name}'"),
            TextRule::ZeroOrU32,
            &b.retries.to_string(),
        ),
        KeyCode::Char('c') => ModalOutcome::Push(Modal::StringMap(StringMapModal {
            target: FieldTarget::FlowConsultSecrets(name.to_owned()),
            title: format!("Secrets for consultation '{name}'"),
            entries: b.secrets.clone(),
            selected: 0,
            key_suggestions: Vec::new(),
            value_suggestions: cred_choices,
        })),
        KeyCode::Char('e') => {
            let buf = b
                .egress
                .as_ref()
                .map(|e| e.allow.join(", "))
                .unwrap_or_default();
            push_text_edit(
                FieldTarget::FlowConsultEgress(name.to_owned()),
                &format!("Egress allowlist for '{name}' (comma-separated)"),
                TextRule::CommaList,
                &buf,
            )
        }
        _ => ModalOutcome::None,
    }
}

pub(crate) fn handle_flow_steps_key(
    modal: &mut FlowStepsModal,
    key: KeyEvent,
    flow_consultation_names: Vec<String>,
) -> ModalOutcome {
    match key.code {
        KeyCode::Esc => ModalOutcome::CommitFlowSteps(modal.steps.clone()),
        KeyCode::Up | KeyCode::Char('k') => {
            modal.selected = shift_idx(modal.selected, modal.steps.len(), -1);
            ModalOutcome::None
        }
        KeyCode::Down | KeyCode::Char('j') => {
            modal.selected = shift_idx(modal.selected, modal.steps.len(), 1);
            ModalOutcome::None
        }
        KeyCode::Char('[') if modal.selected > 0 => {
            modal.steps.swap(modal.selected, modal.selected - 1);
            modal.selected -= 1;
            ModalOutcome::None
        }
        KeyCode::Char(']') if modal.selected + 1 < modal.steps.len() => {
            modal.steps.swap(modal.selected, modal.selected + 1);
            modal.selected += 1;
            ModalOutcome::None
        }
        KeyCode::Char('a') => {
            let new_id = next_step_id(&modal.steps, "step");
            modal.steps.push(default_step(new_id, StepKind::Invocation));
            modal.selected = modal.steps.len() - 1;
            open_step_editor(modal, flow_consultation_names)
        }
        KeyCode::Char('A') => {
            let new_id = next_step_id(&modal.steps, "action");
            modal.steps.push(default_step(new_id, StepKind::Action));
            modal.selected = modal.steps.len() - 1;
            open_step_editor(modal, flow_consultation_names)
        }
        KeyCode::Enter | KeyCode::Char('e') if !modal.steps.is_empty() => {
            open_step_editor(modal, flow_consultation_names)
        }
        KeyCode::Char('d') | KeyCode::Backspace if !modal.steps.is_empty() => {
            modal.steps.remove(modal.selected);
            modal.selected = modal.selected.min(modal.steps.len().saturating_sub(1));
            ModalOutcome::None
        }
        _ => ModalOutcome::None,
    }
}

fn open_step_editor(modal: &FlowStepsModal, flow_consultation_names: Vec<String>) -> ModalOutcome {
    let idx = modal.selected;
    let step = modal.steps[idx].clone();
    let all_step_ids = modal
        .steps
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != idx)
        .map(|(_, s)| s.id.clone())
        .collect();
    ModalOutcome::Push(Modal::StepEditor(Box::new(StepEditorModal {
        index: idx,
        step,
        all_step_ids,
        flow_consultation_names,
        selected_row: 0,
    })))
}

fn next_step_id(steps: &[FlowStep], prefix: &str) -> String {
    let existing: BTreeSet<&str> = steps.iter().map(|s| s.id.as_str()).collect();
    let mut n = steps.len() + 1;
    loop {
        let candidate = format!("{prefix}-{n}");
        if !existing.contains(candidate.as_str()) {
            return candidate;
        }
        n += 1;
    }
}

fn default_step(id: String, kind: StepKind) -> FlowStep {
    FlowStep {
        id,
        kind,
        depends_on: Vec::new(),
        when: None,
        agent: None,
        retries: None,
        allow_consult: Vec::new(),
        secrets: BTreeMap::new(),
        workspace: None,
        inputs: BTreeMap::new(),
        connector: (kind == StepKind::Action).then(|| "github".to_owned()),
        capability: None,
        credential_by_connector: BTreeMap::new(),
        credential: None,
        approval: (kind == StepKind::Action).then_some(ActionApproval::RequireHuman),
        target: BTreeMap::new(),
        params: BTreeMap::new(),
    }
}

pub(crate) fn step_editor_row_count(kind: StepKind) -> usize {
    match kind {
        StepKind::Invocation => STEP_INVOCATION_ROW_COUNT,
        StepKind::Action => STEP_ACTION_ROW_COUNT,
    }
}

pub(crate) fn handle_step_editor_key(
    modal: &mut StepEditorModal,
    key: KeyEvent,
    agent_choices: Vec<String>,
    cred_choices: Vec<String>,
    agent_secret_slots: Vec<String>,
) -> ModalOutcome {
    let rows = step_editor_row_count(modal.step.kind);
    match key.code {
        KeyCode::Esc => ModalOutcome::CommitStep {
            index: modal.index,
            step: modal.step.clone(),
        },
        KeyCode::Up | KeyCode::Char('k') => {
            modal.selected_row = shift_idx(modal.selected_row, rows, -1);
            ModalOutcome::None
        }
        KeyCode::Down | KeyCode::Char('j') => {
            modal.selected_row = shift_idx(modal.selected_row, rows, 1);
            ModalOutcome::None
        }
        KeyCode::Enter => activate_step_row(modal, agent_choices, cred_choices, agent_secret_slots),
        _ => ModalOutcome::None,
    }
}

fn activate_step_row(
    modal: &mut StepEditorModal,
    agent_choices: Vec<String>,
    cred_choices: Vec<String>,
    agent_secret_slots: Vec<String>,
) -> ModalOutcome {
    if modal.selected_row < STEP_COMMON_ROW_COUNT {
        return activate_common_step_row(modal);
    }
    match modal.step.kind {
        StepKind::Invocation => {
            activate_invocation_step_row(modal, agent_choices, cred_choices, agent_secret_slots)
        }
        StepKind::Action => activate_action_step_row(modal, cred_choices),
    }
}

fn activate_common_step_row(modal: &StepEditorModal) -> ModalOutcome {
    let s = &modal.step;
    match modal.selected_row {
        0 => push_text_edit(FieldTarget::StepId, "Step ID", TextRule::Slug, &s.id),
        1 => ModalOutcome::Push(Modal::ChoicePicker(ChoicePickerModal {
            target: FieldTarget::StepKind,
            title: "Select Step Kind".to_owned(),
            choices: vec!["invocation".to_owned(), "action".to_owned()],
            selected: usize::from(s.kind == StepKind::Action),
            allow_custom: false,
            allow_clear: false,
        })),
        2 => ModalOutcome::Push(Modal::MultiPicker(MultiPickerModal {
            target: FieldTarget::StepDependsOn,
            title: "Step depends_on".to_owned(),
            options: modal.all_step_ids.clone(),
            checked: s.depends_on.iter().cloned().collect(),
            selected: 0,
        })),
        3 => push_text_edit(
            FieldTarget::StepWhen,
            "when CEL (blank = none)",
            TextRule::OptionalString,
            s.when.as_deref().unwrap_or(""),
        ),
        4 => push_text_edit(
            FieldTarget::StepRetriesMax,
            "retries.max (blank = no retries)",
            TextRule::OptionalU32,
            &s.retries
                .as_ref()
                .map_or_else(String::new, |r| r.max.to_string()),
        ),
        5 => ModalOutcome::Push(Modal::ChoicePicker(ChoicePickerModal {
            target: FieldTarget::StepRetriesBackoff,
            title: "retries.backoff".to_owned(),
            choices: vec!["exponential".to_owned(), "fixed".to_owned()],
            selected: usize::from(
                s.retries
                    .as_ref()
                    .is_some_and(|r| r.backoff == BackoffKind::Fixed),
            ),
            allow_custom: false,
            allow_clear: false,
        })),
        _ => ModalOutcome::None,
    }
}

fn activate_invocation_step_row(
    modal: &StepEditorModal,
    agent_choices: Vec<String>,
    cred_choices: Vec<String>,
    agent_secret_slots: Vec<String>,
) -> ModalOutcome {
    let s = &modal.step;
    match modal.selected_row {
        6 => ModalOutcome::Push(Modal::ChoicePicker(ChoicePickerModal {
            target: FieldTarget::StepAgent,
            title: "Select Step Agent".to_owned(),
            choices: agent_choices,
            selected: 0,
            allow_custom: true,
            allow_clear: true,
        })),
        7 => ModalOutcome::Push(Modal::MultiPicker(MultiPickerModal {
            target: FieldTarget::StepAllowConsult,
            title: "allow_consult".to_owned(),
            options: modal.flow_consultation_names.clone(),
            checked: s.allow_consult.iter().cloned().collect(),
            selected: 0,
        })),
        8 => ModalOutcome::Push(Modal::StringMap(StringMapModal {
            target: FieldTarget::StepSecrets,
            title: "Step Secrets (slot -> credential profile)".to_owned(),
            entries: s.secrets.clone(),
            selected: 0,
            key_suggestions: agent_secret_slots,
            value_suggestions: cred_choices,
        })),
        9 => ModalOutcome::Push(Modal::WorkspaceEditor(WorkspaceModal {
            workspace: s.workspace.clone(),
            selected_row: 0,
        })),
        10 => ModalOutcome::Push(Modal::StringMap(StringMapModal {
            target: FieldTarget::StepInputs,
            title: "Step Inputs (key -> CEL expression)".to_owned(),
            entries: s.inputs.clone(),
            selected: 0,
            key_suggestions: Vec::new(),
            value_suggestions: Vec::new(),
        })),
        _ => ModalOutcome::None,
    }
}

fn activate_action_step_row(modal: &StepEditorModal, cred_choices: Vec<String>) -> ModalOutcome {
    let s = &modal.step;
    match modal.selected_row {
        6 => push_text_edit(
            FieldTarget::StepConnector,
            "Action connector (or 'event.connector')",
            TextRule::OptionalString,
            s.connector.as_deref().unwrap_or(""),
        ),
        7 => push_text_edit(
            FieldTarget::StepCapability,
            "Action capability",
            TextRule::OptionalString,
            s.capability.as_deref().unwrap_or(""),
        ),
        8 => ModalOutcome::Push(Modal::ChoicePicker(ChoicePickerModal {
            target: FieldTarget::StepCredential,
            title: "Action Credential Profile".to_owned(),
            choices: cred_choices,
            selected: 0,
            allow_custom: true,
            allow_clear: true,
        })),
        9 => ModalOutcome::Push(Modal::StringMap(StringMapModal {
            target: FieldTarget::StepCredentialByConnector,
            title: "credential_by_connector".to_owned(),
            entries: s.credential_by_connector.clone(),
            selected: 0,
            key_suggestions: TRIGGER_CONNECTORS.iter().map(|c| (*c).to_owned()).collect(),
            value_suggestions: cred_choices,
        })),
        10 => ModalOutcome::Push(Modal::ChoicePicker(ChoicePickerModal {
            target: FieldTarget::StepApproval,
            title: "Action Approval Mode".to_owned(),
            choices: vec![
                "auto".to_owned(),
                "require_human".to_owned(),
                "dry_run".to_owned(),
            ],
            selected: 0,
            allow_custom: false,
            allow_clear: true,
        })),
        11 => ModalOutcome::Push(Modal::StringMap(StringMapModal {
            target: FieldTarget::StepTarget,
            title: "Action Target (key -> CEL)".to_owned(),
            entries: s.target.clone(),
            selected: 0,
            key_suggestions: Vec::new(),
            value_suggestions: Vec::new(),
        })),
        12 => ModalOutcome::Push(Modal::StringMap(StringMapModal {
            target: FieldTarget::StepParams,
            title: "Action Params (key -> CEL)".to_owned(),
            entries: s.params.clone(),
            selected: 0,
            key_suggestions: Vec::new(),
            value_suggestions: Vec::new(),
        })),
        _ => ModalOutcome::None,
    }
}

pub(crate) fn handle_workspace_key(
    modal: &mut WorkspaceModal,
    key: KeyEvent,
    cred_choices: Vec<String>,
) -> ModalOutcome {
    match key.code {
        KeyCode::Esc => ModalOutcome::CommitWorkspace(modal.workspace.clone()),
        KeyCode::Up | KeyCode::Char('k') => {
            modal.selected_row = shift_idx(modal.selected_row, WORKSPACE_ROW_COUNT, -1);
            ModalOutcome::None
        }
        KeyCode::Down | KeyCode::Char('j') => {
            modal.selected_row = shift_idx(modal.selected_row, WORKSPACE_ROW_COUNT, 1);
            ModalOutcome::None
        }
        KeyCode::Enter => {
            if modal.selected_row == 0 {
                modal.workspace = modal.workspace.is_none().then(default_workspace);
                return ModalOutcome::None;
            }
            let Some(ws) = &mut modal.workspace else {
                modal.workspace = Some(default_workspace());
                return ModalOutcome::None;
            };
            activate_workspace_row(modal.selected_row, ws, cred_choices)
        }
        _ => ModalOutcome::None,
    }
}

fn activate_workspace_row(
    row: usize,
    ws: &mut WorkspaceSpec,
    cred_choices: Vec<String>,
) -> ModalOutcome {
    match row {
        1 => ModalOutcome::Push(Modal::ChoicePicker(ChoicePickerModal {
            target: FieldTarget::WorkspaceSource,
            title: "Workspace Source".to_owned(),
            choices: vec!["git".to_owned(), "local_path".to_owned()],
            selected: usize::from(ws.source == WorkspaceSource::LocalPath),
            allow_custom: false,
            allow_clear: false,
        })),
        2 => push_text_edit(
            FieldTarget::WorkspaceConnector,
            "connector (blank = none)",
            TextRule::OptionalString,
            ws.connector.as_deref().unwrap_or(""),
        ),
        3 => ModalOutcome::Push(Modal::ChoicePicker(ChoicePickerModal {
            target: FieldTarget::WorkspaceCredential,
            title: "Workspace Credential".to_owned(),
            choices: cred_choices,
            selected: 0,
            allow_custom: true,
            allow_clear: true,
        })),
        4 => ModalOutcome::Push(Modal::StringMap(StringMapModal {
            target: FieldTarget::WorkspaceCredByConnector,
            title: "workspace.credential_by_connector".to_owned(),
            entries: ws.credential_by_connector.clone(),
            selected: 0,
            key_suggestions: TRIGGER_CONNECTORS.iter().map(|c| (*c).to_owned()).collect(),
            value_suggestions: cred_choices,
        })),
        5 => push_text_edit(
            FieldTarget::WorkspaceRepo,
            "repo CEL (blank = none)",
            TextRule::OptionalString,
            ws.repo.as_deref().unwrap_or(""),
        ),
        6 => push_text_edit(
            FieldTarget::WorkspaceCloneUrl,
            "clone_url CEL (blank = none)",
            TextRule::OptionalString,
            ws.clone_url.as_deref().unwrap_or(""),
        ),
        7 => push_text_edit(
            FieldTarget::WorkspaceHeadSha,
            "head_sha CEL (blank = none)",
            TextRule::OptionalString,
            ws.head_sha.as_deref().unwrap_or(""),
        ),
        8 => push_text_edit(
            FieldTarget::WorkspaceBaseSha,
            "base_sha CEL (blank = none)",
            TextRule::OptionalString,
            ws.base_sha.as_deref().unwrap_or(""),
        ),
        9 => push_text_edit(
            FieldTarget::WorkspacePath,
            "local_path host path (blank = none)",
            TextRule::OptionalString,
            ws.path.as_deref().unwrap_or(""),
        ),
        10 => ModalOutcome::Push(Modal::ChoicePicker(ChoicePickerModal {
            target: FieldTarget::WorkspaceMode,
            title: "Workspace Mode".to_owned(),
            choices: vec!["read_only".to_owned(), "read_write".to_owned()],
            selected: usize::from(ws.mode == "read_write"),
            allow_custom: false,
            allow_clear: false,
        })),
        11 => push_text_edit(
            FieldTarget::WorkspaceDepth,
            "git depth (blank = full)",
            TextRule::OptionalU32,
            &ws.depth.map_or_else(String::new, |d| d.to_string()),
        ),
        12 => ModalOutcome::Push(Modal::ChoicePicker(ChoicePickerModal {
            target: FieldTarget::WorkspaceSubmodules,
            title: "git submodules".to_owned(),
            choices: vec!["none".to_owned(), "same_host_https".to_owned()],
            selected: 0,
            allow_custom: false,
            allow_clear: true,
        })),
        13 => {
            ws.lfs = Some(!ws.lfs.unwrap_or(false));
            ModalOutcome::None
        }
        14 => push_text_edit(
            FieldTarget::WorkspaceSparsePaths,
            "sparse_paths (comma-separated)",
            TextRule::CommaList,
            &ws.sparse_paths.join(", "),
        ),
        _ => ModalOutcome::None,
    }
}

fn default_workspace() -> WorkspaceSpec {
    WorkspaceSpec {
        source: WorkspaceSource::Git,
        connector: None,
        credential_by_connector: BTreeMap::new(),
        credential: None,
        repo: Some("event.data.repo".to_owned()),
        clone_url: Some("event.data.clone_url".to_owned()),
        head_sha: Some("event.data.head_sha".to_owned()),
        base_sha: None,
        path: None,
        mode: "read_only".to_owned(),
        depth: None,
        submodules: None,
        lfs: None,
        sparse_paths: Vec::new(),
    }
}

pub(crate) fn handle_concurrency_key(modal: &mut ConcurrencyModal, key: KeyEvent) -> ModalOutcome {
    const ROW_COUNT: usize = 3;
    match key.code {
        KeyCode::Esc => ModalOutcome::CommitConcurrency(modal.config.clone()),
        KeyCode::Up | KeyCode::Char('k') => {
            modal.selected_row = shift_idx(modal.selected_row, ROW_COUNT, -1);
            ModalOutcome::None
        }
        KeyCode::Down | KeyCode::Char('j') => {
            modal.selected_row = shift_idx(modal.selected_row, ROW_COUNT, 1);
            ModalOutcome::None
        }
        KeyCode::Enter => {
            if modal.selected_row == 0 {
                if modal.config.is_some() {
                    modal.config = None;
                } else {
                    modal.config = Some(ConcurrencyConfig {
                        group: "event.concurrency_key".to_owned(),
                        on_conflict: ConcurrencyConflict::Queue,
                    });
                }
                return ModalOutcome::None;
            }
            let Some(cfg) = &modal.config else {
                modal.config = Some(ConcurrencyConfig {
                    group: "event.concurrency_key".to_owned(),
                    on_conflict: ConcurrencyConflict::Queue,
                });
                return ModalOutcome::None;
            };
            match modal.selected_row {
                1 => push_text_edit(
                    FieldTarget::ConcurrencyGroup,
                    "concurrency.group CEL",
                    TextRule::PlainString,
                    &cfg.group,
                ),
                2 => ModalOutcome::Push(Modal::ChoicePicker(ChoicePickerModal {
                    target: FieldTarget::ConcurrencyOnConflict,
                    title: "concurrency.on_conflict".to_owned(),
                    choices: CONCURRENCY_CONFLICTS
                        .iter()
                        .map(|c| conflict_str(*c).to_owned())
                        .collect(),
                    selected: 0,
                    allow_custom: false,
                    allow_clear: false,
                })),
                _ => ModalOutcome::None,
            }
        }
        _ => ModalOutcome::None,
    }
}

pub(crate) fn handle_limits_key(modal: &mut LimitsModal, key: KeyEvent) -> ModalOutcome {
    const ROW_COUNT: usize = 5;
    match key.code {
        KeyCode::Esc => ModalOutcome::CommitLimits(modal.limits.clone()),
        KeyCode::Up | KeyCode::Char('k') => {
            modal.selected_row = shift_idx(modal.selected_row, ROW_COUNT, -1);
            ModalOutcome::None
        }
        KeyCode::Down | KeyCode::Char('j') => {
            modal.selected_row = shift_idx(modal.selected_row, ROW_COUNT, 1);
            ModalOutcome::None
        }
        KeyCode::Enter => {
            if modal.selected_row == 0 {
                if modal.limits.is_some() {
                    modal.limits = None;
                } else {
                    modal.limits = Some(ConsultationLimits {
                        max_depth: 2,
                        max_per_invocation: 10,
                        max_concurrent_per_invocation: 4,
                        max_per_flow_run: 25,
                    });
                }
                return ModalOutcome::None;
            }
            let Some(lim) = &modal.limits else {
                modal.limits = Some(ConsultationLimits {
                    max_depth: 2,
                    max_per_invocation: 10,
                    max_concurrent_per_invocation: 4,
                    max_per_flow_run: 25,
                });
                return ModalOutcome::None;
            };
            match modal.selected_row {
                1 => push_text_edit(
                    FieldTarget::LimitsMaxDepth,
                    "max_depth",
                    TextRule::PositiveU32,
                    &lim.max_depth.to_string(),
                ),
                2 => push_text_edit(
                    FieldTarget::LimitsMaxPerInv,
                    "max_per_invocation",
                    TextRule::PositiveU32,
                    &lim.max_per_invocation.to_string(),
                ),
                3 => push_text_edit(
                    FieldTarget::LimitsMaxConcurrent,
                    "max_concurrent_per_invocation",
                    TextRule::PositiveU32,
                    &lim.max_concurrent_per_invocation.to_string(),
                ),
                4 => push_text_edit(
                    FieldTarget::LimitsMaxPerFlow,
                    "max_per_flow_run",
                    TextRule::PositiveU32,
                    &lim.max_per_flow_run.to_string(),
                ),
                _ => ModalOutcome::None,
            }
        }
        _ => ModalOutcome::None,
    }
}

pub(crate) fn push_text_edit(
    target: FieldTarget,
    title: &str,
    rule: TextRule,
    initial: &str,
) -> ModalOutcome {
    let cursor = initial.chars().count();
    ModalOutcome::Push(Modal::TextEdit(TextEditModal {
        target,
        title: title.to_owned(),
        rule,
        buffer: initial.to_owned(),
        cursor,
        error: None,
    }))
}

pub(crate) fn apply_outcome_to_parent(parent: &mut Modal, outcome: ModalOutcome) -> bool {
    match (parent, outcome) {
        (
            Modal::StringMap(m),
            ModalOutcome::CommitMapPair {
                original_key,
                key,
                value,
                ..
            },
        ) => {
            if let Some(orig) = original_key
                && orig != key
            {
                m.entries.remove(&orig);
            }
            m.entries.insert(key, value);
            true
        }
        (
            Modal::SecretSlots(m),
            ModalOutcome::CommitSecretSlot {
                original_slot,
                slot,
                env,
            },
        ) => {
            if let Some(orig) = original_slot
                && orig != slot
            {
                m.entries.remove(&orig);
            }
            m.entries.insert(slot, SecretBinding { env });
            true
        }
        (Modal::AgentConsults(m), outcome) => apply_agent_consults_outcome(m, outcome),
        (Modal::FlowTriggers(m), outcome) => apply_flow_triggers_outcome(m, outcome),
        (Modal::FlowConsultations(m), outcome) => apply_flow_consultations_outcome(m, outcome),
        (Modal::FlowSteps(m), ModalOutcome::CommitStep { index, step }) => {
            if let Some(slot) = m.steps.get_mut(index) {
                *slot = step;
            }
            true
        }
        (Modal::StepEditor(m), outcome) => apply_step_editor_outcome(m, outcome),
        (Modal::WorkspaceEditor(m), outcome) => apply_workspace_outcome(m, outcome),
        (Modal::ConcurrencyEditor(m), outcome) => apply_concurrency_outcome(m, outcome),
        (Modal::LimitsEditor(m), outcome) => apply_limits_outcome(m, outcome),
        _ => false,
    }
}

fn apply_agent_consults_outcome(m: &mut AgentConsultsModal, outcome: ModalOutcome) -> bool {
    match outcome {
        ModalOutcome::CommitChoice {
            target: FieldTarget::AgentConsultAdd,
            value: Some(v),
        }
        | ModalOutcome::CommitText {
            target: FieldTarget::AgentConsultAdd,
            value: v,
        } => {
            m.items.push(AgentConsultDecl {
                agent: v,
                modes: vec!["sync".to_owned()],
            });
            m.selected = m.items.len() - 1;
            true
        }
        ModalOutcome::CommitChoice {
            target: FieldTarget::AgentConsultAgent(idx),
            value: Some(v),
        }
        | ModalOutcome::CommitText {
            target: FieldTarget::AgentConsultAgent(idx),
            value: v,
        } => {
            if let Some(item) = m.items.get_mut(idx) {
                item.agent = v;
            }
            true
        }
        ModalOutcome::CommitMulti {
            target: FieldTarget::AgentConsultModes(idx),
            values,
        } => {
            if let Some(item) = m.items.get_mut(idx) {
                item.modes = values;
            }
            true
        }
        _ => false,
    }
}

fn apply_flow_triggers_outcome(m: &mut FlowTriggersModal, outcome: ModalOutcome) -> bool {
    match outcome {
        ModalOutcome::CommitChoice {
            target: FieldTarget::FlowTriggerAdd,
            value: Some(v),
        }
        | ModalOutcome::CommitText {
            target: FieldTarget::FlowTriggerAdd,
            value: v,
        } => {
            m.items.push(FlowTriggerBinding {
                trigger_ref: v,
                filter: None,
            });
            m.selected = m.items.len() - 1;
            true
        }
        ModalOutcome::CommitChoice {
            target: FieldTarget::FlowTriggerRef(idx),
            value: Some(v),
        }
        | ModalOutcome::CommitText {
            target: FieldTarget::FlowTriggerRef(idx),
            value: v,
        } => {
            if let Some(item) = m.items.get_mut(idx) {
                item.trigger_ref = v;
            }
            true
        }
        ModalOutcome::CommitText {
            target: FieldTarget::FlowTriggerFilter(idx),
            value,
        } => {
            if let Some(item) = m.items.get_mut(idx) {
                item.filter = (!value.is_empty()).then_some(value);
            }
            true
        }
        _ => false,
    }
}

fn apply_flow_consultations_outcome(m: &mut FlowConsultationsModal, outcome: ModalOutcome) -> bool {
    match outcome {
        ModalOutcome::CommitText {
            target: FieldTarget::FlowConsultName { original },
            value,
        } => {
            upsert_or_rename_consult(&mut m.entries, original, value);
            true
        }
        ModalOutcome::CommitChoice {
            target: FieldTarget::FlowConsultAgent(name),
            value: Some(v),
        }
        | ModalOutcome::CommitText {
            target: FieldTarget::FlowConsultAgent(name),
            value: v,
        } => {
            if let Some(b) = m.entries.get_mut(&name) {
                b.agent = v;
            }
            true
        }
        ModalOutcome::CommitMulti {
            target: FieldTarget::FlowConsultModes(name),
            values,
        } => {
            if let Some(b) = m.entries.get_mut(&name) {
                b.modes = values;
            }
            true
        }
        ModalOutcome::CommitChoice {
            target: FieldTarget::FlowConsultInherit(name),
            value: Some(v),
        } => {
            if let Some(b) = m.entries.get_mut(&name) {
                b.inherit_workspace = if v == "read_only_base" {
                    InheritWorkspace::ReadOnlyBase
                } else {
                    InheritWorkspace::None
                };
            }
            true
        }
        ModalOutcome::CommitText {
            target: FieldTarget::FlowConsultTimeout(name),
            value,
        } => {
            if let Some(b) = m.entries.get_mut(&name) {
                b.timeout = (!value.is_empty())
                    .then(|| humantime::parse_duration(&value).ok())
                    .flatten();
            }
            true
        }
        ModalOutcome::CommitText {
            target: FieldTarget::FlowConsultRetries(name),
            value,
        } => {
            if let Some(b) = m.entries.get_mut(&name)
                && let Ok(n) = value.parse::<u32>()
            {
                b.retries = n;
            }
            true
        }
        ModalOutcome::CommitStringMap {
            target: FieldTarget::FlowConsultSecrets(name),
            map,
        } => {
            if let Some(b) = m.entries.get_mut(&name) {
                b.secrets = map;
            }
            true
        }
        ModalOutcome::CommitText {
            target: FieldTarget::FlowConsultEgress(name),
            value,
        } => {
            if let Some(b) = m.entries.get_mut(&name) {
                let allow = parse_comma_list(&value);
                b.egress = (!allow.is_empty()).then_some(EgressPolicy { allow });
            }
            true
        }
        _ => false,
    }
}

fn upsert_or_rename_consult(
    entries: &mut BTreeMap<String, FlowConsultationBinding>,
    original: Option<String>,
    value: String,
) {
    if let Some(old_name) = original
        && old_name != value
        && let Some(existing) = entries.remove(&old_name)
    {
        entries.insert(value, existing);
        return;
    }
    entries
        .entry(value)
        .or_insert_with(|| FlowConsultationBinding {
            agent: String::new(),
            modes: vec!["sync".to_owned()],
            inherit_workspace: InheritWorkspace::None,
            timeout: None,
            retries: 0,
            secrets: BTreeMap::new(),
            egress: None,
        });
}

fn apply_step_editor_outcome(m: &mut StepEditorModal, outcome: ModalOutcome) -> bool {
    let s = &mut m.step;
    if apply_step_common_outcome(s, &outcome) {
        return true;
    }
    apply_step_kind_outcome(s, outcome)
}

fn apply_step_common_outcome(s: &mut FlowStep, outcome: &ModalOutcome) -> bool {
    match outcome {
        ModalOutcome::CommitText {
            target: FieldTarget::StepId,
            value,
        } => s.id.clone_from(value),
        ModalOutcome::CommitChoice {
            target: FieldTarget::StepKind,
            value: Some(v),
        } => {
            let next_kind = if v == "action" {
                StepKind::Action
            } else {
                StepKind::Invocation
            };
            if s.kind != next_kind {
                s.kind = next_kind;
                match next_kind {
                    StepKind::Action => {
                        s.agent = None;
                        s.allow_consult.clear();
                        s.workspace = None;
                        s.inputs.clear();
                        if s.connector.is_none() {
                            s.connector = Some("github".to_owned());
                        }
                        if s.approval.is_none() {
                            s.approval = Some(ActionApproval::RequireHuman);
                        }
                    }
                    StepKind::Invocation => {
                        s.connector = None;
                        s.capability = None;
                        s.approval = None;
                        s.target.clear();
                        s.params.clear();
                    }
                }
            }
        }
        ModalOutcome::CommitMulti {
            target: FieldTarget::StepDependsOn,
            values,
        } => s.depends_on.clone_from(values),
        ModalOutcome::CommitText {
            target: FieldTarget::StepWhen,
            value,
        } => s.when = (!value.is_empty()).then(|| value.clone()),
        ModalOutcome::CommitText {
            target: FieldTarget::StepRetriesMax,
            value,
        } => {
            if value.is_empty() {
                s.retries = None;
            } else if let Ok(max) = value.parse::<u32>() {
                let backoff = s
                    .retries
                    .as_ref()
                    .map_or(BackoffKind::Exponential, |r| r.backoff);
                s.retries = Some(RetryPolicy { max, backoff });
            }
        }
        ModalOutcome::CommitChoice {
            target: FieldTarget::StepRetriesBackoff,
            value: Some(v),
        } => {
            let backoff = if v == "fixed" {
                BackoffKind::Fixed
            } else {
                BackoffKind::Exponential
            };
            if let Some(r) = &mut s.retries {
                r.backoff = backoff;
            } else {
                s.retries = Some(RetryPolicy { max: 1, backoff });
            }
        }
        _ => return false,
    }
    true
}

fn apply_step_kind_outcome(s: &mut FlowStep, outcome: ModalOutcome) -> bool {
    match outcome {
        ModalOutcome::CommitChoice {
            target: FieldTarget::StepAgent,
            value,
        } => s.agent = value,
        ModalOutcome::CommitText {
            target: FieldTarget::StepAgent,
            value,
        } => s.agent = (!value.is_empty()).then_some(value),
        ModalOutcome::CommitMulti {
            target: FieldTarget::StepAllowConsult,
            values,
        } => s.allow_consult = values,
        ModalOutcome::CommitStringMap {
            target: FieldTarget::StepSecrets,
            map,
        } => s.secrets = map,
        ModalOutcome::CommitWorkspace(ws) => s.workspace = ws,
        ModalOutcome::CommitStringMap {
            target: FieldTarget::StepInputs,
            map,
        } => s.inputs = map,
        ModalOutcome::CommitText {
            target: FieldTarget::StepConnector,
            value,
        } => s.connector = (!value.is_empty()).then_some(value),
        ModalOutcome::CommitText {
            target: FieldTarget::StepCapability,
            value,
        } => s.capability = (!value.is_empty()).then_some(value),
        ModalOutcome::CommitChoice {
            target: FieldTarget::StepCredential,
            value,
        } => s.credential = value,
        ModalOutcome::CommitText {
            target: FieldTarget::StepCredential,
            value,
        } => s.credential = (!value.is_empty()).then_some(value),
        ModalOutcome::CommitStringMap {
            target: FieldTarget::StepCredentialByConnector,
            map,
        } => s.credential_by_connector = map,
        ModalOutcome::CommitChoice {
            target: FieldTarget::StepApproval,
            value,
        } => {
            s.approval = value.as_deref().map(|v| match v {
                "auto" => ActionApproval::Auto,
                "dry_run" => ActionApproval::DryRun,
                _ => ActionApproval::RequireHuman,
            });
        }
        ModalOutcome::CommitStringMap {
            target: FieldTarget::StepTarget,
            map,
        } => s.target = map,
        ModalOutcome::CommitStringMap {
            target: FieldTarget::StepParams,
            map,
        } => s.params = map,
        _ => return false,
    }
    true
}

fn apply_workspace_outcome(m: &mut WorkspaceModal, outcome: ModalOutcome) -> bool {
    let Some(ws) = &mut m.workspace else {
        return false;
    };
    match outcome {
        ModalOutcome::CommitChoice {
            target: FieldTarget::WorkspaceSource,
            value: Some(v),
        } => {
            ws.source = if v == "local_path" {
                WorkspaceSource::LocalPath
            } else {
                WorkspaceSource::Git
            };
        }
        ModalOutcome::CommitText {
            target: FieldTarget::WorkspaceConnector,
            value,
        } => {
            ws.connector = (!value.is_empty()).then_some(value);
        }
        ModalOutcome::CommitChoice {
            target: FieldTarget::WorkspaceCredential,
            value,
        } => {
            ws.credential = value;
        }
        ModalOutcome::CommitText {
            target: FieldTarget::WorkspaceCredential,
            value,
        } => {
            ws.credential = (!value.is_empty()).then_some(value);
        }
        ModalOutcome::CommitStringMap {
            target: FieldTarget::WorkspaceCredByConnector,
            map,
        } => {
            ws.credential_by_connector = map;
        }
        ModalOutcome::CommitText {
            target: FieldTarget::WorkspaceRepo,
            value,
        } => {
            ws.repo = (!value.is_empty()).then_some(value);
        }
        ModalOutcome::CommitText {
            target: FieldTarget::WorkspaceCloneUrl,
            value,
        } => {
            ws.clone_url = (!value.is_empty()).then_some(value);
        }
        ModalOutcome::CommitText {
            target: FieldTarget::WorkspaceHeadSha,
            value,
        } => {
            ws.head_sha = (!value.is_empty()).then_some(value);
        }
        ModalOutcome::CommitText {
            target: FieldTarget::WorkspaceBaseSha,
            value,
        } => {
            ws.base_sha = (!value.is_empty()).then_some(value);
        }
        ModalOutcome::CommitText {
            target: FieldTarget::WorkspacePath,
            value,
        } => {
            ws.path = (!value.is_empty()).then_some(value);
        }
        ModalOutcome::CommitChoice {
            target: FieldTarget::WorkspaceMode,
            value: Some(v),
        } => {
            ws.mode = v;
        }
        ModalOutcome::CommitText {
            target: FieldTarget::WorkspaceDepth,
            value,
        } => {
            ws.depth = (!value.is_empty()).then(|| value.parse().ok()).flatten();
        }
        ModalOutcome::CommitChoice {
            target: FieldTarget::WorkspaceSubmodules,
            value,
        } => {
            ws.submodules = value;
        }
        ModalOutcome::CommitText {
            target: FieldTarget::WorkspaceSparsePaths,
            value,
        } => {
            ws.sparse_paths = parse_comma_list(&value);
        }
        _ => return false,
    }
    true
}

fn apply_concurrency_outcome(m: &mut ConcurrencyModal, outcome: ModalOutcome) -> bool {
    let Some(cfg) = &mut m.config else {
        return false;
    };
    match outcome {
        ModalOutcome::CommitText {
            target: FieldTarget::ConcurrencyGroup,
            value,
        } => {
            cfg.group = value;
            true
        }
        ModalOutcome::CommitChoice {
            target: FieldTarget::ConcurrencyOnConflict,
            value: Some(v),
        } => {
            cfg.on_conflict = match v.as_str() {
                "cancel_in_progress" => ConcurrencyConflict::CancelInProgress,
                "allow" => ConcurrencyConflict::Allow,
                _ => ConcurrencyConflict::Queue,
            };
            true
        }
        _ => false,
    }
}

fn apply_limits_outcome(m: &mut LimitsModal, outcome: ModalOutcome) -> bool {
    let Some(lim) = &mut m.limits else {
        return false;
    };
    let ModalOutcome::CommitText { target, value } = outcome else {
        return false;
    };
    let Ok(n) = value.parse::<u32>() else {
        return false;
    };
    match target {
        FieldTarget::LimitsMaxDepth => lim.max_depth = n,
        FieldTarget::LimitsMaxPerInv => lim.max_per_invocation = n,
        FieldTarget::LimitsMaxConcurrent => lim.max_concurrent_per_invocation = n,
        FieldTarget::LimitsMaxPerFlow => lim.max_per_flow_run = n,
        _ => return false,
    }
    true
}
