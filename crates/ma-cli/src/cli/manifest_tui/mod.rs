//! Interactive `ratatui` terminal UI for `micro-agents manifest`.

mod meta;
mod modals;
mod render;

use std::collections::BTreeSet;
use std::fmt::{self, Debug, Formatter};
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ma_core::manifest::{
    AgentManifest, CliProfile, FlowManifest, OutputMode, TriggerManifest, TriggerMode,
};
use ma_core::validate::{ValidationMode, validate_semver_version};
use ratatui::backend::{Backend, CrosstermBackend};
use ratatui::{Frame, Terminal};

use crate::cli::config_tui::TuiControlFlow;
use crate::cli::context::CliError;
use crate::cli::manifest::{
    LiveValidation, ManifestEnvironment, ManifestSlot, RuntimeProbe, SessionBundle,
    load_session_bundle, load_single_slot, save_session_bundle, validate_session_bundle,
};
use modals::{
    AgentConsultsModal, CLI_PROFILES, ChoicePickerModal, ConcurrencyModal, ConfirmDeleteModal,
    DeleteKind, FieldTarget, FlowConsultationsModal, FlowStepsModal, FlowTriggersModal,
    LimitsModal, Modal, ModalOutcome, MultilineKind, MultilineModal, NewAgentForm, NewFlowForm,
    NewTriggerForm, OUTPUT_MODES, SecretSlotsModal, StringMapModal, TRIGGER_CONNECTORS,
    TRIGGER_MODES, TextRule, ValidationDetailModal, apply_outcome_to_parent, cli_profile_str,
    handle_agent_consults_key, handle_choice_picker_key, handle_concurrency_key,
    handle_flow_consultations_key, handle_flow_steps_key, handle_flow_triggers_key,
    handle_limits_key, handle_map_pair_key, handle_multi_picker_key, handle_multiline_key,
    handle_new_agent_key, handle_new_flow_key, handle_new_trigger_key, handle_secret_slot_form_key,
    handle_secret_slots_key, handle_step_editor_key, handle_string_map_key, handle_text_edit_key,
    handle_workspace_key, output_mode_str, parse_comma_list, push_text_edit, shift_idx,
    trigger_mode_str, validate_multiline_draft,
};

/// Terminal input poll interval; short enough for responsive keys without idle CPU spin.
const POLL_INTERVAL: Duration = Duration::from_millis(100);
/// Lines scrolled per `PageUp`/`PageDown` in [`ValidationDetailModal`], roughly half a modal page.
const VALIDATION_PAGE_SCROLL_LINES: u16 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ManifestKind {
    Trigger,
    Agent,
    Flow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pane {
    Triggers,
    Agents,
    Flows,
    Editor,
    Validation,
}

#[derive(Debug, Clone)]
pub(crate) struct EditorRow {
    pub display: String,
    pub action: EditorAction,
}

#[derive(Debug, Clone)]
pub(crate) enum EditorAction {
    ReloadBroken,
    DeleteBroken,
    DeleteSelected,
    EditText(FieldTarget, String, TextRule, String),
    EditMultiline(FieldTarget, String, MultilineKind, String),
    PickChoice {
        target: FieldTarget,
        title: String,
        choices: Vec<String>,
        allow_custom: bool,
        allow_clear: bool,
    },
    OpenAgentSecrets,
    OpenAgentEnv,
    OpenAgentConsults,
    OpenFlowTriggers,
    OpenFlowConcurrency,
    ToggleFlowFailFast,
    OpenFlowLimits,
    OpenFlowConsultations,
    OpenFlowSteps,
}

impl EditorAction {
    pub(crate) fn field_target(&self) -> Option<FieldTarget> {
        match self {
            Self::EditText(target, ..)
            | Self::EditMultiline(target, ..)
            | Self::PickChoice { target, .. } => Some(target.clone()),
            Self::OpenAgentSecrets => Some(FieldTarget::AgentSecrets),
            Self::OpenAgentEnv => Some(FieldTarget::AgentEnvMap),
            Self::OpenAgentConsults => Some(FieldTarget::AgentConsults),
            Self::OpenFlowTriggers => Some(FieldTarget::FlowTriggers),
            Self::OpenFlowConcurrency => Some(FieldTarget::FlowConcurrency),
            Self::ToggleFlowFailFast => Some(FieldTarget::FlowFailFast),
            Self::OpenFlowLimits => Some(FieldTarget::FlowLimits),
            Self::OpenFlowConsultations => Some(FieldTarget::FlowConsultations),
            Self::OpenFlowSteps => Some(FieldTarget::FlowSteps),
            Self::ReloadBroken | Self::DeleteBroken | Self::DeleteSelected => None,
        }
    }
}

/// Interactive `ratatui` state machine for authoring, validating, and saving Manifest Bundles.
pub struct ManifestTuiApp<'a> {
    pub(crate) session: SessionBundle,
    pub(crate) probe: RuntimeProbe,
    pub(crate) validation_mode: ValidationMode,
    pub(crate) validation: LiveValidation,
    pub(crate) active_kind: ManifestKind,
    pub(crate) focus: Pane,
    pub(crate) selected_trigger: usize,
    pub(crate) selected_agent: usize,
    pub(crate) selected_flow: usize,
    pub(crate) selected_editor_row: usize,
    pub(crate) selected_validation: usize,
    pub(crate) modal_stack: Vec<Modal>,
    pub(crate) status_message: String,
    pub(crate) saved_any: bool,
    env: &'a dyn ManifestEnvironment,
}

impl Debug for ManifestTuiApp<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManifestTuiApp")
            .field("root_dir", &self.session.root_dir)
            .field("validation_mode", &self.validation_mode)
            .field("focus", &self.focus)
            .field("saved_any", &self.saved_any)
            .finish_non_exhaustive()
    }
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

/// Launches the interactive `ratatui` manifest editor on the active terminal.
///
/// # Errors
///
/// Returns [`CliError::operational`] on terminal/file I/O errors.
pub fn run_interactive_tui(
    root_dir: &Path,
    dev_mode: bool,
    probe: RuntimeProbe,
    env: &dyn ManifestEnvironment,
) -> Result<String, CliError> {
    let mut app = ManifestTuiApp::new(root_dir.to_path_buf(), dev_mode, probe, env)?;

    enable_raw_mode().map_err(|err| {
        CliError::operational(format!("failed enabling raw terminal mode: {err}"))
    })?;
    execute!(io::stdout(), EnterAlternateScreen)
        .map_err(|err| CliError::operational(format!("failed entering alternate screen: {err}")))?;
    let _guard = TerminalGuard;

    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)
        .map_err(|err| CliError::operational(format!("failed initializing terminal: {err}")))?;

    run_event_loop(&mut terminal, &mut app)?;

    if app.saved_any {
        Ok(format!("Saved manifest bundle in {}", root_dir.display()))
    } else {
        Ok(format!(
            "Closed manifest editor without saving ({})",
            root_dir.display()
        ))
    }
}

trait TerminalSuspend {
    fn suspend(&mut self) -> Result<(), String>;
    fn restore(&mut self) -> Result<(), String>;
}

struct NoopTerminalSuspend;

impl TerminalSuspend for NoopTerminalSuspend {
    fn suspend(&mut self) -> Result<(), String> {
        Ok(())
    }

    fn restore(&mut self) -> Result<(), String> {
        Ok(())
    }
}

struct CrosstermTerminalSuspend<'t, B: Backend> {
    terminal: &'t mut Terminal<B>,
}

impl<B: Backend> TerminalSuspend for CrosstermTerminalSuspend<'_, B>
where
    B::Error: std::fmt::Display,
{
    fn suspend(&mut self) -> Result<(), String> {
        disable_raw_mode().map_err(|err| format!("failed disabling raw mode: {err}"))?;
        execute!(io::stdout(), LeaveAlternateScreen)
            .map_err(|err| format!("failed leaving alternate screen: {err}"))?;
        io::stdout()
            .flush()
            .map_err(|err| format!("failed flushing terminal: {err}"))?;
        Ok(())
    }

    fn restore(&mut self) -> Result<(), String> {
        execute!(io::stdout(), EnterAlternateScreen)
            .map_err(|err| format!("failed entering alternate screen: {err}"))?;
        enable_raw_mode().map_err(|err| format!("failed enabling raw mode: {err}"))?;
        self.terminal
            .clear()
            .map_err(|err| format!("failed clearing terminal for redraw: {err}"))?;
        Ok(())
    }
}

struct SuspendGuard<'a> {
    suspender: &'a mut dyn TerminalSuspend,
    armed: bool,
}

impl<'a> SuspendGuard<'a> {
    fn enter(suspender: &'a mut dyn TerminalSuspend) -> Result<Self, String> {
        suspender.suspend()?;
        Ok(Self {
            suspender,
            armed: true,
        })
    }

    fn restore(mut self) -> Result<(), String> {
        self.armed = false;
        self.suspender.restore()
    }
}

impl Drop for SuspendGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.suspender.restore();
        }
    }
}

fn run_event_loop<B: Backend>(
    terminal: &mut Terminal<B>,
    app: &mut ManifestTuiApp<'_>,
) -> Result<(), CliError>
where
    B::Error: std::fmt::Display,
{
    loop {
        terminal
            .draw(|frame| app.render(frame))
            .map_err(|err| CliError::operational(format!("terminal draw failed: {err}")))?;
        if event::poll(POLL_INTERVAL)
            .map_err(|err| CliError::operational(format!("terminal poll failed: {err}")))?
            && let Event::Key(key_event) = event::read()
                .map_err(|err| CliError::operational(format!("terminal read failed: {err}")))?
            && key_event.kind == KeyEventKind::Press
        {
            let mut suspender = CrosstermTerminalSuspend { terminal };
            if app.handle_key_with_suspender(key_event, &mut suspender) == TuiControlFlow::Quit {
                return Ok(());
            }
        }
    }
}

impl<'a> ManifestTuiApp<'a> {
    /// Creates a new [`ManifestTuiApp`] by loading manifests from `root_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::operational`] if reading bundle directories fails.
    pub fn new(
        root_dir: PathBuf,
        dev_mode: bool,
        probe: RuntimeProbe,
        env: &'a dyn ManifestEnvironment,
    ) -> Result<Self, CliError> {
        let session = load_session_bundle(root_dir)?;
        let validation_mode = if dev_mode {
            ValidationMode::Dev
        } else {
            ValidationMode::Strict
        };
        let validation = validate_session_bundle(&session, validation_mode, &probe);
        Ok(Self {
            session,
            probe,
            validation_mode,
            validation,
            active_kind: ManifestKind::Trigger,
            focus: Pane::Triggers,
            selected_trigger: 0,
            selected_agent: 0,
            selected_flow: 0,
            selected_editor_row: 0,
            selected_validation: 0,
            modal_stack: Vec::new(),
            status_message: "Ready".to_owned(),
            saved_any: false,
            env,
        })
    }

    /// Returns `true` when unsaved additions, edits, renames, or deletions exist.
    #[must_use]
    pub fn is_dirty(&self) -> bool {
        self.session.is_dirty()
    }

    /// Returns the active [`ValidationMode`] (`Strict` or `Dev`).
    #[must_use]
    pub const fn validation_mode(&self) -> ValidationMode {
        self.validation_mode
    }

    /// Returns the latest live validation errors and warnings.
    #[must_use]
    pub const fn validation(&self) -> &LiveValidation {
        &self.validation
    }

    /// Renders the three-column manifest TUI and any active modal onto `frame`.
    pub fn render(&self, frame: &mut Frame<'_>) {
        render::render_app(self, frame);
    }

    /// Handles a single key press and returns whether the TUI should continue or exit.
    pub fn handle_key(&mut self, key: KeyEvent) -> TuiControlFlow {
        let mut noop = NoopTerminalSuspend;
        self.handle_key_with_suspender(key, &mut noop)
    }

    fn handle_key_with_suspender(
        &mut self,
        key: KeyEvent,
        suspender: &mut dyn TerminalSuspend,
    ) -> TuiControlFlow {
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return TuiControlFlow::Quit;
        }

        if !self.modal_stack.is_empty() {
            return self.handle_modal_key(key, suspender);
        }

        match key.code {
            KeyCode::Char('q') => {
                if self.is_dirty() {
                    self.modal_stack.push(Modal::ConfirmQuitDirty);
                } else {
                    return TuiControlFlow::Quit;
                }
            }
            KeyCode::Char('s') => {
                let _ = self.try_save(false);
            }
            KeyCode::Char('m') => self.toggle_validation_mode(),
            KeyCode::Char('1') => self.select_kind_pane(ManifestKind::Trigger),
            KeyCode::Char('2') => self.select_kind_pane(ManifestKind::Agent),
            KeyCode::Char('3') => self.select_kind_pane(ManifestKind::Flow),
            KeyCode::Tab => self.cycle_focus(true),
            KeyCode::BackTab => self.cycle_focus(false),
            KeyCode::Left | KeyCode::Char('h') => self.focus_active_list(),
            KeyCode::Right | KeyCode::Char('l') => self.focus_editor_or_create(),
            KeyCode::Up | KeyCode::Char('k') => self.move_selection(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_selection(1),
            KeyCode::Enter => self.activate_focused(),
            KeyCode::Char('e') => self.edit_focused_externally(suspender),
            KeyCode::Char(' ') => self.quick_cycle_editor_row(),
            KeyCode::Char('a') => self.open_create_for_active_kind(),
            KeyCode::Char('r') => self.reload_selected_broken(),
            KeyCode::Char('d') | KeyCode::Backspace => self.prompt_delete_selected(),
            _ => {}
        }
        TuiControlFlow::Continue
    }

    fn select_kind_pane(&mut self, kind: ManifestKind) {
        self.active_kind = kind;
        self.focus = match kind {
            ManifestKind::Trigger => Pane::Triggers,
            ManifestKind::Agent => Pane::Agents,
            ManifestKind::Flow => Pane::Flows,
        };
        self.selected_editor_row = 0;
    }

    fn focus_active_list(&mut self) {
        self.focus = match self.active_kind {
            ManifestKind::Trigger => Pane::Triggers,
            ManifestKind::Agent => Pane::Agents,
            ManifestKind::Flow => Pane::Flows,
        };
    }

    fn focus_editor_or_create(&mut self) {
        match self.focus {
            Pane::Triggers | Pane::Agents | Pane::Flows => {
                if self.is_new_row_selected() {
                    self.open_create_for_active_kind();
                } else {
                    self.focus = Pane::Editor;
                    self.selected_editor_row = 0;
                }
            }
            Pane::Editor | Pane::Validation => {}
        }
    }

    fn cycle_focus(&mut self, forward: bool) {
        self.focus = match (self.focus, forward) {
            (Pane::Triggers, true) | (Pane::Flows, false) => {
                self.active_kind = ManifestKind::Agent;
                Pane::Agents
            }
            (Pane::Agents, true) | (Pane::Editor, false) => {
                self.active_kind = if forward {
                    ManifestKind::Flow
                } else {
                    ManifestKind::Agent
                };
                if forward { Pane::Flows } else { Pane::Agents }
            }
            (Pane::Flows, true) | (Pane::Validation, false) => Pane::Editor,
            (Pane::Editor, true) | (Pane::Triggers, false) => Pane::Validation,
            (Pane::Validation, true) | (Pane::Agents, false) => {
                self.active_kind = ManifestKind::Trigger;
                Pane::Triggers
            }
        };
        self.selected_editor_row = 0;
    }

    fn move_selection(&mut self, delta: isize) {
        match self.focus {
            Pane::Triggers => {
                let len = self.session.triggers.len() + 1;
                self.selected_trigger = shift_idx(self.selected_trigger, len, delta);
                self.active_kind = ManifestKind::Trigger;
                self.selected_editor_row = 0;
            }
            Pane::Agents => {
                let len = self.session.agents.len() + 1;
                self.selected_agent = shift_idx(self.selected_agent, len, delta);
                self.active_kind = ManifestKind::Agent;
                self.selected_editor_row = 0;
            }
            Pane::Flows => {
                let len = self.session.flows.len() + 1;
                self.selected_flow = shift_idx(self.selected_flow, len, delta);
                self.active_kind = ManifestKind::Flow;
                self.selected_editor_row = 0;
            }
            Pane::Editor => {
                let len = self.current_editor_rows().len();
                self.selected_editor_row = shift_idx(self.selected_editor_row, len, delta);
            }
            Pane::Validation => {
                let len = self.validation.errors.len() + self.validation.warnings.len();
                self.selected_validation = shift_idx(self.selected_validation, len, delta);
            }
        }
    }

    fn is_new_row_selected(&self) -> bool {
        match self.active_kind {
            ManifestKind::Trigger => self.selected_trigger >= self.session.triggers.len(),
            ManifestKind::Agent => self.selected_agent >= self.session.agents.len(),
            ManifestKind::Flow => self.selected_flow >= self.session.flows.len(),
        }
    }

    fn activate_focused(&mut self) {
        match self.focus {
            Pane::Triggers | Pane::Agents | Pane::Flows => self.focus_editor_or_create(),
            Pane::Editor => {
                let rows = self.current_editor_rows();
                if let Some(row) = rows.get(self.selected_editor_row) {
                    self.execute_editor_action(row.action.clone());
                }
            }
            Pane::Validation => self.open_validation_detail(),
        }
    }

    fn open_validation_detail(&mut self) {
        let diag = self
            .validation
            .errors
            .iter()
            .chain(self.validation.warnings.iter())
            .nth(self.selected_validation)
            .cloned();
        if let Some(diagnostic) = diag {
            self.modal_stack
                .push(Modal::ValidationDetail(ValidationDetailModal {
                    diagnostic,
                    scroll: 0,
                }));
        }
    }

    fn edit_focused_externally(&mut self, suspender: &mut dyn TerminalSuspend) {
        if self.focus != Pane::Editor {
            return;
        }
        let rows = self.current_editor_rows();
        let Some(row) = rows.get(self.selected_editor_row) else {
            return;
        };
        let EditorAction::EditMultiline(target, title, kind, initial) = &row.action else {
            return;
        };
        match self.run_external_editor_flow(target, *kind, initial, suspender) {
            outcome @ (ExternalEditOutcome::NoChanges | ExternalEditOutcome::Committed(..)) => {
                let _ = self.apply_common_external_edit(outcome);
            }
            ExternalEditOutcome::InvalidDraft { draft, error } => {
                self.status_message = format!("External edit validation failed: {error}");
                self.modal_stack.push(Modal::MultilineEdit(MultilineModal {
                    target: target.clone(),
                    title: title.clone(),
                    kind: *kind,
                    lines: lines_from_text(&draft),
                    row: 0,
                    col: 0,
                    scroll: 0,
                    error: Some(error),
                }));
            }
            ExternalEditOutcome::Error(err) => {
                self.status_message = err;
            }
        }
    }

    fn run_external_editor_flow(
        &self,
        target: &FieldTarget,
        kind: MultilineKind,
        initial: &str,
        suspender: &mut dyn TerminalSuspend,
    ) -> ExternalEditOutcome {
        let env_vars = self.env.env_vars();
        let (program, args) = match resolve_external_editor_cmd(&env_vars) {
            Ok(cmd) => cmd,
            Err(err) => return ExternalEditOutcome::Error(err),
        };
        let suffix = match kind {
            MultilineKind::JsonSchema => ".json",
            MultilineKind::MiniJinja => ".j2",
        };
        let mut temp_file = match tempfile::Builder::new()
            .prefix("micro-agents-")
            .suffix(suffix)
            .tempfile()
        {
            Ok(f) => f,
            Err(err) => {
                return ExternalEditOutcome::Error(format!(
                    "failed creating temporary file: {err}"
                ));
            }
        };
        if let Err(err) = temp_file
            .write_all(initial.as_bytes())
            .and_then(|()| temp_file.flush())
        {
            return ExternalEditOutcome::Error(format!("failed writing temporary file: {err}"));
        }
        let temp_path = temp_file.into_temp_path();

        let guard = match SuspendGuard::enter(suspender) {
            Ok(g) => g,
            Err(err) => return ExternalEditOutcome::Error(err),
        };
        let run_res = self.env.run_external_editor(&program, &args, &temp_path);
        let restore_res = guard.restore();
        if let Err(err) = restore_res {
            return ExternalEditOutcome::Error(err);
        }
        let exit_code = match run_res {
            Ok(code) => code,
            Err(err) => return ExternalEditOutcome::Error(err),
        };
        if exit_code != 0 {
            return ExternalEditOutcome::Error(format!(
                "external editor '{program}' exited with status {exit_code}; changes discarded"
            ));
        }

        let edited = match fs::read_to_string(&temp_path) {
            Ok(s) => s,
            Err(err) => {
                return ExternalEditOutcome::Error(format!(
                    "failed reading temporary file after editor exit: {err}"
                ));
            }
        };
        if edited == initial {
            return ExternalEditOutcome::NoChanges;
        }
        match validate_multiline_draft(target, kind, &edited) {
            Ok(outcome) => ExternalEditOutcome::Committed(Box::new(outcome), meta_label(target)),
            Err(error) => ExternalEditOutcome::InvalidDraft {
                draft: edited,
                error,
            },
        }
    }

    fn quick_cycle_editor_row(&mut self) {
        if self.focus != Pane::Editor {
            return;
        }
        let rows = self.current_editor_rows();
        let Some(row) = rows.get(self.selected_editor_row) else {
            return;
        };
        match &row.action {
            EditorAction::ToggleFlowFailFast => {
                if let Some(ManifestSlot::Valid(v)) = self.session.flows.get_mut(self.selected_flow)
                {
                    v.manifest.fail_fast = !v.manifest.fail_fast;
                    self.recompute_validation();
                }
            }
            EditorAction::PickChoice {
                target: FieldTarget::TriggerConnector,
                ..
            } => {
                if let Some(ManifestSlot::Valid(v)) =
                    self.session.triggers.get_mut(self.selected_trigger)
                {
                    let next = TRIGGER_CONNECTORS
                        .iter()
                        .position(|c| *c == v.manifest.connector)
                        .map_or(0, |i| (i + 1) % TRIGGER_CONNECTORS.len());
                    TRIGGER_CONNECTORS[next].clone_into(&mut v.manifest.connector);
                    if v.manifest.connector == "http" {
                        v.manifest.mode = TriggerMode::Push;
                    }
                    self.recompute_validation();
                }
            }
            EditorAction::PickChoice {
                target: FieldTarget::TriggerMode,
                ..
            } => {
                if let Some(ManifestSlot::Valid(v)) =
                    self.session.triggers.get_mut(self.selected_trigger)
                {
                    if v.manifest.connector == "http" {
                        v.manifest.mode = TriggerMode::Push;
                    } else {
                        let next = TRIGGER_MODES
                            .iter()
                            .position(|m| *m == v.manifest.mode)
                            .map_or(0, |i| (i + 1) % TRIGGER_MODES.len());
                        v.manifest.mode = TRIGGER_MODES[next];
                    }
                    self.recompute_validation();
                }
            }
            EditorAction::PickChoice {
                target: FieldTarget::AgentCliProfile,
                ..
            } => {
                if let Some(ManifestSlot::Valid(v)) =
                    self.session.agents.get_mut(self.selected_agent)
                {
                    let next = CLI_PROFILES
                        .iter()
                        .position(|p| *p == v.manifest.cli.profile)
                        .map_or(0, |i| (i + 1) % CLI_PROFILES.len());
                    v.manifest.cli.profile = CLI_PROFILES[next];
                    self.recompute_validation();
                }
            }
            EditorAction::PickChoice {
                target: FieldTarget::AgentOutputMode,
                ..
            } => {
                if let Some(ManifestSlot::Valid(v)) =
                    self.session.agents.get_mut(self.selected_agent)
                {
                    let next = OUTPUT_MODES
                        .iter()
                        .position(|m| *m == v.manifest.cli.output_mode)
                        .map_or(0, |i| (i + 1) % OUTPUT_MODES.len());
                    v.manifest.cli.output_mode = OUTPUT_MODES[next];
                    self.recompute_validation();
                }
            }
            _ => {}
        }
    }

    fn toggle_validation_mode(&mut self) {
        self.validation_mode = match self.validation_mode {
            ValidationMode::Strict => ValidationMode::Dev,
            ValidationMode::Dev => ValidationMode::Strict,
        };
        self.recompute_validation();
        self.status_message = match self.validation_mode {
            ValidationMode::Strict => "Switched to STRICT validation mode".to_owned(),
            ValidationMode::Dev => "Switched to DEV validation mode".to_owned(),
        };
    }

    fn open_create_for_active_kind(&mut self) {
        match self.active_kind {
            ManifestKind::Trigger => self.modal_stack.push(Modal::NewTrigger(NewTriggerForm {
                name: String::new(),
                connector_idx: 0,
                mode_idx: 0,
                focus_idx: 0,
                error: None,
            })),
            ManifestKind::Agent => {
                let image_choices = self.image_choices();
                let default_image = image_choices.first().cloned().unwrap_or_else(|| {
                    if self.validation_mode == ValidationMode::Dev {
                        "ghcr.io/acme/agent:dev".to_owned()
                    } else {
                        String::new()
                    }
                });
                self.modal_stack.push(Modal::NewAgent(NewAgentForm {
                    name: String::new(),
                    version: "1.0.0".to_owned(),
                    profile_idx: 0,
                    output_mode_idx: 0,
                    image: default_image,
                    image_choices,
                    image_idx: 0,
                    focus_idx: 0,
                    error: None,
                }));
            }
            ManifestKind::Flow => {
                let mut trigger_choices = vec!["(none)".to_owned()];
                trigger_choices.extend(self.session.trigger_names());
                let mut agent_choices = vec!["(none)".to_owned()];
                agent_choices.extend(self.agent_picker_choices());
                self.modal_stack.push(Modal::NewFlow(NewFlowForm {
                    name: String::new(),
                    trigger_choices,
                    trigger_idx: 0,
                    agent_choices,
                    agent_idx: 0,
                    focus_idx: 0,
                    error: None,
                }));
            }
        }
    }

    fn reload_selected_broken(&mut self) {
        let root = &self.session.root_dir;
        let reloaded = match self.active_kind {
            ManifestKind::Trigger => {
                reload_broken_in(&mut self.session.triggers, self.selected_trigger, root)
            }
            ManifestKind::Agent => {
                reload_broken_in(&mut self.session.agents, self.selected_agent, root)
            }
            ManifestKind::Flow => {
                reload_broken_in(&mut self.session.flows, self.selected_flow, root)
            }
        };
        if reloaded {
            self.recompute_validation();
            "Reloaded broken file from disk".clone_into(&mut self.status_message);
        }
    }

    fn prompt_delete_selected(&mut self) {
        let modal = match self.active_kind {
            ManifestKind::Trigger => match self.session.triggers.get(self.selected_trigger) {
                Some(ManifestSlot::Valid(v)) => Some(ConfirmDeleteModal {
                    kind: DeleteKind::Trigger,
                    index: self.selected_trigger,
                    label: format!("Trigger '{}'", v.manifest.name),
                }),
                Some(ManifestSlot::Broken(b)) => Some(ConfirmDeleteModal {
                    kind: DeleteKind::BrokenTrigger,
                    index: self.selected_trigger,
                    label: format!("broken file '{}'", b.source_path.display()),
                }),
                None => None,
            },
            ManifestKind::Agent => match self.session.agents.get(self.selected_agent) {
                Some(ManifestSlot::Valid(v)) => Some(ConfirmDeleteModal {
                    kind: DeleteKind::Agent,
                    index: self.selected_agent,
                    label: format!("Micro Agent '{}@{}'", v.manifest.name, v.manifest.version),
                }),
                Some(ManifestSlot::Broken(b)) => Some(ConfirmDeleteModal {
                    kind: DeleteKind::BrokenAgent,
                    index: self.selected_agent,
                    label: format!("broken file '{}'", b.source_path.display()),
                }),
                None => None,
            },
            ManifestKind::Flow => match self.session.flows.get(self.selected_flow) {
                Some(ManifestSlot::Valid(v)) => Some(ConfirmDeleteModal {
                    kind: DeleteKind::Flow,
                    index: self.selected_flow,
                    label: format!("Flow '{}'", v.manifest.name),
                }),
                Some(ManifestSlot::Broken(b)) => Some(ConfirmDeleteModal {
                    kind: DeleteKind::BrokenFlow,
                    index: self.selected_flow,
                    label: format!("broken file '{}'", b.source_path.display()),
                }),
                None => None,
            },
        };
        if let Some(m) = modal {
            self.modal_stack.push(Modal::ConfirmDelete(m));
        }
    }

    fn execute_delete(&mut self, info: &ConfirmDeleteModal) {
        match info.kind {
            DeleteKind::Trigger | DeleteKind::BrokenTrigger => {
                delete_slot_at(
                    &mut self.session.triggers,
                    &mut self.selected_trigger,
                    &mut self.session.pending_deletes,
                    info.index,
                );
            }
            DeleteKind::Agent | DeleteKind::BrokenAgent => {
                delete_slot_at(
                    &mut self.session.agents,
                    &mut self.selected_agent,
                    &mut self.session.pending_deletes,
                    info.index,
                );
            }
            DeleteKind::Flow | DeleteKind::BrokenFlow => {
                delete_slot_at(
                    &mut self.session.flows,
                    &mut self.selected_flow,
                    &mut self.session.pending_deletes,
                    info.index,
                );
            }
        }
        self.focus_active_list();
        self.recompute_validation();
        self.status_message = format!("Marked {} for deletion (save to apply)", info.label);
    }

    pub(crate) fn current_editor_rows(&self) -> Vec<EditorRow> {
        match self.active_kind {
            ManifestKind::Trigger => match self.session.triggers.get(self.selected_trigger) {
                Some(ManifestSlot::Broken(_)) => broken_rows(),
                Some(ManifestSlot::Valid(v)) => trigger_rows(&v.manifest, &self.probe),
                None => Vec::new(),
            },
            ManifestKind::Agent => match self.session.agents.get(self.selected_agent) {
                Some(ManifestSlot::Broken(_)) => broken_rows(),
                Some(ManifestSlot::Valid(v)) => agent_rows(&v.manifest, &self.image_choices()),
                None => Vec::new(),
            },
            ManifestKind::Flow => match self.session.flows.get(self.selected_flow) {
                Some(ManifestSlot::Broken(_)) => broken_rows(),
                Some(ManifestSlot::Valid(v)) => flow_rows(&v.manifest),
                None => Vec::new(),
            },
        }
    }

    fn execute_editor_action(&mut self, action: EditorAction) {
        match action {
            EditorAction::ReloadBroken => self.reload_selected_broken(),
            EditorAction::DeleteBroken | EditorAction::DeleteSelected => {
                self.prompt_delete_selected();
            }
            EditorAction::EditText(target, title, rule, initial) => {
                if let ModalOutcome::Push(m) = push_text_edit(target, &title, rule, &initial) {
                    self.modal_stack.push(m);
                }
            }
            EditorAction::EditMultiline(target, title, kind, initial) => {
                let lines: Vec<String> = if initial.is_empty() {
                    vec![String::new()]
                } else {
                    initial.lines().map(ToOwned::to_owned).collect()
                };
                self.modal_stack.push(Modal::MultilineEdit(MultilineModal {
                    target,
                    title,
                    kind,
                    lines,
                    row: 0,
                    col: 0,
                    scroll: 0,
                    error: None,
                }));
            }
            EditorAction::PickChoice {
                target,
                title,
                choices,
                allow_custom,
                allow_clear,
            } => {
                self.modal_stack
                    .push(Modal::ChoicePicker(ChoicePickerModal {
                        target,
                        title,
                        choices,
                        selected: 0,
                        allow_custom,
                        allow_clear,
                    }));
            }
            other => self.execute_collection_editor_action(&other),
        }
    }

    fn execute_collection_editor_action(&mut self, action: &EditorAction) {
        match action {
            EditorAction::OpenAgentSecrets => {
                if let Some(ManifestSlot::Valid(v)) = self.session.agents.get(self.selected_agent) {
                    self.modal_stack.push(Modal::SecretSlots(SecretSlotsModal {
                        entries: v.manifest.secrets.clone(),
                        selected: 0,
                    }));
                }
            }
            EditorAction::OpenAgentEnv => {
                if let Some(ManifestSlot::Valid(v)) = self.session.agents.get(self.selected_agent) {
                    self.modal_stack.push(Modal::StringMap(StringMapModal {
                        target: FieldTarget::AgentEnvMap,
                        title: "Agent env".to_owned(),
                        entries: v.manifest.env.clone(),
                        selected: 0,
                        key_suggestions: Vec::new(),
                        value_suggestions: Vec::new(),
                    }));
                }
            }
            EditorAction::OpenAgentConsults => {
                if let Some(ManifestSlot::Valid(v)) = self.session.agents.get(self.selected_agent) {
                    self.modal_stack
                        .push(Modal::AgentConsults(AgentConsultsModal {
                            items: v.manifest.consults.clone(),
                            selected: 0,
                        }));
                }
            }
            EditorAction::OpenFlowTriggers => {
                if let Some(ManifestSlot::Valid(v)) = self.session.flows.get(self.selected_flow) {
                    self.modal_stack
                        .push(Modal::FlowTriggers(FlowTriggersModal {
                            items: v.manifest.triggers.clone(),
                            selected: 0,
                        }));
                }
            }
            EditorAction::OpenFlowConcurrency => {
                if let Some(ManifestSlot::Valid(v)) = self.session.flows.get(self.selected_flow) {
                    self.modal_stack
                        .push(Modal::ConcurrencyEditor(ConcurrencyModal {
                            config: v.manifest.concurrency.clone(),
                            selected_row: 0,
                        }));
                }
            }
            EditorAction::ToggleFlowFailFast => {
                if let Some(ManifestSlot::Valid(v)) = self.session.flows.get_mut(self.selected_flow)
                {
                    v.manifest.fail_fast = !v.manifest.fail_fast;
                    self.recompute_validation();
                }
            }
            EditorAction::OpenFlowLimits => {
                if let Some(ManifestSlot::Valid(v)) = self.session.flows.get(self.selected_flow) {
                    self.modal_stack.push(Modal::LimitsEditor(LimitsModal {
                        limits: v.manifest.consultation_limits.clone(),
                        selected_row: 0,
                    }));
                }
            }
            EditorAction::OpenFlowConsultations => {
                if let Some(ManifestSlot::Valid(v)) = self.session.flows.get(self.selected_flow) {
                    self.modal_stack
                        .push(Modal::FlowConsultations(FlowConsultationsModal {
                            entries: v.manifest.consultations.clone(),
                            selected: 0,
                        }));
                }
            }
            EditorAction::OpenFlowSteps => {
                if let Some(ManifestSlot::Valid(v)) = self.session.flows.get(self.selected_flow) {
                    self.modal_stack.push(Modal::FlowSteps(FlowStepsModal {
                        steps: v.manifest.steps.clone(),
                        selected: 0,
                    }));
                }
            }
            _ => {}
        }
    }

    fn try_save(&mut self, quit_after_save: bool) -> bool {
        self.recompute_validation();
        if !self.validation.errors.is_empty() {
            self.status_message = format!(
                "Save blocked: resolve {} validation error(s) first",
                self.validation.errors.len()
            );
            return false;
        }
        if !self.validation.warnings.is_empty() {
            self.modal_stack
                .push(Modal::ConfirmSaveWarnings { quit_after_save });
            return false;
        }
        self.commit_save()
    }

    fn commit_save(&mut self) -> bool {
        match save_session_bundle(&mut self.session) {
            Ok(written) => {
                self.saved_any = true;
                self.recompute_validation();
                self.status_message = format!("Saved bundle ({} file(s) written)", written.len());
                true
            }
            Err(err) => {
                self.status_message = format!("Save failed: {err}");
                false
            }
        }
    }

    fn recompute_validation(&mut self) {
        self.validation = validate_session_bundle(&self.session, self.validation_mode, &self.probe);
        let total = self.validation.errors.len() + self.validation.warnings.len();
        self.selected_validation = self.selected_validation.min(total.saturating_sub(1));
    }

    fn agent_picker_choices(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for (name, version) in self.session.agent_refs() {
            let exact = format!("{name}@{version}");
            if seen.insert(exact.clone()) {
                out.push(exact);
            }
            if let Ok((major, minor)) = validate_semver_version(&version) {
                let caret = format!("{name}@^{major}.{minor}");
                if seen.insert(caret.clone()) {
                    out.push(caret);
                }
            }
        }
        out
    }

    fn image_choices(&self) -> Vec<String> {
        self.probe
            .image_digests
            .iter()
            .map(|d| format!("local@sha256:{d}"))
            .collect()
    }

    fn step_agent_secret_slots(&self) -> Vec<String> {
        let Some(Modal::StepEditor(se)) = self.modal_stack.last() else {
            return Vec::new();
        };
        let Some(agent_ref) = &se.step.agent else {
            return Vec::new();
        };
        let bundle = self.session.to_manifest_bundle();
        bundle
            .resolve_agent(agent_ref)
            .map(|a| a.secrets.keys().cloned().collect())
            .unwrap_or_default()
    }

    fn flow_consultation_names(&self) -> Vec<String> {
        match self.session.flows.get(self.selected_flow) {
            Some(ManifestSlot::Valid(v)) => v.manifest.consultations.keys().cloned().collect(),
            _ => Vec::new(),
        }
    }

    fn handle_modal_key(
        &mut self,
        key: KeyEvent,
        suspender: &mut dyn TerminalSuspend,
    ) -> TuiControlFlow {
        let Some(mut top) = self.modal_stack.pop() else {
            return TuiControlFlow::Continue;
        };

        if let Modal::MultilineEdit(ref mut m) = top
            && key.code == KeyCode::Char('e')
            && key.modifiers.contains(KeyModifiers::CONTROL)
        {
            if !self.handle_multiline_ctrl_e(m, suspender) {
                self.modal_stack.push(top);
            }
            return TuiControlFlow::Continue;
        }

        let outcome = self.dispatch_modal_key(&mut top, key);
        self.finish_modal_outcome(top, outcome)
    }

    fn handle_multiline_ctrl_e(
        &mut self,
        m: &mut MultilineModal,
        suspender: &mut dyn TerminalSuspend,
    ) -> bool {
        let draft = m.lines.join("\n");
        match self.run_external_editor_flow(&m.target, m.kind, &draft, suspender) {
            outcome @ (ExternalEditOutcome::NoChanges | ExternalEditOutcome::Committed(..)) => {
                self.apply_common_external_edit(outcome)
            }
            ExternalEditOutcome::InvalidDraft { draft: next, error } => {
                m.lines = lines_from_text(&next);
                m.row = 0;
                m.col = 0;
                m.scroll = 0;
                m.error = Some(error.clone());
                self.status_message = format!("External edit validation failed: {error}");
                false
            }
            ExternalEditOutcome::Error(err) => {
                m.error = Some(err.clone());
                self.status_message = err;
                false
            }
        }
    }

    fn apply_common_external_edit(&mut self, outcome: ExternalEditOutcome) -> bool {
        match outcome {
            ExternalEditOutcome::NoChanges => {
                "No changes".clone_into(&mut self.status_message);
                false
            }
            ExternalEditOutcome::Committed(modal_outcome, label) => {
                self.apply_root_outcome(*modal_outcome);
                self.status_message = format!("Updated {label} via external editor");
                true
            }
            ExternalEditOutcome::InvalidDraft { .. } | ExternalEditOutcome::Error(_) => false,
        }
    }

    fn dispatch_modal_key(&self, top: &mut Modal, key: KeyEvent) -> ModalOutcome {
        let trigger_choices = self.session.trigger_names();
        let agent_choices = self.agent_picker_choices();
        let cred_choices = self.probe.credential_profiles.clone();
        let flow_consult_names = self.flow_consultation_names();
        let agent_secret_slots = self.step_agent_secret_slots();

        match top {
            Modal::NewTrigger(form) => handle_new_trigger_key(form, key),
            Modal::NewAgent(form) => handle_new_agent_key(form, key),
            Modal::NewFlow(form) => handle_new_flow_key(form, key),
            Modal::TextEdit(m) => handle_text_edit_key(m, key),
            Modal::MultilineEdit(m) => handle_multiline_key(m, key),
            Modal::ChoicePicker(m) => handle_choice_picker_key(m, key),
            Modal::MultiPicker(m) => handle_multi_picker_key(m, key),
            Modal::StringMap(m) => handle_string_map_key(m, key),
            Modal::MapPair(f) => handle_map_pair_key(f, key),
            Modal::SecretSlots(m) => handle_secret_slots_key(m, key),
            Modal::SecretSlotForm(f) => handle_secret_slot_form_key(f, key),
            Modal::AgentConsults(m) => handle_agent_consults_key(m, key, agent_choices),
            Modal::FlowTriggers(m) => handle_flow_triggers_key(m, key, trigger_choices),
            Modal::FlowConsultations(m) => {
                handle_flow_consultations_key(m, key, agent_choices, cred_choices)
            }
            Modal::FlowSteps(m) => handle_flow_steps_key(m, key, flow_consult_names),
            Modal::StepEditor(m) => {
                handle_step_editor_key(m, key, agent_choices, cred_choices, agent_secret_slots)
            }
            Modal::WorkspaceEditor(m) => handle_workspace_key(m, key, cred_choices),
            Modal::ConcurrencyEditor(m) => handle_concurrency_key(m, key),
            Modal::LimitsEditor(m) => handle_limits_key(m, key),
            Modal::ValidationDetail(d) => handle_validation_detail_key(d, key),
            Modal::ConfirmDelete(m) => match key.code {
                KeyCode::Char('y') | KeyCode::Enter => ModalOutcome::ConfirmDelete(m.clone()),
                KeyCode::Char('n') | KeyCode::Esc => ModalOutcome::Pop,
                _ => ModalOutcome::None,
            },
            Modal::ConfirmSaveWarnings { quit_after_save } => match key.code {
                KeyCode::Char('y') | KeyCode::Enter => ModalOutcome::ConfirmSave {
                    quit_after_save: *quit_after_save,
                },
                KeyCode::Char('n') | KeyCode::Esc => ModalOutcome::Pop,
                _ => ModalOutcome::None,
            },
            Modal::ConfirmQuitDirty => match key.code {
                KeyCode::Char('s') => ModalOutcome::SaveAndQuit,
                KeyCode::Char('d') => ModalOutcome::DiscardAndQuit,
                KeyCode::Esc | KeyCode::Char('n') => ModalOutcome::Pop,
                _ => ModalOutcome::None,
            },
        }
    }

    fn finish_modal_outcome(&mut self, top: Modal, outcome: ModalOutcome) -> TuiControlFlow {
        match outcome {
            ModalOutcome::None => self.modal_stack.push(top),
            ModalOutcome::Pop => {}
            ModalOutcome::Push(child) => {
                self.modal_stack.push(top);
                self.modal_stack.push(child);
            }
            ModalOutcome::ReplaceTop(replacement) => {
                self.modal_stack.push(replacement);
            }
            ModalOutcome::ConfirmDelete(info) => self.execute_delete(&info),
            ModalOutcome::ConfirmSave { quit_after_save } => {
                if self.commit_save() && quit_after_save {
                    return TuiControlFlow::Quit;
                }
            }
            ModalOutcome::SaveAndQuit => {
                if self.try_save(true) {
                    return TuiControlFlow::Quit;
                }
            }
            ModalOutcome::DiscardAndQuit => return TuiControlFlow::Quit,
            other => {
                if let Some(parent) = self.modal_stack.last_mut() {
                    if !apply_outcome_to_parent(parent, other) {
                        "Ignored unmatched modal update".clone_into(&mut self.status_message);
                    }
                } else {
                    self.apply_root_outcome(other);
                }
            }
        }

        TuiControlFlow::Continue
    }

    fn apply_root_outcome(&mut self, outcome: ModalOutcome) {
        match outcome {
            ModalOutcome::CreateTrigger(t) => {
                self.session.triggers.push(ManifestSlot::Valid(
                    crate::cli::manifest::ValidManifest {
                        manifest: t,
                        source_path: None,
                        original: None,
                    },
                ));
                self.selected_trigger = self.session.triggers.len() - 1;
                self.select_kind_pane(ManifestKind::Trigger);
                "Created new Trigger".clone_into(&mut self.status_message);
            }
            ModalOutcome::CreateAgent(a) => {
                self.session.agents.push(ManifestSlot::Valid(
                    crate::cli::manifest::ValidManifest {
                        manifest: a,
                        source_path: None,
                        original: None,
                    },
                ));
                self.selected_agent = self.session.agents.len() - 1;
                self.select_kind_pane(ManifestKind::Agent);
                "Created new Micro Agent".clone_into(&mut self.status_message);
            }
            ModalOutcome::CreateFlow(f) => {
                self.session
                    .flows
                    .push(ManifestSlot::Valid(crate::cli::manifest::ValidManifest {
                        manifest: f,
                        source_path: None,
                        original: None,
                    }));
                self.selected_flow = self.session.flows.len() - 1;
                self.select_kind_pane(ManifestKind::Flow);
                "Created new Flow".clone_into(&mut self.status_message);
            }
            other => self.apply_field_outcome(other),
        }
        self.recompute_validation();
    }

    fn apply_field_outcome(&mut self, outcome: ModalOutcome) {
        match self.active_kind {
            ManifestKind::Trigger => {
                if let Some(ManifestSlot::Valid(v)) =
                    self.session.triggers.get_mut(self.selected_trigger)
                {
                    apply_trigger_outcome(&mut v.manifest, outcome);
                }
            }
            ManifestKind::Agent => {
                if let Some(ManifestSlot::Valid(v)) =
                    self.session.agents.get_mut(self.selected_agent)
                {
                    apply_agent_outcome(&mut v.manifest, outcome);
                }
            }
            ManifestKind::Flow => {
                if let Some(ManifestSlot::Valid(v)) = self.session.flows.get_mut(self.selected_flow)
                {
                    apply_flow_outcome(&mut v.manifest, outcome);
                }
            }
        }
    }
}

impl EditorRow {
    fn text(display: String, target: FieldTarget, title: &str, rule: TextRule, val: &str) -> Self {
        Self {
            display,
            action: EditorAction::EditText(target, title.to_owned(), rule, val.to_owned()),
        }
    }

    fn choice(
        display: String,
        target: FieldTarget,
        title: &str,
        choices: Vec<String>,
        allow_custom: bool,
        allow_clear: bool,
    ) -> Self {
        Self {
            display,
            action: EditorAction::PickChoice {
                target,
                title: title.to_owned(),
                choices,
                allow_custom,
                allow_clear,
            },
        }
    }
}

fn delete_slot_at<T>(
    slots: &mut Vec<ManifestSlot<T>>,
    selected: &mut usize,
    pending_deletes: &mut Vec<PathBuf>,
    index: usize,
) {
    if index >= slots.len() {
        return;
    }
    match slots.remove(index) {
        ManifestSlot::Valid(v) => {
            if let Some(p) = v.source_path {
                pending_deletes.push(p);
            }
        }
        ManifestSlot::Broken(b) => pending_deletes.push(b.source_path),
    }
    *selected = (*selected).min(slots.len());
}

fn reload_broken_in<T>(slots: &mut Vec<ManifestSlot<T>>, idx: usize, root: &Path) -> bool
where
    T: for<'de> serde::Deserialize<'de> + Clone,
{
    let Some(ManifestSlot::Broken(b)) = slots.get(idx) else {
        return false;
    };
    let abs = root.join(&b.source_path);
    if abs.exists() {
        slots[idx] = load_single_slot::<T>(&abs, b.source_path.clone(), b.file_name.clone());
    } else {
        slots.remove(idx);
    }
    true
}

fn broken_rows() -> Vec<EditorRow> {
    vec![
        EditorRow {
            display: "[Reload from disk]".to_owned(),
            action: EditorAction::ReloadBroken,
        },
        EditorRow {
            display: "[Delete broken file]".to_owned(),
            action: EditorAction::DeleteBroken,
        },
    ]
}

fn trigger_rows(t: &TriggerManifest, probe: &RuntimeProbe) -> Vec<EditorRow> {
    let mut rows = trigger_identity_rows(t);
    rows.extend(trigger_source_rows(t, probe));
    rows.push(EditorRow {
        display: "[Delete Trigger]".to_owned(),
        action: EditorAction::DeleteSelected,
    });
    rows
}

fn trigger_tag_display(t: &TriggerManifest, base: String, target: &FieldTarget) -> String {
    match meta::trigger_field_applicability(t, target).and_then(|a| a.editor_tag) {
        Some(tag) => format!("{base} {tag}"),
        None => base,
    }
}

fn trigger_identity_rows(t: &TriggerManifest) -> Vec<EditorRow> {
    let mode_choices = if t.connector == "http" {
        vec!["push".to_owned()]
    } else {
        TRIGGER_MODES
            .iter()
            .map(|m| trigger_mode_str(*m).to_owned())
            .collect()
    };
    vec![
        EditorRow::text(
            format!("name: {}", t.name),
            FieldTarget::TriggerName,
            "Trigger name",
            TextRule::Slug,
            &t.name,
        ),
        EditorRow::choice(
            format!("connector: {}", t.connector),
            FieldTarget::TriggerConnector,
            "Trigger connector",
            TRIGGER_CONNECTORS.iter().map(|s| (*s).to_owned()).collect(),
            false,
            false,
        ),
        EditorRow::choice(
            trigger_tag_display(
                t,
                format!("mode: {}", trigger_mode_str(t.mode)),
                &FieldTarget::TriggerMode,
            ),
            FieldTarget::TriggerMode,
            "Trigger mode",
            mode_choices,
            false,
            false,
        ),
    ]
}

fn trigger_source_rows(t: &TriggerManifest, probe: &RuntimeProbe) -> Vec<EditorRow> {
    let poll_int = t
        .poll_interval
        .map(|d| humantime::format_duration(d).to_string());
    vec![
        EditorRow::choice(
            trigger_tag_display(
                t,
                format!(
                    "webhook_credential: {}",
                    t.webhook_credential.as_deref().unwrap_or("(none)")
                ),
                &FieldTarget::TriggerWebhookCred,
            ),
            FieldTarget::TriggerWebhookCred,
            "webhook_credential",
            probe.credential_profiles.clone(),
            true,
            true,
        ),
        EditorRow::choice(
            trigger_tag_display(
                t,
                format!(
                    "poll_credential: {}",
                    t.poll_credential.as_deref().unwrap_or("(none)")
                ),
                &FieldTarget::TriggerPollCred,
            ),
            FieldTarget::TriggerPollCred,
            "poll_credential",
            probe.credential_profiles.clone(),
            true,
            true,
        ),
        EditorRow::text(
            trigger_tag_display(
                t,
                format!("poll_interval: {}", poll_int.as_deref().unwrap_or("(none)")),
                &FieldTarget::TriggerPollInterval,
            ),
            FieldTarget::TriggerPollInterval,
            "poll_interval (e.g. 60s, blank = none)",
            TextRule::OptionalDuration,
            poll_int.as_deref().unwrap_or(""),
        ),
        EditorRow::text(
            trigger_tag_display(
                t,
                format!("schedule: {}", t.schedule.as_deref().unwrap_or("(none)")),
                &FieldTarget::TriggerSchedule,
            ),
            FieldTarget::TriggerSchedule,
            "cron schedule (blank = none)",
            TextRule::OptionalString,
            t.schedule.as_deref().unwrap_or(""),
        ),
        EditorRow::text(
            trigger_tag_display(
                t,
                format!("repos: [{}]", t.repos.join(", ")),
                &FieldTarget::TriggerRepos,
            ),
            FieldTarget::TriggerRepos,
            "repos (comma-separated)",
            TextRule::CommaList,
            &t.repos.join(", "),
        ),
        EditorRow::text(
            format!("events: [{}]", t.events.join(", ")),
            FieldTarget::TriggerEvents,
            "events (comma-separated)",
            TextRule::CommaList,
            &t.events.join(", "),
        ),
    ]
}

fn agent_rows(a: &AgentManifest, image_choices: &[String]) -> Vec<EditorRow> {
    let mut rows = agent_core_rows(a, image_choices);
    rows.extend(agent_io_and_policy_rows(a));
    rows
}

fn agent_core_rows(a: &AgentManifest, image_choices: &[String]) -> Vec<EditorRow> {
    let timeout_str = humantime::format_duration(a.timeout).to_string();
    vec![
        EditorRow::text(
            format!("name: {}", a.name),
            FieldTarget::AgentName,
            "Agent name",
            TextRule::Slug,
            &a.name,
        ),
        EditorRow::text(
            format!("version: {}", a.version),
            FieldTarget::AgentVersion,
            "Agent semver version",
            TextRule::Semver,
            &a.version,
        ),
        EditorRow::text(
            format!("description: {}", a.description),
            FieldTarget::AgentDescription,
            "Description",
            TextRule::PlainString,
            &a.description,
        ),
        EditorRow::choice(
            format!("image: {}", a.image),
            FieldTarget::AgentImage,
            "OCI Image Reference",
            image_choices.to_vec(),
            true,
            false,
        ),
        EditorRow::text(
            format!("resources.vcpus: {}", a.resources.vcpus),
            FieldTarget::AgentVcpus,
            "resources.vcpus",
            TextRule::PositiveU32,
            &a.resources.vcpus.to_string(),
        ),
        EditorRow::text(
            format!("resources.memory_mib: {}", a.resources.memory_mib),
            FieldTarget::AgentMemoryMib,
            "resources.memory_mib",
            TextRule::PositiveU64,
            &a.resources.memory_mib.to_string(),
        ),
        EditorRow::text(
            format!(
                "resources.scratch_disk_mib: {}",
                a.resources.scratch_disk_mib
            ),
            FieldTarget::AgentScratchMib,
            "resources.scratch_disk_mib",
            TextRule::PositiveU64,
            &a.resources.scratch_disk_mib.to_string(),
        ),
        EditorRow::text(
            format!("timeout: {timeout_str}"),
            FieldTarget::AgentTimeout,
            "timeout (e.g. 5m)",
            TextRule::RequiredDuration,
            &timeout_str,
        ),
        EditorRow::choice(
            format!("cli.profile: {}", cli_profile_str(a.cli.profile)),
            FieldTarget::AgentCliProfile,
            "cli.profile",
            CLI_PROFILES
                .iter()
                .map(|p| cli_profile_str(*p).to_owned())
                .collect(),
            false,
            false,
        ),
        EditorRow::choice(
            format!("cli.output_mode: {}", output_mode_str(a.cli.output_mode)),
            FieldTarget::AgentOutputMode,
            "cli.output_mode",
            OUTPUT_MODES
                .iter()
                .map(|m| output_mode_str(*m).to_owned())
                .collect(),
            false,
            false,
        ),
    ]
}

fn agent_io_and_policy_rows(a: &AgentManifest) -> Vec<EditorRow> {
    let input_pretty = serde_json::to_string_pretty(&a.input_schema).unwrap_or_default();
    let output_pretty = serde_json::to_string_pretty(&a.output_schema).unwrap_or_default();
    vec![
        EditorRow::text(
            format!(
                "cli.command: {}",
                a.cli.command.as_deref().unwrap_or("(none)")
            ),
            FieldTarget::AgentCliCommand,
            "cli.command (blank = none)",
            TextRule::OptionalString,
            a.cli.command.as_deref().unwrap_or(""),
        ),
        EditorRow::text(
            format!("cli.args: [{}]", a.cli.args.join(", ")),
            FieldTarget::AgentCliArgs,
            "cli.args (comma-separated)",
            TextRule::CommaList,
            &a.cli.args.join(", "),
        ),
        EditorRow::text(
            format!(
                "cli.workdir: {}",
                a.cli.workdir.as_deref().unwrap_or("(none)")
            ),
            FieldTarget::AgentCliWorkdir,
            "cli.workdir (blank = /workspace)",
            TextRule::OptionalString,
            a.cli.workdir.as_deref().unwrap_or(""),
        ),
        EditorRow {
            display: format!("secrets: {} slot(s)", a.secrets.len()),
            action: EditorAction::OpenAgentSecrets,
        },
        EditorRow {
            display: format!("env: {} var(s)", a.env.len()),
            action: EditorAction::OpenAgentEnv,
        },
        EditorRow::text(
            format!("egress.allow: [{}]", a.egress.allow.join(", ")),
            FieldTarget::AgentEgressAllow,
            "egress.allow (comma-separated hosts)",
            TextRule::CommaList,
            &a.egress.allow.join(", "),
        ),
        EditorRow {
            display: format!("consults: {} decl(s)", a.consults.len()),
            action: EditorAction::OpenAgentConsults,
        },
        EditorRow {
            display: "input_schema: [Edit JSON Schema]".to_owned(),
            action: EditorAction::EditMultiline(
                FieldTarget::AgentInputSchema,
                "input_schema".to_owned(),
                MultilineKind::JsonSchema,
                input_pretty,
            ),
        },
        EditorRow {
            display: "output_schema: [Edit JSON Schema]".to_owned(),
            action: EditorAction::EditMultiline(
                FieldTarget::AgentOutputSchema,
                "output_schema".to_owned(),
                MultilineKind::JsonSchema,
                output_pretty,
            ),
        },
        EditorRow {
            display: format!(
                "prompt_template: [Edit ({} line(s))]",
                a.prompt_template.lines().count().max(1)
            ),
            action: EditorAction::EditMultiline(
                FieldTarget::AgentPromptTemplate,
                "prompt_template".to_owned(),
                MultilineKind::MiniJinja,
                a.prompt_template.clone(),
            ),
        },
        EditorRow {
            display: "[Delete Micro Agent]".to_owned(),
            action: EditorAction::DeleteSelected,
        },
    ]
}

fn flow_rows(f: &FlowManifest) -> Vec<EditorRow> {
    vec![
        EditorRow {
            display: format!("name: {}", f.name),
            action: EditorAction::EditText(
                FieldTarget::FlowName,
                "Flow name".to_owned(),
                TextRule::Slug,
                f.name.clone(),
            ),
        },
        EditorRow {
            display: format!("triggers: {} binding(s)", f.triggers.len()),
            action: EditorAction::OpenFlowTriggers,
        },
        EditorRow {
            display: format!(
                "concurrency: {}",
                f.concurrency
                    .as_ref()
                    .map_or_else(|| "(none)".to_owned(), |c| c.group.clone())
            ),
            action: EditorAction::OpenFlowConcurrency,
        },
        EditorRow {
            display: format!("fail_fast: {}", f.fail_fast),
            action: EditorAction::ToggleFlowFailFast,
        },
        EditorRow {
            display: format!(
                "consultation_limits: {}",
                if f.consultation_limits.is_some() {
                    "configured"
                } else {
                    "(none)"
                }
            ),
            action: EditorAction::OpenFlowLimits,
        },
        EditorRow {
            display: format!("consultations: {} binding(s)", f.consultations.len()),
            action: EditorAction::OpenFlowConsultations,
        },
        EditorRow {
            display: format!("steps: {} step(s)", f.steps.len()),
            action: EditorAction::OpenFlowSteps,
        },
        EditorRow {
            display: "[Delete Flow]".to_owned(),
            action: EditorAction::DeleteSelected,
        },
    ]
}

fn apply_trigger_outcome(t: &mut TriggerManifest, outcome: ModalOutcome) {
    match outcome {
        ModalOutcome::CommitText {
            target: FieldTarget::TriggerName,
            value,
        } => t.name = value,
        ModalOutcome::CommitChoice {
            target: FieldTarget::TriggerConnector,
            value: Some(v),
        } => {
            t.connector = v;
            if t.connector == "http" {
                t.mode = TriggerMode::Push;
            }
        }
        ModalOutcome::CommitChoice {
            target: FieldTarget::TriggerMode,
            value: Some(v),
        } => {
            t.mode = match v.as_str() {
                "poll" => TriggerMode::Poll,
                "push_or_poll" => TriggerMode::PushOrPoll,
                _ => TriggerMode::Push,
            };
        }
        ModalOutcome::CommitChoice {
            target: FieldTarget::TriggerWebhookCred,
            value,
        } => {
            t.webhook_credential = value;
        }
        ModalOutcome::CommitText {
            target: FieldTarget::TriggerWebhookCred,
            value,
        } => {
            t.webhook_credential = (!value.is_empty()).then_some(value);
        }
        ModalOutcome::CommitChoice {
            target: FieldTarget::TriggerPollCred,
            value,
        } => {
            t.poll_credential = value;
        }
        ModalOutcome::CommitText {
            target: FieldTarget::TriggerPollCred,
            value,
        } => {
            t.poll_credential = (!value.is_empty()).then_some(value);
        }
        ModalOutcome::CommitText {
            target: FieldTarget::TriggerPollInterval,
            value,
        } => {
            t.poll_interval = (!value.is_empty())
                .then(|| humantime::parse_duration(&value).ok())
                .flatten();
        }
        ModalOutcome::CommitText {
            target: FieldTarget::TriggerSchedule,
            value,
        } => {
            t.schedule = (!value.is_empty()).then_some(value);
        }
        ModalOutcome::CommitText {
            target: FieldTarget::TriggerRepos,
            value,
        } => {
            t.repos = parse_comma_list(&value);
        }
        ModalOutcome::CommitText {
            target: FieldTarget::TriggerEvents,
            value,
        } => {
            t.events = parse_comma_list(&value);
        }
        _ => {}
    }
}

fn apply_agent_outcome(a: &mut AgentManifest, outcome: ModalOutcome) {
    if apply_agent_scalar_outcome(a, &outcome) {
        return;
    }
    apply_agent_policy_outcome(a, outcome);
}

fn apply_agent_scalar_outcome(a: &mut AgentManifest, outcome: &ModalOutcome) -> bool {
    match outcome {
        ModalOutcome::CommitText {
            target: FieldTarget::AgentName,
            value,
        } => a.name.clone_from(value),
        ModalOutcome::CommitText {
            target: FieldTarget::AgentVersion,
            value,
        } => a.version.clone_from(value),
        ModalOutcome::CommitText {
            target: FieldTarget::AgentDescription,
            value,
        } => a.description.clone_from(value),
        ModalOutcome::CommitChoice {
            target: FieldTarget::AgentImage,
            value: Some(v),
        }
        | ModalOutcome::CommitText {
            target: FieldTarget::AgentImage,
            value: v,
        } => a.image.clone_from(v),
        ModalOutcome::CommitText {
            target: FieldTarget::AgentVcpus,
            value,
        } => {
            if let Ok(n) = value.parse() {
                a.resources.vcpus = n;
            }
        }
        ModalOutcome::CommitText {
            target: FieldTarget::AgentMemoryMib,
            value,
        } => {
            if let Ok(n) = value.parse() {
                a.resources.memory_mib = n;
            }
        }
        ModalOutcome::CommitText {
            target: FieldTarget::AgentScratchMib,
            value,
        } => {
            if let Ok(n) = value.parse() {
                a.resources.scratch_disk_mib = n;
            }
        }
        ModalOutcome::CommitText {
            target: FieldTarget::AgentTimeout,
            value,
        } => {
            if let Ok(d) = humantime::parse_duration(value) {
                a.timeout = d;
            }
        }
        ModalOutcome::CommitChoice {
            target: FieldTarget::AgentCliProfile,
            value: Some(v),
        } => {
            a.cli.profile = match v.as_str() {
                "codex" => CliProfile::Codex,
                "opencode" => CliProfile::Opencode,
                "custom" => CliProfile::Custom,
                _ => CliProfile::Claude,
            };
        }
        ModalOutcome::CommitChoice {
            target: FieldTarget::AgentOutputMode,
            value: Some(v),
        } => {
            a.cli.output_mode = if v == "stdout_json" {
                OutputMode::StdoutJson
            } else {
                OutputMode::File
            };
        }
        _ => return false,
    }
    true
}

fn apply_agent_policy_outcome(a: &mut AgentManifest, outcome: ModalOutcome) {
    match outcome {
        ModalOutcome::CommitText {
            target: FieldTarget::AgentCliCommand,
            value,
        } => a.cli.command = (!value.is_empty()).then_some(value),
        ModalOutcome::CommitText {
            target: FieldTarget::AgentCliArgs,
            value,
        } => a.cli.args = parse_comma_list(&value),
        ModalOutcome::CommitText {
            target: FieldTarget::AgentCliWorkdir,
            value,
        } => a.cli.workdir = (!value.is_empty()).then_some(value),
        ModalOutcome::CommitSecretSlots(slots) => a.secrets = slots,
        ModalOutcome::CommitStringMap {
            target: FieldTarget::AgentEnvMap,
            map,
        } => a.env = map,
        ModalOutcome::CommitText {
            target: FieldTarget::AgentEgressAllow,
            value,
        } => a.egress.allow = parse_comma_list(&value),
        ModalOutcome::CommitAgentConsults(items) => a.consults = items,
        ModalOutcome::CommitJson {
            target: FieldTarget::AgentInputSchema,
            value,
        } => a.input_schema = value,
        ModalOutcome::CommitJson {
            target: FieldTarget::AgentOutputSchema,
            value,
        } => a.output_schema = value,
        ModalOutcome::CommitText {
            target: FieldTarget::AgentPromptTemplate,
            value,
        } => a.prompt_template = value,
        _ => {}
    }
}

fn apply_flow_outcome(f: &mut FlowManifest, outcome: ModalOutcome) {
    match outcome {
        ModalOutcome::CommitText {
            target: FieldTarget::FlowName,
            value,
        } => f.name = value,
        ModalOutcome::CommitFlowTriggers(items) => f.triggers = items,
        ModalOutcome::CommitConcurrency(cfg) => f.concurrency = cfg,
        ModalOutcome::CommitLimits(limits) => f.consultation_limits = limits,
        ModalOutcome::CommitFlowConsultations(map) => f.consultations = map,
        ModalOutcome::CommitFlowSteps(steps) => f.steps = steps,
        _ => {}
    }
}

enum ExternalEditOutcome {
    NoChanges,
    Committed(Box<ModalOutcome>, &'static str),
    InvalidDraft { draft: String, error: String },
    Error(String),
}

fn handle_validation_detail_key(d: &mut ValidationDetailModal, key: KeyEvent) -> ModalOutcome {
    match key.code {
        KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => ModalOutcome::Pop,
        KeyCode::Up | KeyCode::Char('k') => {
            d.scroll = d.scroll.saturating_sub(1);
            ModalOutcome::None
        }
        KeyCode::Down | KeyCode::Char('j') => {
            d.scroll = d.scroll.saturating_add(1);
            ModalOutcome::None
        }
        KeyCode::PageUp => {
            d.scroll = d.scroll.saturating_sub(VALIDATION_PAGE_SCROLL_LINES);
            ModalOutcome::None
        }
        KeyCode::PageDown => {
            d.scroll = d.scroll.saturating_add(VALIDATION_PAGE_SCROLL_LINES);
            ModalOutcome::None
        }
        _ => ModalOutcome::None,
    }
}

fn meta_label(target: &FieldTarget) -> &'static str {
    meta::lookup_field_meta(target).name
}

fn lines_from_text(text: &str) -> Vec<String> {
    if text.is_empty() {
        vec![String::new()]
    } else {
        text.lines().map(ToOwned::to_owned).collect()
    }
}

fn resolve_external_editor_cmd(
    env_vars: &std::collections::BTreeMap<String, String>,
) -> Result<(String, Vec<String>), String> {
    let raw = env_vars
        .get("VISUAL")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            env_vars
                .get("EDITOR")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or("vi");
    let mut parts = split_shell_words(raw)?;
    if parts.is_empty() {
        return Err("external editor command must not be empty".to_owned());
    }
    let program = parts.remove(0);
    Ok((program, parts))
}

fn split_shell_words(raw: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut has_token = false;

    for ch in raw.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            has_token = true;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            has_token = true;
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => escaped = true,
                _ => current.push(ch),
            }
            has_token = true;
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                has_token = true;
            }
            '"' => {
                in_double = true;
                has_token = true;
            }
            '\\' => {
                escaped = true;
                has_token = true;
            }
            c if c.is_whitespace() => {
                if has_token {
                    words.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            c => {
                current.push(c);
                has_token = true;
            }
        }
    }

    if escaped || in_single || in_double {
        return Err(format!(
            "unterminated quote or escape in editor command '{raw}'"
        ));
    }
    if has_token {
        words.push(current);
    }
    Ok(words)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use tempfile::TempDir;

    use super::*;
    use crate::cli::manifest::{serialize_agent_yaml, starter_agent};

    struct RecordingSuspender {
        events: Vec<&'static str>,
    }

    impl TerminalSuspend for RecordingSuspender {
        fn suspend(&mut self) -> Result<(), String> {
            self.events.push("suspend");
            Ok(())
        }

        fn restore(&mut self) -> Result<(), String> {
            self.events.push("restore");
            Ok(())
        }
    }

    struct RecordingEnv {
        env_vars: BTreeMap<String, String>,
        exit_code: i32,
        new_content: Option<String>,
    }

    impl ManifestEnvironment for RecordingEnv {
        fn is_tty(&self) -> bool {
            true
        }

        fn env_vars(&self) -> BTreeMap<String, String> {
            self.env_vars.clone()
        }

        fn run_external_editor(
            &self,
            _program: &str,
            _args: &[String],
            file_path: &Path,
        ) -> Result<i32, String> {
            if let Some(content) = &self.new_content {
                fs::write(file_path, content).map_err(|e| e.to_string())?;
            }
            Ok(self.exit_code)
        }
    }

    #[test]
    fn external_editor_suspends_and_restores_around_editor_execution() {
        let tmp = TempDir::new().unwrap();
        let bundle_dir = tmp.path().join("bundle");
        fs::create_dir_all(bundle_dir.join("agents")).unwrap();
        let agent = starter_agent(
            "bot",
            "1.0.0",
            CliProfile::Claude,
            OutputMode::File,
            "local/bot:dev",
        );
        fs::write(
            bundle_dir.join("agents/bot.yaml"),
            serialize_agent_yaml(&agent).unwrap(),
        )
        .unwrap();

        let env = RecordingEnv {
            env_vars: BTreeMap::from([("EDITOR".to_owned(), "nano".to_owned())]),
            exit_code: 1,
            new_content: None,
        };
        let mut app = ManifestTuiApp::new(bundle_dir, true, RuntimeProbe::default(), &env).unwrap();
        let mut suspender = RecordingSuspender { events: Vec::new() };

        let _ = app.handle_key_with_suspender(
            KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE),
            &mut suspender,
        );
        let _ = app.handle_key_with_suspender(
            KeyEvent::new(KeyCode::Right, KeyModifiers::NONE),
            &mut suspender,
        );
        for _ in 0..17 {
            let _ = app.handle_key_with_suspender(
                KeyEvent::new(KeyCode::Down, KeyModifiers::NONE),
                &mut suspender,
            );
        }
        let _ = app.handle_key_with_suspender(
            KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE),
            &mut suspender,
        );

        assert_eq!(suspender.events, vec!["suspend", "restore"]);
    }

    #[test]
    fn resolve_external_editor_prefers_visual_then_editor_then_vi_with_flags() {
        let empty = BTreeMap::new();
        assert_eq!(
            resolve_external_editor_cmd(&empty).unwrap(),
            ("vi".to_owned(), Vec::new())
        );

        let blank_visual = BTreeMap::from([
            ("VISUAL".to_owned(), "   ".to_owned()),
            ("EDITOR".to_owned(), "\"my editor\" --wait".to_owned()),
        ]);
        assert_eq!(
            resolve_external_editor_cmd(&blank_visual).unwrap(),
            ("my editor".to_owned(), vec!["--wait".to_owned()])
        );

        let both = BTreeMap::from([
            ("VISUAL".to_owned(), "code --wait -n".to_owned()),
            ("EDITOR".to_owned(), "vim".to_owned()),
        ]);
        assert_eq!(
            resolve_external_editor_cmd(&both).unwrap(),
            (
                "code".to_owned(),
                vec!["--wait".to_owned(), "-n".to_owned()]
            )
        );
    }
}
