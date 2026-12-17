//! Interactive `ratatui` terminal UI for `micro-agents config` / `micro-agents config edit`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Debug, Formatter};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ma_core::config::{
    ConfigFieldMeta, ConfigOverrides, ConfigSection, ConfigValueKind, OperatorRole,
    OperatorTokenConfig, RuntimeConfig, credential_profile_variants, lookup_config_field,
    runtime_config_metadata,
};
use ratatui::backend::{Backend, CrosstermBackend};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use toml_edit::{DocumentMut, Item};

use crate::cli::config::{
    ConfigEntryDetails, ConfigEnvironment, ConfigRunOptions, ConfigValidationOutcome,
    ConfigWarning, atomic_write_config, build_cli_overrides, credential_kind_name, doc_get_item,
    doc_remove_key, doc_set_item, format_json_compact, inspect_single_entry,
    operator_tokens_to_toml_item, parse_credential_profile_item, parse_string_list_vec,
    parse_string_map_btree, parse_toml_document, parse_value_for_kind, validate_document_text,
};
use crate::cli::context::CliError;

/// Terminal input poll interval; short enough for responsive keys without idle CPU spin.
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const ADD_CREDENTIAL_LABEL: &str = "[+ Add Credential Profile]";
const OPERATOR_ROLES: [OperatorRole; 4] = [
    OperatorRole::Admin,
    OperatorRole::Operator,
    OperatorRole::Ingest,
    OperatorRole::ReadOnly,
];

/// Credential modal row index for the profile name input.
const CRED_ROW_NAME: usize = 0;
/// Credential modal row index for the variant `type` selector.
const CRED_ROW_TYPE: usize = 1;
/// Credential modal row index where variant-specific fields begin (after name and type).
const CRED_FIRST_FIELD_ROW: usize = 2;

/// Fixed terminal column width of the left Sections pane (fits longest section name + borders).
const SECTIONS_PANE_WIDTH: u16 = 24;
/// Width percentage allocated to the middle section-items list pane.
const ITEMS_PANE_PERCENT: u16 = 34;
/// Minimum terminal column width reserved for the right Inspector + Validation column.
const RIGHT_PANE_MIN_WIDTH: u16 = 30;
/// Terminal row height for top header and bottom status bars (1 content line + 2 border rows).
const BAR_HEIGHT: u16 = 3;
/// Minimum terminal row height for the main three-column body area.
const BODY_MIN_HEIGHT: u16 = 10;
/// Height percentage of the right column given to the Inspector pane (remainder goes to Validation).
const INSPECTOR_HEIGHT_PERCENT: u16 = 60;
const VALIDATION_HEIGHT_PERCENT: u16 = 40;
/// Initial transient status text shown inside the Status footer box.
const INITIAL_STATUS_MESSAGE: &str = "Ready";
/// Left-aligned title on the footer Status block border.
const STATUS_BLOCK_TITLE: &str = " Status ";
/// Persistent keybinding hints shown right-aligned on the footer Status block border.
const FOOTER_KEYBINDING_HINTS: &str =
    "Tab: switch pane | Enter: edit | u: unset | s: save | r: discard | q: quit";
/// Minimum border columns between the left `" Status "` title and the right-aligned hints.
const FOOTER_TITLE_MIN_GAP: usize = 1;
/// Minimum truncated hint length (3 hint characters plus `…`) before hiding hints; shorter stubs add border noise without identifying a key.
const MIN_TRUNCATED_HINT_CHARS: usize = 4;
/// Horizontal columns consumed by the left and right box border lines (`┌`/`┐`).
const BORDER_HORIZONTAL_COLS: u16 = 2;
/// Leading and trailing single-space padding wrapping a border title, matching `" Status "`.
const TITLE_PADDING_COLS: usize = 2;

/// Centered modal dimensions (`width_percent`, `height_percent`) sized per dialog density.
const MODAL_TEXT_EDIT: (u16, u16) = (70, 35);
const MODAL_CHOICE_PICKER: (u16, u16) = (50, 40);
const MODAL_CREDENTIAL_FORM: (u16, u16) = (78, 70);
const MODAL_TOKEN_LIST: (u16, u16) = (78, 68);
const MODAL_CONFIRM_DESTRUCTIVE: (u16, u16) = (72, 48);
const MODAL_CONFIRM_QUIT: (u16, u16) = (58, 30);

/// Result of handling a single key event in [`ConfigTuiApp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiControlFlow {
    /// Keep running the event loop.
    Continue,
    /// Exit the TUI cleanly.
    Quit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FocusPane {
    Sections,
    Items,
}

#[derive(Debug, Clone)]
enum SectionItem {
    Field(&'static ConfigFieldMeta),
    Credential(String),
    AddCredential,
}

#[derive(Debug, Clone)]
enum ActiveModal {
    None,
    TextEdit {
        key: String,
        title: String,
        value_kind: ConfigValueKind,
        buffer: String,
        error: Option<String>,
    },
    ChoicePicker {
        key: String,
        title: String,
        choices: Vec<String>,
        selected: usize,
    },
    CredentialForm(CredentialFormState),
    TokenList(TokenListState),
    ConfirmDestructiveSave {
        warnings: Vec<ConfigWarning>,
    },
    ConfirmQuitDirty,
}

#[derive(Debug, Clone)]
struct CredentialFormState {
    is_new: bool,
    name: String,
    variant_idx: usize,
    field_values: BTreeMap<String, String>,
    focus_idx: usize,
    error: Option<String>,
}

#[derive(Debug, Clone)]
struct TokenListState {
    tokens: Vec<OperatorTokenConfig>,
    selected: usize,
    editing: Option<TokenFormState>,
}

#[derive(Debug, Clone)]
struct TokenFormState {
    edit_idx: Option<usize>,
    name: String,
    role_idx: usize,
    token_sha256: String,
    secret: String,
    focus_idx: usize,
    error: Option<String>,
}

enum SaveCheckResult {
    Blocked,
    NeedsDestructiveConfirm(Vec<ConfigWarning>),
    Ready,
}

/// Interactive `ratatui` state machine for browsing, inspecting, validating, and saving `runtime.toml`.
pub struct ConfigTuiApp<'a> {
    config_path: PathBuf,
    original_doc: DocumentMut,
    working_doc: DocumentMut,
    overrides: ConfigOverrides,
    env: &'a dyn ConfigEnvironment,
    selected_section: usize,
    selected_item: usize,
    focus: FocusPane,
    edited_keys: BTreeSet<String>,
    validation: ConfigValidationOutcome,
    modal: ActiveModal,
    status_message: String,
    saved_any: bool,
}

impl Debug for ConfigTuiApp<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigTuiApp")
            .field("config_path", &self.config_path)
            .field("selected_section", &self.selected_section)
            .field("selected_item", &self.selected_item)
            .field("focus", &self.focus)
            .field("edited_keys", &self.edited_keys)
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

/// Launches the interactive `ratatui` TUI on the active terminal.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `1` on terminal/file I/O errors or `2` if `runtime.toml`
/// cannot be parsed initially.
pub fn run_interactive_tui(
    config_path: &Path,
    opts: &ConfigRunOptions<'_>,
    env: &dyn ConfigEnvironment,
) -> Result<String, CliError> {
    let raw_toml = crate::cli::config::read_existing_config(config_path)?;
    let mut app = ConfigTuiApp::new(config_path.to_path_buf(), &raw_toml, opts, env)?;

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
        Ok(format!("Updated {}", config_path.display()))
    } else {
        Ok(format!(
            "Closed config editor without saving ({})",
            config_path.display()
        ))
    }
}

fn run_event_loop<B: Backend>(
    terminal: &mut Terminal<B>,
    app: &mut ConfigTuiApp<'_>,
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
            && app.handle_key(key_event) == TuiControlFlow::Quit
        {
            return Ok(());
        }
    }
}

impl<'a> ConfigTuiApp<'a> {
    /// Creates a new [`ConfigTuiApp`] from an existing `runtime.toml` document and environment.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::validation`] if `raw_toml` has invalid TOML syntax.
    pub fn new(
        config_path: PathBuf,
        raw_toml: &str,
        opts: &ConfigRunOptions<'_>,
        env: &'a dyn ConfigEnvironment,
    ) -> Result<Self, CliError> {
        let original_doc = parse_toml_document(raw_toml)?;
        let working_doc = original_doc.clone();
        let overrides = build_cli_overrides(opts);
        let validation = validate_document_text(
            &original_doc,
            &working_doc.to_string(),
            &[],
            &overrides,
            env,
        );

        Ok(Self {
            config_path,
            original_doc,
            working_doc,
            overrides,
            env,
            selected_section: 0,
            selected_item: 0,
            focus: FocusPane::Sections,
            edited_keys: BTreeSet::new(),
            validation,
            modal: ActiveModal::None,
            status_message: INITIAL_STATUS_MESSAGE.to_owned(),
            saved_any: false,
        })
    }

    /// Returns `true` when the working buffer differs from the last saved `runtime.toml`.
    #[must_use]
    pub fn is_dirty(&self) -> bool {
        self.working_doc.to_string() != self.original_doc.to_string()
    }

    /// Handles a single key press and returns whether the TUI should continue or exit.
    pub fn handle_key(&mut self, key: KeyEvent) -> TuiControlFlow {
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return TuiControlFlow::Quit;
        }

        if !matches!(self.modal, ActiveModal::None) {
            return self.handle_modal_key(key);
        }

        match key.code {
            KeyCode::Char('q') => {
                if self.is_dirty() {
                    self.modal = ActiveModal::ConfirmQuitDirty;
                } else {
                    return TuiControlFlow::Quit;
                }
            }
            KeyCode::Char('s') => self.try_save(),
            KeyCode::Char('r') => self.discard_changes(),
            KeyCode::Tab | KeyCode::BackTab => self.toggle_focus(),
            KeyCode::Left | KeyCode::Char('h') => self.focus = FocusPane::Sections,
            KeyCode::Right | KeyCode::Char('l') => self.focus = FocusPane::Items,
            KeyCode::Up | KeyCode::Char('k') => self.move_selection(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_selection(1),
            KeyCode::Enter => self.activate_selected(),
            KeyCode::Char(' ') => self.quick_cycle_selected(),
            KeyCode::Char('a') => self.open_add_credential_if_applicable(),
            KeyCode::Char('u' | 'd') | KeyCode::Backspace => self.unset_selected(),
            _ => {}
        }
        TuiControlFlow::Continue
    }

    fn toggle_focus(&mut self) {
        self.focus = match self.focus {
            FocusPane::Sections => FocusPane::Items,
            FocusPane::Items => FocusPane::Sections,
        };
    }

    fn move_selection(&mut self, delta: isize) {
        match self.focus {
            FocusPane::Sections => {
                let len = ConfigSection::all().len();
                self.selected_section = shift_index(self.selected_section, len, delta);
                self.selected_item = 0;
            }
            FocusPane::Items => {
                let len = self.current_section_items().len();
                self.selected_item = shift_index(self.selected_item, len, delta);
            }
        }
        self.recompute_validation();
    }

    fn current_section(&self) -> ConfigSection {
        ConfigSection::all()[self.selected_section]
    }

    fn current_section_items(&self) -> Vec<SectionItem> {
        let section = self.current_section();
        if section == ConfigSection::Credentials {
            let mut items: Vec<SectionItem> = self
                .credential_names()
                .into_iter()
                .map(SectionItem::Credential)
                .collect();
            items.push(SectionItem::AddCredential);
            return items;
        }
        runtime_config_metadata()
            .iter()
            .filter(|m| m.section == section)
            .map(SectionItem::Field)
            .collect()
    }

    fn credential_names(&self) -> Vec<String> {
        doc_get_item(&self.working_doc, "credentials")
            .and_then(Item::as_table_like)
            .map(|tbl| tbl.iter().map(|(k, _)| k.to_owned()).collect())
            .unwrap_or_default()
    }

    fn selected_section_item(&self) -> Option<SectionItem> {
        let items = self.current_section_items();
        items.get(self.selected_item).cloned()
    }

    fn selected_entry_details(&self) -> Option<ConfigEntryDetails> {
        let effective = self.effective_or_default();
        let env_vars = self.env.env_vars();
        let item = self.selected_section_item()?;
        let key = match item {
            SectionItem::Field(meta) => meta.key.to_owned(),
            SectionItem::Credential(name) => format!("credentials.{name}"),
            SectionItem::AddCredential => "credentials".to_owned(),
        };
        inspect_single_entry(
            &self.working_doc,
            &effective,
            &key,
            &self.overrides,
            &env_vars,
        )
        .ok()
    }

    fn effective_or_default(&self) -> RuntimeConfig {
        self.validation.effective.clone().unwrap_or_else(|| {
            ma_core::config::load_runtime_config(
                Some(&self.original_doc.to_string()),
                &self.env.env_vars(),
                &self.overrides,
            )
            .unwrap_or_default()
        })
    }

    fn activate_selected(&mut self) {
        if self.focus == FocusPane::Sections {
            self.focus = FocusPane::Items;
            return;
        }
        let Some(item) = self.selected_section_item() else {
            return;
        };
        match item {
            SectionItem::AddCredential => self.open_add_credential(),
            SectionItem::Credential(name) => self.open_edit_credential(&name),
            SectionItem::Field(meta) => self.open_field_editor(meta),
        }
    }

    fn open_add_credential_if_applicable(&mut self) {
        if self.current_section() == ConfigSection::Credentials {
            self.open_add_credential();
        }
    }

    fn open_field_editor(&mut self, meta: &'static ConfigFieldMeta) {
        match meta.value_kind {
            ConfigValueKind::Bool => self.toggle_bool_field(meta.key),
            ConfigValueKind::Enum => {
                let current = self
                    .selected_entry_details()
                    .map_or_else(String::new, |d| format_json_compact(&d.effective));
                let selected = meta
                    .allowed_values
                    .iter()
                    .position(|v| *v == current)
                    .unwrap_or(0);
                self.modal = ActiveModal::ChoicePicker {
                    key: meta.key.to_owned(),
                    title: format!("Select {}", meta.key),
                    choices: meta
                        .allowed_values
                        .iter()
                        .map(|s| (*s).to_owned())
                        .collect(),
                    selected,
                };
            }
            ConfigValueKind::TokenList => {
                let tokens = self.effective_or_default().listeners.operator.tokens;
                self.modal = ActiveModal::TokenList(TokenListState {
                    tokens,
                    selected: 0,
                    editing: None,
                });
            }
            ConfigValueKind::String
            | ConfigValueKind::Path
            | ConfigValueKind::Integer
            | ConfigValueKind::Float
            | ConfigValueKind::Duration
            | ConfigValueKind::StringList => {
                let initial = doc_get_item(&self.working_doc, meta.key).map_or_else(
                    || {
                        self.selected_entry_details()
                            .filter(|d| !d.effective.is_null())
                            .map_or_else(String::new, |d| format_json_compact(&d.effective))
                    },
                    |item| {
                        let json = crate::cli::config::toml_item_to_json(item);
                        format_json_compact(&json)
                    },
                );
                self.modal = ActiveModal::TextEdit {
                    key: meta.key.to_owned(),
                    title: format!("Edit {} ({})", meta.key, meta.value_kind),
                    value_kind: meta.value_kind,
                    buffer: initial,
                    error: None,
                };
            }
            ConfigValueKind::CredentialMap | ConfigValueKind::StringMap => {}
        }
    }

    fn quick_cycle_selected(&mut self) {
        if self.focus != FocusPane::Items {
            return;
        }
        let Some(SectionItem::Field(meta)) = self.selected_section_item() else {
            return;
        };
        if meta.value_kind == ConfigValueKind::Bool {
            self.toggle_bool_field(meta.key);
        } else if meta.value_kind == ConfigValueKind::Enum && !meta.allowed_values.is_empty() {
            let current = self
                .selected_entry_details()
                .map_or_else(String::new, |d| format_json_compact(&d.effective));
            let idx = meta
                .allowed_values
                .iter()
                .position(|v| *v == current)
                .map_or(0, |i| (i + 1) % meta.allowed_values.len());
            let next = meta.allowed_values[idx];
            if let Ok(item) = parse_value_for_kind(ConfigValueKind::Enum, next)
                && doc_set_item(&mut self.working_doc, meta.key, item).is_ok()
            {
                self.edited_keys.insert(meta.key.to_owned());
                self.recompute_validation();
                self.status_message = format!("Set {} = {next}", meta.key);
            }
        }
    }

    fn toggle_bool_field(&mut self, key: &str) {
        let current = doc_get_item(&self.working_doc, key)
            .and_then(Item::as_bool)
            .unwrap_or(false);
        let next = !current;
        if doc_set_item(&mut self.working_doc, key, toml_edit::value(next)).is_ok() {
            self.edited_keys.insert(key.to_owned());
            self.recompute_validation();
            self.status_message = format!("Toggled {key} = {next}");
        }
    }

    fn unset_selected(&mut self) {
        if self.focus != FocusPane::Items {
            return;
        }
        let Some(item) = self.selected_section_item() else {
            return;
        };
        let key = match item {
            SectionItem::Field(meta) => meta.key.to_owned(),
            SectionItem::Credential(name) => format!("credentials.{name}"),
            SectionItem::AddCredential => return,
        };
        if doc_remove_key(&mut self.working_doc, &key) {
            self.edited_keys.insert(key.clone());
            self.clamp_item_selection();
            self.recompute_validation();
            self.status_message = format!("Unset {key}");
        } else {
            self.status_message = format!("{key} is not explicitly set in runtime.toml");
        }
    }

    fn clamp_item_selection(&mut self) {
        let len = self.current_section_items().len();
        if len == 0 {
            self.selected_item = 0;
        } else if self.selected_item >= len {
            self.selected_item = len - 1;
        }
    }

    fn open_add_credential(&mut self) {
        self.modal = ActiveModal::CredentialForm(CredentialFormState {
            is_new: true,
            name: String::new(),
            variant_idx: 0,
            field_values: BTreeMap::new(),
            focus_idx: 0,
            error: None,
        });
    }

    fn open_edit_credential(&mut self, name: &str) {
        let Some(profile) = self.effective_or_default().credentials.get(name).cloned() else {
            return;
        };
        let kind = credential_kind_name(&profile);
        let variant_idx = credential_profile_variants()
            .iter()
            .position(|v| v.kind == kind)
            .unwrap_or(0);
        let mut field_values = BTreeMap::new();
        if let Ok(serde_json::Value::Object(map)) = serde_json::to_value(&profile) {
            for (k, v) in map {
                if k == "type" || v.is_null() {
                    continue;
                }
                let formatted = if let Some(arr) = v.as_array() {
                    arr.iter()
                        .filter_map(|e| e.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                } else {
                    format_json_compact(&v)
                };
                field_values.insert(k, formatted);
            }
        }
        self.modal = ActiveModal::CredentialForm(CredentialFormState {
            is_new: false,
            name: name.to_owned(),
            variant_idx,
            field_values,
            focus_idx: CRED_FIRST_FIELD_ROW,
            error: None,
        });
    }

    fn discard_changes(&mut self) {
        self.working_doc = self.original_doc.clone();
        self.edited_keys.clear();
        self.clamp_item_selection();
        self.recompute_validation();
        "Discarded unsaved changes".clone_into(&mut self.status_message);
    }

    fn prepare_save(&mut self) -> SaveCheckResult {
        self.recompute_validation();
        if !self.validation.errors.is_empty() {
            "Save blocked: resolve validation errors first".clone_into(&mut self.status_message);
            return SaveCheckResult::Blocked;
        }
        let destructive: Vec<ConfigWarning> = self
            .validation
            .warnings
            .iter()
            .filter(|w| w.destructive)
            .cloned()
            .collect();
        if destructive.is_empty() {
            SaveCheckResult::Ready
        } else {
            SaveCheckResult::NeedsDestructiveConfirm(destructive)
        }
    }

    fn try_save(&mut self) {
        match self.prepare_save() {
            SaveCheckResult::Blocked => {}
            SaveCheckResult::NeedsDestructiveConfirm(warnings) => {
                self.modal = ActiveModal::ConfirmDestructiveSave { warnings };
            }
            SaveCheckResult::Ready => {
                let _ = self.commit_save_to_disk();
            }
        }
    }

    fn commit_save_to_disk(&mut self) -> bool {
        let text = self.working_doc.to_string();
        match atomic_write_config(&self.config_path, &text) {
            Ok(()) => {
                self.original_doc = self.working_doc.clone();
                self.edited_keys.clear();
                self.saved_any = true;
                self.recompute_validation();
                self.status_message = format!("Saved {}", self.config_path.display());
                true
            }
            Err(err) => {
                self.status_message = format!("Save failed: {err}");
                false
            }
        }
    }

    fn recompute_validation(&mut self) {
        let mut keys: Vec<&str> = self.edited_keys.iter().map(String::as_str).collect();
        let selected_key = self.selected_section_item().and_then(|item| match item {
            SectionItem::Field(meta) => Some(meta.key),
            _ => None,
        });
        if let Some(sk) = selected_key
            && !keys.contains(&sk)
        {
            keys.push(sk);
        }
        self.validation = validate_document_text(
            &self.original_doc,
            &self.working_doc.to_string(),
            &keys,
            &self.overrides,
            self.env,
        );
    }

    fn handle_modal_key(&mut self, key: KeyEvent) -> TuiControlFlow {
        let mut modal = std::mem::replace(&mut self.modal, ActiveModal::None);
        match &mut modal {
            ActiveModal::TextEdit {
                key: target_key,
                value_kind,
                buffer,
                error,
                ..
            } => {
                if self.handle_text_edit_key(target_key, *value_kind, buffer, error, key) {
                    return TuiControlFlow::Continue;
                }
                self.modal = modal;
            }
            ActiveModal::ChoicePicker {
                key: target_key,
                choices,
                selected,
                ..
            } => {
                if self.handle_choice_picker_key(target_key, choices, selected, key) {
                    return TuiControlFlow::Continue;
                }
                self.modal = modal;
            }
            ActiveModal::CredentialForm(form) => {
                if self.handle_credential_form_key(form, key) {
                    return TuiControlFlow::Continue;
                }
                self.modal = modal;
            }
            ActiveModal::TokenList(mgr) => {
                if self.handle_token_list_key(mgr, key) {
                    return TuiControlFlow::Continue;
                }
                self.modal = modal;
            }
            ActiveModal::ConfirmDestructiveSave { .. } => {
                if self.handle_confirm_destructive_key(key) {
                    return TuiControlFlow::Continue;
                }
                self.modal = modal;
            }
            ActiveModal::ConfirmQuitDirty => return self.handle_confirm_quit_key(modal, key),
            ActiveModal::None => {}
        }
        TuiControlFlow::Continue
    }

    fn handle_text_edit_key(
        &mut self,
        target_key: &str,
        value_kind: ConfigValueKind,
        buffer: &mut String,
        error: &mut Option<String>,
        key: KeyEvent,
    ) -> bool {
        match key.code {
            KeyCode::Esc => return true,
            KeyCode::Enter => match parse_value_for_kind(value_kind, buffer) {
                Ok(item) => {
                    if let Err(err) = doc_set_item(&mut self.working_doc, target_key, item) {
                        *error = Some(err.to_string());
                    } else {
                        self.edited_keys.insert(target_key.to_owned());
                        self.recompute_validation();
                        self.status_message = format!("Updated {target_key}");
                        return true;
                    }
                }
                Err(err) => {
                    *error = Some(err.to_string());
                }
            },
            KeyCode::Backspace => {
                buffer.pop();
                *error = None;
            }
            KeyCode::Char(c) => {
                buffer.push(c);
                *error = None;
            }
            _ => {}
        }
        false
    }

    fn handle_choice_picker_key(
        &mut self,
        target_key: &str,
        choices: &[String],
        selected: &mut usize,
        key: KeyEvent,
    ) -> bool {
        match key.code {
            KeyCode::Esc => return true,
            KeyCode::Up | KeyCode::Char('k') => {
                *selected = shift_index(*selected, choices.len(), -1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                *selected = shift_index(*selected, choices.len(), 1);
            }
            KeyCode::Enter => {
                if let Some(choice) = choices.get(*selected)
                    && let Ok(item) = parse_value_for_kind(ConfigValueKind::Enum, choice)
                    && doc_set_item(&mut self.working_doc, target_key, item).is_ok()
                {
                    self.edited_keys.insert(target_key.to_owned());
                    self.recompute_validation();
                    self.status_message = format!("Set {target_key} = {choice}");
                }
                return true;
            }
            _ => {}
        }
        false
    }

    fn handle_confirm_destructive_key(&mut self, key: KeyEvent) -> bool {
        match key.code {
            KeyCode::Char('y' | 'Y') | KeyCode::Enter => {
                let _ = self.commit_save_to_disk();
                true
            }
            KeyCode::Char('n' | 'N') | KeyCode::Esc => {
                "Save cancelled".clone_into(&mut self.status_message);
                true
            }
            _ => false,
        }
    }

    fn handle_confirm_quit_key(&mut self, modal: ActiveModal, key: KeyEvent) -> TuiControlFlow {
        match key.code {
            KeyCode::Char('s' | 'S') => match self.prepare_save() {
                SaveCheckResult::Blocked => return TuiControlFlow::Continue,
                SaveCheckResult::NeedsDestructiveConfirm(warnings) => {
                    self.modal = ActiveModal::ConfirmDestructiveSave { warnings };
                    return TuiControlFlow::Continue;
                }
                SaveCheckResult::Ready => {
                    if self.commit_save_to_disk() {
                        return TuiControlFlow::Quit;
                    }
                }
            },
            KeyCode::Char('d' | 'D') => return TuiControlFlow::Quit,
            KeyCode::Esc => return TuiControlFlow::Continue,
            _ => self.modal = modal,
        }
        TuiControlFlow::Continue
    }

    fn handle_credential_form_key(
        &mut self,
        form: &mut CredentialFormState,
        key: KeyEvent,
    ) -> bool {
        if key.code == KeyCode::Esc {
            return true;
        }
        let variants = credential_profile_variants();
        let variant = &variants[form.variant_idx];
        let total_rows = 2 + variant.fields.len() + 1; // name, type, fields..., [Apply]
        let apply_idx = total_rows - 1;

        if key.code == KeyCode::Char('s') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return self.submit_credential_form(form);
        }

        match key.code {
            KeyCode::Tab | KeyCode::Down => {
                form.focus_idx = (form.focus_idx + 1) % total_rows;
                if !form.is_new && form.focus_idx == CRED_ROW_NAME {
                    form.focus_idx = CRED_ROW_TYPE;
                }
            }
            KeyCode::BackTab | KeyCode::Up => {
                form.focus_idx = wrap_prev(form.focus_idx, total_rows);
                if !form.is_new && form.focus_idx == CRED_ROW_NAME {
                    form.focus_idx = total_rows - 1;
                }
            }
            KeyCode::Enter if form.focus_idx == apply_idx => {
                return self.submit_credential_form(form);
            }
            KeyCode::Left | KeyCode::Right | KeyCode::Char(' ')
                if form.focus_idx == CRED_ROW_TYPE =>
            {
                let delta = if key.code == KeyCode::Left { -1 } else { 1 };
                form.variant_idx = shift_index(form.variant_idx, variants.len(), delta);
                form.error = None;
            }
            _ => {
                if form.focus_idx == CRED_ROW_NAME && form.is_new {
                    apply_text_key(&mut form.name, key);
                    form.error = None;
                } else if let Some(field_idx) = form.focus_idx.checked_sub(CRED_FIRST_FIELD_ROW)
                    && let Some(sub) = variant.fields.get(field_idx)
                {
                    if !sub.allowed_values.is_empty()
                        && matches!(
                            key.code,
                            KeyCode::Left | KeyCode::Right | KeyCode::Char(' ')
                        )
                    {
                        let current = form.field_values.get(sub.key).map_or("", String::as_str);
                        let delta = if key.code == KeyCode::Left { -1 } else { 1 };
                        let cur_idx = sub
                            .allowed_values
                            .iter()
                            .position(|v| *v == current)
                            .unwrap_or(0);
                        let next_idx = shift_index(cur_idx, sub.allowed_values.len(), delta);
                        form.field_values
                            .insert(sub.key.to_owned(), sub.allowed_values[next_idx].to_owned());
                    } else {
                        let entry = form.field_values.entry(sub.key.to_owned()).or_default();
                        apply_text_key(entry, key);
                    }
                    form.error = None;
                }
            }
        }
        false
    }

    fn submit_credential_form(&mut self, form: &mut CredentialFormState) -> bool {
        let name = form.name.trim();
        if name.is_empty() || name.contains('.') {
            form.error = Some("Profile name must be non-empty and contain no '.'".to_owned());
            return false;
        }
        let variant = &credential_profile_variants()[form.variant_idx];
        let mut obj = serde_json::Map::new();
        obj.insert(
            "type".to_owned(),
            serde_json::Value::String(variant.kind.to_owned()),
        );
        for sub in variant.fields {
            let raw = form.field_values.get(sub.key).map_or("", |s| s.trim());
            if raw.is_empty() {
                if sub.required {
                    form.error = Some(format!("Required field '{}' is missing", sub.key));
                    return false;
                }
                continue;
            }
            let val = match sub.value_kind {
                ConfigValueKind::Integer => match raw.parse::<u64>() {
                    Ok(n) => serde_json::Value::Number(n.into()),
                    Err(err) => {
                        form.error = Some(format!("Invalid integer for '{}': {err}", sub.key));
                        return false;
                    }
                },
                ConfigValueKind::StringList => match parse_string_list_vec(raw) {
                    Ok(items) => serde_json::Value::Array(
                        items.into_iter().map(serde_json::Value::String).collect(),
                    ),
                    Err(err) => {
                        form.error = Some(format!("Invalid list for '{}': {err}", sub.key));
                        return false;
                    }
                },
                ConfigValueKind::StringMap => match parse_string_map_btree(raw) {
                    Ok(m) => serde_json::Value::Object(
                        m.into_iter()
                            .map(|(k, v)| (k, serde_json::Value::String(v)))
                            .collect(),
                    ),
                    Err(err) => {
                        form.error = Some(format!("Invalid map for '{}': {err}", sub.key));
                        return false;
                    }
                },
                _ => {
                    let exact = form.field_values.get(sub.key).cloned().unwrap_or_default();
                    serde_json::Value::String(exact)
                }
            };
            obj.insert(sub.key.to_owned(), val);
        }

        let json_str = serde_json::Value::Object(obj).to_string();
        match parse_credential_profile_item(&json_str) {
            Ok(item) => {
                let dotted = format!("credentials.{name}");
                if let Err(err) = doc_set_item(&mut self.working_doc, &dotted, item) {
                    form.error = Some(err.to_string());
                    return false;
                }
                self.edited_keys.insert(dotted.clone());
                self.recompute_validation();
                self.status_message = format!("Saved credential profile '{dotted}'");
                true
            }
            Err(err) => {
                form.error = Some(err.to_string());
                false
            }
        }
    }

    fn handle_token_list_key(&mut self, list_state: &mut TokenListState, key: KeyEvent) -> bool {
        if let Some(form) = &mut list_state.editing {
            if key.code == KeyCode::Esc {
                list_state.editing = None;
                return false;
            }
            if key.code == KeyCode::Char('s') && key.modifiers.contains(KeyModifiers::CONTROL) {
                return self.commit_token_form(list_state);
            }
            let total_rows = 5; // name, role, token_sha256, secret, [Apply]
            match key.code {
                KeyCode::Tab | KeyCode::Down => form.focus_idx = (form.focus_idx + 1) % total_rows,
                KeyCode::BackTab | KeyCode::Up => {
                    form.focus_idx = wrap_prev(form.focus_idx, total_rows);
                }
                KeyCode::Enter if form.focus_idx == 4 => {
                    return self.commit_token_form(list_state);
                }
                KeyCode::Left | KeyCode::Right | KeyCode::Char(' ') if form.focus_idx == 1 => {
                    let delta = if key.code == KeyCode::Left { -1 } else { 1 };
                    form.role_idx = shift_index(form.role_idx, OPERATOR_ROLES.len(), delta);
                }
                _ => {
                    match form.focus_idx {
                        0 => apply_text_key(&mut form.name, key),
                        2 => apply_text_key(&mut form.token_sha256, key),
                        3 => apply_text_key(&mut form.secret, key),
                        _ => {}
                    }
                    form.error = None;
                }
            }
            return false;
        }

        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => return true,
            KeyCode::Up | KeyCode::Char('k') => {
                list_state.selected = shift_index(list_state.selected, list_state.tokens.len(), -1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                list_state.selected = shift_index(list_state.selected, list_state.tokens.len(), 1);
            }
            KeyCode::Char('a') => {
                list_state.editing = Some(TokenFormState {
                    edit_idx: None,
                    name: String::new(),
                    role_idx: 0,
                    token_sha256: String::new(),
                    secret: String::new(),
                    focus_idx: 0,
                    error: None,
                });
            }
            KeyCode::Char('e') | KeyCode::Enter => {
                if let Some(tok) = list_state.tokens.get(list_state.selected) {
                    let role_idx = OPERATOR_ROLES
                        .iter()
                        .position(|r| *r == tok.role)
                        .unwrap_or(0);
                    list_state.editing = Some(TokenFormState {
                        edit_idx: Some(list_state.selected),
                        name: tok.name.clone(),
                        role_idx,
                        token_sha256: tok.token_sha256.clone().unwrap_or_default(),
                        secret: tok.secret.clone().unwrap_or_default(),
                        focus_idx: 0,
                        error: None,
                    });
                }
            }
            KeyCode::Char('d') | KeyCode::Backspace
                if list_state.selected < list_state.tokens.len() =>
            {
                list_state.tokens.remove(list_state.selected);
                if list_state.selected >= list_state.tokens.len() && !list_state.tokens.is_empty() {
                    list_state.selected = list_state.tokens.len() - 1;
                }
                self.sync_tokens_to_doc(&list_state.tokens);
            }
            _ => {}
        }
        false
    }

    fn commit_token_form(&mut self, list_state: &mut TokenListState) -> bool {
        let Some(form) = &mut list_state.editing else {
            return false;
        };
        let name = form.name.trim().to_owned();
        if name.is_empty() {
            form.error = Some("Token name is required".to_owned());
            return false;
        }
        let sha =
            (!form.token_sha256.trim().is_empty()).then(|| form.token_sha256.trim().to_owned());
        let secret = (!form.secret.trim().is_empty()).then(|| form.secret.trim().to_owned());
        if sha.is_none() && secret.is_none() {
            form.error = Some("Provide either `token_sha256` or `secret` name".to_owned());
            return false;
        }
        let entry = OperatorTokenConfig {
            name,
            role: OPERATOR_ROLES[form.role_idx],
            token_sha256: sha,
            secret,
        };
        if let Some(idx) = form.edit_idx {
            if idx < list_state.tokens.len() {
                list_state.tokens[idx] = entry;
            }
        } else {
            list_state.tokens.push(entry);
            list_state.selected = list_state.tokens.len() - 1;
        }
        list_state.editing = None;
        self.sync_tokens_to_doc(&list_state.tokens);
        false
    }

    fn sync_tokens_to_doc(&mut self, tokens: &[OperatorTokenConfig]) {
        if let Ok(item) = operator_tokens_to_toml_item(tokens)
            && doc_set_item(&mut self.working_doc, "listeners.operator.tokens", item).is_ok()
        {
            self.edited_keys
                .insert("listeners.operator.tokens".to_owned());
            self.recompute_validation();
            self.status_message = format!(
                "Updated listeners.operator.tokens ({} entries)",
                tokens.len()
            );
        }
    }

    /// Renders the full TUI layout and any active modal onto `frame`.
    pub fn render(&self, frame: &mut Frame<'_>) {
        let root = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(BAR_HEIGHT),
                Constraint::Min(BODY_MIN_HEIGHT),
                Constraint::Length(BAR_HEIGHT),
            ])
            .split(frame.area());

        self.render_header(frame, root[0]);

        let columns = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Length(SECTIONS_PANE_WIDTH),
                Constraint::Percentage(ITEMS_PANE_PERCENT),
                Constraint::Min(RIGHT_PANE_MIN_WIDTH),
            ])
            .split(root[1]);

        self.render_sections(frame, columns[0]);
        self.render_items(frame, columns[1]);

        let right_panes = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Percentage(INSPECTOR_HEIGHT_PERCENT),
                Constraint::Percentage(VALIDATION_HEIGHT_PERCENT),
            ])
            .split(columns[2]);

        self.render_inspector(frame, right_panes[0]);
        self.render_validation(frame, right_panes[1]);
        self.render_footer(frame, root[2]);

        match &self.modal {
            ActiveModal::None => {}
            ActiveModal::TextEdit {
                title,
                buffer,
                error,
                ..
            } => render_text_edit_modal(frame, title, buffer, error.as_deref()),
            ActiveModal::ChoicePicker {
                title,
                choices,
                selected,
                ..
            } => render_choice_picker_modal(frame, title, choices, *selected),
            ActiveModal::CredentialForm(form) => render_credential_form_modal(frame, form),
            ActiveModal::TokenList(list_state) => render_token_list_modal(frame, list_state),
            ActiveModal::ConfirmDestructiveSave { warnings } => {
                render_confirm_destructive_modal(frame, warnings);
            }
            ActiveModal::ConfirmQuitDirty => render_confirm_quit_modal(frame),
        }
    }

    fn render_header(&self, frame: &mut Frame<'_>, area: Rect) {
        let dirty_badge = if self.is_dirty() { " [MODIFIED]" } else { "" };
        let title = format!(
            " micro-agents config — {}{dirty_badge} ",
            self.config_path.display()
        );
        let err_count = self.validation.errors.len();
        let warn_count = self.validation.warnings.len();
        let summary = format!("Errors: {err_count} | Warnings: {warn_count}");
        let header = Paragraph::new(summary).block(
            Block::default()
                .borders(Borders::ALL)
                .title(title)
                .border_style(Style::default().fg(Color::Cyan)),
        );
        frame.render_widget(header, area);
    }

    fn render_sections(&self, frame: &mut Frame<'_>, area: Rect) {
        let items: Vec<ListItem<'_>> = ConfigSection::all()
            .iter()
            .map(|sec| ListItem::new(sec.as_str()))
            .collect();
        let border_color = if self.focus == FocusPane::Sections {
            Color::Yellow
        } else {
            Color::DarkGray
        };
        let list = List::new(items)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Sections ")
                    .border_style(Style::default().fg(border_color)),
            )
            .highlight_style(
                Style::default()
                    .bg(Color::Blue)
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            );
        let mut state = ListState::default().with_selected(Some(self.selected_section));
        frame.render_stateful_widget(list, area, &mut state);
    }

    fn render_items(&self, frame: &mut Frame<'_>, area: Rect) {
        let section_items = self.current_section_items();
        let rows: Vec<ListItem<'_>> = section_items
            .iter()
            .map(|item| match item {
                SectionItem::Field(meta) => {
                    let short = meta
                        .key
                        .strip_prefix(&format!("{}.", meta.section.as_str()))
                        .unwrap_or(meta.key);
                    let marker = if self.edited_keys.contains(meta.key) {
                        "*"
                    } else {
                        " "
                    };
                    let val = doc_get_item(&self.working_doc, meta.key).map_or_else(
                        || "(unset)".to_owned(),
                        |it| format_json_compact(&crate::cli::config::toml_item_to_json(it)),
                    );
                    ListItem::new(format!("{marker}{short} = {val}"))
                }
                SectionItem::Credential(name) => {
                    let marker = if self.edited_keys.contains(&format!("credentials.{name}")) {
                        "*"
                    } else {
                        " "
                    };
                    ListItem::new(format!("{marker}[credentials.{name}]"))
                }
                SectionItem::AddCredential => ListItem::new(ADD_CREDENTIAL_LABEL),
            })
            .collect();

        let border_color = if self.focus == FocusPane::Items {
            Color::Yellow
        } else {
            Color::DarkGray
        };
        let list = List::new(rows)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(format!(" {} ", self.current_section()))
                    .border_style(Style::default().fg(border_color)),
            )
            .highlight_style(
                Style::default()
                    .bg(Color::Blue)
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            );
        let selected = (!section_items.is_empty()).then_some(self.selected_item);
        let mut state = ListState::default().with_selected(selected);
        frame.render_stateful_widget(list, area, &mut state);
    }

    fn render_inspector(&self, frame: &mut Frame<'_>, area: Rect) {
        let mut lines = Vec::new();
        if let Some(details) = self.selected_entry_details() {
            lines.push(Line::from(vec![
                Span::styled("Key: ", Style::default().add_modifier(Modifier::BOLD)),
                Span::raw(details.key),
            ]));
            lines.push(Line::from(format!(
                "Configured: {}",
                format_json_compact(&details.configured)
            )));
            lines.push(Line::from(format!(
                "Effective:  {} (source: {})",
                format_json_compact(&details.effective),
                details.source
            )));
            lines.push(Line::from(format!(
                "Default:    {}",
                format_json_compact(&details.default_value)
            )));
            let units = details
                .units
                .as_deref()
                .map_or_else(String::new, |u| format!(" ({u})"));
            lines.push(Line::from(format!(
                "Type:       {}{units}",
                details.value_kind
            )));
            if !details.allowed_values.is_empty() {
                lines.push(Line::from(format!(
                    "Allowed:    {}",
                    details.allowed_values.join(" | ")
                )));
            }
            lines.push(Line::from(format!(
                "restart_required: {} | destructive: {}",
                details.restart_required, details.destructive_on_change
            )));
            if let Some(ev) = details.env_var {
                lines.push(Line::from(format!("Env var:    {ev}")));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(details.description));
            if self.current_section() == ConfigSection::Credentials
                || lookup_config_field("listeners.operator.tokens")
                    .is_some_and(|m| m.key == self.selected_key_name().as_deref().unwrap_or(""))
            {
                lines.push(Line::from(Span::styled(
                    "Note: Raw secret values belong in secrets.enc (`micro-agents secrets set`), never runtime.toml.",
                    Style::default().fg(Color::Yellow),
                )));
            }
        } else {
            lines.push(Line::from(
                "Select an option or press Enter on [+ Add Credential Profile].",
            ));
        }
        let panel = Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL).title(" Inspector "));
        frame.render_widget(panel, area);
    }

    fn selected_key_name(&self) -> Option<String> {
        self.selected_section_item().map(|item| match item {
            SectionItem::Field(m) => m.key.to_owned(),
            SectionItem::Credential(n) => format!("credentials.{n}"),
            SectionItem::AddCredential => "credentials".to_owned(),
        })
    }

    fn render_validation(&self, frame: &mut Frame<'_>, area: Rect) {
        let mut lines = Vec::new();
        for err in &self.validation.errors {
            lines.push(Line::from(Span::styled(
                format!("Error: {err}"),
                Style::default().fg(Color::Red),
            )));
        }
        for warn in &self.validation.warnings {
            let prefix = if warn.destructive {
                "Destructive Warning"
            } else {
                "Warning"
            };
            lines.push(Line::from(Span::styled(
                format!("{prefix}: {}", warn.message),
                Style::default().fg(Color::Yellow),
            )));
        }
        if lines.is_empty() {
            lines.push(Line::from(Span::styled(
                "Valid: no blocking errors or warnings.",
                Style::default().fg(Color::Green),
            )));
        }
        let panel = Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL).title(" Validation "));
        frame.render_widget(panel, area);
    }

    fn render_footer(&self, frame: &mut Frame<'_>, area: Rect) {
        let mut block = Block::default()
            .borders(Borders::ALL)
            .title(Line::from(STATUS_BLOCK_TITLE).left_aligned());
        let inner_border_width = usize::from(area.width.saturating_sub(BORDER_HORIZONTAL_COLS));
        if let Some(hints_title) = format_footer_hints_title(inner_border_width) {
            block = block.title(Line::from(hints_title).right_aligned());
        }
        let footer = Paragraph::new(self.status_message.as_str()).block(block);
        frame.render_widget(footer, area);
    }
}

fn format_footer_hints_title(inner_border_width: usize) -> Option<String> {
    let left_width = STATUS_BLOCK_TITLE.chars().count();
    let available = inner_border_width.saturating_sub(left_width + FOOTER_TITLE_MIN_GAP);
    let max_hint_chars = available.saturating_sub(TITLE_PADDING_COLS);
    if max_hint_chars < MIN_TRUNCATED_HINT_CHARS {
        return None;
    }
    if max_hint_chars >= FOOTER_KEYBINDING_HINTS.chars().count() {
        return Some(format!(" {FOOTER_KEYBINDING_HINTS} "));
    }
    let prefix: String = FOOTER_KEYBINDING_HINTS
        .chars()
        .take(max_hint_chars - 1)
        .collect();
    Some(format!(" {}… ", prefix.trim_end_matches([' ', '|'])))
}

fn render_text_edit_modal(frame: &mut Frame<'_>, title: &str, buffer: &str, error: Option<&str>) {
    let area = centered_rect(MODAL_TEXT_EDIT.0, MODAL_TEXT_EDIT.1, frame.area());
    frame.render_widget(Clear, area);
    let mut lines = vec![
        Line::from(format!("Value: {buffer}_")),
        Line::from(""),
        Line::from("Enter: apply | Esc: cancel"),
    ];
    if let Some(err) = error {
        lines.push(Line::from(Span::styled(
            format!("Error: {err}"),
            Style::default().fg(Color::Red),
        )));
    }
    let widget = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" {title} ")),
    );
    frame.render_widget(widget, area);
}

fn render_choice_picker_modal(
    frame: &mut Frame<'_>,
    title: &str,
    choices: &[String],
    selected: usize,
) {
    let area = centered_rect(MODAL_CHOICE_PICKER.0, MODAL_CHOICE_PICKER.1, frame.area());
    frame.render_widget(Clear, area);
    let items: Vec<ListItem<'_>> = choices.iter().map(|c| ListItem::new(c.as_str())).collect();
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" {title} (Enter: select, Esc: cancel) ")),
        )
        .highlight_style(
            Style::default()
                .bg(Color::Blue)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        );
    let mut state = ListState::default().with_selected(Some(selected));
    frame.render_stateful_widget(list, area, &mut state);
}

fn render_credential_form_modal(frame: &mut Frame<'_>, form: &CredentialFormState) {
    let area = centered_rect(
        MODAL_CREDENTIAL_FORM.0,
        MODAL_CREDENTIAL_FORM.1,
        frame.area(),
    );
    frame.render_widget(Clear, area);
    let variants = credential_profile_variants();
    let variant = &variants[form.variant_idx];

    let mut lines = Vec::new();
    let marker = |idx: usize| if form.focus_idx == idx { "> " } else { "  " };
    lines.push(Line::from(format!(
        "{}name: {}{}",
        marker(0),
        form.name,
        if form.is_new { "" } else { " (locked)" }
    )));
    lines.push(Line::from(format!(
        "{}type: < {} >  (Left/Right/Space to switch)",
        marker(1),
        variant.kind
    )));
    for (idx, sub) in variant.fields.iter().enumerate() {
        let val = form.field_values.get(sub.key).map_or("", String::as_str);
        let req = if sub.required { "*" } else { "" };
        lines.push(Line::from(format!(
            "{}{}{req}: {val}",
            marker(2 + idx),
            sub.key
        )));
    }
    let apply_idx = 2 + variant.fields.len();
    lines.push(Line::from(""));
    lines.push(Line::from(format!(
        "{}[Apply Profile]  (or Ctrl+S | Esc: cancel)",
        marker(apply_idx)
    )));
    lines.push(Line::from(Span::styled(
        "Raw secrets belong in secrets.enc via `micro-agents secrets set`, never runtime.toml.",
        Style::default().fg(Color::Yellow),
    )));
    if let Some(err) = &form.error {
        lines.push(Line::from(Span::styled(
            format!("Error: {err}"),
            Style::default().fg(Color::Red),
        )));
    }

    let title = if form.is_new {
        " Add Credential Profile "
    } else {
        " Edit Credential Profile "
    };
    let widget = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL).title(title));
    frame.render_widget(widget, area);
}

fn render_token_list_modal(frame: &mut Frame<'_>, list_state: &TokenListState) {
    let area = centered_rect(MODAL_TOKEN_LIST.0, MODAL_TOKEN_LIST.1, frame.area());
    frame.render_widget(Clear, area);

    if let Some(form) = &list_state.editing {
        let marker = |idx: usize| if form.focus_idx == idx { "> " } else { "  " };
        let mut lines = vec![
            Line::from(format!("{}name:         {}", marker(0), form.name)),
            Line::from(format!(
                "{}role:         < {} >",
                marker(1),
                OPERATOR_ROLES[form.role_idx]
            )),
            Line::from(format!("{}token_sha256: {}", marker(2), form.token_sha256)),
            Line::from(format!("{}secret:       {}", marker(3), form.secret)),
            Line::from(""),
            Line::from(format!(
                "{}[Apply Token]  (or Ctrl+S | Esc: cancel)",
                marker(4)
            )),
            Line::from(Span::styled(
                "Store raw bearer tokens in secrets.enc (via `secret` name) or store SHA-256 hashes only.",
                Style::default().fg(Color::Yellow),
            )),
        ];
        if let Some(err) = &form.error {
            lines.push(Line::from(Span::styled(
                format!("Error: {err}"),
                Style::default().fg(Color::Red),
            )));
        }
        let widget = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Edit Operator Token "),
        );
        frame.render_widget(widget, area);
        return;
    }

    let items: Vec<ListItem<'_>> = if list_state.tokens.is_empty() {
        vec![ListItem::new("(no tokens configured; press 'a' to add)")]
    } else {
        list_state
            .tokens
            .iter()
            .map(|t| {
                let auth = if t.token_sha256.is_some() {
                    "sha256"
                } else if let Some(sec) = &t.secret {
                    sec.as_str()
                } else {
                    "unset"
                };
                ListItem::new(format!("{}  role={}  auth={auth}", t.name, t.role))
            })
            .collect()
    };
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Operator Tokens (a: add | e/Enter: edit | d: delete | Esc: back) "),
        )
        .highlight_style(
            Style::default()
                .bg(Color::Blue)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        );
    let selected = (!list_state.tokens.is_empty()).then_some(list_state.selected);
    let mut state = ListState::default().with_selected(selected);
    frame.render_stateful_widget(list, area, &mut state);
}

fn render_confirm_destructive_modal(frame: &mut Frame<'_>, warnings: &[ConfigWarning]) {
    let area = centered_rect(
        MODAL_CONFIRM_DESTRUCTIVE.0,
        MODAL_CONFIRM_DESTRUCTIVE.1,
        frame.area(),
    );
    frame.render_widget(Clear, area);
    let mut lines = vec![
        Line::from(Span::styled(
            "Confirm Destructive Configuration Save",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
    ];
    for w in warnings {
        lines.push(Line::from(format!("- {}", w.message)));
    }
    lines.push(Line::from(""));
    lines.push(Line::from("[y/Enter] Confirm Save   [n/Esc] Cancel"));
    let widget = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Confirm Save "),
    );
    frame.render_widget(widget, area);
}

fn render_confirm_quit_modal(frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_CONFIRM_QUIT.0, MODAL_CONFIRM_QUIT.1, frame.area());
    frame.render_widget(Clear, area);
    let lines = vec![
        Line::from("You have unsaved changes to runtime.toml."),
        Line::from(""),
        Line::from("[s] Save & Quit   [d] Discard & Quit   [Esc] Cancel"),
    ];
    let widget = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Unsaved Changes "),
    );
    frame.render_widget(widget, area);
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}

fn apply_text_key(buffer: &mut String, key: KeyEvent) {
    match key.code {
        KeyCode::Backspace => {
            buffer.pop();
        }
        KeyCode::Char(c) => {
            buffer.push(c);
        }
        _ => {}
    }
}

fn shift_index(current: usize, len: usize, delta: isize) -> usize {
    if len == 0 {
        return 0;
    }
    if delta < 0 {
        current.saturating_sub(delta.unsigned_abs())
    } else {
        (current + delta.cast_unsigned()).min(len - 1)
    }
}

fn wrap_prev(current: usize, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    if current == 0 { len - 1 } else { current - 1 }
}
