//! `ratatui` rendering for the three-column manifest TUI and modal overlays.

use std::fmt::Write as _;

use ma_core::manifest::{AgentManifest, FlowManifest, StepKind, TriggerManifest};
use ma_core::validate::ValidationMode;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};

use crate::cli::manifest::{DiagnosticSeverity, ManifestSlot};
use crate::cli::manifest_tui::meta::{
    agent_field_applicability, concurrency_row_target, format_compact_hint,
    format_compact_hint_with_allowed, limits_row_target, lookup_field_meta, new_agent_focus_target,
    new_flow_focus_target, new_trigger_focus_target, secret_slot_focus_target, step_row_target,
    trigger_field_applicability, workspace_field_applicability, workspace_row_target,
};
use crate::cli::manifest_tui::modals::{
    AgentConsultsModal, CLI_PROFILES, ChoicePickerModal, ConcurrencyModal, ConfirmDeleteModal,
    FieldTarget, FlowConsultationsModal, FlowStepsModal, FlowTriggersModal, LimitsModal,
    MapPairForm, Modal, MultiPickerModal, MultilineKind, MultilineModal, NewAgentForm, NewFlowForm,
    NewTriggerForm, OUTPUT_MODES, SecretSlotForm, SecretSlotsModal, StepEditorModal,
    StringMapModal, TRIGGER_CONNECTORS, TRIGGER_MODES, TextEditModal, ValidationDetailModal,
    WorkspaceModal, approval_str, backoff_str, cli_profile_str, conflict_str,
    inherit_workspace_str, output_mode_str, step_kind_str, trigger_mode_str,
};
use crate::cli::manifest_tui::{ManifestKind, ManifestTuiApp, Pane};

/// Row height for the top header and bottom status bar (1 content line + 2 border rows).
const BAR_HEIGHT: u16 = 3;
/// Column split percentages for the 3-pane desktop layout (lists | editor | inspector+validation).
const LISTS_COL_PERCENT: u16 = 30;
const EDITOR_COL_PERCENT: u16 = 36;
const RIGHT_COL_PERCENT: u16 = 34;
/// Vertical percentage splits for the three stacked bundle list panels (Triggers | Agents | Flows).
const LIST_TRIGGERS_PERCENT: u16 = 33;
const LIST_AGENTS_PERCENT: u16 = 34;
const LIST_FLOWS_PERCENT: u16 = 33;
/// Visible text lines per page inside the multiline schema/prompt modal.
const MULTILINE_PAGE_ROWS: usize = 20;
/// Minimum rows kept for the selectable list above the modal hint strip.
const LIST_MODAL_MIN_ROWS: u16 = 3;
/// Minimum and maximum rows reserved for wrapped compact field hints inside list modals.
const MODAL_HINT_MIN_ROWS: usize = 2;
const MODAL_HINT_MAX_ROWS: usize = 4;
const MODAL_HINT_MAX_ROWS_U16: u16 = 4;
/// Centered dialog dimensions (`width%`, `height%`) tuned to keep surrounding context visible.
const MODAL_COMPACT: (u16, u16) = (60, 32);
const MODAL_FORM: (u16, u16) = (70, 46);
const MODAL_LIST: (u16, u16) = (76, 58);
const MODAL_WIDE: (u16, u16) = (82, 72);

pub(crate) fn render_app(app: &ManifestTuiApp<'_>, frame: &mut Frame<'_>) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(BAR_HEIGHT),
            Constraint::Min(12),
            Constraint::Length(BAR_HEIGHT),
        ])
        .split(frame.area());

    render_header(app, frame, root[0]);

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(LISTS_COL_PERCENT),
            Constraint::Percentage(EDITOR_COL_PERCENT),
            Constraint::Percentage(RIGHT_COL_PERCENT),
        ])
        .split(root[1]);

    render_lists_column(app, frame, cols[0]);
    render_editor_pane(app, frame, cols[1]);
    render_right_column(app, frame, cols[2]);
    render_footer(app, frame, root[2]);

    for modal in &app.modal_stack {
        render_modal(app, modal, frame);
    }
}

fn render_header(app: &ManifestTuiApp<'_>, frame: &mut Frame<'_>, area: Rect) {
    let mode_span = match app.validation_mode {
        ValidationMode::Strict => Span::styled(
            " [Mode: STRICT] ",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        ValidationMode::Dev => Span::styled(
            " [Mode: DEV] ",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
    };
    let dirty_span = if app.is_dirty() {
        Span::styled(
            "[UNSAVED]",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled("[SAVED]", Style::default().fg(Color::Green))
    };
    let err_count = app.validation.errors.len();
    let warn_count = app.validation.warnings.len();
    let line = Line::from(vec![
        Span::styled(
            format!("micro-agents manifest  {} ", app.session.root_dir.display()),
            Style::default().add_modifier(Modifier::BOLD),
        ),
        mode_span,
        dirty_span,
        Span::raw(format!(
            "  T:{} A:{} F:{}  Errors:{} Warnings:{}",
            app.session.triggers.len(),
            app.session.agents.len(),
            app.session.flows.len(),
            err_count,
            warn_count
        )),
    ]);
    let header =
        Paragraph::new(line).block(Block::default().borders(Borders::ALL).title(" Bundle "));
    frame.render_widget(header, area);
}

fn render_lists_column(app: &ManifestTuiApp<'_>, frame: &mut Frame<'_>, area: Rect) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(LIST_TRIGGERS_PERCENT),
            Constraint::Percentage(LIST_AGENTS_PERCENT),
            Constraint::Percentage(LIST_FLOWS_PERCENT),
        ])
        .split(area);

    render_trigger_list(app, frame, rows[0]);
    render_agent_list(app, frame, rows[1]);
    render_flow_list(app, frame, rows[2]);
}

fn render_trigger_list(app: &ManifestTuiApp<'_>, frame: &mut Frame<'_>, area: Rect) {
    let mut items: Vec<ListItem<'_>> = app
        .session
        .triggers
        .iter()
        .map(|slot| match slot {
            ManifestSlot::Valid(v) => {
                let t = &v.manifest;
                let mut extra = String::new();
                if let Some(sched) = &t.schedule {
                    let _ = write!(extra, " · {sched}");
                } else if !t.events.is_empty() {
                    let _ = write!(extra, " · {} evt", t.events.len());
                } else if !t.repos.is_empty() {
                    let _ = write!(extra, " · {} repo", t.repos.len());
                }
                ListItem::new(format!(
                    "{} ({} · {}{extra})",
                    t.name,
                    t.connector,
                    trigger_mode_str(t.mode)
                ))
            }
            ManifestSlot::Broken(b) => ListItem::new(Line::from(Span::styled(
                format!("[parse error] {}", b.file_name),
                Style::default().fg(Color::Red),
            ))),
        })
        .collect();
    items.push(ListItem::new("[+ New Trigger]"));

    let focused = app.focus == Pane::Triggers;
    let border = pane_border_style(focused);
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(border)
                .title(" [1] Available Triggers "),
        )
        .highlight_style(highlight_style(focused));
    let mut state = ListState::default().with_selected(Some(app.selected_trigger));
    frame.render_stateful_widget(list, area, &mut state);
}

fn render_agent_list(app: &ManifestTuiApp<'_>, frame: &mut Frame<'_>, area: Rect) {
    let mut items: Vec<ListItem<'_>> = app
        .session
        .agents
        .iter()
        .map(|slot| match slot {
            ManifestSlot::Valid(v) => {
                let a = &v.manifest;
                let image_short = compact_image_label(&a.image);
                let secrets_label = if a.secrets.is_empty() {
                    "none".to_owned()
                } else {
                    a.secrets.keys().cloned().collect::<Vec<_>>().join(",")
                };
                ListItem::new(format!(
                    "{}@{} ({} · {} · {} · sec:[{}])",
                    a.name,
                    a.version,
                    cli_profile_str(a.cli.profile),
                    output_mode_str(a.cli.output_mode),
                    image_short,
                    secrets_label
                ))
            }
            ManifestSlot::Broken(b) => ListItem::new(Line::from(Span::styled(
                format!("[parse error] {}", b.file_name),
                Style::default().fg(Color::Red),
            ))),
        })
        .collect();
    items.push(ListItem::new("[+ New Micro Agent]"));

    let focused = app.focus == Pane::Agents;
    let border = pane_border_style(focused);
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(border)
                .title(" [2] Available Micro Agents "),
        )
        .highlight_style(highlight_style(focused));
    let mut state = ListState::default().with_selected(Some(app.selected_agent));
    frame.render_stateful_widget(list, area, &mut state);
}

fn render_flow_list(app: &ManifestTuiApp<'_>, frame: &mut Frame<'_>, area: Rect) {
    let mut items: Vec<ListItem<'_>> = app
        .session
        .flows
        .iter()
        .map(|slot| match slot {
            ManifestSlot::Valid(v) => {
                let f = &v.manifest;
                ListItem::new(format!(
                    "{} ({} trig · {} step)",
                    f.name,
                    f.triggers.len(),
                    f.steps.len()
                ))
            }
            ManifestSlot::Broken(b) => ListItem::new(Line::from(Span::styled(
                format!("[parse error] {}", b.file_name),
                Style::default().fg(Color::Red),
            ))),
        })
        .collect();
    items.push(ListItem::new("[+ New Flow]"));

    let focused = app.focus == Pane::Flows;
    let border = pane_border_style(focused);
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(border)
                .title(" [3] Flows "),
        )
        .highlight_style(highlight_style(focused));
    let mut state = ListState::default().with_selected(Some(app.selected_flow));
    frame.render_stateful_widget(list, area, &mut state);
}

fn render_editor_pane(app: &ManifestTuiApp<'_>, frame: &mut Frame<'_>, area: Rect) {
    let focused = app.focus == Pane::Editor;
    let rows = app.current_editor_rows();
    if rows.is_empty() {
        let kind_label = match app.active_kind {
            ManifestKind::Trigger => "Trigger",
            ManifestKind::Agent => "Micro Agent",
            ManifestKind::Flow => "Flow",
        };
        let empty = Paragraph::new(vec![
            Line::from(format!("No {kind_label} selected.")),
            Line::from(""),
            Line::from("Press 'a' or select [+ New ...] to create one."),
        ])
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(pane_border_style(focused))
                .title(" Editor "),
        );
        frame.render_widget(empty, area);
        return;
    }

    let items: Vec<ListItem<'_>> = rows
        .into_iter()
        .map(|row| ListItem::new(row.display))
        .collect();
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(pane_border_style(focused))
                .title(" Editor (Enter: edit | e: $EDITOR | Space) "),
        )
        .highlight_style(highlight_style(focused));
    let mut state = ListState::default().with_selected(Some(app.selected_editor_row));
    frame.render_stateful_widget(list, area, &mut state);
}

fn render_right_column(app: &ManifestTuiApp<'_>, frame: &mut Frame<'_>, area: Rect) {
    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(area);

    render_inspector(app, frame, split[0]);
    render_validation(app, frame, split[1]);
}

fn render_inspector(app: &ManifestTuiApp<'_>, frame: &mut Frame<'_>, area: Rect) {
    let mut lines = Vec::new();
    let title = if app.focus == Pane::Editor && render_editor_field_inspector(app, &mut lines) {
        " Field Inspector "
    } else {
        render_manifest_summary_inspector(app, &mut lines);
        " Inspector & Runtime "
    };

    let widget = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL).title(title));
    frame.render_widget(widget, area);
}

fn render_editor_field_inspector(app: &ManifestTuiApp<'_>, lines: &mut Vec<Line<'_>>) -> bool {
    let rows = app.current_editor_rows();
    let Some(row) = rows.get(app.selected_editor_row) else {
        return false;
    };
    let Some(target) = row.action.field_target() else {
        lines.push(Line::from(Span::styled(
            row.display.clone(),
            Style::default().add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(""));
        lines.push(Line::from("Press Enter to execute this manifest action."));
        return true;
    };
    let meta = lookup_field_meta(&target);

    lines.push(Line::from(vec![
        Span::styled("Field: ", Style::default().add_modifier(Modifier::BOLD)),
        Span::raw(meta.name),
    ]));
    lines.push(Line::from(format!("Type: {}", meta.value_kind)));
    lines.push(Line::from(format!(
        "Default: {}",
        meta.default_value.unwrap_or("(none)")
    )));
    let allowed_values: Vec<&str> = if app.active_kind == ManifestKind::Trigger
        && target == FieldTarget::TriggerMode
        && matches!(
            app.session.triggers.get(app.selected_trigger),
            Some(ManifestSlot::Valid(v)) if v.manifest.connector == "http"
        ) {
        vec!["push"]
    } else {
        meta.allowed_values.to_vec()
    };
    if !allowed_values.is_empty() {
        lines.push(Line::from(format!(
            "Allowed: {}",
            allowed_values.join(" | ")
        )));
    }
    if let Some(applicability) = current_editor_applicability(app, &target) {
        let style = if applicability.applicable {
            Style::default().fg(Color::Cyan)
        } else {
            Style::default().fg(Color::Yellow)
        };
        lines.push(Line::from(Span::styled(applicability.note, style)));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(meta.description));

    if matches!(
        target,
        FieldTarget::TriggerWebhookCred | FieldTarget::TriggerPollCred | FieldTarget::AgentImage
    ) {
        lines.push(Line::from(""));
        append_runtime_probe_lines(app, lines);
    }
    true
}

fn current_editor_applicability(
    app: &ManifestTuiApp<'_>,
    target: &FieldTarget,
) -> Option<super::meta::FieldApplicability> {
    match app.active_kind {
        ManifestKind::Trigger => match app.session.triggers.get(app.selected_trigger) {
            Some(ManifestSlot::Valid(v)) => trigger_field_applicability(&v.manifest, target),
            _ => None,
        },
        ManifestKind::Agent => match app.session.agents.get(app.selected_agent) {
            Some(ManifestSlot::Valid(v)) => agent_field_applicability(&v.manifest, target),
            _ => None,
        },
        ManifestKind::Flow => None,
    }
}

fn render_manifest_summary_inspector(app: &ManifestTuiApp<'_>, lines: &mut Vec<Line<'_>>) {
    match app.active_kind {
        ManifestKind::Trigger => match app.session.triggers.get(app.selected_trigger) {
            Some(ManifestSlot::Valid(v)) => render_trigger_summary(&v.manifest, lines),
            Some(ManifestSlot::Broken(b)) => {
                lines.push(Line::from(Span::styled(
                    format!("Broken file: {}", b.source_path.display()),
                    Style::default().fg(Color::Red),
                )));
                lines.push(Line::from(b.error.clone()));
                lines.push(Line::from("Actions: [r] Reload from disk | [d] Delete"));
            }
            None => lines.push(Line::from("Select or create a Trigger.")),
        },
        ManifestKind::Agent => match app.session.agents.get(app.selected_agent) {
            Some(ManifestSlot::Valid(v)) => render_agent_summary(&v.manifest, lines),
            Some(ManifestSlot::Broken(b)) => {
                lines.push(Line::from(Span::styled(
                    format!("Broken file: {}", b.source_path.display()),
                    Style::default().fg(Color::Red),
                )));
                lines.push(Line::from(b.error.clone()));
            }
            None => lines.push(Line::from("Select or create a Micro Agent.")),
        },
        ManifestKind::Flow => match app.session.flows.get(app.selected_flow) {
            Some(ManifestSlot::Valid(v)) => render_flow_summary(&v.manifest, lines),
            Some(ManifestSlot::Broken(b)) => {
                lines.push(Line::from(Span::styled(
                    format!("Broken file: {}", b.source_path.display()),
                    Style::default().fg(Color::Red),
                )));
                lines.push(Line::from(b.error.clone()));
            }
            None => lines.push(Line::from("Select or create a Flow.")),
        },
    }

    lines.push(Line::from(""));
    append_runtime_probe_lines(app, lines);
}

fn append_runtime_probe_lines(app: &ManifestTuiApp<'_>, lines: &mut Vec<Line<'_>>) {
    let creds = if app.probe.credential_profiles.is_empty() {
        "(none)".to_owned()
    } else {
        app.probe.credential_profiles.join(", ")
    };
    lines.push(Line::from(format!("Credentials: {creds}")));
    lines.push(Line::from(format!(
        "Local ext4 images: {} ({})",
        app.probe.image_digests.len(),
        app.probe.runtime_dir.join("images").display()
    )));
}

fn render_trigger_summary(t: &TriggerManifest, lines: &mut Vec<Line<'_>>) {
    lines.push(Line::from(format!(
        "Trigger: {} ({} / {})",
        t.name,
        t.connector,
        trigger_mode_str(t.mode)
    )));
    if let Some(sched) = &t.schedule {
        lines.push(Line::from(format!("Schedule: {sched}")));
    }
    if let Some(cred) = &t.webhook_credential {
        lines.push(Line::from(format!("Webhook cred: {cred}")));
    }
    if let Some(cred) = &t.poll_credential {
        lines.push(Line::from(format!("Poll cred: {cred}")));
    }
    if !t.repos.is_empty() {
        lines.push(Line::from(format!("Repos: {}", t.repos.join(", "))));
    }
    if !t.events.is_empty() {
        lines.push(Line::from(format!("Events: {}", t.events.join(", "))));
    }
}

fn render_agent_summary(a: &AgentManifest, lines: &mut Vec<Line<'_>>) {
    lines.push(Line::from(format!(
        "Agent: {}@{} ({} / {})",
        a.name,
        a.version,
        cli_profile_str(a.cli.profile),
        output_mode_str(a.cli.output_mode)
    )));
    lines.push(Line::from(format!("Image: {}", a.image)));
    lines.push(Line::from(format!(
        "Resources: {} vCPU, {} MiB RAM, {} MiB disk, timeout {}",
        a.resources.vcpus,
        a.resources.memory_mib,
        a.resources.scratch_disk_mib,
        humantime::format_duration(a.timeout)
    )));
    if !a.secrets.is_empty() {
        let slots: Vec<&str> = a.secrets.keys().map(String::as_str).collect();
        lines.push(Line::from(format!("Secret slots: {}", slots.join(", "))));
    }
}

fn render_flow_summary(f: &FlowManifest, lines: &mut Vec<Line<'_>>) {
    lines.push(Line::from(format!("Flow: {}", f.name)));
    let trigs: Vec<&str> = f.triggers.iter().map(|t| t.trigger_ref.as_str()).collect();
    lines.push(Line::from(format!(
        "Triggers: {}",
        if trigs.is_empty() {
            "(manual only)".to_owned()
        } else {
            trigs.join(", ")
        }
    )));
    let steps: Vec<String> = f
        .steps
        .iter()
        .map(|s| format!("{}[{}]", s.id, step_kind_str(s.kind)))
        .collect();
    lines.push(Line::from(format!("DAG steps: {}", steps.join(" -> "))));
}

fn render_validation(app: &ManifestTuiApp<'_>, frame: &mut Frame<'_>, area: Rect) {
    let focused = app.focus == Pane::Validation;
    let mut items = Vec::new();
    for diag in app
        .validation
        .errors
        .iter()
        .chain(app.validation.warnings.iter())
    {
        let (tag, color) = match diag.severity {
            DiagnosticSeverity::Error => ("[ERR]", Color::Red),
            DiagnosticSeverity::Warning => ("[WARN]", Color::Yellow),
        };
        items.push(ListItem::new(Line::from(vec![
            Span::styled(
                format!("{tag} "),
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!("[{}] {}: {}", diag.code, diag.path, diag.message)),
        ])));
    }
    if items.is_empty() {
        items.push(ListItem::new(Line::from(Span::styled(
            "All validation checks pass with zero warnings.",
            Style::default().fg(Color::Green),
        ))));
    }

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(pane_border_style(focused))
                .title(format!(
                    " Warnings & Errors (E:{} W:{} | Enter: detail) ",
                    app.validation.errors.len(),
                    app.validation.warnings.len()
                )),
        )
        .highlight_style(highlight_style(focused));
    let selected = (!app.validation.errors.is_empty() || !app.validation.warnings.is_empty())
        .then_some(app.selected_validation);
    let mut state = ListState::default().with_selected(selected);
    frame.render_stateful_widget(list, area, &mut state);
}

fn render_footer(app: &ManifestTuiApp<'_>, frame: &mut Frame<'_>, area: Rect) {
    let text = format!(
        "{} | Keys: 1/2/3/Tab pane | j/k move | Enter edit | a new | d del | m Strict/Dev | s save | q quit",
        app.status_message
    );
    let footer =
        Paragraph::new(text).block(Block::default().borders(Borders::ALL).title(" Status "));
    frame.render_widget(footer, area);
}

fn render_modal(app: &ManifestTuiApp<'_>, modal: &Modal, frame: &mut Frame<'_>) {
    match modal {
        Modal::NewTrigger(form) => render_new_trigger_modal(form, frame),
        Modal::NewAgent(form) => render_new_agent_modal(form, frame),
        Modal::NewFlow(form) => render_new_flow_modal(form, frame),
        Modal::TextEdit(m) => render_text_edit_modal(m, frame),
        Modal::MultilineEdit(m) => render_multiline_modal(m, frame),
        Modal::ChoicePicker(m) => render_choice_picker_modal(m, frame),
        Modal::MultiPicker(m) => render_multi_picker_modal(m, frame),
        Modal::StringMap(m) => render_string_map_modal(m, frame),
        Modal::MapPair(f) => render_map_pair_modal(f, frame),
        Modal::SecretSlots(m) => render_secret_slots_modal(m, frame),
        Modal::SecretSlotForm(f) => render_secret_slot_form_modal(f, frame),
        Modal::AgentConsults(m) => render_agent_consults_modal(m, frame),
        Modal::FlowTriggers(m) => render_flow_triggers_modal(m, frame),
        Modal::FlowConsultations(m) => render_flow_consultations_modal(m, frame),
        Modal::FlowSteps(m) => render_flow_steps_modal(m, frame),
        Modal::StepEditor(m) => render_step_editor_modal(m, frame),
        Modal::WorkspaceEditor(m) => render_workspace_modal(m, frame),
        Modal::ConcurrencyEditor(m) => render_concurrency_modal(m, frame),
        Modal::LimitsEditor(m) => render_limits_modal(m, frame),
        Modal::ValidationDetail(d) => render_validation_detail_modal(d, frame),
        Modal::ConfirmDelete(m) => render_confirm_delete_modal(m, frame),
        Modal::ConfirmSaveWarnings { quit_after_save } => {
            render_confirm_save_warnings_modal(app, *quit_after_save, frame);
        }
        Modal::ConfirmQuitDirty => render_confirm_quit_modal(frame),
    }
}

fn render_new_trigger_modal(form: &NewTriggerForm, frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_FORM.0, MODAL_FORM.1, frame.area());
    frame.render_widget(Clear, area);
    let mark = |i: usize| if form.focus_idx == i { "> " } else { "  " };
    let connector = TRIGGER_CONNECTORS[form.connector_idx];
    let mode_label = if connector == "cron" {
        format!(
            "{} [ignored by cron]",
            trigger_mode_str(TRIGGER_MODES[form.mode_idx])
        )
    } else {
        trigger_mode_str(TRIGGER_MODES[form.mode_idx]).to_owned()
    };
    let mut lines = vec![
        Line::from(format!("{}name:      {}", mark(0), form.name)),
        Line::from(format!("{}connector: < {} >", mark(1), connector)),
        Line::from(format!("{}mode:      < {} >", mark(2), mode_label)),
        Line::from(""),
        Line::from(format!(
            "{}[Create Trigger] (Ctrl+S | Esc: cancel)",
            mark(3)
        )),
    ];
    push_modal_error(&mut lines, form.error.as_deref());
    let hint = new_trigger_focus_target(form.focus_idx).map_or_else(
        || "Create the new Trigger manifest in the current session.".to_owned(),
        |t| {
            let (allowed_override, extra): (Option<&[&str]>, Option<&str>) = match (&t, connector) {
                (FieldTarget::TriggerMode, "http") => (
                    Some(&["push"]),
                    Some("`http` triggers only support `push` webhooks."),
                ),
                (FieldTarget::TriggerMode, "cron") => (
                    None,
                    Some("Ignored at runtime by `cron` (leave as `push`)."),
                ),
                _ => (None, None),
            };
            format_compact_hint_with_allowed(&t, allowed_override, extra)
        },
    );
    push_hint_line(&mut lines, &hint);
    let widget = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" New Trigger "),
    );
    frame.render_widget(widget, area);
}

fn render_new_agent_modal(form: &NewAgentForm, frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_FORM.0, MODAL_FORM.1, frame.area());
    frame.render_widget(Clear, area);
    let mark = |i: usize| if form.focus_idx == i { "> " } else { "  " };
    let mut lines = vec![
        Line::from(format!("{}name:        {}", mark(0), form.name)),
        Line::from(format!("{}version:     {}", mark(1), form.version)),
        Line::from(format!(
            "{}cli.profile: < {} >",
            mark(2),
            cli_profile_str(CLI_PROFILES[form.profile_idx])
        )),
        Line::from(format!(
            "{}output_mode: < {} >",
            mark(3),
            output_mode_str(OUTPUT_MODES[form.output_mode_idx])
        )),
        Line::from(format!(
            "{}image:       {} (Left/Right cycles local images)",
            mark(4),
            form.image
        )),
        Line::from(""),
        Line::from(format!(
            "{}[Create Micro Agent] (Ctrl+S | Esc: cancel)",
            mark(5)
        )),
    ];
    push_modal_error(&mut lines, form.error.as_deref());
    let hint = new_agent_focus_target(form.focus_idx).map_or_else(
        || "Create the new Micro Agent manifest in the current session.".to_owned(),
        |t| format_compact_hint(&t, None),
    );
    push_hint_line(&mut lines, &hint);
    let widget = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" New Micro Agent "),
    );
    frame.render_widget(widget, area);
}

fn render_new_flow_modal(form: &NewFlowForm, frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_FORM.0, MODAL_FORM.1, frame.area());
    frame.render_widget(Clear, area);
    let mark = |i: usize| if form.focus_idx == i { "> " } else { "  " };
    let trig = form
        .trigger_choices
        .get(form.trigger_idx)
        .map_or("(none)", String::as_str);
    let agent = form
        .agent_choices
        .get(form.agent_idx)
        .map_or("(none)", String::as_str);
    let mut lines = vec![
        Line::from(format!("{}name:            {}", mark(0), form.name)),
        Line::from(format!("{}initial trigger: < {} >", mark(1), trig)),
        Line::from(format!("{}initial agent:   < {} >", mark(2), agent)),
        Line::from(""),
        Line::from(format!("{}[Create Flow] (Ctrl+S | Esc: cancel)", mark(3))),
    ];
    push_modal_error(&mut lines, form.error.as_deref());
    let hint = new_flow_focus_target(form.focus_idx).map_or_else(
        || "Create the new Flow manifest in the current session.".to_owned(),
        |t| format_compact_hint(&t, None),
    );
    push_hint_line(&mut lines, &hint);
    let widget = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL).title(" New Flow "));
    frame.render_widget(widget, area);
}

fn render_text_edit_modal(modal: &TextEditModal, frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_FORM.0, MODAL_FORM.1, frame.area());
    frame.render_widget(Clear, area);
    let mut lines = vec![
        Line::from(format!("Value: {}_", modal.buffer)),
        Line::from(""),
        Line::from("Enter / Ctrl+S: apply | Esc: cancel"),
    ];
    push_modal_error(&mut lines, modal.error.as_deref());
    let hint = format_compact_hint(&modal.target, None);
    if !hint.is_empty() {
        push_hint_line(&mut lines, &hint);
    }
    let widget = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" {} ", modal.title)),
    );
    frame.render_widget(widget, area);
}

fn render_multiline_modal(modal: &MultilineModal, frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_WIDE.0, MODAL_WIDE.1, frame.area());
    frame.render_widget(Clear, area);
    let kind_hint = match modal.kind {
        MultilineKind::JsonSchema => "JSON Schema Draft 2020-12",
        MultilineKind::MiniJinja => "MiniJinja prompt_template",
    };
    let mut lines = vec![Line::from(Span::styled(
        format!(
            "{kind_hint} | Line {}:{} | Ctrl+S: save | Ctrl+E: $EDITOR | Esc: cancel",
            modal.row + 1,
            modal.col + 1
        ),
        Style::default().fg(Color::Cyan),
    ))];
    for (idx, line) in modal
        .lines
        .iter()
        .enumerate()
        .skip(modal.scroll)
        .take(MULTILINE_PAGE_ROWS)
    {
        let prefix = if idx == modal.row { ">" } else { " " };
        lines.push(Line::from(format!("{prefix}{:3} | {line}", idx + 1)));
    }
    push_modal_error(&mut lines, modal.error.as_deref());
    let hint = format_compact_hint(&modal.target, None);
    if !hint.is_empty() {
        push_hint_line(&mut lines, &hint);
    }
    let widget = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" {} ", modal.title)),
    );
    frame.render_widget(widget, area);
}

fn render_choice_picker_modal(modal: &ChoicePickerModal, frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_FORM.0, MODAL_FORM.1, frame.area());
    frame.render_widget(Clear, area);
    let mut items: Vec<ListItem<'_>> = modal
        .choices
        .iter()
        .map(|c| ListItem::new(c.as_str()))
        .collect();
    if modal.allow_clear {
        items.push(ListItem::new("[Clear / None]"));
    }
    if modal.allow_custom {
        items.push(ListItem::new("[Enter custom value...]"));
    }
    let allowed_override: Option<Vec<&str>> = (!modal.choices.is_empty()
        && modal.target == FieldTarget::TriggerMode
        && modal.choices.len() == 1)
        .then(|| modal.choices.iter().map(String::as_str).collect());
    let hint = format_compact_hint_with_allowed(&modal.target, allowed_override.as_deref(), None);
    render_list_modal_with_hint(
        frame,
        area,
        &format!(" {} (Enter: select | Esc: cancel) ", modal.title),
        items,
        Some(modal.selected),
        &hint,
    );
}

fn render_multi_picker_modal(modal: &MultiPickerModal, frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_FORM.0, MODAL_FORM.1, frame.area());
    frame.render_widget(Clear, area);
    let items: Vec<ListItem<'_>> = if modal.options.is_empty() {
        vec![ListItem::new("(no options available)")]
    } else {
        modal
            .options
            .iter()
            .map(|opt| {
                let mark = if modal.checked.contains(opt) {
                    "[x]"
                } else {
                    "[ ]"
                };
                ListItem::new(format!("{mark} {opt}"))
            })
            .collect()
    };
    let selected = (!modal.options.is_empty()).then_some(modal.selected);
    let hint = format_compact_hint(&modal.target, None);
    render_list_modal_with_hint(
        frame,
        area,
        &format!(
            " {} (Space: toggle | Enter: apply | Esc: cancel) ",
            modal.title
        ),
        items,
        selected,
        &hint,
    );
}

fn render_string_map_modal(modal: &StringMapModal, frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_LIST.0, MODAL_LIST.1, frame.area());
    frame.render_widget(Clear, area);
    let items: Vec<ListItem<'_>> = if modal.entries.is_empty() {
        vec![ListItem::new("(empty; press 'a' to add)")]
    } else {
        modal
            .entries
            .iter()
            .map(|(k, v)| ListItem::new(format!("{k} = {v}")))
            .collect()
    };
    let selected = (!modal.entries.is_empty()).then_some(modal.selected);
    let hint = format_compact_hint(&modal.target, None);
    render_list_modal_with_hint(
        frame,
        area,
        &format!(
            " {} (a: add | e/Enter: edit | d: delete | Esc: done) ",
            modal.title
        ),
        items,
        selected,
        &hint,
    );
}

fn render_map_pair_modal(form: &MapPairForm, frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_FORM.0, MODAL_FORM.1, frame.area());
    frame.render_widget(Clear, area);
    let mark = |i: usize| if form.focus_idx == i { "> " } else { "  " };
    let mut lines = vec![
        Line::from(format!("{}key:   {}", mark(0), form.key)),
        Line::from(format!("{}value: {}", mark(1), form.value)),
        Line::from(""),
        Line::from(format!(
            "{}[Apply Entry] (Ctrl+S | Left/Right: suggestions | Esc: cancel)",
            mark(2)
        )),
    ];
    push_modal_error(&mut lines, form.error.as_deref());
    let hint = match form.focus_idx {
        0 => format_compact_hint(&FieldTarget::MapPairKey, None),
        1 => format_compact_hint(&FieldTarget::MapPairValue, None),
        _ => "Apply this key/value entry to the map.".to_owned(),
    };
    push_hint_line(&mut lines, &hint);
    let widget = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL).title(" Map Entry "));
    frame.render_widget(widget, area);
}

fn render_secret_slots_modal(modal: &SecretSlotsModal, frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_LIST.0, MODAL_LIST.1, frame.area());
    frame.render_widget(Clear, area);
    let items: Vec<ListItem<'_>> = if modal.entries.is_empty() {
        vec![ListItem::new("(no secret slots; press 'a' to add)")]
    } else {
        modal
            .entries
            .iter()
            .map(|(slot, binding)| ListItem::new(format!("{slot} -> env: {}", binding.env)))
            .collect()
    };
    let selected = (!modal.entries.is_empty()).then_some(modal.selected);
    let hint = format_compact_hint(&FieldTarget::AgentSecrets, None);
    render_list_modal_with_hint(
        frame,
        area,
        " Agent Secret Slots (a: add | e/Enter: edit | d: delete | Esc: done) ",
        items,
        selected,
        &hint,
    );
}

fn render_secret_slot_form_modal(form: &SecretSlotForm, frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_FORM.0, MODAL_FORM.1, frame.area());
    frame.render_widget(Clear, area);
    let mark = |i: usize| if form.focus_idx == i { "> " } else { "  " };
    let mut lines = vec![
        Line::from(format!("{}slot name:     {}", mark(0), form.slot)),
        Line::from(format!("{}guest env var: {}", mark(1), form.env)),
        Line::from(""),
        Line::from(format!("{}[Apply Slot] (Ctrl+S | Esc: cancel)", mark(2))),
    ];
    push_modal_error(&mut lines, form.error.as_deref());
    let hint = secret_slot_focus_target(form.focus_idx).map_or_else(
        || "Apply this secret slot declaration to the Micro Agent.".to_owned(),
        |t| format_compact_hint(&t, None),
    );
    push_hint_line(&mut lines, &hint);
    let widget = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Secret Slot "),
    );
    frame.render_widget(widget, area);
}

fn render_agent_consults_modal(modal: &AgentConsultsModal, frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_LIST.0, MODAL_LIST.1, frame.area());
    frame.render_widget(Clear, area);
    let items: Vec<ListItem<'_>> = if modal.items.is_empty() {
        vec![ListItem::new("(none; press 'a' to add consult target)")]
    } else {
        modal
            .items
            .iter()
            .map(|c| ListItem::new(format!("{} (modes: [{}])", c.agent, c.modes.join(", "))))
            .collect()
    };
    let selected = (!modal.items.is_empty()).then_some(modal.selected);
    let hint = format_compact_hint(&FieldTarget::AgentConsults, None);
    render_list_modal_with_hint(
        frame,
        area,
        " Agent consults (a: add | Enter: pick agent | m: modes | d: del | Esc: done) ",
        items,
        selected,
        &hint,
    );
}

fn render_flow_triggers_modal(modal: &FlowTriggersModal, frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_LIST.0, MODAL_LIST.1, frame.area());
    frame.render_widget(Clear, area);
    let items: Vec<ListItem<'_>> = if modal.items.is_empty() {
        vec![ListItem::new("(no bound triggers; press 'a' to add)")]
    } else {
        modal
            .items
            .iter()
            .map(|t| {
                let filter = t.filter.as_deref().unwrap_or("(no filter)");
                ListItem::new(format!("{}  filter={filter}", t.trigger_ref))
            })
            .collect()
    };
    let selected = (!modal.items.is_empty()).then_some(modal.selected);
    let hint = format_compact_hint(&FieldTarget::FlowTriggers, None);
    render_list_modal_with_hint(
        frame,
        area,
        " Flow Triggers (a: add | Enter: pick trigger | f: filter | d: del | Esc: done) ",
        items,
        selected,
        &hint,
    );
}

fn render_flow_consultations_modal(modal: &FlowConsultationsModal, frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_WIDE.0, MODAL_LIST.1, frame.area());
    frame.render_widget(Clear, area);
    let items: Vec<ListItem<'_>> = if modal.entries.is_empty() {
        vec![ListItem::new(
            "(no consultation bindings; press 'a' to add)",
        )]
    } else {
        modal
            .entries
            .iter()
            .map(|(name, b)| {
                ListItem::new(format!(
                    "{name}: agent={} modes=[{}] inherit={} retries={}",
                    b.agent,
                    b.modes.join(","),
                    inherit_workspace_str(b.inherit_workspace),
                    b.retries
                ))
            })
            .collect()
    };
    let selected = (!modal.entries.is_empty()).then_some(modal.selected);
    let hint = format_compact_hint(&FieldTarget::FlowConsultations, None);
    render_list_modal_with_hint(
        frame,
        area,
        " Flow Consultations (a: add | n: rename | Enter: agent | m: modes | w: ws | t: timeout | r: retries | c: secrets | e: egress | d: del | Esc: done) ",
        items,
        selected,
        &hint,
    );
}

fn render_flow_steps_modal(modal: &FlowStepsModal, frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_WIDE.0, MODAL_LIST.1, frame.area());
    frame.render_widget(Clear, area);
    let items: Vec<ListItem<'_>> = if modal.steps.is_empty() {
        vec![ListItem::new(
            "(no steps; press 'a' for invocation or 'A' for action)",
        )]
    } else {
        modal
            .steps
            .iter()
            .map(|s| {
                let target = match s.kind {
                    StepKind::Invocation => s.agent.as_deref().unwrap_or("(missing agent)"),
                    StepKind::Action => s.connector.as_deref().unwrap_or("(missing connector)"),
                };
                ListItem::new(format!(
                    "{} [{}] -> {} (deps: {})",
                    s.id,
                    step_kind_str(s.kind),
                    target,
                    if s.depends_on.is_empty() {
                        "-".to_owned()
                    } else {
                        s.depends_on.join(",")
                    }
                ))
            })
            .collect()
    };
    let selected = (!modal.steps.is_empty()).then_some(modal.selected);
    let hint = format_compact_hint(&FieldTarget::FlowSteps, None);
    render_list_modal_with_hint(
        frame,
        area,
        " Flow Steps (a: +invocation | A: +action | Enter: edit | [/]: reorder | d: del | Esc: done) ",
        items,
        selected,
        &hint,
    );
}

fn render_step_editor_modal(modal: &StepEditorModal, frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_LIST.0, MODAL_WIDE.1, frame.area());
    frame.render_widget(Clear, area);
    let s = &modal.step;
    let mut rows = vec![
        format!("id: {}", s.id),
        format!("kind: {}", step_kind_str(s.kind)),
        format!("depends_on: [{}]", s.depends_on.join(", ")),
        format!("when: {}", s.when.as_deref().unwrap_or("(none)")),
        format!(
            "retries.max: {}",
            s.retries
                .as_ref()
                .map_or_else(|| "(none)".to_owned(), |r| r.max.to_string())
        ),
        format!(
            "retries.backoff: {}",
            s.retries
                .as_ref()
                .map_or("exponential", |r| backoff_str(r.backoff))
        ),
    ];
    match s.kind {
        StepKind::Invocation => {
            rows.push(format!(
                "agent: {}",
                s.agent.as_deref().unwrap_or("(unset)")
            ));
            rows.push(format!("allow_consult: [{}]", s.allow_consult.join(", ")));
            rows.push(format!("secrets: {} binding(s)", s.secrets.len()));
            rows.push(format!(
                "workspace: {}",
                if s.workspace.is_some() {
                    "configured"
                } else {
                    "(none)"
                }
            ));
            rows.push(format!("inputs: {} CEL field(s)", s.inputs.len()));
        }
        StepKind::Action => {
            rows.push(format!(
                "connector: {}",
                s.connector.as_deref().unwrap_or("(unset)")
            ));
            rows.push(format!(
                "capability: {}",
                s.capability.as_deref().unwrap_or("(none)")
            ));
            rows.push(format!(
                "credential: {}",
                s.credential.as_deref().unwrap_or("(none)")
            ));
            rows.push(format!(
                "credential_by_connector: {} entry(s)",
                s.credential_by_connector.len()
            ));
            rows.push(format!(
                "approval: {}",
                s.approval.map_or("(none)", approval_str)
            ));
            rows.push(format!("target: {} CEL field(s)", s.target.len()));
            rows.push(format!("params: {} CEL field(s)", s.params.len()));
        }
    }
    let items: Vec<ListItem<'_>> = rows.into_iter().map(ListItem::new).collect();
    let hint = step_row_target(s.kind, modal.selected_row).map_or_else(String::new, |t| {
        let extra = (t == FieldTarget::StepRetriesBackoff && s.retries.is_none())
            .then_some("Setting backoff initializes `retries.max = 1`.");
        format_compact_hint(&t, extra)
    });
    render_list_modal_with_hint(
        frame,
        area,
        &format!(" Edit Step '{}' (Enter: edit | Esc: back) ", s.id),
        items,
        Some(modal.selected_row),
        &hint,
    );
}

fn render_workspace_modal(modal: &WorkspaceModal, frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_LIST.0, MODAL_WIDE.1, frame.area());
    frame.render_widget(Clear, area);
    let mut rows = vec![format!(
        "enabled: {}",
        if modal.workspace.is_some() {
            "yes (Enter to disable)"
        } else {
            "no (Enter to enable)"
        }
    )];
    if let Some(ws) = &modal.workspace {
        rows.push(format!(
            "source: {}",
            match ws.source {
                ma_core::manifest::WorkspaceSource::Git => "git",
                ma_core::manifest::WorkspaceSource::LocalPath => "local_path",
            }
        ));
        rows.push(format!(
            "connector: {}",
            ws.connector.as_deref().unwrap_or("(none)")
        ));
        rows.push(format!(
            "credential: {}",
            ws.credential.as_deref().unwrap_or("(none)")
        ));
        rows.push(format!(
            "credential_by_connector: {} entry(s)",
            ws.credential_by_connector.len()
        ));
        rows.push(format!("repo: {}", ws.repo.as_deref().unwrap_or("(none)")));
        rows.push(format!(
            "clone_url: {}",
            ws.clone_url.as_deref().unwrap_or("(none)")
        ));
        rows.push(format!(
            "head_sha: {}",
            ws.head_sha.as_deref().unwrap_or("(none)")
        ));
        rows.push(format!(
            "base_sha: {}",
            ws.base_sha.as_deref().unwrap_or("(none)")
        ));
        rows.push(format!("path: {}", ws.path.as_deref().unwrap_or("(none)")));
        rows.push(format!("mode: {}", ws.mode));
        rows.push(format!(
            "depth: {}",
            ws.depth
                .map_or_else(|| "(none)".to_owned(), |d| d.to_string())
        ));
        rows.push(format!(
            "submodules: {}",
            ws.submodules.as_deref().unwrap_or("(none)")
        ));
        rows.push(format!("lfs: {}", ws.lfs.unwrap_or(false)));
        rows.push(format!("sparse_paths: [{}]", ws.sparse_paths.join(", ")));
    }
    let items: Vec<ListItem<'_>> = rows.into_iter().map(ListItem::new).collect();
    let hint = workspace_row_target(modal.selected_row).map_or_else(String::new, |t| {
        let app_note = workspace_field_applicability(modal.workspace.as_ref(), &t).map(|a| a.note);
        format_compact_hint(&t, app_note.as_deref())
    });
    render_list_modal_with_hint(
        frame,
        area,
        " Step Workspace (Enter: edit/toggle | Esc: back) ",
        items,
        Some(modal.selected_row),
        &hint,
    );
}

fn render_concurrency_modal(modal: &ConcurrencyModal, frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_FORM.0, MODAL_FORM.1, frame.area());
    frame.render_widget(Clear, area);
    let mut rows = vec![format!(
        "enabled: {}",
        if modal.config.is_some() {
            "yes (Enter to disable)"
        } else {
            "no (Enter to enable)"
        }
    )];
    if let Some(cfg) = &modal.config {
        rows.push(format!("group: {}", cfg.group));
        rows.push(format!("on_conflict: {}", conflict_str(cfg.on_conflict)));
    }
    let items: Vec<ListItem<'_>> = rows.into_iter().map(ListItem::new).collect();
    let hint = concurrency_row_target(modal.selected_row)
        .map_or_else(String::new, |t| format_compact_hint(&t, None));
    render_list_modal_with_hint(
        frame,
        area,
        " Flow Concurrency (Enter: edit/toggle | Esc: back) ",
        items,
        Some(modal.selected_row),
        &hint,
    );
}

fn render_limits_modal(modal: &LimitsModal, frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_FORM.0, MODAL_FORM.1, frame.area());
    frame.render_widget(Clear, area);
    let mut rows = vec![format!(
        "enabled: {}",
        if modal.limits.is_some() {
            "yes (Enter to disable)"
        } else {
            "no (Enter to enable)"
        }
    )];
    if let Some(lim) = &modal.limits {
        rows.push(format!("max_depth: {}", lim.max_depth));
        rows.push(format!("max_per_invocation: {}", lim.max_per_invocation));
        rows.push(format!(
            "max_concurrent_per_invocation: {}",
            lim.max_concurrent_per_invocation
        ));
        rows.push(format!("max_per_flow_run: {}", lim.max_per_flow_run));
    }
    let items: Vec<ListItem<'_>> = rows.into_iter().map(ListItem::new).collect();
    let hint = limits_row_target(modal.selected_row)
        .map_or_else(String::new, |t| format_compact_hint(&t, None));
    render_list_modal_with_hint(
        frame,
        area,
        " Consultation Limits (Enter: edit/toggle | Esc: back) ",
        items,
        Some(modal.selected_row),
        &hint,
    );
}

fn render_validation_detail_modal(modal: &ValidationDetailModal, frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_WIDE.0, MODAL_LIST.1, frame.area());
    frame.render_widget(Clear, area);
    let diag = &modal.diagnostic;
    let (severity_label, severity_color) = match diag.severity {
        DiagnosticSeverity::Error => ("ERROR", Color::Red),
        DiagnosticSeverity::Warning => ("WARNING", Color::Yellow),
    };
    let lines = vec![
        Line::from(vec![
            Span::styled("Severity: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled(
                severity_label,
                Style::default()
                    .fg(severity_color)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Code:     ", Style::default().add_modifier(Modifier::BOLD)),
            Span::raw(diag.code.as_str()),
        ]),
        Line::from(vec![
            Span::styled("Path:     ", Style::default().add_modifier(Modifier::BOLD)),
            Span::raw(diag.path.as_str()),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "Message:",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from(diag.message.as_str()),
    ];
    let title = if modal.scroll > 0 {
        format!(
            " Validation Diagnostic (line +{} | j/k: scroll | Esc/Enter: close) ",
            modal.scroll
        )
    } else {
        " Validation Diagnostic (j/k: scroll | Esc/Enter: close) ".to_owned()
    };
    let widget = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .scroll((modal.scroll, 0))
        .block(Block::default().borders(Borders::ALL).title(title));
    frame.render_widget(widget, area);
}

fn render_confirm_delete_modal(modal: &ConfirmDeleteModal, frame: &mut Frame<'_>) {
    let area = centered_rect(MODAL_COMPACT.0, MODAL_COMPACT.1, frame.area());
    frame.render_widget(Clear, area);
    let lines = vec![
        Line::from(format!("Delete {}?", modal.label)),
        Line::from(""),
        Line::from("[y/Enter] Confirm Delete   [n/Esc] Cancel"),
    ];
    let widget = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Confirm Delete "),
    );
    frame.render_widget(widget, area);
}

fn render_confirm_save_warnings_modal(
    app: &ManifestTuiApp<'_>,
    quit_after_save: bool,
    frame: &mut Frame<'_>,
) {
    let area = centered_rect(MODAL_LIST.0, MODAL_LIST.1, frame.area());
    frame.render_widget(Clear, area);
    let mut lines = vec![
        Line::from(Span::styled(
            if quit_after_save {
                "Confirm Save & Quit with Warnings"
            } else {
                "Confirm Save with Warnings"
            },
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
    ];
    for w in &app.validation.warnings {
        lines.push(Line::from(format!(
            "- [{}] {}: {}",
            w.code, w.path, w.message
        )));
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
    let area = centered_rect(MODAL_COMPACT.0, MODAL_COMPACT.1, frame.area());
    frame.render_widget(Clear, area);
    let lines = vec![
        Line::from("You have unsaved changes to the Manifest Bundle."),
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

fn compact_image_label(image: &str) -> String {
    if let Some((repo, digest)) = image.rsplit_once("@sha256:") {
        let short_repo = repo.rsplit('/').next().unwrap_or(repo);
        let short_hash: String = digest.chars().take(8).collect();
        return format!("{short_repo}@sha256:{short_hash}…");
    }
    image.rsplit('/').next().unwrap_or(image).to_owned()
}

fn push_modal_error(lines: &mut Vec<Line<'_>>, err: Option<&str>) {
    if let Some(msg) = err {
        lines.push(Line::from(Span::styled(
            format!("Error: {msg}"),
            Style::default().fg(Color::Red),
        )));
    }
}

fn push_hint_line(lines: &mut Vec<Line<'_>>, hint: &str) {
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!("Hint: {hint}"),
        Style::default().fg(Color::Cyan),
    )));
}

fn render_list_modal_with_hint(
    frame: &mut Frame<'_>,
    area: Rect,
    title: &str,
    items: Vec<ListItem<'_>>,
    selected: Option<usize>,
    hint: &str,
) {
    let block = Block::default().borders(Borders::ALL).title(title);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let hint_text = format!("Hint: {hint}");
    let width = usize::from(inner.width.max(1));
    let hint_rows = u16::try_from(
        hint_text
            .chars()
            .count()
            .div_ceil(width)
            .clamp(MODAL_HINT_MIN_ROWS, MODAL_HINT_MAX_ROWS),
    )
    .unwrap_or(MODAL_HINT_MAX_ROWS_U16);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(LIST_MODAL_MIN_ROWS),
            Constraint::Length(hint_rows),
        ])
        .split(inner);

    let list = List::new(items).highlight_style(highlight_style(true));
    let mut state = ListState::default().with_selected(selected);
    frame.render_stateful_widget(list, chunks[0], &mut state);

    let hint_widget = Paragraph::new(Line::from(Span::styled(
        hint_text,
        Style::default().fg(Color::Cyan),
    )))
    .wrap(Wrap { trim: false });
    frame.render_widget(hint_widget, chunks[1]);
}

fn pane_border_style(focused: bool) -> Style {
    if focused {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default()
    }
}

fn highlight_style(focused: bool) -> Style {
    if focused {
        Style::default()
            .bg(Color::Blue)
            .fg(Color::White)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().add_modifier(Modifier::BOLD)
    }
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
