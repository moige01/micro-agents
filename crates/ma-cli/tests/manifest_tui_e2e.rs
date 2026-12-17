use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ma_cli::cli::config_tui::TuiControlFlow;
use ma_cli::cli::manifest::{
    ManifestEnvironment, probe_runtime_context, serialize_agent_yaml, serialize_flow_yaml,
    serialize_trigger_yaml, starter_agent, starter_flow, starter_trigger,
};
use ma_cli::cli::manifest_tui::ManifestTuiApp;
use ma_core::manifest::{
    CliProfile, FlowStep, FlowTriggerBinding, OutputMode, StepKind, TriggerMode,
    load_bundle_from_dir,
};
use ma_core::validate::{ValidationMode, validate_bundle};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use tempfile::TempDir;

type EditorCallLog = Arc<Mutex<Vec<(String, Vec<String>, PathBuf)>>>;
type EditorHandler = Arc<dyn Fn(&Path) -> Result<(i32, Option<String>), String> + Send + Sync>;

#[derive(Clone, Default)]
struct FakeTuiEnv {
    env_vars: BTreeMap<String, String>,
    editor_calls: EditorCallLog,
    editor_handler: Option<EditorHandler>,
}

impl ManifestEnvironment for FakeTuiEnv {
    fn is_tty(&self) -> bool {
        true
    }

    fn env_vars(&self) -> BTreeMap<String, String> {
        self.env_vars.clone()
    }

    fn run_external_editor(
        &self,
        program: &str,
        args: &[String],
        file_path: &Path,
    ) -> Result<i32, String> {
        self.editor_calls.lock().unwrap().push((
            program.to_owned(),
            args.to_vec(),
            file_path.to_path_buf(),
        ));
        if let Some(handler) = &self.editor_handler {
            let (code, maybe_new_content) = handler(file_path)?;
            if let Some(new_content) = maybe_new_content {
                fs::write(file_path, new_content).map_err(|e| e.to_string())?;
            }
            Ok(code)
        } else {
            Ok(0)
        }
    }
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

fn type_str(app: &mut ManifestTuiApp<'_>, text: &str) {
    for ch in text.chars() {
        let _ = app.handle_key(key(KeyCode::Char(ch)));
    }
}

fn render_text(app: &ManifestTuiApp<'_>) -> String {
    let backend = TestBackend::new(130, 42);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|frame| app.render(frame)).unwrap();
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn make_app<'a>(
    bundle_dir: &Path,
    rt_dir: &Path,
    dev_mode: bool,
    env: &'a FakeTuiEnv,
) -> ManifestTuiApp<'a> {
    let probe = probe_runtime_context(None, Some(rt_dir), &env.env_vars).unwrap();
    ManifestTuiApp::new(bundle_dir.to_path_buf(), dev_mode, probe, env).unwrap()
}

#[test]
fn tui_renders_triggers_agents_flows_runtime_hints_and_validation() {
    let tmp = TempDir::new().unwrap();
    let bundle_dir = tmp.path().join("bundle");
    let rt_dir = tmp.path().join("rt");
    fs::create_dir_all(bundle_dir.join("triggers")).unwrap();
    fs::create_dir_all(bundle_dir.join("agents")).unwrap();
    fs::create_dir_all(bundle_dir.join("flows")).unwrap();
    fs::create_dir_all(rt_dir.join("images")).unwrap();

    let digest = "d".repeat(64);
    fs::write(rt_dir.join("images").join(format!("{digest}.ext4")), b"img").unwrap();
    fs::write(
        rt_dir.join("runtime.toml"),
        format!(
            "schema_version = \"v1\"\nruntime_dir = \"{}\"\n\n[credentials.anthropic]\ntype = \"static_header\"\nsecret = \"anthropic_key\"\nhosts = [\"api.anthropic.com\"]\nheader = \"x-api-key\"\n",
            rt_dir.display()
        ),
    )
    .unwrap();

    let trig = starter_trigger("github-pr", "github", TriggerMode::PushOrPoll);
    let agent = starter_agent(
        "code-reviewer",
        "1.0.0",
        CliProfile::Claude,
        OutputMode::File,
        format!("ghcr.io/acme/reviewer@sha256:{digest}"),
    );
    let mut flow = starter_flow("pr-review");
    flow.triggers.push(FlowTriggerBinding {
        trigger_ref: "github-pr".to_owned(),
        filter: None,
    });
    flow.steps = vec![FlowStep {
        id: "review".to_owned(),
        kind: StepKind::Invocation,
        depends_on: Vec::new(),
        when: None,
        agent: Some("code-reviewer@^1.0".to_owned()),
        retries: None,
        allow_consult: Vec::new(),
        secrets: BTreeMap::new(),
        workspace: None,
        inputs: BTreeMap::new(),
        connector: None,
        capability: None,
        credential_by_connector: BTreeMap::new(),
        credential: None,
        approval: None,
        target: BTreeMap::new(),
        params: BTreeMap::new(),
    }];

    fs::write(
        bundle_dir.join("triggers/github-pr.yaml"),
        serialize_trigger_yaml(&trig).unwrap(),
    )
    .unwrap();
    fs::write(
        bundle_dir.join("agents/code-reviewer.yaml"),
        serialize_agent_yaml(&agent).unwrap(),
    )
    .unwrap();
    fs::write(
        bundle_dir.join("flows/pr-review.yaml"),
        serialize_flow_yaml(&flow).unwrap(),
    )
    .unwrap();

    let env = FakeTuiEnv::default();
    let app = make_app(&bundle_dir, &rt_dir, false, &env);
    let screen = render_text(&app);
    assert!(screen.contains("github-pr"), "{screen}");
    assert!(screen.contains("code-reviewer@1.0.0"), "{screen}");
    assert!(screen.contains("pr-review"), "{screen}");
    assert!(screen.contains("anthropic"), "{screen}");
    assert!(screen.contains("STRICT"), "{screen}");
    assert_eq!(app.validation().errors, Vec::new());
}

#[test]
fn tui_toggles_strict_and_dev_modes_and_gates_save() {
    let tmp = TempDir::new().unwrap();
    let bundle_dir = tmp.path().join("bundle");
    let rt_dir = tmp.path().join("rt");
    fs::create_dir_all(bundle_dir.join("agents")).unwrap();
    fs::create_dir_all(bundle_dir.join("flows")).unwrap();
    fs::create_dir_all(&rt_dir).unwrap();

    let agent = starter_agent(
        "dev-agent",
        "1.0.0",
        CliProfile::Claude,
        OutputMode::File,
        "local/dev-agent:latest",
    );
    let mut flow = starter_flow("dev-flow");
    flow.steps[0].agent = Some("dev-agent@1.0.0".to_owned());

    fs::write(
        bundle_dir.join("agents/dev-agent.yaml"),
        serialize_agent_yaml(&agent).unwrap(),
    )
    .unwrap();
    fs::write(
        bundle_dir.join("flows/dev-flow.yaml"),
        serialize_flow_yaml(&flow).unwrap(),
    )
    .unwrap();

    let env = FakeTuiEnv::default();
    let mut app = make_app(&bundle_dir, &rt_dir, false, &env);
    assert_eq!(app.validation_mode(), ValidationMode::Strict);
    assert!(
        app.validation()
            .errors
            .iter()
            .any(|e| e.code == "unpinned_oci_image")
    );

    // Save blocked in Strict mode
    let _ = app.handle_key(key(KeyCode::Char('s')));
    let screen = render_text(&app);
    assert!(
        screen.contains("blocked") || screen.contains("Error"),
        "{screen}"
    );

    // Toggle to Dev mode (`m`)
    let _ = app.handle_key(key(KeyCode::Char('m')));
    assert_eq!(app.validation_mode(), ValidationMode::Dev);
    assert_eq!(app.validation().errors, Vec::new());
    assert!(
        app.validation()
            .warnings
            .iter()
            .any(|w| w.code == "dev_unpinned_image")
    );
}

#[test]
fn tui_creates_trigger_agent_flow_with_pickers_and_saves_valid_bundle() {
    let tmp = TempDir::new().unwrap();
    let bundle_dir = tmp.path().join("bundle");
    let rt_dir = tmp.path().join("rt");
    fs::create_dir_all(rt_dir.join("images")).unwrap();
    let digest = "e".repeat(64);
    fs::write(rt_dir.join("images").join(format!("{digest}.ext4")), b"img").unwrap();
    fs::write(
        rt_dir.join("runtime.toml"),
        format!(
            "schema_version = \"v1\"\nruntime_dir = \"{}\"\n",
            rt_dir.display()
        ),
    )
    .unwrap();

    let env = FakeTuiEnv::default();
    let mut app = make_app(&bundle_dir, &rt_dir, false, &env);

    // 1. Add Trigger (`a` while focused on Triggers)
    let _ = app.handle_key(key(KeyCode::Char('a')));
    type_str(&mut app, "gh-webhook");
    let _ = app.handle_key(ctrl('s'));

    // 2. Switch to Agents (`2`) and add Micro Agent (`a`)
    let _ = app.handle_key(key(KeyCode::Char('2')));
    let _ = app.handle_key(key(KeyCode::Char('a')));
    type_str(&mut app, "triage-bot");
    let _ = app.handle_key(ctrl('s'));

    // 3. Switch to Flows (`3`) and add Flow (`a`) picking available trigger & agent
    let _ = app.handle_key(key(KeyCode::Char('3')));
    let _ = app.handle_key(key(KeyCode::Char('a')));
    type_str(&mut app, "triage-flow");
    // Move to initial_trigger selector and pick `gh-webhook`
    let _ = app.handle_key(key(KeyCode::Tab));
    let _ = app.handle_key(key(KeyCode::Right));
    // Move to initial_agent selector and pick `triage-bot@1.0.0`
    let _ = app.handle_key(key(KeyCode::Tab));
    let _ = app.handle_key(key(KeyCode::Right));
    let _ = app.handle_key(ctrl('s'));

    // `triage-bot` starts with the discovered pinned image digest -> zero errors!
    assert!(
        app.validation().errors.is_empty(),
        "errors: {:?}",
        app.validation().errors
    );

    // Save (`s`) -> clean save (or warning confirm if any warning)
    let _ = app.handle_key(key(KeyCode::Char('s')));
    if !app.validation().warnings.is_empty() {
        let _ = app.handle_key(key(KeyCode::Char('y')));
    }

    assert!(bundle_dir.join("triggers/gh-webhook.yaml").exists());
    assert!(bundle_dir.join("agents/triage-bot.yaml").exists());
    assert!(bundle_dir.join("flows/triage-flow.yaml").exists());

    let loaded = load_bundle_from_dir(&bundle_dir).unwrap();
    let report = validate_bundle(&loaded, ValidationMode::Strict, None);
    assert!(report.is_valid(), "{report:?}");
}

#[test]
fn tui_handles_broken_yaml_reload_delete_and_dirty_quit_prompt() {
    let tmp = TempDir::new().unwrap();
    let bundle_dir = tmp.path().join("bundle");
    let rt_dir = tmp.path().join("rt");
    fs::create_dir_all(bundle_dir.join("triggers")).unwrap();
    fs::create_dir_all(&rt_dir).unwrap();

    let broken_path = bundle_dir.join("triggers/broken.yaml");
    fs::write(&broken_path, "schema_version: v1\nbad_key: 1\n").unwrap();

    let env = FakeTuiEnv::default();
    let mut app = make_app(&bundle_dir, &rt_dir, false, &env);
    let screen = render_text(&app);
    assert!(screen.contains("[parse error]"), "{screen}");
    assert_ne!(app.validation().errors, Vec::new());

    // Fix on disk and press `r` to reload
    let fixed = starter_trigger("fixed-trig", "http", TriggerMode::Push);
    fs::write(&broken_path, serialize_trigger_yaml(&fixed).unwrap()).unwrap();
    let _ = app.handle_key(key(KeyCode::Char('r')));
    assert!(app.validation().errors.is_empty(), "{:?}", app.validation());

    // Now delete trigger with `d` -> confirm `y`, check dirty quit prompt
    let _ = app.handle_key(key(KeyCode::Char('d')));
    let confirm_screen = render_text(&app);
    assert!(confirm_screen.contains("Delete"), "{confirm_screen}");
    let _ = app.handle_key(key(KeyCode::Char('y')));
    assert!(app.is_dirty());

    // Quit while dirty -> prompt, Esc cancels, `d` discards & quits without deleting file
    assert_eq!(
        app.handle_key(key(KeyCode::Char('q'))),
        TuiControlFlow::Continue
    );
    let quit_screen = render_text(&app);
    assert!(quit_screen.contains("Unsaved"), "{quit_screen}");
    assert_eq!(app.handle_key(key(KeyCode::Esc)), TuiControlFlow::Continue);
    assert_eq!(
        app.handle_key(key(KeyCode::Char('q'))),
        TuiControlFlow::Continue
    );
    assert_eq!(
        app.handle_key(key(KeyCode::Char('d'))),
        TuiControlFlow::Quit
    );
    assert!(broken_path.exists());
}

#[test]
fn tui_edits_multiline_prompt_json_schema_steps_and_confirms_warning_save() {
    let tmp = TempDir::new().unwrap();
    let bundle_dir = tmp.path().join("bundle");
    let rt_dir = tmp.path().join("rt");
    fs::create_dir_all(rt_dir.join("images")).unwrap();
    let digest = "f".repeat(64);
    fs::write(rt_dir.join("images").join(format!("{digest}.ext4")), b"img").unwrap();
    // Deliberately omit runtime.toml so missing_runtime_config warning triggers save confirmation!

    let env = FakeTuiEnv::default();
    let mut app = make_app(&bundle_dir, &rt_dir, false, &env);

    // Create two versions of agent `worker` (1.0.0 and 2.0.0)
    let _ = app.handle_key(key(KeyCode::Char('2')));
    let _ = app.handle_key(key(KeyCode::Char('a')));
    type_str(&mut app, "worker");
    let _ = app.handle_key(ctrl('s'));

    let _ = app.handle_key(key(KeyCode::Char('a')));
    type_str(&mut app, "worker");
    let _ = app.handle_key(key(KeyCode::Tab));
    let _ = app.handle_key(key(KeyCode::Backspace));
    let _ = app.handle_key(key(KeyCode::Backspace));
    let _ = app.handle_key(key(KeyCode::Backspace));
    let _ = app.handle_key(key(KeyCode::Backspace));
    let _ = app.handle_key(key(KeyCode::Backspace));
    type_str(&mut app, "2.0.0");
    let _ = app.handle_key(ctrl('s'));

    // Edit prompt_template on worker@2.0.0 (row 19: prompt_template)
    let _ = app.handle_key(key(KeyCode::Right));
    for _ in 0..19 {
        let _ = app.handle_key(key(KeyCode::Down));
    }
    let _ = app.handle_key(key(KeyCode::Enter));
    let multiline_screen = render_text(&app);
    assert!(multiline_screen.contains("MiniJinja"), "{multiline_screen}");
    // Inject invalid MiniJinja syntax `{{ unclosed`, verify error blocks Ctrl+S
    type_str(&mut app, "{{ ");
    let _ = app.handle_key(ctrl('s'));
    let err_screen = render_text(&app);
    assert!(err_screen.contains("Error:"), "{err_screen}");
    // Close it cleanly with Esc, then edit input_schema (row 17)
    let _ = app.handle_key(key(KeyCode::Esc));
    let _ = app.handle_key(key(KeyCode::Up));
    let _ = app.handle_key(key(KeyCode::Up));
    let _ = app.handle_key(key(KeyCode::Enter));
    let schema_screen = render_text(&app);
    assert!(schema_screen.contains("JSON Schema"), "{schema_screen}");
    let _ = app.handle_key(ctrl('s')); // valid default schema applies

    // Create a Flow (`main-flow`) referencing worker@2.0.0 and edit steps -> add action step
    let _ = app.handle_key(key(KeyCode::Char('3')));
    let _ = app.handle_key(key(KeyCode::Char('a')));
    type_str(&mut app, "main-flow");
    let _ = app.handle_key(key(KeyCode::Tab)); // trigger
    let _ = app.handle_key(key(KeyCode::Tab)); // agent
    let _ = app.handle_key(key(KeyCode::Right));
    let _ = app.handle_key(ctrl('s'));

    // Open steps modal (row 6 in Flow Editor) and add an action step
    let _ = app.handle_key(key(KeyCode::Right));
    for _ in 0..6 {
        let _ = app.handle_key(key(KeyCode::Down));
    }
    let _ = app.handle_key(key(KeyCode::Enter));
    let steps_screen = render_text(&app);
    assert!(steps_screen.contains("Flow Steps"), "{steps_screen}");
    let _ = app.handle_key(key(KeyCode::Esc));

    // Attempt save (`s`) -> warnings exist (missing runtime.toml, orphaned worker@1.0.0) -> Confirm Save modal
    let _ = app.handle_key(key(KeyCode::Char('s')));
    let warn_screen = render_text(&app);
    assert!(warn_screen.contains("Confirm Save"), "{warn_screen}");
    // Cancel with `n` -> nothing written yet
    let _ = app.handle_key(key(KeyCode::Char('n')));
    assert!(!bundle_dir.join("flows/main-flow.yaml").exists());

    // Quit with `q` -> Unsaved Changes -> `s` Save & Quit -> Confirm Save with Warnings -> `y`
    let _ = app.handle_key(key(KeyCode::Char('q')));
    let _ = app.handle_key(key(KeyCode::Char('s')));
    assert_eq!(
        app.handle_key(key(KeyCode::Char('y'))),
        TuiControlFlow::Quit
    );

    assert!(bundle_dir.join("agents/worker-1.0.0.yaml").exists());
    assert!(bundle_dir.join("agents/worker-2.0.0.yaml").exists());
    assert!(bundle_dir.join("flows/main-flow.yaml").exists());
}

#[test]
fn tui_choice_picker_custom_value_updates_agent_image_and_persists() {
    let tmp = TempDir::new().unwrap();
    let bundle_dir = tmp.path().join("bundle");
    let rt_dir = tmp.path().join("rt");
    fs::create_dir_all(&rt_dir).unwrap();

    let agent = starter_agent(
        "custom-img-bot",
        "1.0.0",
        CliProfile::Claude,
        OutputMode::File,
        "local/unpinned:dev",
    );
    let mut flow = starter_flow("custom-flow");
    flow.steps[0].agent = Some("custom-img-bot@1.0.0".to_owned());
    fs::create_dir_all(bundle_dir.join("agents")).unwrap();
    fs::create_dir_all(bundle_dir.join("flows")).unwrap();
    fs::write(
        bundle_dir.join("agents/custom-img-bot.yaml"),
        serialize_agent_yaml(&agent).unwrap(),
    )
    .unwrap();
    fs::write(
        bundle_dir.join("flows/custom-flow.yaml"),
        serialize_flow_yaml(&flow).unwrap(),
    )
    .unwrap();

    let env = FakeTuiEnv::default();
    let mut app = make_app(&bundle_dir, &rt_dir, false, &env);
    // Strict mode initially reports unpinned_oci_image
    assert_ne!(app.validation().errors, Vec::new());

    // Switch to Agents pane, enter Editor, move to row 3 (`image`), open picker -> `[Enter custom value...]`
    let _ = app.handle_key(key(KeyCode::Char('2')));
    let _ = app.handle_key(key(KeyCode::Right));
    for _ in 0..3 {
        let _ = app.handle_key(key(KeyCode::Down));
    }
    let _ = app.handle_key(key(KeyCode::Enter));
    // With 0 local images, index 0 in the picker is `[Enter custom value...]`
    let picker_screen = render_text(&app);
    assert!(
        picker_screen.contains("Enter custom value"),
        "{picker_screen}"
    );
    let _ = app.handle_key(key(KeyCode::Enter));

    let custom_ref = format!("ghcr.io/acme/fixed@sha256:{}", "a".repeat(64));
    type_str(&mut app, &custom_ref);
    let _ = app.handle_key(key(KeyCode::Enter));

    // Must have committed to Agent.image and resolved unpinned_oci_image error!
    assert_eq!(app.validation().errors, Vec::new());
    let updated_screen = render_text(&app);
    assert!(
        updated_screen.contains("fixed@sha256:aaaaaaaa"),
        "{updated_screen}"
    );
}

#[test]
fn tui_inspector_updates_with_field_metadata_and_applicability_notes() {
    let tmp = TempDir::new().unwrap();
    let bundle_dir = tmp.path().join("bundle");
    let rt_dir = tmp.path().join("rt");
    fs::create_dir_all(bundle_dir.join("triggers")).unwrap();
    fs::create_dir_all(bundle_dir.join("agents")).unwrap();
    fs::create_dir_all(bundle_dir.join("flows")).unwrap();
    fs::create_dir_all(&rt_dir).unwrap();

    let trig = starter_trigger("gh-trig", "github", TriggerMode::Push);
    let agent = starter_agent(
        "helper-bot",
        "1.0.0",
        CliProfile::Claude,
        OutputMode::File,
        "local/helper:dev",
    );
    let flow = starter_flow("main-flow");
    fs::write(
        bundle_dir.join("triggers/gh-trig.yaml"),
        serialize_trigger_yaml(&trig).unwrap(),
    )
    .unwrap();
    fs::write(
        bundle_dir.join("agents/helper-bot.yaml"),
        serialize_agent_yaml(&agent).unwrap(),
    )
    .unwrap();
    fs::write(
        bundle_dir.join("flows/main-flow.yaml"),
        serialize_flow_yaml(&flow).unwrap(),
    )
    .unwrap();

    let env = FakeTuiEnv::default();
    let mut app = make_app(&bundle_dir, &rt_dir, true, &env);

    // Focused on list pane: Inspector retains the entity summary
    let list_screen = render_text(&app);
    assert!(list_screen.contains("Trigger: gh-trig"), "{list_screen}");

    // Focus Editor on Trigger: row 0 (`name`), then move to row 2 (`mode`), then row 4 (`poll_credential`)
    let _ = app.handle_key(key(KeyCode::Right));
    let name_screen = render_text(&app);
    assert!(name_screen.contains("Field: name"), "{name_screen}");
    assert!(name_screen.contains("Type:"), "{name_screen}");

    let _ = app.handle_key(key(KeyCode::Down)); // connector
    let conn_screen = render_text(&app);
    assert!(conn_screen.contains("Field: connector"), "{conn_screen}");
    assert!(
        conn_screen.contains("github | gitlab | http | cron"),
        "{conn_screen}"
    );

    let _ = app.handle_key(key(KeyCode::Down)); // mode
    let mode_screen = render_text(&app);
    assert!(mode_screen.contains("Field: mode"), "{mode_screen}");
    assert!(
        mode_screen.contains("push | poll | push_or_poll"),
        "{mode_screen}"
    );

    let _ = app.handle_key(key(KeyCode::Down)); // webhook_credential
    let _ = app.handle_key(key(KeyCode::Down)); // poll_credential -> n/a in push mode
    let poll_screen = render_text(&app);
    assert!(
        poll_screen.contains("Field: poll_credential"),
        "{poll_screen}"
    );
    assert!(
        poll_screen.contains("Not applicable") || poll_screen.contains("push"),
        "{poll_screen}"
    );

    // Switch to Agent Editor -> check `cli.output_mode` default/allowed values
    let _ = app.handle_key(key(KeyCode::Char('2')));
    let _ = app.handle_key(key(KeyCode::Right));
    for _ in 0..9 {
        let _ = app.handle_key(key(KeyCode::Down));
    }
    let out_mode_screen = render_text(&app);
    assert!(
        out_mode_screen.contains("Field: cli.output_mode"),
        "{out_mode_screen}"
    );
    assert!(
        out_mode_screen.contains("file | stdout_json"),
        "{out_mode_screen}"
    );
    assert!(
        out_mode_screen.contains("Default: file"),
        "{out_mode_screen}"
    );

    // Switch to Flow Editor -> check `fail_fast` default/description
    let _ = app.handle_key(key(KeyCode::Char('3')));
    let _ = app.handle_key(key(KeyCode::Right));
    for _ in 0..3 {
        let _ = app.handle_key(key(KeyCode::Down));
    }
    let ff_screen = render_text(&app);
    assert!(ff_screen.contains("Field: fail_fast"), "{ff_screen}");
    assert!(ff_screen.contains("Default: false"), "{ff_screen}");
}

#[test]
fn tui_http_trigger_constrains_mode_to_push_and_warns_on_loaded_non_push() {
    let tmp = TempDir::new().unwrap();
    let bundle_dir = tmp.path().join("bundle");
    let rt_dir = tmp.path().join("rt");
    fs::create_dir_all(bundle_dir.join("triggers")).unwrap();
    fs::create_dir_all(&rt_dir).unwrap();

    // Loaded http trigger with mode: poll -> emits advisory warning
    let bad_http = starter_trigger("hook", "http", TriggerMode::Poll);
    fs::write(
        bundle_dir.join("triggers/hook.yaml"),
        serialize_trigger_yaml(&bad_http).unwrap(),
    )
    .unwrap();

    let env = FakeTuiEnv::default();
    let mut app = make_app(&bundle_dir, &rt_dir, false, &env);
    assert!(
        app.validation()
            .warnings
            .iter()
            .any(|w| w.code == "http_trigger_non_push_mode"),
        "{:?}",
        app.validation().warnings
    );

    // Enter Editor, move to `connector` (row 1), cycle to `cron`, then `github`, `gitlab`, `http`
    let _ = app.handle_key(key(KeyCode::Right));
    let _ = app.handle_key(key(KeyCode::Down)); // connector (currently http)
    let _ = app.handle_key(key(KeyCode::Char(' '))); // -> cron
    let _ = app.handle_key(key(KeyCode::Char(' '))); // -> github
    let _ = app.handle_key(key(KeyCode::Down)); // mode
    let _ = app.handle_key(key(KeyCode::Char(' '))); // -> poll on github
    let _ = app.handle_key(key(KeyCode::Up)); // connector
    let _ = app.handle_key(key(KeyCode::Char(' '))); // -> gitlab
    let _ = app.handle_key(key(KeyCode::Char(' '))); // -> http: must normalize mode -> push!

    assert!(
        !app.validation()
            .warnings
            .iter()
            .any(|w| w.code == "http_trigger_non_push_mode"),
        "switching connector to http must normalize mode to push: {:?}",
        app.validation().warnings
    );

    // Move to `mode` (row 2) on `http` trigger: Space must keep `push`, picker only offers `push`
    let _ = app.handle_key(key(KeyCode::Down));
    let _ = app.handle_key(key(KeyCode::Char(' ')));
    assert!(
        !app.validation()
            .warnings
            .iter()
            .any(|w| w.code == "http_trigger_non_push_mode")
    );
    let _ = app.handle_key(key(KeyCode::Enter));
    let picker_screen = render_text(&app);
    assert!(picker_screen.contains("allowed: push"), "{picker_screen}");
    assert!(
        !picker_screen
            .lines()
            .any(|line| line.contains("│poll ") || line.contains("│push_or_poll")),
        "{picker_screen}"
    );
    let _ = app.handle_key(key(KeyCode::Esc));

    // Editor annotations for `http`: poll_credential / poll_interval / repos / schedule marked n/a
    let http_editor_screen = render_text(&app);
    assert!(
        http_editor_screen.contains("[n/a: http]"),
        "{http_editor_screen}"
    );
}

#[test]
fn tui_cron_trigger_annotates_ignored_fields_in_editor_and_inspector() {
    let tmp = TempDir::new().unwrap();
    let bundle_dir = tmp.path().join("bundle");
    let rt_dir = tmp.path().join("rt");
    fs::create_dir_all(bundle_dir.join("triggers")).unwrap();
    fs::create_dir_all(&rt_dir).unwrap();

    let cron_trig = starter_trigger("nightly", "cron", TriggerMode::Push);
    fs::write(
        bundle_dir.join("triggers/nightly.yaml"),
        serialize_trigger_yaml(&cron_trig).unwrap(),
    )
    .unwrap();

    let env = FakeTuiEnv::default();
    let mut app = make_app(&bundle_dir, &rt_dir, false, &env);
    let _ = app.handle_key(key(KeyCode::Right)); // Editor
    let _ = app.handle_key(key(KeyCode::Down)); // connector
    let _ = app.handle_key(key(KeyCode::Down)); // mode
    let screen = render_text(&app);
    assert!(screen.contains("[ignored by cron]"), "{screen}");
    assert!(screen.contains("[n/a: cron]"), "{screen}");
    assert!(screen.contains("Ignored at runtime"), "{screen}");
}

#[test]
fn tui_nested_modals_render_focused_field_hint_strips() {
    let tmp = TempDir::new().unwrap();
    let bundle_dir = tmp.path().join("bundle");
    let rt_dir = tmp.path().join("rt");
    fs::create_dir_all(bundle_dir.join("flows")).unwrap();
    fs::create_dir_all(&rt_dir).unwrap();

    let flow = starter_flow("f1");
    fs::write(
        bundle_dir.join("flows/f1.yaml"),
        serialize_flow_yaml(&flow).unwrap(),
    )
    .unwrap();

    let env = FakeTuiEnv::default();
    let mut app = make_app(&bundle_dir, &rt_dir, true, &env);

    // 1. NewTriggerForm hint strip
    let _ = app.handle_key(key(KeyCode::Char('a')));
    let new_trig_0 = render_text(&app);
    assert!(new_trig_0.contains("Hint:"), "{new_trig_0}");
    let _ = app.handle_key(key(KeyCode::Tab)); // connector
    let _ = app.handle_key(key(KeyCode::Tab)); // mode
    let new_trig_mode = render_text(&app);
    assert!(new_trig_mode.contains("Hint:"), "{new_trig_mode}");
    let _ = app.handle_key(key(KeyCode::Esc));

    // 2. NewAgentForm hint strip
    let _ = app.handle_key(key(KeyCode::Char('2')));
    let _ = app.handle_key(key(KeyCode::Char('a')));
    let new_agent_screen = render_text(&app);
    assert!(new_agent_screen.contains("Hint:"), "{new_agent_screen}");
    let _ = app.handle_key(key(KeyCode::Esc));

    // 3. Flow modals: ConcurrencyModal, LimitsModal, StepEditorModal, WorkspaceModal
    let _ = app.handle_key(key(KeyCode::Char('3')));
    let _ = app.handle_key(key(KeyCode::Right));
    let _ = app.handle_key(key(KeyCode::Down)); // triggers
    let _ = app.handle_key(key(KeyCode::Down)); // concurrency
    let _ = app.handle_key(key(KeyCode::Enter));
    let conc_screen = render_text(&app);
    assert!(conc_screen.contains("Hint:"), "{conc_screen}");
    let _ = app.handle_key(key(KeyCode::Esc));

    let _ = app.handle_key(key(KeyCode::Down)); // fail_fast
    let _ = app.handle_key(key(KeyCode::Down)); // consultation_limits
    let _ = app.handle_key(key(KeyCode::Enter));
    let limits_screen = render_text(&app);
    assert!(limits_screen.contains("Hint:"), "{limits_screen}");
    let _ = app.handle_key(key(KeyCode::Esc));

    let _ = app.handle_key(key(KeyCode::Down)); // consultations
    let _ = app.handle_key(key(KeyCode::Down)); // steps
    let _ = app.handle_key(key(KeyCode::Enter));
    let _ = app.handle_key(key(KeyCode::Enter)); // StepEditorModal
    let step_screen = render_text(&app);
    assert!(step_screen.contains("Hint:"), "{step_screen}");

    // Open WorkspaceModal (row 9 on invocation step)
    for _ in 0..9 {
        let _ = app.handle_key(key(KeyCode::Down));
    }
    let _ = app.handle_key(key(KeyCode::Enter));
    let ws_screen = render_text(&app);
    assert!(ws_screen.contains("Hint:"), "{ws_screen}");
}

#[test]
fn tui_external_editor_commits_valid_schema_and_handles_noop_or_nonzero_exit() {
    let tmp = TempDir::new().unwrap();
    let bundle_dir = tmp.path().join("bundle");
    let rt_dir = tmp.path().join("rt");
    fs::create_dir_all(bundle_dir.join("agents")).unwrap();
    fs::create_dir_all(&rt_dir).unwrap();

    let agent = starter_agent(
        "schema-bot",
        "1.0.0",
        CliProfile::Claude,
        OutputMode::File,
        "local/schema-bot:dev",
    );
    fs::write(
        bundle_dir.join("agents/schema-bot.yaml"),
        serialize_agent_yaml(&agent).unwrap(),
    )
    .unwrap();

    // 1. Valid edit via $VISUAL (with flags), commits & pretty-prints JSON Schema
    let calls = Arc::new(Mutex::new(Vec::new()));
    let env = FakeTuiEnv {
        env_vars: BTreeMap::from([
            ("VISUAL".to_owned(), "code --wait".to_owned()),
            ("EDITOR".to_owned(), "nano".to_owned()),
        ]),
        editor_calls: Arc::clone(&calls),
        editor_handler: Some(Arc::new(|path| {
            assert_eq!(path.extension().and_then(|e| e.to_str()), Some("json"));
            Ok((
                0,
                Some(
                    r#"{"type":"object","additionalProperties":false,"required":["task"],"properties":{"task":{"type":"string"}}}"#
                        .to_owned(),
                ),
            ))
        })),
    };
    let mut app = make_app(&bundle_dir, &rt_dir, true, &env);
    let _ = app.handle_key(key(KeyCode::Char('2')));
    let _ = app.handle_key(key(KeyCode::Right));
    for _ in 0..17 {
        let _ = app.handle_key(key(KeyCode::Down)); // row 17: input_schema
    }
    let _ = app.handle_key(key(KeyCode::Char('e')));
    let recorded = calls.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].0, "code");
    assert_eq!(recorded[0].1, vec!["--wait".to_owned()]);
    assert!(app.is_dirty());
    // Pressing Enter opens MultilineModal showing pretty-printed committed schema
    let _ = app.handle_key(key(KeyCode::Enter));
    let pretty_screen = render_text(&app);
    assert!(pretty_screen.contains("\"task\""), "{pretty_screen}");
    let _ = app.handle_key(key(KeyCode::Esc));

    // 2. No-op exit leaves field untouched and reports "No changes"
    let noop_env = FakeTuiEnv {
        env_vars: BTreeMap::from([("EDITOR".to_owned(), "vim -f".to_owned())]),
        editor_calls: Arc::new(Mutex::new(Vec::new())),
        editor_handler: Some(Arc::new(|_| Ok((0, None)))),
    };
    let mut app2 = make_app(&bundle_dir, &rt_dir, true, &noop_env);
    let _ = app2.handle_key(key(KeyCode::Char('2')));
    let _ = app2.handle_key(key(KeyCode::Right));
    for _ in 0..18 {
        let _ = app2.handle_key(key(KeyCode::Down)); // row 18: output_schema
    }
    let _ = app2.handle_key(key(KeyCode::Char('e')));
    assert!(!app2.is_dirty());
    let noop_screen = render_text(&app2);
    assert!(noop_screen.contains("No changes"), "{noop_screen}");

    // 3. Non-zero exit keeps field unchanged and surfaces error in status bar
    let fail_env = FakeTuiEnv {
        env_vars: BTreeMap::new(), // falls back to `vi`
        editor_calls: Arc::new(Mutex::new(Vec::new())),
        editor_handler: Some(Arc::new(|_path| Ok((1, Some("{broken".to_owned()))))),
    };
    let mut app3 = make_app(&bundle_dir, &rt_dir, true, &fail_env);
    let _ = app3.handle_key(key(KeyCode::Char('2')));
    let _ = app3.handle_key(key(KeyCode::Right));
    for _ in 0..18 {
        let _ = app3.handle_key(key(KeyCode::Down));
    }
    let _ = app3.handle_key(key(KeyCode::Char('e')));
    assert_eq!(fail_env.editor_calls.lock().unwrap()[0].0, "vi");
    assert!(!app3.is_dirty());
    let fail_screen = render_text(&app3);
    assert!(
        fail_screen.contains("exited with status 1"),
        "{fail_screen}"
    );
}

#[test]
fn tui_external_editor_recovers_invalid_draft_in_multiline_modal() {
    let tmp = TempDir::new().unwrap();
    let bundle_dir = tmp.path().join("bundle");
    let rt_dir = tmp.path().join("rt");
    fs::create_dir_all(bundle_dir.join("agents")).unwrap();
    fs::create_dir_all(&rt_dir).unwrap();

    let mut agent = starter_agent(
        "prompt-bot",
        "1.0.0",
        CliProfile::Claude,
        OutputMode::File,
        "local/prompt-bot:dev",
    );
    "Initial prompt without output file mention.".clone_into(&mut agent.prompt_template);
    fs::write(
        bundle_dir.join("agents/prompt-bot.yaml"),
        serialize_agent_yaml(&agent).unwrap(),
    )
    .unwrap();

    let attempt = Arc::new(Mutex::new(0usize));
    let attempt_clone = Arc::clone(&attempt);
    let recover_env = FakeTuiEnv {
        env_vars: BTreeMap::from([("EDITOR".to_owned(), "nvim".to_owned())]),
        editor_calls: Arc::new(Mutex::new(Vec::new())),
        editor_handler: Some(Arc::new(move |path| {
            let mut n = attempt_clone.lock().unwrap();
            *n += 1;
            if *n == 1 {
                assert_eq!(path.extension().and_then(|e| e.to_str()), Some("j2"));
                Ok((0, Some("Bad {{ unclosed".to_owned())))
            } else {
                let draft = fs::read_to_string(path).unwrap();
                assert!(draft.contains("Bad {{ unclosed"), "{draft}");
                Ok((
                    0,
                    Some("Fixed {{ input | tojson }} /run/output.json".to_owned()),
                ))
            }
        })),
    };
    let mut app = make_app(&bundle_dir, &rt_dir, true, &recover_env);
    let _ = app.handle_key(key(KeyCode::Char('2')));
    let _ = app.handle_key(key(KeyCode::Right));
    for _ in 0..19 {
        let _ = app.handle_key(key(KeyCode::Down)); // row 19: prompt_template
    }
    let _ = app.handle_key(key(KeyCode::Char('e')));
    let err_modal_screen = render_text(&app);
    assert!(
        err_modal_screen.contains("Bad {{ unclosed"),
        "{err_modal_screen}"
    );
    assert!(err_modal_screen.contains("Error:"), "{err_modal_screen}");

    // Esc discards invalid draft cleanly without modifying manifest
    let _ = app.handle_key(key(KeyCode::Esc));
    assert!(!app.is_dirty());

    // Ctrl+E from inside MultilineModal: invalid -> Ctrl+E -> fixed -> commits!
    *attempt.lock().unwrap() = 0;
    let _ = app.handle_key(key(KeyCode::Char('e'))); // invalid -> opens MultilineModal
    let _ = app.handle_key(ctrl('e')); // re-opens external editor with draft -> fixes it!
    assert!(app.is_dirty());
    assert!(
        !app.validation()
            .warnings
            .iter()
            .any(|w| w.code == "missing_output_file_mention"),
        "{:?}",
        app.validation().warnings
    );
}

#[test]
fn tui_validation_detail_modal_displays_wrapped_diagnostic_and_scrolls() {
    let tmp = TempDir::new().unwrap();
    let bundle_dir = tmp.path().join("bundle");
    let rt_dir = tmp.path().join("rt");
    fs::create_dir_all(bundle_dir.join("agents")).unwrap();
    fs::create_dir_all(&rt_dir).unwrap();

    // Very long image ref triggers a long `unpinned_oci_image` error that gets truncated in the pane
    let long_tag = format!("ghcr.io/acme/{}:dev", "very-long-segment-".repeat(6));
    let agent = starter_agent(
        "long-err-bot",
        "1.0.0",
        CliProfile::Claude,
        OutputMode::File,
        &long_tag,
    );
    fs::write(
        bundle_dir.join("agents/long-err-bot.yaml"),
        serialize_agent_yaml(&agent).unwrap(),
    )
    .unwrap();

    let env = FakeTuiEnv::default();
    let mut app = make_app(&bundle_dir, &rt_dir, false, &env);
    assert_ne!(app.validation().errors, Vec::new());

    // Tab to Validation pane (Triggers -> Agents -> Flows -> Editor -> Validation = 4 Tabs)
    for _ in 0..4 {
        let _ = app.handle_key(key(KeyCode::Tab));
    }
    let _ = app.handle_key(key(KeyCode::Enter));
    let detail_screen = render_text(&app);
    assert!(
        detail_screen.contains("Validation Diagnostic"),
        "{detail_screen}"
    );
    assert!(detail_screen.contains("ERROR"), "{detail_screen}");
    assert!(
        detail_screen.contains("unpinned_oci_image"),
        "{detail_screen}"
    );
    assert!(
        detail_screen.contains("very-long-segment-"),
        "{detail_screen}"
    );

    // Scroll down/up and close with Esc
    let _ = app.handle_key(key(KeyCode::Char('j')));
    let _ = app.handle_key(key(KeyCode::Char('k')));
    let _ = app.handle_key(key(KeyCode::Esc));
    let closed_screen = render_text(&app);
    assert!(
        !closed_screen.contains("Validation Diagnostic"),
        "{closed_screen}"
    );
}
