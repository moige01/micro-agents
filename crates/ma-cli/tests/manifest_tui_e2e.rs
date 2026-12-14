use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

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

#[derive(Debug, Clone, Default)]
struct FakeTuiEnv {
    env_vars: BTreeMap<String, String>,
}

impl ManifestEnvironment for FakeTuiEnv {
    fn is_tty(&self) -> bool {
        true
    }

    fn env_vars(&self) -> BTreeMap<String, String> {
        self.env_vars.clone()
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
