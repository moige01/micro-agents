use std::collections::BTreeMap;
use std::fs;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ma_cli::cli::config::{ConfigEnvironment, ConfigRunOptions};
use ma_cli::cli::config_tui::{ConfigTuiApp, TuiControlFlow};
use ma_cli::cli::context::OutputStyle;
use ma_cli::cli::init::TargetPlatform;
use ma_core::config::{ConfigOverrides, load_runtime_config};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use tempfile::TempDir;

#[derive(Debug, Clone, Default)]
struct FakeTuiEnv {
    platform: Option<TargetPlatform>,
    is_wsl: bool,
    env_vars: BTreeMap<String, String>,
}

impl ConfigEnvironment for FakeTuiEnv {
    fn platform(&self) -> TargetPlatform {
        self.platform.unwrap_or(TargetPlatform::Linux)
    }

    fn is_wsl(&self) -> bool {
        self.is_wsl
    }

    fn is_tty(&self) -> bool {
        true
    }

    fn env_vars(&self) -> BTreeMap<String, String> {
        self.env_vars.clone()
    }
}

const BASE_TOML: &str = r#"# Header comment preserved by TUI
schema_version = "v1"
runtime_dir = "/tmp/ma-tui-rt"

[vmm]
backend = "firecracker"
isolation_mode = "direct"

[scheduler]
max_sandboxes = 16
"#;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

fn type_str(app: &mut ConfigTuiApp<'_>, text: &str) {
    for ch in text.chars() {
        let _ = app.handle_key(key(KeyCode::Char(ch)));
    }
}

fn clear_input(app: &mut ConfigTuiApp<'_>, count: usize) {
    for _ in 0..count {
        let _ = app.handle_key(key(KeyCode::Backspace));
    }
}

fn render_text(app: &ConfigTuiApp<'_>) -> String {
    let backend = TestBackend::new(120, 40);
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

fn make_app<'a>(cfg_path: &std::path::Path, env: &'a FakeTuiEnv) -> ConfigTuiApp<'a> {
    let raw = fs::read_to_string(cfg_path).unwrap();
    let opts = ConfigRunOptions {
        config_path: Some(cfg_path),
        runtime_dir_override: None,
        socket_override: None,
        json_output: false,
        style: OutputStyle::detect(false, None, false),
    };
    ConfigTuiApp::new(cfg_path.to_path_buf(), &raw, &opts, env).unwrap()
}

#[test]
fn tui_renders_sections_keys_metadata_and_live_validation() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("runtime.toml");
    fs::write(&cfg_path, BASE_TOML).unwrap();
    let env = FakeTuiEnv::default();
    let mut app = make_app(&cfg_path, &env);

    // Move to `vmm` section and check metadata display
    let _ = app.handle_key(key(KeyCode::Down));
    let screen = render_text(&app);
    assert!(screen.contains("vmm.backend"), "{screen}");
    assert!(screen.contains("firecracker"), "{screen}");
    assert!(screen.contains("restart_required"), "{screen}");
    assert!(screen.contains("Validation"), "{screen}");
}

#[test]
fn tui_blocks_invalid_edit_on_save_then_saves_valid_edit_preserving_comments() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("runtime.toml");
    fs::write(&cfg_path, BASE_TOML).unwrap();
    let env = FakeTuiEnv::default();
    let mut app = make_app(&cfg_path, &env);

    // Navigate to `listeners.operator` section (index 3: general=0, vmm=1, vmm.jailer=2, listeners.operator=3)
    for _ in 0..3 {
        let _ = app.handle_key(key(KeyCode::Down));
    }
    // Switch to Items pane, move to `http_bind` (index 1: uds_path=0, http_bind=1)
    let _ = app.handle_key(key(KeyCode::Tab));
    let _ = app.handle_key(key(KeyCode::Down));
    // Open editor, enter non-loopback bind without tokens/TLS
    let _ = app.handle_key(key(KeyCode::Enter));
    type_str(&mut app, "0.0.0.0:8080");
    let _ = app.handle_key(key(KeyCode::Enter));

    let screen = render_text(&app);
    assert!(screen.contains("Error"), "{screen}");
    assert!(screen.contains("0.0.0.0:8080"), "{screen}");

    // Attempt save -> blocked, file unchanged
    let _ = app.handle_key(key(KeyCode::Char('s')));
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), BASE_TOML);

    // Fix to loopback 127.0.0.1:8080
    let _ = app.handle_key(key(KeyCode::Enter));
    clear_input(&mut app, 20);
    type_str(&mut app, "127.0.0.1:8080");
    let _ = app.handle_key(key(KeyCode::Enter));

    let _ = app.handle_key(key(KeyCode::Char('s')));
    let saved = fs::read_to_string(&cfg_path).unwrap();
    assert!(
        saved.contains("# Header comment preserved by TUI"),
        "{saved}"
    );
    assert!(saved.contains("127.0.0.1:8080"), "{saved}");
}

#[test]
fn tui_triggers_destructive_confirmation_modal_before_saving() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("runtime.toml");
    fs::write(&cfg_path, BASE_TOML).unwrap();
    let env = FakeTuiEnv::default();
    let mut app = make_app(&cfg_path, &env);

    // Section `general` (0), switch to Items, move to `runtime_dir` (1)
    let _ = app.handle_key(key(KeyCode::Tab));
    let _ = app.handle_key(key(KeyCode::Down));
    let _ = app.handle_key(key(KeyCode::Enter));
    clear_input(&mut app, 32);
    type_str(&mut app, "/var/lib/micro-agents-new");
    let _ = app.handle_key(key(KeyCode::Enter));

    // Press `s`: must open destructive confirmation modal without writing yet
    let _ = app.handle_key(key(KeyCode::Char('s')));
    let modal_screen = render_text(&app);
    assert!(modal_screen.contains("Confirm"), "{modal_screen}");
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), BASE_TOML);

    // Cancel with `n`, verify still not written
    let _ = app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), BASE_TOML);

    // Save again and confirm with `y`
    let _ = app.handle_key(key(KeyCode::Char('s')));
    let _ = app.handle_key(key(KeyCode::Char('y')));
    let saved = fs::read_to_string(&cfg_path).unwrap();
    assert!(saved.contains("/var/lib/micro-agents-new"), "{saved}");

    // Clean quit after saving
    assert!(matches!(
        app.handle_key(key(KeyCode::Char('q'))),
        TuiControlFlow::Quit
    ));
}

#[test]
fn tui_supports_credential_profile_and_operator_token_crud() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("runtime.toml");
    fs::write(&cfg_path, BASE_TOML).unwrap();
    let env = FakeTuiEnv::default();
    let mut app = make_app(&cfg_path, &env);

    // Jump to `credentials` section (last section, index 11)
    for _ in 0..11 {
        let _ = app.handle_key(key(KeyCode::Down));
    }
    let _ = app.handle_key(key(KeyCode::Tab));
    // Press `a` to add a new static_header CredentialProfile
    let _ = app.handle_key(key(KeyCode::Char('a')));
    // Field 0: name
    type_str(&mut app, "openai");
    let _ = app.handle_key(key(KeyCode::Tab));
    // Field 1: type (defaults to static_header) -> move to secret
    let _ = app.handle_key(key(KeyCode::Tab));
    type_str(&mut app, "openai_api_key");
    let _ = app.handle_key(key(KeyCode::Tab));
    // hosts
    type_str(&mut app, "api.openai.com");
    let _ = app.handle_key(key(KeyCode::Tab));
    // header
    type_str(&mut app, "authorization");
    let _ = app.handle_key(key(KeyCode::Tab));
    // prefix
    type_str(&mut app, "Bearer ");
    // Submit modal via Ctrl+S
    let _ = app.handle_key(ctrl('s'));

    // Navigate back to `listeners.operator` (index 3) and open `tokens` (index 5)
    let _ = app.handle_key(key(KeyCode::Tab)); // back to Sections
    for _ in 0..8 {
        let _ = app.handle_key(key(KeyCode::Up));
    }
    let _ = app.handle_key(key(KeyCode::Tab)); // Items
    for _ in 0..5 {
        let _ = app.handle_key(key(KeyCode::Down));
    }
    let _ = app.handle_key(key(KeyCode::Enter)); // Open TokenManager
    let _ = app.handle_key(key(KeyCode::Char('a'))); // Add token
    type_str(&mut app, "ops-admin");
    let _ = app.handle_key(key(KeyCode::Tab));
    // role defaults to admin -> move to token_sha256 -> skip -> move to secret
    let _ = app.handle_key(key(KeyCode::Tab));
    let _ = app.handle_key(key(KeyCode::Tab));
    type_str(&mut app, "ops_bearer_secret");
    let _ = app.handle_key(ctrl('s')); // Commit token
    let _ = app.handle_key(key(KeyCode::Esc)); // Close TokenManager

    // Save to disk
    let _ = app.handle_key(key(KeyCode::Char('s')));
    let saved = fs::read_to_string(&cfg_path).unwrap();
    let parsed = load_runtime_config(Some(&saved), &BTreeMap::new(), &ConfigOverrides::default())
        .expect("saved config must validate");
    assert!(parsed.credentials.contains_key("openai"), "{saved}");
    assert_eq!(parsed.listeners.operator.tokens.len(), 1, "{saved}");
    assert_eq!(parsed.listeners.operator.tokens[0].name, "ops-admin");
}
