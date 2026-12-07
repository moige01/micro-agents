use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use clap::CommandFactory;
use ma_cli::cli::Cli;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn cli_top_level_subcommands() -> BTreeSet<String> {
    Cli::command()
        .get_subcommands()
        .map(|cmd| cmd.get_name().to_owned())
        .filter(|name| name != "help")
        .collect()
}

fn parse_cli_reference_subcommands(markdown: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut in_section = false;
    for line in markdown.lines() {
        let trimmed = line.trim();
        if trimmed == "## Supported Subcommands" {
            in_section = true;
            continue;
        }
        if in_section && trimmed.starts_with("## ") {
            break;
        }
        if !in_section {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("- **`micro-agents ")
            && let Some(cmd_spec) = rest.split('`').next()
            && let Some(top_level) = cmd_spec.split_whitespace().next()
        {
            found.insert(top_level.to_owned());
        }
    }
    found
}

fn parse_guide_table_subcommands(markdown: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut in_section = false;
    for line in markdown.lines() {
        let trimmed = line.trim();
        if trimmed == "### Subcommands" {
            in_section = true;
            continue;
        }
        if in_section && trimmed.starts_with("### ") {
            break;
        }
        if !in_section {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("| `")
            && let Some(name) = rest.split('`').next()
        {
            found.insert(name.to_owned());
        }
    }
    found
}

#[test]
fn cli_skill_and_guide_docs_stay_in_sync_with_clap_subcommands() {
    let root = repo_root();
    let expected = cli_top_level_subcommands();
    assert!(
        !expected.is_empty(),
        "Cli must expose top-level subcommands"
    );

    let cli_ref_path = root.join(".agents/skills/micro-agents/references/cli-reference.md");
    let cli_ref_md = fs::read_to_string(&cli_ref_path).expect("read cli-reference.md");
    let documented_in_cli_ref = parse_cli_reference_subcommands(&cli_ref_md);
    assert_eq!(
        documented_in_cli_ref,
        expected,
        "subcommands in {} drifted from Clap Command enum",
        cli_ref_path.display()
    );

    let guide_path =
        root.join(".agents/skills/micro-agents-guide/references/operations-cli-and-quickstart.md");
    let guide_md = fs::read_to_string(&guide_path).expect("read operations-cli-and-quickstart.md");
    let documented_in_guide = parse_guide_table_subcommands(&guide_md);
    assert_eq!(
        documented_in_guide,
        expected,
        "subcommands in {} drifted from Clap Command enum",
        guide_path.display()
    );
}
