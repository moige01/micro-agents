use std::collections::{BTreeMap, BTreeSet};

use ma_core::config::{
    ConfigOverrides, ConfigSection, ConfigValueKind, CredentialProfile, OperatorTokenConfig,
    RuntimeConfig, credential_profile_variants, load_runtime_config, lookup_config_field,
    operator_token_fields, runtime_config_metadata,
};
use schemars::schema::{InstanceType, RootSchema, Schema, SchemaObject, SingleOrVec};
use schemars::schema_for;

fn resolve_schema<'a>(root: &'a RootSchema, schema: &'a Schema) -> &'a SchemaObject {
    match schema {
        Schema::Object(obj) => {
            if let Some(ref reference) = obj.reference {
                let name = reference
                    .strip_prefix("#/definitions/")
                    .expect("expected local #/definitions/ reference");
                let def = root
                    .definitions
                    .get(name)
                    .unwrap_or_else(|| panic!("missing schema definition '{name}'"));
                resolve_schema(root, def)
            } else if let Some(subschemas) = &obj.subschemas
                && let Some(all_of) = &subschemas.all_of
                && obj.object.is_none()
                && all_of.len() == 1
            {
                resolve_schema(root, &all_of[0])
            } else {
                obj
            }
        }
        Schema::Bool(_) => panic!("unexpected boolean schema"),
    }
}

fn is_object_type(obj: &SchemaObject) -> bool {
    match &obj.instance_type {
        Some(SingleOrVec::Single(ty)) => **ty == InstanceType::Object,
        Some(SingleOrVec::Vec(tys)) => tys.contains(&InstanceType::Object),
        None => false,
    }
}

fn collect_leaf_paths(
    root: &RootSchema,
    obj: &SchemaObject,
    prefix: &str,
    out: &mut BTreeSet<String>,
) {
    if let Some(subschemas) = &obj.subschemas
        && let Some(all_of) = &subschemas.all_of
        && obj.object.is_none()
        && all_of.len() == 1
    {
        let target = resolve_schema(root, &all_of[0]);
        collect_leaf_paths(root, target, prefix, out);
        return;
    }

    if let Some(object) = &obj.object
        && !object.properties.is_empty()
    {
        for (name, prop_schema) in &object.properties {
            let next = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}.{name}")
            };
            let resolved = resolve_schema(root, prop_schema);
            if is_object_type(resolved)
                && resolved
                    .object
                    .as_ref()
                    .is_some_and(|o| !o.properties.is_empty())
            {
                collect_leaf_paths(root, resolved, &next, out);
            } else {
                out.insert(next);
            }
        }
        return;
    }

    if !prefix.is_empty() {
        out.insert(prefix.to_owned());
    }
}

#[test]
fn metadata_registry_has_100_percent_parity_with_runtime_config_json_schema() {
    let root = schema_for!(RuntimeConfig);
    let mut schema_keys = BTreeSet::new();
    collect_leaf_paths(&root, &root.schema, "", &mut schema_keys);

    let meta = runtime_config_metadata();
    let mut meta_keys = BTreeSet::new();
    for entry in meta {
        assert!(
            meta_keys.insert(entry.key.to_owned()),
            "duplicate metadata key '{}'",
            entry.key
        );
        assert!(
            !entry.description.trim().is_empty(),
            "empty description for '{}'",
            entry.key
        );
    }

    assert_eq!(
        meta_keys, schema_keys,
        "runtime_config_metadata() drifted from RuntimeConfig JsonSchema"
    );
}

#[test]
fn metadata_registry_covers_credential_profile_and_operator_token_schemas() {
    let token_root = schema_for!(OperatorTokenConfig);
    let mut token_schema_fields = BTreeSet::new();
    collect_leaf_paths(
        &token_root,
        &token_root.schema,
        "",
        &mut token_schema_fields,
    );

    let token_meta_fields: BTreeSet<String> = operator_token_fields()
        .iter()
        .map(|f| f.key.to_owned())
        .collect();
    assert_eq!(token_meta_fields, token_schema_fields);

    let cred_root = schema_for!(CredentialProfile);
    let one_of = cred_root
        .schema
        .subschemas
        .as_ref()
        .and_then(|s| s.one_of.as_ref())
        .expect("CredentialProfile schema should have oneOf variants");

    let mut schema_variants: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for variant_schema in one_of {
        let obj = resolve_schema(&cred_root, variant_schema);
        let props = &obj
            .object
            .as_ref()
            .expect("variant must be object")
            .properties;
        let type_obj = resolve_schema(&cred_root, &props["type"]);
        let variant_name = type_obj
            .enum_values
            .as_ref()
            .and_then(|v| v.first())
            .and_then(|v| v.as_str())
            .expect("tagged variant must enumerate its type name")
            .to_owned();
        let fields: BTreeSet<String> = props
            .keys()
            .filter(|k| k.as_str() != "type")
            .cloned()
            .collect();
        schema_variants.insert(variant_name, fields);
    }

    let mut meta_variants: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for variant in credential_profile_variants() {
        let fields: BTreeSet<String> = variant.fields.iter().map(|f| f.key.to_owned()).collect();
        meta_variants.insert(variant.kind.to_owned(), fields);
    }

    assert_eq!(meta_variants, schema_variants);
}

#[test]
fn metadata_registry_env_vars_match_apply_env_overrides() {
    for entry in runtime_config_metadata() {
        let Some(env_name) = entry.env_var else {
            continue;
        };
        assert!(
            env_name.starts_with("MICRO_AGENTS__"),
            "unexpected env var prefix for '{}': {env_name}",
            entry.key
        );

        let sample = match entry.value_kind {
            ConfigValueKind::Bool => "true",
            ConfigValueKind::Integer => entry.default_value.unwrap_or("10"),
            ConfigValueKind::Float => "1.5",
            ConfigValueKind::Duration => "15s",
            ConfigValueKind::Enum => entry.allowed_values[0],
            ConfigValueKind::Path => "/tmp/ma-test",
            ConfigValueKind::String => {
                if entry.key == "object_store.url" {
                    "file:///tmp/ma-objects"
                } else {
                    "test-value"
                }
            }
            ConfigValueKind::StringList
            | ConfigValueKind::StringMap
            | ConfigValueKind::TokenList
            | ConfigValueKind::CredentialMap => {
                panic!(
                    "env var '{env_name}' not expected on list/map '{}'",
                    entry.key
                )
            }
        };

        let mut env = BTreeMap::new();
        env.insert(env_name.to_owned(), sample.to_owned());
        let res = load_runtime_config(None, &env, &ConfigOverrides::default());
        assert!(
            res.is_ok(),
            "env var '{env_name}' (for '{}') with sample '{sample}' failed: {:?}",
            entry.key,
            res.err()
        );
    }
}

#[test]
fn metadata_registry_destructive_keys_and_lookup_match_contract() {
    let destructive: BTreeSet<&str> = runtime_config_metadata()
        .iter()
        .filter(|m| m.destructive_on_change)
        .map(|m| m.key)
        .collect();
    let expected_destructive = BTreeSet::from([
        "runtime_dir",
        "object_store.url",
        "secrets.file",
        "secrets.provider",
        "secrets.master_key_file",
        "vmm.jailer.chroot_base_dir",
        "listeners.operator.uds_path",
    ]);
    assert_eq!(destructive, expected_destructive);

    let backend = lookup_config_field("vmm.backend").expect("vmm.backend exists");
    assert_eq!(backend.section, ConfigSection::Vmm);
    assert_eq!(backend.allowed_values, &["firecracker", "vz", "fake"]);
    assert_eq!(backend.default_value, Some("firecracker"));
    assert!(backend.restart_required);
    assert_eq!(backend.env_var, Some("MICRO_AGENTS__VMM__BACKEND"));

    assert!(lookup_config_field("vmm.nonexistent").is_none());
}
