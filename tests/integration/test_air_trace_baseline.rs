use std::collections::HashSet;
use std::fs;

use toml::Value;

fn read_doc(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|err| panic!("failed to read {path}: {err}"))
}

fn read_toml(path: &str) -> Value {
    read_doc(path)
        .parse::<Value>()
        .unwrap_or_else(|err| panic!("failed to parse TOML {path}: {err}"))
}

fn array<'a>(doc: &'a Value, key: &str) -> &'a Vec<Value> {
    doc.get(key)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("missing [[{key}]] array"))
}

fn table<'a>(doc: &'a Value, key: &str) -> &'a toml::map::Map<String, Value> {
    doc.get(key)
        .and_then(Value::as_table)
        .unwrap_or_else(|| panic!("missing [{key}] table"))
}

fn string_set(items: &[Value], field: &str) -> HashSet<String> {
    items
        .iter()
        .map(|item| {
            item.get(field)
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("missing string field {field}"))
                .to_owned()
        })
        .collect()
}

fn contains_all(text: &str, markers: &[&str]) {
    let lower = text.to_lowercase();
    for marker in markers {
        assert!(lower.contains(marker), "missing marker: {marker}");
    }
}

#[test]
fn test_trace_columns_are_fully_defined() {
    let baseline = read_toml("docs/crypto/air_trace_baseline.toml");
    let columns = array(&baseline, "trace_columns");
    let names = string_set(columns, "name");

    for expected in [
        "clk",
        "stage",
        "leaf_state",
        "merkle_left",
        "merkle_right",
        "merkle_state",
        "path_direction_bit",
        "nullifier_state",
        "freshness_state",
        "public_input_accumulator",
        "nullifier_relation_guard",
        "freshness_relation_guard",
    ] {
        assert!(names.contains(expected), "missing trace column {expected}");
    }

    for column in columns {
        let name = column.get("name").and_then(Value::as_str).unwrap();
        for field in ["purpose", "source", "relation", "stage"] {
            assert!(
                column
                    .get(field)
                    .and_then(Value::as_str)
                    .is_some_and(|value| !value.trim().is_empty()),
                "trace column {name} missing {field}"
            );
        }
        assert!(
            column
                .get("public_facing")
                .and_then(Value::as_bool)
                .is_some(),
            "trace column {name} missing public_facing"
        );
    }
}

#[test]
fn test_trace_register_semantics_are_explicit() {
    let baseline = read_toml("docs/crypto/air_trace_baseline.toml");
    let registers = array(&baseline, "registers");
    let names = string_set(registers, "name");

    for expected in [
        "leaf_register",
        "merkle_register",
        "nullifier_register",
        "freshness_register",
        "version_register",
    ] {
        assert!(names.contains(expected), "missing register {expected}");
    }

    for register in registers {
        let name = register.get("name").and_then(Value::as_str).unwrap();
        for field in ["semantics", "lifecycle", "maps_to_column"] {
            assert!(
                register
                    .get(field)
                    .and_then(Value::as_str)
                    .is_some_and(|value| !value.trim().is_empty()),
                "register {name} missing {field}"
            );
        }
    }
}

#[test]
fn test_boundary_constraints_are_explicit() {
    let baseline = read_toml("docs/crypto/air_trace_baseline.toml");
    let constraints = array(&baseline, "boundary_constraints");
    let names = string_set(constraints, "name");

    for expected in [
        "initial_statement_version",
        "initial_leaf_preimage_loaded",
        "terminal_merkle_root_matches_public_input",
        "terminal_nullifier_matches_public_output",
        "terminal_freshness_binding_matches_context",
    ] {
        assert!(
            names.contains(expected),
            "missing boundary constraint {expected}"
        );
    }

    for constraint in constraints {
        let name = constraint.get("name").and_then(Value::as_str).unwrap();
        assert!(
            constraint
                .get("position")
                .and_then(Value::as_str)
                .is_some_and(|value| value == "start" || value == "end"),
            "boundary constraint {name} missing start/end position"
        );
        assert!(
            constraint
                .get("expected")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty()),
            "boundary constraint {name} missing expected value"
        );
    }
}

#[test]
fn test_transition_constraints_are_explicit() {
    let baseline = read_toml("docs/crypto/air_trace_baseline.toml");
    let constraints = array(&baseline, "transition_constraints");
    let relations = string_set(constraints, "relation");

    for expected in ["membership", "nullifier", "freshness", "version"] {
        assert!(
            relations.contains(expected),
            "missing transition relation {expected}"
        );
    }

    for constraint in constraints {
        let name = constraint.get("name").and_then(Value::as_str).unwrap();
        assert!(
            constraint
                .get("design_level_only")
                .and_then(Value::as_bool)
                .is_some(),
            "transition constraint {name} must declare whether it is design-level only"
        );
        assert!(
            constraint
                .get("description")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty()),
            "transition constraint {name} missing description"
        );
    }
}

#[test]
fn test_membership_relation_is_representable_in_trace() {
    let baseline = read_toml("docs/crypto/air_trace_baseline.toml");
    let membership = table(&baseline, "membership_relation");

    assert_eq!(
        membership
            .get("representable_in_trace")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        membership
            .get("path_processing_order")
            .and_then(Value::as_str),
        Some("leaf_to_root")
    );
    let columns = membership
        .get("trace_columns")
        .and_then(Value::as_array)
        .expect("membership trace columns required");
    let columns = string_set(columns, "name");
    for expected in ["leaf_state", "merkle_state", "path_direction_bit"] {
        assert!(
            columns.contains(expected),
            "membership relation missing {expected}"
        );
    }
}

#[test]
fn test_merkle_model_is_frozen_as_binary_fixed_depth() {
    let model = read_toml("docs/crypto/merkle_model.toml");
    assert_eq!(model.get("tree_arity").and_then(Value::as_integer), Some(2));
    assert_eq!(
        model.get("fixed_depth").and_then(Value::as_bool),
        Some(true)
    );
    assert!(
        model
            .get("depth")
            .and_then(Value::as_integer)
            .is_some_and(|depth| depth > 0),
        "fixed Merkle depth must be positive"
    );
    assert_eq!(
        model
            .get("dynamic_tree_shape_logic")
            .and_then(Value::as_bool),
        Some(false)
    );
}

#[test]
fn test_goldilocks_is_declared_as_baseline_field() {
    let strategy = read_toml("docs/crypto/field_strategy.toml");
    assert_eq!(
        strategy.get("baseline_field").and_then(Value::as_str),
        Some("Goldilocks")
    );
    assert_eq!(
        strategy
            .get("first_track_baseline")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert!(strategy
        .get("rationale")
        .and_then(Value::as_str)
        .is_some_and(|value| value.to_lowercase().contains("64-bit")));
}

#[test]
fn test_poseidon_domain_separation_is_explicit() {
    let strategy = read_toml("docs/crypto/poseidon_strategy.toml");
    assert_eq!(
        strategy.get("hash").and_then(Value::as_str),
        Some("Poseidon")
    );
    assert_eq!(
        strategy
            .get("production_grade_implementation")
            .and_then(Value::as_bool),
        Some(false)
    );

    let domains = array(&strategy, "domain_tags");
    let names = string_set(domains, "name");
    for expected in [
        "POSEIDON_LEAF",
        "POSEIDON_NODE",
        "POSEIDON_NULLIFIER",
        "POSEIDON_FRESHNESS",
    ] {
        assert!(
            names.contains(expected),
            "missing Poseidon domain tag {expected}"
        );
    }
}

#[test]
fn test_freshness_binding_is_mapped_into_trace_design() {
    let baseline = read_toml("docs/crypto/air_trace_baseline.toml");
    let freshness = table(&baseline, "freshness_relation");
    assert_eq!(
        freshness.get("mapped_into_trace").and_then(Value::as_bool),
        Some(true)
    );

    let public_inputs = freshness
        .get("public_inputs")
        .and_then(Value::as_array)
        .expect("freshness public inputs required");
    let public_inputs = string_set(public_inputs, "name");
    for expected in ["merkle_root", "epoch_id", "action_tag", "challenge_nonce"] {
        assert!(
            public_inputs.contains(expected),
            "freshness missing {expected}"
        );
    }
}

#[test]
fn test_first_track_revocation_is_explicitly_out_of_scope() {
    let model = read_toml("docs/crypto/merkle_model.toml");
    assert_eq!(
        model
            .get("revocation_in_first_track")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert!(model
        .get("future_revocation_mitigation")
        .and_then(Value::as_str)
        .is_some_and(|value| value.to_lowercase().contains("root rotation")));
}

#[test]
fn test_fri_strategy_is_documented_as_simplicity_first() {
    let strategy = read_toml("docs/crypto/fri_strategy.toml");
    assert_eq!(
        strategy.get("strategy").and_then(Value::as_str),
        Some("simplicity-first")
    );
    assert_eq!(
        strategy
            .get("advanced_tuning_in_scope")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        strategy
            .get("extension_field_complexity")
            .and_then(Value::as_str),
        Some("low")
    );
}

#[test]
fn test_first_track_is_not_overstated_as_production_optimized() {
    let docs = format!(
        "{}\n{}\n{}\n{}",
        read_doc("docs/D-06-air-trace-spec.md"),
        read_doc("docs/crypto/air_trace_baseline.toml"),
        read_doc("docs/crypto/poseidon_strategy.toml"),
        read_doc("docs/crypto/fri_strategy.toml")
    )
    .to_lowercase();

    assert!(docs.contains("not production optimized"));
    assert!(docs.contains("design baseline"));
    assert!(!docs.contains("production-ready prover"));
    assert!(!docs.contains("optimized prover"));
}

#[test]
fn test_air_trace_docs_match_machine_readable_baseline() {
    let baseline = read_toml("docs/crypto/air_trace_baseline.toml");
    let d06 = read_doc("docs/D-06-air-trace-spec.md");

    for column in array(&baseline, "trace_columns") {
        let name = column.get("name").and_then(Value::as_str).unwrap();
        assert!(d06.contains(name), "D-06 missing trace column {name}");
    }
    for constraint in array(&baseline, "boundary_constraints") {
        let name = constraint.get("name").and_then(Value::as_str).unwrap();
        assert!(
            d06.contains(name),
            "D-06 missing boundary constraint {name}"
        );
    }
}

#[test]
fn test_field_strategy_is_consistent_across_docs_and_adrs() {
    let field = read_toml("docs/crypto/field_strategy.toml");
    assert_eq!(
        field.get("baseline_field").and_then(Value::as_str),
        Some("Goldilocks")
    );

    for path in [
        "docs/D-06-air-trace-spec.md",
        "docs/D-07-fri-trade-study.md",
        "adr/ADR-006-field-choice.md",
    ] {
        contains_all(&read_doc(path), &["goldilocks", "baseline field"]);
    }
}

#[test]
fn test_poseidon_strategy_is_consistent_across_docs_and_adrs() {
    for path in [
        "docs/D-05-crypto-architecture.md",
        "docs/D-06-air-trace-spec.md",
        "docs/crypto/poseidon_strategy.toml",
        "adr/ADR-003-hash-choice.md",
    ] {
        contains_all(
            &read_doc(path),
            &[
                "poseidon",
                "domain separation",
                "leaf",
                "node",
                "nullifier",
                "freshness",
            ],
        );
    }
}

#[test]
fn test_merkle_model_is_consistent_across_docs_and_adrs() {
    for path in [
        "docs/D-06-air-trace-spec.md",
        "docs/crypto/merkle_model.toml",
        "adr/ADR-007-merkle-model.md",
    ] {
        contains_all(
            &read_doc(path),
            &["binary", "fixed depth", "leaf_to_root", "revocation"],
        );
    }
}

#[test]
fn test_fri_strategy_is_consistent_across_docs_and_adrs() {
    for path in [
        "docs/D-07-fri-trade-study.md",
        "docs/crypto/fri_strategy.toml",
        "adr/ADR-006-field-choice.md",
    ] {
        contains_all(
            &read_doc(path),
            &["simplicity-first", "extension", "goldilocks"],
        );
    }
}
