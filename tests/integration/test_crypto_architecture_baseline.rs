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

fn table_array<'a>(doc: &'a Value, key: &str) -> &'a Vec<Value> {
    doc.get(key)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("missing [[{key}]] array"))
}

fn string_set(values: &[Value], field: &str) -> HashSet<String> {
    values
        .iter()
        .map(|value| {
            value
                .get(field)
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("missing string field {field}"))
                .to_owned()
        })
        .collect()
}

fn contains_all(text: &str, required: &[&str]) {
    let lower = text.to_lowercase();
    for item in required {
        assert!(lower.contains(item), "missing text marker: {item}");
    }
}

#[test]
fn test_public_inputs_are_fully_defined() {
    let schema = read_toml("docs/crypto/public_inputs.toml");
    let inputs = table_array(&schema, "public_inputs");
    let names = string_set(inputs, "name");

    for expected in [
        "merkle_root",
        "epoch_id",
        "action_tag",
        "challenge_nonce",
        "statement_version",
    ] {
        assert!(names.contains(expected), "missing public input {expected}");
    }

    for input in inputs {
        let name = input.get("name").and_then(Value::as_str).unwrap();
        assert_eq!(
            input.get("visibility").and_then(Value::as_str),
            Some("public")
        );
        assert_eq!(input.get("required").and_then(Value::as_bool), Some(true));
        assert!(
            input
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty()),
            "public input {name} missing type"
        );
        assert!(
            input
                .get("description")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty()),
            "public input {name} missing description"
        );
        assert!(
            input
                .get("binding_role")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty()),
            "public input {name} missing binding role"
        );
    }
}

#[test]
fn test_witness_schema_is_fully_defined() {
    let schema = read_toml("docs/crypto/witness_schema.toml");
    let fields = table_array(&schema, "witness_fields");
    let names = string_set(fields, "name");

    for expected in [
        "membership_secret",
        "leaf_preimage",
        "merkle_authentication_path",
        "path_direction_bits",
        "nullifier_secret_material",
        "freshness_binding_material",
    ] {
        assert!(names.contains(expected), "missing witness field {expected}");
    }

    for field in fields {
        let name = field.get("name").and_then(Value::as_str).unwrap();
        assert_eq!(
            field.get("visibility").and_then(Value::as_str),
            Some("private")
        );
        assert_eq!(field.get("required").and_then(Value::as_bool), Some(true));
        assert!(
            field
                .get("constraint_role")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty()),
            "witness field {name} missing constraint role"
        );
    }
}

#[test]
fn test_nullifier_formula_is_documented_and_unique() {
    let scope = read_toml("docs/crypto/statement_scope.toml");
    let nullifier = scope
        .get("nullifier")
        .and_then(Value::as_table)
        .expect("statement_scope.toml must contain [nullifier]");

    let formula = nullifier
        .get("formula")
        .and_then(Value::as_str)
        .expect("nullifier formula is required");

    contains_all(
        formula,
        &["membership_secret", "epoch_id", "action_tag", "poseidon"],
    );
    assert_eq!(
        nullifier.get("deterministic").and_then(Value::as_bool),
        Some(true)
    );
    assert!(
        nullifier
            .get("same_context_unique")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "nullifier must document same-context uniqueness"
    );
}

#[test]
fn test_freshness_binding_is_explicit() {
    let scope = read_toml("docs/crypto/statement_scope.toml");
    let freshness = scope
        .get("freshness")
        .and_then(Value::as_table)
        .expect("statement_scope.toml must contain [freshness]");

    let binding_fields = freshness
        .get("binding_public_inputs")
        .and_then(Value::as_array)
        .expect("freshness binding fields are required");
    let fields = string_set(binding_fields, "name");

    for expected in ["epoch_id", "action_tag", "challenge_nonce"] {
        assert!(
            fields.contains(expected),
            "missing freshness binding {expected}"
        );
    }

    assert!(
        freshness
            .get("stale_proof_policy")
            .and_then(Value::as_str)
            .is_some_and(|value| value.to_lowercase().contains("reject")),
        "freshness policy must reject stale proofs"
    );
}

#[test]
fn test_security_target_baseline_is_declared() {
    let profiles = read_toml("docs/crypto/security_profiles.toml");
    assert_eq!(
        profiles.get("baseline_bits").and_then(Value::as_integer),
        Some(96)
    );
    assert_eq!(
        profiles.get("stretch_bits").and_then(Value::as_integer),
        Some(100)
    );
    assert_eq!(
        profiles.get("default_profile").and_then(Value::as_str),
        Some("baseline-96bit")
    );
}

#[test]
fn test_statement_scope_freeze_is_explicit() {
    let scope = read_toml("docs/crypto/statement_scope.toml");
    assert_eq!(scope.get("status").and_then(Value::as_str), Some("frozen"));
    assert_eq!(
        scope
            .get("first_implementation_type")
            .and_then(Value::as_str),
        Some("compact custom statement")
    );

    let included = scope
        .get("included_relations")
        .and_then(Value::as_array)
        .expect("included_relations required");
    let included = string_set(included, "name");
    assert_eq!(
        included,
        HashSet::from([
            "membership".to_owned(),
            "nullifier".to_owned(),
            "freshness".to_owned()
        ])
    );
}

#[test]
fn test_poseidon_is_declared_as_preferred_in_proof_hash() {
    let strategy = read_toml("docs/crypto/hash_strategy.toml");
    assert_eq!(
        strategy
            .get("preferred_in_proof_hash")
            .and_then(Value::as_str),
        Some("Poseidon")
    );
    assert_eq!(
        strategy
            .get("poseidon_preferred_for_in_proof")
            .and_then(Value::as_bool),
        Some(true)
    );
    contains_all(
        &read_doc("docs/D-05-crypto-architecture.md"),
        &["poseidon", "stark-friendly", "in-proof"],
    );
}

#[test]
fn test_sha3_is_documented_as_non_baseline_interoperability_option() {
    let strategy = read_toml("docs/crypto/hash_strategy.toml");
    assert_eq!(
        strategy
            .get("sha3_in_proof_baseline")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert!(strategy
        .get("sha3_role")
        .and_then(Value::as_str)
        .is_some_and(|value| value.to_lowercase().contains("interoperability")));

    let docs = format!(
        "{}\n{}\n{}",
        read_doc("docs/D-05-crypto-architecture.md"),
        read_doc("docs/D-07-fri-trade-study.md"),
        read_doc("adr/ADR-003-hash-choice.md")
    )
    .to_lowercase();
    assert!(docs.contains("sha3"));
    assert!(docs.contains("interoperability"));
    assert!(!docs.contains("sha3 is the in-proof baseline"));
}

#[test]
fn test_architecture_decisions_have_rationale() {
    for path in [
        "adr/ADR-001-security-target.md",
        "adr/ADR-002-statement-scope.md",
        "adr/ADR-003-hash-choice.md",
        "adr/ADR-004-nullifier-semantics.md",
        "adr/ADR-005-framework-choice.md",
    ] {
        let adr = read_doc(path).to_lowercase();
        for heading in [
            "## context",
            "## decision",
            "## rationale",
            "## rejected alternatives",
            "## consequences",
        ] {
            assert!(adr.contains(heading), "{path} missing {heading}");
        }
    }
}

#[test]
fn test_first_implementation_is_not_described_as_full_execution_proving() {
    let scope = read_toml("docs/crypto/statement_scope.toml");
    assert_eq!(
        scope.get("full_execution_proving").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        scope
            .get("generic_zkvm_execution_proof")
            .and_then(Value::as_bool),
        Some(false)
    );

    let docs = format!(
        "{}\n{}",
        read_doc("docs/D-05-crypto-architecture.md"),
        read_doc("adr/ADR-002-statement-scope.md")
    )
    .to_lowercase();
    assert!(docs.contains("compact custom statement"));
    assert!(docs.contains("not full execution proving"));
}

#[test]
fn test_crypto_architecture_docs_match_machine_readable_schema() {
    let d05 = read_doc("docs/D-05-crypto-architecture.md");

    for schema_path in [
        "docs/crypto/public_inputs.toml",
        "docs/crypto/witness_schema.toml",
    ] {
        let schema = read_toml(schema_path);
        let key = if schema_path.contains("public") {
            "public_inputs"
        } else {
            "witness_fields"
        };
        for item in table_array(&schema, key) {
            let name = item.get("name").and_then(Value::as_str).unwrap();
            assert!(d05.contains(name), "D-05 missing schema field {name}");
        }
    }
}

#[test]
fn test_security_profiles_and_docs_are_consistent() {
    let profiles = read_toml("docs/crypto/security_profiles.toml");
    let baseline_config = read_toml("configs/baseline-96bit.toml");
    let stretch_config = read_toml("configs/baseline-100bit.toml");

    assert_eq!(
        profiles.get("baseline_bits").and_then(Value::as_integer),
        baseline_config
            .get("security_level_bits")
            .and_then(Value::as_integer)
    );
    assert_eq!(
        profiles.get("stretch_bits").and_then(Value::as_integer),
        stretch_config
            .get("security_level_bits")
            .and_then(Value::as_integer)
    );

    let d07 = read_doc("docs/D-07-fri-trade-study.md").to_lowercase();
    contains_all(&d07, &["96-bit", "100-bit", "baseline", "stretch"]);
}

#[test]
fn test_hash_assumptions_are_consistent_across_docs() {
    let assumptions = read_toml("docs/architecture_assumptions.toml");
    let hash_strategy = read_toml("docs/crypto/hash_strategy.toml");
    assert_eq!(
        assumptions
            .get("preferred_in_proof_hash_candidate")
            .and_then(Value::as_str),
        hash_strategy
            .get("preferred_in_proof_hash")
            .and_then(Value::as_str)
    );
    assert_eq!(
        assumptions
            .get("sha3_current_in_proof_baseline")
            .and_then(Value::as_bool),
        hash_strategy
            .get("sha3_in_proof_baseline")
            .and_then(Value::as_bool)
    );
}

#[test]
fn test_statement_scope_is_consistent_across_docs_and_adr() {
    let scope = read_toml("docs/crypto/statement_scope.toml");
    let d05 = read_doc("docs/D-05-crypto-architecture.md").to_lowercase();
    let adr = read_doc("adr/ADR-002-statement-scope.md").to_lowercase();

    for relation in scope
        .get("included_relations")
        .and_then(Value::as_array)
        .expect("included relations required")
    {
        let name = relation.get("name").and_then(Value::as_str).unwrap();
        assert!(d05.contains(name), "D-05 missing relation {name}");
        assert!(adr.contains(name), "ADR-002 missing relation {name}");
    }
}
