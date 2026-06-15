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

fn requirements_index() -> Vec<Value> {
    read_toml("docs/requirements_index.toml")
        .get("requirements")
        .and_then(Value::as_array)
        .expect("requirements_index.toml must contain [[requirements]]")
        .clone()
}

fn requirement_ids_by_category(category: &str) -> HashSet<String> {
    requirements_index()
        .into_iter()
        .filter(|requirement| {
            requirement
                .get("category")
                .and_then(Value::as_str)
                .is_some_and(|value| value == category)
        })
        .map(|requirement| {
            requirement
                .get("id")
                .and_then(Value::as_str)
                .expect("requirement must have id")
                .to_owned()
        })
        .collect()
}

fn threats() -> Vec<Value> {
    read_toml("docs/requirements_traceability.toml")
        .get("threats")
        .and_then(Value::as_array)
        .expect("requirements_traceability.toml must contain [[threats]]")
        .clone()
}

#[test]
fn test_all_requirements_have_unique_ids() {
    let mut ids = HashSet::new();
    let mut count = 0;

    for requirement in requirements_index() {
        let id = requirement
            .get("id")
            .and_then(Value::as_str)
            .expect("requirement must have id");

        assert!(
            id.starts_with("FR-")
                || id.starts_with("SR-")
                || id.starts_with("PR-")
                || id.starts_with("IR-")
                || id.starts_with("AR-"),
            "unexpected requirement ID prefix: {id}"
        );
        assert!(ids.insert(id.to_owned()), "duplicate requirement ID: {id}");
        count += 1;
    }

    assert!(
        count >= 12,
        "expected a meaningful baseline requirement set"
    );
}

#[test]
fn test_each_requirement_has_verification_method() {
    for requirement in requirements_index() {
        let id = requirement.get("id").and_then(Value::as_str).unwrap();
        let verification = requirement
            .get("verification")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim();

        assert!(
            !verification.is_empty(),
            "requirement {id} must have a verification method"
        );
    }
}

#[test]
fn test_threat_model_maps_to_security_requirements() {
    let security_ids = requirement_ids_by_category("security");

    for threat in threats() {
        let threat_id = threat.get("id").and_then(Value::as_str).unwrap();
        let mapped_requirements = threat
            .get("mapped_requirements")
            .and_then(Value::as_array)
            .expect("threat must list mapped requirements");

        assert!(
            mapped_requirements.iter().any(|requirement| {
                requirement
                    .as_str()
                    .is_some_and(|id| security_ids.contains(id))
            }),
            "threat {threat_id} must map to at least one security requirement"
        );
    }
}

#[test]
fn test_scope_in_out_is_explicit_in_project_charter() {
    let charter = read_doc("docs/D-01-project-charter.md").to_lowercase();

    assert!(charter.contains("## scope in"));
    assert!(charter.contains("## scope out"));
    assert!(charter.contains("poseidon"));
    assert!(charter.contains("no prover"));
    assert!(charter.contains("no verifier"));
}

#[test]
fn test_conops_contains_required_operational_actors() {
    let conops = read_doc("docs/D-02-conops.md").to_lowercase();

    for actor in [
        "swarm robot",
        "membership authority",
        "verification gateway",
        "mission operator",
        "attacker",
    ] {
        assert!(conops.contains(actor), "ConOps missing actor: {actor}");
    }
}

#[test]
fn test_hash_strategy_is_documented_as_stark_friendly() {
    let docs = format!(
        "{}\n{}\n{}",
        read_doc("docs/D-03-system-requirements.md"),
        read_doc("docs/D-04-threat-model.md"),
        read_doc("docs/architecture_assumptions.toml")
    )
    .to_lowercase();

    assert!(docs.contains("stark-friendly"));
    assert!(docs.contains("custom air"));
    assert!(docs.contains("in-proof"));
}

#[test]
fn test_poseidon_is_captured_as_preferred_in_proof_candidate() {
    let assumptions = read_toml("docs/architecture_assumptions.toml");

    assert_eq!(
        assumptions
            .get("preferred_in_proof_hash_candidate")
            .and_then(Value::as_str),
        Some("Poseidon")
    );

    let requirements = read_doc("docs/D-03-system-requirements.md");
    assert!(requirements.contains("Poseidon"));
}

#[test]
fn test_sha3_is_not_accidentally_declared_as_current_in_proof_baseline() {
    let assumptions = read_toml("docs/architecture_assumptions.toml");
    assert_eq!(
        assumptions
            .get("sha3_current_in_proof_baseline")
            .and_then(Value::as_bool),
        Some(false)
    );

    let combined_docs = format!(
        "{}\n{}\n{}",
        read_doc("docs/D-03-system-requirements.md"),
        read_doc("docs/D-04-threat-model.md"),
        read_doc("docs/architecture_assumptions.toml")
    )
    .to_lowercase();

    for forbidden in [
        "sha3 is the current in-proof baseline",
        "sha3 is the baseline in-proof",
        "default in-proof hash is sha3",
    ] {
        assert!(
            !combined_docs.contains(forbidden),
            "forbidden SHA3 baseline wording found: {forbidden}"
        );
    }
}

#[test]
fn test_docs_and_traceability_are_consistent() {
    let requirement_ids: HashSet<String> = requirements_index()
        .into_iter()
        .map(|requirement| {
            requirement
                .get("id")
                .and_then(Value::as_str)
                .expect("requirement must have id")
                .to_owned()
        })
        .collect();

    let requirements_doc = read_doc("docs/D-03-system-requirements.md");

    for id in &requirement_ids {
        assert!(
            requirements_doc.contains(id),
            "requirements doc missing indexed requirement {id}"
        );
    }

    for threat in threats() {
        for mapped in threat
            .get("mapped_requirements")
            .and_then(Value::as_array)
            .expect("threat must list mapped requirements")
        {
            let id = mapped.as_str().expect("mapped requirement must be string");
            assert!(
                requirement_ids.contains(id),
                "traceability references unknown requirement {id}"
            );
        }
    }
}

#[test]
fn test_every_security_threat_has_at_least_one_mapped_requirement() {
    for threat in threats() {
        let threat_id = threat.get("id").and_then(Value::as_str).unwrap();
        let mapped_requirements = threat
            .get("mapped_requirements")
            .and_then(Value::as_array)
            .expect("threat must list mapped requirements");

        assert!(
            !mapped_requirements.is_empty(),
            "threat {threat_id} has no mapped requirements"
        );
    }
}

#[test]
fn test_hash_assumptions_are_consistent_across_docs() {
    let assumptions = read_toml("docs/architecture_assumptions.toml");
    assert_eq!(
        assumptions
            .get("in_proof_hash_strategy")
            .and_then(Value::as_str),
        Some("STARK-friendly algebraic hash")
    );

    for path in [
        "docs/D-01-project-charter.md",
        "docs/D-03-system-requirements.md",
        "docs/D-04-threat-model.md",
    ] {
        let doc = read_doc(path).to_lowercase();
        assert!(doc.contains("poseidon"), "{path} must mention Poseidon");
        assert!(
            doc.contains("sha3") && doc.contains("interoperability"),
            "{path} must describe SHA3 as an interoperability option"
        );
    }
}
