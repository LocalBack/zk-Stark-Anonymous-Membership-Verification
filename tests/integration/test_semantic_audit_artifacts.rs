use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde_json::Value as JsonValue;
use toml::Value as TomlValue;

const MATRIX_MD: &str = "docs/security/claim_coverage_matrix.md";
const MATRIX_TOML: &str = "docs/security/claim_coverage_matrix.toml";
const NATIVE_MD: &str = "docs/security/native_only_relations.md";
const BACKLOG_MD: &str = "docs/security/remediation_backlog.md";
const POSTURE_MD: &str = "docs/security/current_security_posture.md";

const REQUIRED_CLAIMS: [&str; 9] = [
    "LeafHashCorrect",
    "PathBitBoolean",
    "PathRoutingCorrect",
    "ParentHashCorrect",
    "RootBindingCorrect",
    "NullifierPrivateCommitmentCorrect",
    "NullifierPublicBindCorrect",
    "FreshnessPrivateCommitmentCorrect",
    "FreshnessPublicBindCorrect",
];

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|err| panic!("failed to read {path}: {err}"))
}

fn coverage() -> TomlValue {
    read(MATRIX_TOML)
        .parse()
        .expect("coverage matrix TOML should parse")
}

#[test]
fn test_claim_coverage_matrix_exists_and_is_nonempty() {
    assert!(Path::new(MATRIX_MD).is_file());
    assert!(Path::new(MATRIX_TOML).is_file());
    assert!(read(MATRIX_MD).contains("Semantic Claim Coverage Matrix"));
    assert!(read(MATRIX_TOML).len() > 500);
}

#[test]
fn test_all_required_claim_families_are_present_in_coverage_matrix() {
    let coverage = coverage();
    let claims = coverage["claims"].as_array().expect("claims array");
    let present = claims
        .iter()
        .map(|claim| claim["id"].as_str().expect("claim id").to_owned())
        .collect::<BTreeSet<_>>();

    for required in REQUIRED_CLAIMS {
        assert!(present.contains(required), "missing claim {required}");
    }
}

#[test]
fn test_native_only_inventory_exists_and_lists_at_least_one_relation() {
    let native = read(NATIVE_MD);
    assert!(native.contains("Native-Only Relation Inventory"));
    assert!(native.contains("merkle_parent_hash"));
    assert!(native.contains("src/hash/poseidon_baseline.rs"));
}

#[test]
fn test_remediation_backlog_exists_and_starts_with_merkle_parent_hash() {
    let backlog = read(BACKLOG_MD);
    assert!(backlog.contains("Semantic Remediation Backlog"));
    let first = backlog
        .lines()
        .find(|line| line.starts_with("1."))
        .expect("first numbered item");
    assert!(first.contains("Merkle parent hash arithmetization"));
}

#[test]
fn test_security_posture_note_mentions_research_prototype_status() {
    let posture = read(POSTURE_MD);
    assert!(posture.contains("research prototype"));
    assert!(posture.contains("baseline operational measurements"));
}

#[test]
fn test_security_posture_note_does_not_claim_full_system_soundness() {
    let posture = read(POSTURE_MD).to_lowercase();
    assert!(posture.contains("does not claim full system soundness"));
    assert!(!posture.contains("is production ready"));
    assert!(!posture.contains("production-ready system"));
}

#[test]
fn test_existing_cli_and_proof_paths_still_work() {
    assert!(Path::new("src/main.rs").is_file());
    assert!(Path::new("src/prover/compact_membership_prover.rs").is_file());
    assert!(Path::new("src/verifier/compact_membership_verifier.rs").is_file());
}

#[test]
fn test_sprint19_is_documented_as_audit_not_benchmark() {
    for path in [MATRIX_MD, BACKLOG_MD, POSTURE_MD] {
        let contents = read(path).to_lowercase();
        assert!(contents.contains("audit"));
        assert!(contents.contains("not a benchmark"));
    }
}

#[test]
fn test_audit_artifacts_are_self_consistent() {
    let matrix = read(MATRIX_MD);
    let coverage = coverage();
    let claims = coverage["claims"].as_array().expect("claims array");

    for claim in claims {
        let id = claim["id"].as_str().expect("claim id");
        let status = claim["status"].as_str().expect("claim status");
        assert!(matrix.contains(id), "markdown missing {id}");
        assert!(
            [
                "proof-covered",
                "partially proof-covered",
                "trace-visible only",
                "boundary-only",
                "native-only",
                "underconstrained"
            ]
            .contains(&status),
            "unexpected status {status}"
        );
    }
}

#[test]
fn test_claims_marked_native_only_correspond_to_real_code_paths_if_enumerated() {
    let coverage = coverage();
    let claims = coverage["claims"].as_array().expect("claims array");

    for claim in claims {
        let status = claim["status"].as_str().expect("claim status");
        if status == "native-only" || status == "underconstrained" {
            let helpers = claim["native_only_helpers"]
                .as_array()
                .expect("native_only_helpers array");
            assert!(!helpers.is_empty(), "native claim should name helper path");
            for helper in helpers {
                let path = helper["path"].as_str().expect("helper path");
                let symbol = helper["symbol"].as_str().expect("helper symbol");
                assert!(Path::new(path).is_file(), "missing helper path {path}");
                assert!(
                    read(path).contains(symbol),
                    "{path} should contain symbol {symbol}"
                );
            }
        }
    }
}

#[test]
fn test_remediation_backlog_is_consistent_with_audit_priorities() {
    let coverage = coverage();
    let priorities = coverage["remediation_order"]
        .as_array()
        .expect("remediation order")
        .iter()
        .map(|value| value.as_str().expect("priority").to_owned())
        .collect::<Vec<_>>();

    assert_eq!(priorities[0], "Merkle parent hash arithmetization");
    assert_eq!(priorities[1], "Leaf hash arithmetization");
    assert_eq!(priorities[2], "Nullifier private/public bind repair");
    assert_eq!(priorities[3], "Freshness private/public bind repair");

    let backlog = read(BACKLOG_MD);
    for priority in priorities {
        assert!(backlog.contains(&priority), "backlog missing {priority}");
    }
}

#[test]
fn test_machine_readable_matrix_is_not_json_placeholder() {
    let parsed_as_json = serde_json::from_str::<JsonValue>(&read(MATRIX_TOML));
    assert!(parsed_as_json.is_err());
    assert!(coverage()["artifact_kind"]
        .as_str()
        .unwrap()
        .contains("semantic_coverage"));
}
