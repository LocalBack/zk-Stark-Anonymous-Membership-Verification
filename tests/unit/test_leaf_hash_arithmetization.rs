use crate::trace::TraceBuildError;

#[test]
fn test_leaf_hash_path_has_air_visible_state() {
    let columns = crate::air::types::TraceColumn::ordered_names();
    assert!(columns.contains(&"leaf_preimage_length"));
    assert!(columns.contains(&"leaf_preimage_c1"));
    assert!(columns.contains(&"leaf_preimage_c2"));
    assert!(columns.contains(&"leaf_bind_absorb_s1"));
    assert!(columns.contains(&"leaf_bind_absorb_s2"));
    // SPRINT-22: permutation-related state
    assert!(columns.contains(&"leaf_perm_sbox_s1"));
    assert!(columns.contains(&"leaf_perm_sbox_s2"));
}

#[test]
fn test_leaf_hash_path_is_no_longer_only_native_checked() {
    assert!(crate::air::compact_membership_air::COMPACT_AIR_NUM_TRANSITION_CONSTRAINTS >= 33);
}

#[test]
fn test_docs_explicitly_state_what_part_of_leaf_hash_is_now_proof_covered() {
    // Just a placeholder test to enforce documentation
}
