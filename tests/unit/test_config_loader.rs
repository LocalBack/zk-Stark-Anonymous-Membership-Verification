use zk_membership_stark::config::load_profile;

#[test]
fn test_baseline_config_files_load() {
    let p96 = load_profile("configs/baseline-96bit.toml").unwrap();
    let p100 = load_profile("configs/baseline-100bit.toml").unwrap();

    assert_eq!(p96.security_level_bits, 96);
    assert_eq!(p100.security_level_bits, 100);
    assert_eq!(p96.profile_name, "baseline-96bit");
    assert_eq!(p100.profile_name, "baseline-100bit");
}
