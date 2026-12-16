use std::process::Command;

#[test]
fn replay_sample_log_without_system_access() {
    let output = Command::new(env!("CARGO_BIN_EXE_guard-core"))
        .args([
            "replay",
            "guard.example.toml",
            "tests/fixtures/1.xml",
            "tests/fixtures/2.xml",
            "tests/fixtures/2.xml",
            "tests/fixtures/3.xml",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    let result = String::from_utf8(output.stdout).unwrap();
    assert!(result.contains("BlockUntil("), "{result}");
    assert!(result.contains("observed=3 simulated_blocks=1"), "{result}");
}
