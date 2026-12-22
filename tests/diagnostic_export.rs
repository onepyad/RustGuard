use guard_core::diagnostic_wire::{WIRE_LIMIT, decode, encode};

#[test]
#[ignore = "Local validation of a diagnostic JSON export via RUSTGUARD_TEST_EXPORT"]
fn roundtrip_export() {
    let path = std::env::var_os("RUSTGUARD_TEST_EXPORT").expect("path to an exported package");
    let file: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let mut total = 0;
    for agent in file["agents"].as_array().unwrap() {
        let report = &agent["report"];
        if report.is_null() {
            continue;
        }
        let encoded = encode(report.clone(), WIRE_LIMIT, true).unwrap();
        let rows = report["lines"].as_array().unwrap().len();
        println!(
            "{} lines, {} bytes -> {} bytes",
            rows,
            report.to_string().len(),
            encoded.to_string().len()
        );
        assert!(decode(encoded).as_ref() == Some(report), "report mismatch");
        total += rows;
    }
    assert!(total > 0);
}
