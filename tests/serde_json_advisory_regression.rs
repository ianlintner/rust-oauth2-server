//! Targeted regression for serde_json RUSTSEC-2026-0649 / RUSTSEC-2026-0650.
//!
//! The pinned serde_json 1.0.157 validates RawValue content on every
//! construction path and rejects deeply nested RawValue-wrapper payloads
//! instead of overflowing the parser stack.

use serde::de::Deserialize;
use serde_json::{Map, Value};

#[test]
fn raw_value_from_map_rejects_injected_json() {
    let input = r#"{"$serde_json::private::RawValue":"1,\"role\":\"admin\""}"#;
    let map: Map<String, Value> = serde_json::from_str(input).unwrap();

    let result = <&serde_json::value::RawValue>::deserialize(&map);
    assert!(
        result.is_err(),
        "untrusted Map content must not become a RawValue holding multiple JSON values"
    );
}

#[test]
fn deeply_nested_raw_value_wrapper_is_rejected_not_a_stack_overflow() {
    fn payload(layers: usize) -> String {
        let mut nested = "1".to_string();
        for _ in 0..layers {
            let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
                .replace('\\', "\\u005c")
                .replace('"', "\\u0022");
            nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
        }
        nested
    }

    let result = serde_json::from_str::<Value>(&payload(400));
    assert!(
        result.is_err(),
        "the nesting-limit bypass must return a parse error, not overflow the stack"
    );
}
