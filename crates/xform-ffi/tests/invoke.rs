#[test]
fn uniffi_entrypoint_forwards_a_valid_json_request() {
    let request = r#"{"method":"detect","input":"trojan://secret@example.org:443#edge","target":null,"options":{"mode":"best_effort","parse":{},"max_output_bytes":null}}"#;
    let response = xform_ffi::invoke(request.to_owned());
    assert!(response.contains("\"status\":\"complete\""));
    assert!(response.contains("\"format\":\"uri\""));
}
