//! UniFFI JSON bridge. Generated language bindings are produced by the host build.

uniffi::setup_scaffolding!();

#[uniffi::export]
pub fn invoke(request_json: String) -> String {
    xform_core::api::invoke(&request_json).unwrap_or_else(|_| {
        r#"{"status":"failed","result":null,"diagnostics":[{"code":"INVALID_FIELD","severity":"error","stage":"plan","source_id":null,"node_id":null,"field_path":null,"message":"Invalid or unsupported xform request.","target":null,"evidence":null}]}"#.to_owned()
    })
}
