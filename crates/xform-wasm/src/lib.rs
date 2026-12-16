use wasm_bindgen::prelude::*;

/// JSON string bridge for hosts that prefer a stable, serialization-based ABI.
#[wasm_bindgen]
pub fn invoke(request_json: &str) -> Result<String, JsError> {
    xform_core::api::invoke(request_json)
        .map_err(|_| JsError::new("Invalid or unsupported xform request"))
}

/// Structured JavaScript bridge. No DOM, Node, network, or file APIs are used.
#[wasm_bindgen]
pub fn invoke_value(request: JsValue) -> Result<JsValue, JsError> {
    let request: xform_core::ApiRequest = serde_wasm_bindgen::from_value(request)
        .map_err(|_| JsError::new("Invalid xform request object"))?;
    let json = serde_json::to_string(&request)
        .map_err(|_| JsError::new("Request serialization failed"))?;
    let response = xform_core::api::invoke(&json)
        .map_err(|_| JsError::new("Invalid or unsupported xform request"))?;
    js_sys::JSON::parse(&response).map_err(|_| JsError::new("Response serialization failed"))
}
