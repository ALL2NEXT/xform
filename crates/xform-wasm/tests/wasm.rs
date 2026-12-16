#![cfg(target_arch = "wasm32")]

use wasm_bindgen_test::wasm_bindgen_test;
use xform_core::{ApiRequest, ApiResponse, ConversionMode, ConvertOptions};
use xform_wasm::{invoke, invoke_value};

fn request() -> ApiRequest {
    ApiRequest {
        method: "detect".to_owned(),
        input: "trojan://secret@example.org:443#edge".to_owned(),
        target: None,
        options: ConvertOptions {
            mode: ConversionMode::BestEffort,
            ..ConvertOptions::default()
        },
    }
}

#[wasm_bindgen_test]
fn invokes_json_bridge_in_wasm() {
    let request = serde_json::to_string(&request()).expect("request JSON");
    let response = invoke(&request).expect("WASM bridge response");
    let response: ApiResponse = serde_json::from_str(&response).expect("response JSON");
    assert_eq!(response.status, "complete");
    assert_eq!(response.result.unwrap()["format"], "uri");
}

#[wasm_bindgen_test]
fn invokes_structured_javascript_bridge_in_wasm() {
    let request = serde_wasm_bindgen::to_value(&request()).expect("JavaScript request");
    let response = invoke_value(request).expect("WASM bridge response");
    let status = js_sys::Reflect::get(&response, &"status".into())
        .expect("status field")
        .as_string();
    let result = js_sys::Reflect::get(&response, &"result".into()).expect("result field");
    let format = js_sys::Reflect::get(&result, &"format".into())
        .expect("format field")
        .as_string();
    assert_eq!(status.as_deref(), Some("complete"));
    assert_eq!(format.as_deref(), Some("uri"));
}
