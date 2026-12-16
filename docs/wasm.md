# WebAssembly

`xform-wasm` exposes two synchronous functions:

- `invoke(request_json: &str) -> Result<String, JsError>` for JSON string hosts.
- `invoke_value(request: JsValue) -> Result<JsValue, JsError>` for structured JavaScript values.

Both call the same `xform-core` JSON API. The binding does not use DOM, browser storage, Node filesystem, network, or timer APIs. The host obtains input and decides where output goes.

Build and smoke-test with:

```sh
rustup target add wasm32-unknown-unknown
cargo build --release -p xform-wasm --target wasm32-unknown-unknown --locked
wasm-bindgen target/wasm32-unknown-unknown/release/xform_wasm.wasm --target nodejs --out-dir .check/wasm
node scripts/test-wasm-smoke.cjs
```

The Node smoke test calls both exports and checks capabilities, Profile output with a SOCKS inbound, and routing fragments. WASM test functions compile with `cargo test -p xform-wasm --target wasm32-unknown-unknown --no-run`; the Windows `wasm-bindgen-test` runner has not executed successfully in this workspace. The release artifact size and current limits are recorded in the [implementation report](rust-implementation-report.md).
