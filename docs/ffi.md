# Native FFI

`xform-ffi` exposes a UniFFI `invoke(String) -> String` function. The string contains an `ApiRequest` JSON object; the returned string contains an `ApiResponse`. The FFI layer does not expose Rust model structs as language-specific objects, which keeps the bridge serialization-based.

Build the library and generate bindings on the host:

```sh
cargo build --release -p xform-ffi --locked
cargo run -p xform-ffi --features bindgen-cli --bin uniffi-bindgen --locked -- generate target/release/libxform_ffi.so --language kotlin --out-dir .check/ffi-kotlin
cargo run -p xform-ffi --features bindgen-cli --bin uniffi-bindgen --locked -- generate target/release/libxform_ffi.so --language swift --out-dir .check/ffi-swift
```

Use the platform library path on Windows or macOS instead of the Linux `.so` shown above. Binding generation succeeded on Windows in this workspace. Kotlin/Swift host compilation, app linking, and invocation tests remain unverified. Keep FFI calls in memory and do not log request or response strings containing credentials.
