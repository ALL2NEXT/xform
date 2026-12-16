const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")

const moduleDir = path.resolve(".check/wasm")
fs.mkdirSync(moduleDir, { recursive: true })
fs.writeFileSync(path.join(moduleDir, "package.json"), '{"type":"commonjs"}\n')

const wasm = require(path.join(moduleDir, "xform_wasm.js"))
const request = {
  method: "detect",
  input: "trojan://secret@example.org:443#edge",
  target: null,
  options: { mode: "best_effort", parse: {}, max_output_bytes: null },
}

const fromJson = JSON.parse(wasm.invoke(JSON.stringify(request)))
assert.equal(fromJson.status, "complete")
assert.equal(fromJson.result.format, "uri")

const fromObject = wasm.invoke_value(request)
assert.equal(fromObject.status, "complete")
assert.equal(fromObject.result.format, "uri")

const capabilitiesRequest = {
  method: "capabilities",
  input: "",
  target: { format: "mihomo", scope: "nodes" },
  options: { mode: "best_effort", parse: {}, max_output_bytes: null },
}
const capabilities = JSON.parse(wasm.invoke(JSON.stringify(capabilitiesRequest)))
assert.equal(capabilities.status, "complete")
assert.equal(capabilities.result.format, "mihomo")
assert.equal(capabilities.result.core_version, "not_requested")

const capabilitiesObject = wasm.invoke_value(capabilitiesRequest)
assert.equal(capabilitiesObject.status, "complete")
assert.equal(capabilitiesObject.result.format, "mihomo")
assert.ok(capabilitiesObject.result.scopes.includes("fragment"))
assert.ok(capabilitiesObject.result.scopes.includes("profile"))

const profileRequest = {
  method: "convert",
  input: '{"inbounds":[{"type":"socks","tag":"local","listen_port":1080,"users":[{"username":"alice","password":"local-secret"}]}],"outbounds":[{"type":"trojan","tag":"Edge","server":"example.org","server_port":443,"password":"secret"}]}',
  target: { format: "sing-box", scope: "profile" },
  options: {
    mode: "strict",
    parse: { format_hint: "sing-box" },
    max_output_bytes: null,
  },
}
const profileFromJson = JSON.parse(wasm.invoke(JSON.stringify(profileRequest)))
assert.equal(profileFromJson.status, "complete")
assert.ok(profileFromJson.result.output.text.includes('"outbounds"'))
assert.ok(profileFromJson.result.output.text.includes('"listen_port": 1080'))
const profileFromObject = wasm.invoke_value(profileRequest)
assert.equal(profileFromObject.status, "complete")
assert.ok(profileFromObject.result.output.text.includes('"outbounds"'))
assert.ok(profileFromObject.result.output.text.includes('"listen_port": 1080'))

const fragmentRequest = {
  method: "convert",
  input: "rules:\n  - DOMAIN-SUFFIX,example.org,DIRECT\n",
  target: { format: "mihomo", scope: "fragment" },
  options: {
    mode: "best_effort",
    parse: { format_hint: "mihomo" },
    max_output_bytes: null,
  },
}
const fragmentFromJson = JSON.parse(wasm.invoke(JSON.stringify(fragmentRequest)))
assert.equal(fragmentFromJson.status, "complete")
assert.ok(fragmentFromJson.result.output.text.includes("DOMAIN-SUFFIX,example.org,DIRECT"))

const fragmentFromObject = wasm.invoke_value(fragmentRequest)
assert.equal(fragmentFromObject.status, "complete")
assert.ok(fragmentFromObject.result.output.text.includes("DOMAIN-SUFFIX,example.org,DIRECT"))

const xrayFragmentRequest = {
  method: "convert",
  input: '{"routing":{"rules":[{"domain":["full:example.org"],"network":"tcp","outboundTag":"DIRECT"}]}}',
  target: { format: "xray", scope: "fragment" },
  options: {
    mode: "best_effort",
    parse: { format_hint: "xray" },
    max_output_bytes: null,
  },
}
const xrayFragment = JSON.parse(wasm.invoke(JSON.stringify(xrayFragmentRequest)))
assert.equal(xrayFragment.status, "complete")
assert.ok(xrayFragment.result.output.text.includes("\"routing\""))
assert.ok(xrayFragment.result.output.text.includes("\"outboundTag\": \"DIRECT\""))

const singBoxFragmentRequest = {
  method: "convert",
  input: '{"route":{"rules":[{"domain":["example.org"],"source_ip_cidr":["192.0.2.0/24"],"action":"route","outbound":"edge"}],"final":"fallback"}}',
  target: { format: "sing-box", scope: "fragment" },
  options: {
    mode: "best_effort",
    parse: { format_hint: "sing-box" },
    max_output_bytes: null,
  },
}
const singBoxFragment = JSON.parse(wasm.invoke(JSON.stringify(singBoxFragmentRequest)))
assert.equal(singBoxFragment.status, "complete")
assert.ok(singBoxFragment.result.output.text.includes("\"source_ip_cidr\""))
assert.ok(singBoxFragment.result.output.text.includes("\"final\": \"fallback\""))

const singBoxFragmentObject = wasm.invoke_value(singBoxFragmentRequest)
assert.equal(singBoxFragmentObject.status, "complete")
assert.ok(singBoxFragmentObject.result.output.text.includes("\"source_ip_cidr\""))

process.stdout.write("WASM JSON, structured bridges, profile generation, and Xray/Mihomo/sing-box rule fragments passed\n")
