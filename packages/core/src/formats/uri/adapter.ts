import { checkProxy } from "./check.js";
import { str } from "../../codecs/values.js";
import type { DocumentAdapter } from "../contract.js";
import { lines } from "../shared/documents.js";
import { readUri } from "./decoder.js";
import { writeUri } from "./encoder.js";

const uriPattern =
  /\b(?:ssr?|vmess|vless|trojan|hy2|hysteria2?|tuic|anytls|socks5?|https?|naive\+https):\/\/[^\s<>"\x60]+/gi;

export const uri: DocumentAdapter = {
  id: "uri",
  checkProxy,
  scanLine: (text) => Array.from(text.matchAll(uriPattern), (m) => m[0]),
  proxy: {
    detect: (raw) => typeof raw === "string" && raw.includes("://"),
    decode: (raw, base) => readUri(str(raw), base),
    encode: writeUri,
  },
  decodedSize: (raw, node) =>
    node.protocol === "vmess" || node.protocol === "ssr" ? str(raw).length : 0,
  output: { assemble: lines },
};
