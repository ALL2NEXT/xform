import { checkProxy } from "./check.js";
import { str } from "../../codecs/values.js";
import type { DocumentAdapter } from "../contract.js";
import { document, lines } from "../shared/documents.js";
import { type Ini, readIni, section, writeIni } from "./codec.js";

export function iniAdapter(id: Ini): DocumentAdapter {
  const header = id === "quantumult-x" ? "[server_local]" : "[Proxy]";
  return {
    id,
    checkProxy,
    detectText: (text) =>
      id === "quantumult-x"
        ? /^\[server_local\]/im.test(text)
        : /^\[proxy\]/im.test(text) &&
          (id === "loon"
            ? /=\s*shadowsocks,/i.test(text) || !/=\s*ss,/i.test(text)
            : !/=\s*shadowsocks,/i.test(text)),
    readDocument: (raw) =>
      document(typeof raw === "string" ? section(raw, id) : raw, "proxies"),
    readProfile(profile, { proxies, ...rest }) {
      profile.extensions = rest;
    },
    proxy: {
      detect: (raw) => typeof raw === "string" && raw.includes(header),
      decode: (raw, base) => readIni(str(raw), base, id),
      encode: (node) => writeIni(node, id),
    },
    output: { assemble: (rows) => header + "\n" + lines(rows) },
  };
}
