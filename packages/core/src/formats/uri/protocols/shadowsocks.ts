import { decodeBase64, encodeBase64, split } from "../../../codecs/base64.js";
import { str } from "../../../codecs/values.js";
import type { Protocol } from "../../../model/protocols.js";
import type { Reader } from "../../shared/reader.js";

export function readShadowsocks(
  auth: string,
  r: Reader,
  legacy: boolean,
): Protocol {
  const [method, password] = split(
    auth.includes(":") ? auth : decodeBase64(auth),
    ":",
  );
  const plugin = r.text("plugin");
  const [name, opts] = split(plugin ?? "", ";");
  return {
    protocol: "ss",
    method: decodeURIComponent(method),
    password:
      !legacy && auth.includes(":")
        ? decodeURIComponent(str(password))
        : str(password),
    plugin: plugin === undefined ? undefined : name,
    pluginOptions: opts,
  };
}

export function writeShadowsocks(n: Extract<Protocol, { protocol: "ss" }>) {
  return {
    credentials: n.method.startsWith("2022-")
      ? encodeURIComponent(n.method) + ":" + encodeURIComponent(n.password)
      : encodeBase64(n.method + ":" + n.password, true),
    query: {
      plugin:
        n.plugin === undefined
          ? undefined
          : n.plugin +
            (n.pluginOptions === undefined ? "" : ";" + n.pluginOptions),
    },
  };
}
