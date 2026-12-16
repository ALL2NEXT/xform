import type { Protocol } from "../../../model/protocols.js";
import type { Reader } from "../../shared/reader.js";

export function readHysteria2(auth: string, r: Reader): Protocol {
  return {
    protocol: "hysteria2",
    password: decodeURIComponent(auth),
    obfs: r.text("obfs"),
    obfsPassword: r.text("obfs-password"),
    ports: r
      .text("mport")
      ?.split(",")
      .map((v) => v.replace("-", ":")),
  };
}

export function writeHysteria2(
  n: Extract<Protocol, { protocol: "hysteria2" }>,
) {
  return {
    credentials: encodeURIComponent(n.password),
    query: {
      obfs: n.obfs,
      "obfs-password": n.obfsPassword,
      mport: n.ports?.map((v) => v.replace(":", "-")).join(","),
    },
  };
}
