import type { Transport } from "../../model/node.js";
export function transportKind(value = "tcp"): Transport["kind"] {
  if (value === "raw") return "tcp";
  if (value === "splithttp") return "xhttp";
  if (
    ![
      "tcp",
      "ws",
      "grpc",
      "httpupgrade",
      "xhttp",
      "http",
      "kcp",
      "quic",
    ].includes(value)
  )
    throw Error("TRANSPORT_UNSUPPORTED");
  return value as Transport["kind"];
}
