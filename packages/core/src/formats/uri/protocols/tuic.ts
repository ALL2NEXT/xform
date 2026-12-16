import { split } from "../../../codecs/base64.js";
import { str } from "../../../codecs/values.js";
import type { Protocol } from "../../../model/protocols.js";
import type { Reader } from "../../shared/reader.js";
import { writeUserInfo } from "../authority.js";

export function readTuic(auth: string, r: Reader): Protocol {
  const [uuid, password] = split(auth, ":");
  return {
    protocol: "tuic",
    uuid: decodeURIComponent(uuid),
    password: decodeURIComponent(str(password)),
    congestion: r.text("congestion_control"),
  };
}

export function writeTuic(n: Extract<Protocol, { protocol: "tuic" }>) {
  return {
    credentials: writeUserInfo(n.uuid, n.password),
    query: { congestion_control: n.congestion },
  };
}
