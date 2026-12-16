import { requireValue as must } from "../../codecs/objects.js";
import { list, obj, str } from "../../codecs/values.js";
import type { Obj } from "../../model/value.js";
import { References } from "../../validation/references.js";
import { keys, port } from "../shared/validate.js";

export function validateOutput(config: Obj) {
  keys(config, ["outbounds", "inbounds", "routing", "log"]);
  const refs = new References();
  for (const raw of list(config.outbounds)) {
    const o = obj(raw),
      sock = obj(obj(o.streamSettings ?? {}).sockopt ?? {});
    refs.add(
      str(o.tag),
      sock.dialerProxy === undefined ? [] : [str(sock.dialerProxy)],
    );
  }
  if (config.log !== undefined) keys(obj(config.log), ["loglevel"]);
  for (const raw of list(config.inbounds ?? [])) {
    const o = obj(raw);
    keys(o, ["listen", "port", "protocol", "settings", "tag"]);
    must(o.listen === "127.0.0.1" || o.listen === "::1");
    port(o.port);
    must(["http", "socks", "mixed"].includes(str(o.protocol)));
    if (o.settings !== undefined) {
      keys(obj(o.settings), ["auth"]);
      must(obj(o.settings).auth === "noauth");
    }
    if (o.tag !== undefined) refs.addInbound(str(o.tag));
  }
  const routing = obj(config.routing ?? {});
  keys(routing, ["rules"]);
  for (const raw of list(routing.rules ?? [])) {
    const r = obj(raw);
    keys(r, ["type", "domain", "network", "outboundTag", "inboundTag"]);
    if (r.type !== undefined) must(r.type === "field");
    if (r.network !== undefined) must(r.network === "tcp,udp");
    must(
      r.domain !== undefined ||
        r.network !== undefined ||
        r.inboundTag !== undefined,
    );
    if (r.domain !== undefined) {
      const domains = list(r.domain).map(str);
      must(domains.length && domains.every(Boolean));
    }
    if (r.inboundTag !== undefined)
      (typeof r.inboundTag === "string"
        ? [r.inboundTag]
        : list(r.inboundTag).map(str)
      ).forEach((id) => {
        refs.requireInbound(id);
      });
    refs.requireOutbound(str(r.outboundTag));
  }
  refs.validate();
}
