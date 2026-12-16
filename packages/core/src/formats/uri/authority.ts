import { split } from "../../codecs/base64.js";
import { int } from "../../codecs/values.js";

export function readAuthority(address: string) {
  const at = address.lastIndexOf("@");
  const userinfo = at < 0 ? undefined : address.slice(0, at);
  const match = /^(?:\[([^\]]+)\]|([^:/]+)):(\d+)\/?$/.exec(
    address.slice(at + 1),
  );
  if (!match) throw Error("INVALID_FIELD");
  return { userinfo, server: match[1] ?? match[2], port: int(match[3]) };
}

export function writeAuthority(
  server: string,
  port: number,
  credentials: string,
) {
  const host = server.includes(":") ? "[" + server + "]" : server;
  return (credentials ? credentials + "@" : "") + host + ":" + port;
}

export function readUserInfo(userinfo?: string) {
  if (userinfo === undefined) return {};
  const [username, password] = split(userinfo, ":");
  return {
    username: decodeURIComponent(username),
    password: password === undefined ? undefined : decodeURIComponent(password),
  };
}

export function writeUserInfo(username: string, password?: string) {
  return (
    encodeURIComponent(username) +
    (password === undefined ? "" : ":" + encodeURIComponent(password))
  );
}
