const alphabet =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
export function encodeBase64(text: string, url = false) {
  const bytes = encodeURIComponent(text).replace(/%([\da-f]{2})/gi, (_, v) =>
    String.fromCharCode(Number.parseInt(v, 16)),
  );
  let out = "",
    bits = 0,
    b = 0;
  for (const ch of bytes) {
    b = (b << 8) | ch.charCodeAt(0);
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      out += alphabet[(b >> bits) & 63];
    }
  }
  if (bits) out += alphabet[(b << (6 - bits)) & 63];
  return url
    ? out.replace(/\+/g, "-").replace(/\//g, "_")
    : out.padEnd(Math.ceil(out.length / 4) * 4, "=");
}
export function decodeBase64(text: string) {
  const s = text.replace(/\s/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (
    !/^[A-Za-z0-9+/]*={0,2}$/.test(s) ||
    s.replace(/=/g, "").length % 4 === 1 ||
    (s.includes("=") && s.length % 4)
  )
    throw Error("INVALID_FIELD");
  let out = "",
    bits = 0,
    b = 0;
  for (const ch of s) {
    if (ch === "=") break;
    b = (b << 6) | alphabet.indexOf(ch);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out += "%" + ((b >> bits) & 255).toString(16).padStart(2, "0");
    }
  }
  return decodeURIComponent(out);
}
export const split = (s: string, sep: string): [string, string | undefined] => {
  const i = s.indexOf(sep);
  return i < 0 ? [s, undefined] : [s.slice(0, i), s.slice(i + sep.length)];
};
