export function ipv4Words(address: string) {
  const parts = address.split(".");
  if (
    parts.length !== 4 ||
    !parts.every(
      (part) => /^(?:0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255,
    )
  )
    return;
  return parts.map(Number);
}

export function ipv6Words(address: string) {
  if (!address.includes(":")) return;
  if (address.includes(".")) {
    const last = address.lastIndexOf(":"),
      v4 = ipv4Words(address.slice(last + 1));
    if (!v4) return;
    address =
      address.slice(0, last + 1) +
      ((v4[0] << 8) + v4[1]).toString(16) +
      ":" +
      ((v4[2] << 8) + v4[3]).toString(16);
  }
  const parts = address.split("::");
  if (parts.length > 2) return;
  const left = parts[0] ? parts[0].split(":") : [];
  const right = parts[1] ? parts[1].split(":") : [];
  const used = left.length + right.length;
  if (parts.length === 1 ? used !== 8 : used >= 8) return;
  if ([...left, ...right].some((word) => !/^[a-f\d]{1,4}$/i.test(word))) return;
  return [
    ...left.map((v) => Number.parseInt(v, 16)),
    ...Array<number>(8 - used).fill(0),
    ...right.map((v) => Number.parseInt(v, 16)),
  ];
}

export function splitEndpoint(value: string) {
  const match = /^(?:\[([^\]]+)\]|([^:]+)):(\d+)$/.exec(value);
  return match
    ? { address: match[1] ?? match[2], port: Number(match[3]) }
    : undefined;
}

export function endpoint(address: string, port: number) {
  return (address.includes(":") ? "[" + address + "]" : address) + ":" + port;
}
