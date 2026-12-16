// Reject duplicated JSON keys before JSON.parse can discard a security setting.
export function jsonBoundary(text: string, maxDepth: number) {
  const stack: Set<string>[] = [];
  let start = -1;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (start >= 0) {
      if (c === "\\") {
        i++;
        continue;
      }
      if (c !== '"') continue;
      let next = i + 1;
      while (next < text.length && /\s/.test(text[next])) next++;
      if (text[next] === ":") {
        const keys = stack[stack.length - 1],
          key = JSON.parse(text.slice(start, i + 1));
        if (!keys || keys.has(key)) throw Error("FIELD_CONFLICT");
        keys.add(key);
      }
      start = -1;
    } else if (c === '"') start = i;
    else if (c === "{" || c === "[") {
      if (stack.length >= maxDepth) throw Error("DECODE_LIMIT_EXCEEDED");
      stack.push(new Set());
    } else if (c === "}" || c === "]") {
      stack.pop();
      if (!stack.length) return i + 1;
    }
  }
  throw Error("FORMAT_AMBIGUOUS");
}
export function embedded(text: string): unknown {
  jsonBoundary(text, 256);
  return JSON.parse(text);
}
