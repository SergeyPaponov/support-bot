// Tokenize before JSON.parse so escaped duplicate keys cannot be collapsed.
// The only extension is single-quoted strings, decoded one escape at a time.
export function parseStructured(text: string, restricted = false, maxDepth = 32, maxItems = 20000): unknown {
  const keys: Set<string>[] = [];
  let out = '', items = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === '{' || c === '[') {
      if (keys.length >= maxDepth) throw new RangeError();
      keys.push(new Set());
    }
    if (c === '}' || c === ']') keys.pop();
    if (c === ',' || c === ':' || c === '{' || c === '[') {
      if (++items > maxItems) throw new RangeError();
    }
    if (c !== '"' && !(restricted && c === "'")) {
      if (restricted) out += c;
      continue;
    }
    const start = i;
    let token = '"';
    while (++i < text.length && text[i] !== c) {
      const ch = text[i]!;
      if (ch === '\\') {
        const escaped = text[++i];
        if (restricted) token += c === "'" && escaped === "'" ? "'" : '\\' + escaped;
      } else if (restricted) token += ch === '"' ? '\\"' : ch;
    }
    if (i >= text.length) throw new SyntaxError();
    token = restricted ? token + '"' : text.slice(start, i + 1);
    let next = i + 1;
    while (next < text.length && /[ \t\r\n]/.test(text[next]!)) next++;
    if (text[next] === ':') {
      const key = (JSON.parse(token) as string).toLowerCase();
      const scope = keys.at(-1);
      if (!scope || scope.has(key) || ['constructor','prototype','__proto__'].includes(key)) throw new SyntaxError();
      scope.add(key);
    }
    if (restricted) out += token;
  }
  return JSON.parse(restricted ? out : text);
}
