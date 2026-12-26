const DANGEROUS_GLOBALS = new Set(['eval', 'Function', 'require', 'fetch', 'WebAssembly']);
const GLOBAL_CONTAINERS = new Set(['global', 'globalThis', 'window', 'self', 'process']);
const JS_KEYWORDS = new Set([
  'if', 'else', 'for', 'while', 'do', 'return', 'new', 'typeof', 'void', 'delete',
  'throw', 'try', 'catch', 'finally', 'case', 'switch', 'in', 'of', 'instanceof',
  'const', 'let', 'var', 'function', 'class', 'async', 'await', 'yield', 'export',
  'import', 'default', 'from', 'as', 'true', 'false', 'null', 'undefined',
]);

/**
 * Lightweight stateful JavaScript lexer (skips comments, decodes string literal values,
 * keeps track of identifiers, punctuation, and template literals cleanly).
 * @param {string} src
 * @returns {Array<{ type: 'ident' | 'string' | 'punct', value: string, line: number }>}
 */
export function tokenizeJs(src) {
  const tokens = [];
  let i = 0;
  let line = 1;
  const n = src.length;

  while (i < n) {
    const ch = src[i];
    if (ch === '\n') { line++; i++; continue; }
    if (ch === ' ' || ch === '\t' || ch === '\r') { i++; continue; }

    // Line comment
    if (ch === '/' && src[i + 1] === '/') {
      i += 2;
      while (i < n && src[i] !== '\n') i++;
      continue;
    }
    // Block comment
    if (ch === '/' && src[i + 1] === '*') {
      i += 2;
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) {
        if (src[i] === '\n') line++;
        i++;
      }
      i += 2;
      continue;
    }
    // Strings and template literals (skip ${} expressions simply as separate tokens)
    if (ch === '\'' || ch === '"') {
      const quote = ch;
      i++;
      let val = '';
      while (i < n && src[i] !== quote) {
        if (src[i] === '\\' && i + 1 < n) {
          val += src[i] + src[i + 1];
          if (src[i + 1] === '\n') line++;
          i += 2;
        } else {
          if (src[i] === '\n') line++;
          val += src[i++];
        }
      }
      i++;
      tokens.push({ type: 'string', value: val, line });
      continue;
    }
    if (ch === '`') {
      i++;
      let val = '';
      while (i < n && src[i] !== '`') {
        if (src[i] === '\\' && i + 1 < n) {
          val += src[i] + src[i + 1];
          if (src[i + 1] === '\n') line++;
          i += 2;
        } else {
          if (src[i] === '\n') line++;
          val += src[i++];
        }
      }
      i++;
      tokens.push({ type: 'string', value: val, line });
      continue;
    }
    // Identifiers / keywords
    if (/[a-zA-Z_$]/.test(ch)) {
      let val = ch;
      i++;
      while (i < n && /[a-zA-Z0-9_$]/.test(src[i])) val += src[i++];
      tokens.push({ type: 'ident', value: val, line });
      continue;
    }
    // Skip regex literals roughly when preceded by statement/operator punctuation
    if (ch === '/') {
      const prev = tokens[tokens.length - 1];
      const canBeRegex =
        !prev ||
        (prev.type === 'punct' && /[=(,[!&|?:;{}~^+\-*]/.test(prev.value)) ||
        (prev.type === 'ident' && (prev.value === 'return' || prev.value === 'throw' || prev.value === 'case'));
      if (canBeRegex) {
        let j = i + 1;
        let inClass = false;
        let valid = false;
        while (j < n && src[j] !== '\n') {
          if (src[j] === '\\') { j += 2; continue; }
          if (src[j] === '[') inClass = true;
          else if (src[j] === ']') inClass = false;
          else if (src[j] === '/' && !inClass) { valid = true; j++; break; }
          j++;
        }
        if (valid) {
          while (j < n && /[gimsuyvd]/.test(src[j])) j++;
          i = j;
          tokens.push({ type: 'punct', value: 'REGEX', line });
          continue;
        }
      }
    }
    // Punctuation
    tokens.push({ type: 'punct', value: ch, line });
    i++;
  }
  return tokens;
}

/**
 * Analyze JS token stream for AST-level indirection tricks that evade regexes:
 * - Aliased dangerous globals (`const e = eval; e(payload)` or `const r = require; r(...)`)
 * - Computed member calls on global containers (`globalThis[key](arg)`)
 * - Dynamic non-literal `import(variable)`
 * @param {string} src
 * @returns {string[]} Distinct finding reasons (empty when clean).
 */
export function analyzeJsIndirection(src) {
  if (!src || typeof src !== 'string') return [];
  const tokens = tokenizeJs(src);
  /** @type {Array<Map<string, string | null>>} */
  const scopes = [new Map()]; // null marks a shadowed local binding
  const reasons = new Set();

  const resolveAlias = (name) => {
    for (let s = scopes.length - 1; s >= 0; s--) {
      if (scopes[s].has(name)) return scopes[s].get(name);
    }
    return null;
  };
  const setAlias = (name, target) => {
    scopes[scopes.length - 1].set(name, target);
  };

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    const t1 = tokens[i + 1];
    const t2 = tokens[i + 2];
    const t3 = tokens[i + 3];
    const t4 = tokens[i + 4];
    const t5 = tokens[i + 5];

    if (t.type === 'punct' && t.value === '{') {
      const prev = tokens[i - 1];
      if (prev?.value !== 'const' && prev?.value !== 'let' && prev?.value !== 'var') {
        scopes.push(new Map());
      }
      continue;
    }
    if (t.type === 'punct' && t.value === '}') {
      if (scopes.length > 1) scopes.pop();
      continue;
    }
    // Shadow `catch (e)` bindings inside the upcoming catch block
    if (t.type === 'ident' && t.value === 'catch' && t1?.value === '(' && t2?.type === 'ident' && t3?.value === ')') {
      if (tokens[i + 4]?.value === '{') {
        scopes.push(new Map([[t2.value, null]]));
        i += 4;
        continue;
      }
    }

    // Direct alias: `const e = eval` or `const fn = Function` or `const f = globalThis.fetch`
    if (t.type === 'ident' && (t.value === 'const' || t.value === 'let' || t.value === 'var')) {
      if (t1?.type === 'ident' && t2?.type === 'punct' && t2.value === '=') {
        if (t3?.type === 'ident' && DANGEROUS_GLOBALS.has(t3.value)) {
          // Ensure it's not a call like `const x = require('fs')` — must terminate expression
          if (!t4 || t4.value === ';' || t4.value === ',' || t4.value === ')' || t4.line !== t3.line) {
            setAlias(t1.value, t3.value);
          } else {
            setAlias(t1.value, null);
          }
        } else if (
          t3?.type === 'ident' &&
          GLOBAL_CONTAINERS.has(t3.value) &&
          t4?.value === '.' &&
          t5?.type === 'ident' &&
          DANGEROUS_GLOBALS.has(t5.value)
        ) {
          const t6 = tokens[i + 6];
          if (!t6 || t6.value === ';' || t6.value === ',' || t6.line !== t5.line) {
            setAlias(t1.value, `${t3.value}.${t5.value}`);
          } else {
            setAlias(t1.value, null);
          }
        } else {
          // Shadow outer alias when redeclared to a non-dangerous value in inner scope
          setAlias(t1.value, null);
        }
      }

      // Destructured alias: `const { eval: e } = globalThis`
      if (t1?.value === '{') {
        let j = i + 2;
        const found = [];
        while (j < tokens.length && tokens[j].value !== '}') {
          const prop = tokens[j];
          if (prop.type === 'ident' && DANGEROUS_GLOBALS.has(prop.value)) {
            if (tokens[j + 1]?.value === ':' && tokens[j + 2]?.type === 'ident') {
              found.push([tokens[j + 2].value, prop.value]);
              j += 3;
              continue;
            }
            found.push([prop.value, prop.value]);
          }
          j++;
        }
        if (
          found.length > 0 &&
          tokens[j]?.value === '}' &&
          tokens[j + 1]?.value === '=' &&
          tokens[j + 2]?.type === 'ident' &&
          GLOBAL_CONTAINERS.has(tokens[j + 2].value)
        ) {
          for (const [alias, target] of found) {
            setAlias(alias, `${tokens[j + 2].value}.${target}`);
          }
          i = j + 2;
          continue;
        }
        // Skip past object destructuring braces so they don't imbalance the scope stack
        i = j;
        continue;
      }
    }

    // Call to an aliased dangerous global: `e(payload)`
    const target = t.type === 'ident' && !JS_KEYWORDS.has(t.value) ? resolveAlias(t.value) : null;
    if (target && t1?.value === '(') {
      const prev = tokens[i - 1];
      if (!prev || (prev.value !== '.' && prev.value !== 'function' && prev.value !== 'const' && prev.value !== 'let' && prev.value !== 'var')) {
        reasons.add(`aliased call "${t.value}(...)" invoking ${target} (line ${t.line})`);
      }
    }

    // Computed call on global container: `globalThis[key](arg)` (skip plain string literal if safe)
    if (
      t.type === 'ident' &&
      GLOBAL_CONTAINERS.has(t.value) &&
      t1?.value === '['
    ) {
      let depth = 1;
      let k = i + 2;
      let isNonLiteral = false;
      while (k < tokens.length && depth > 0) {
        if (tokens[k].value === '[') depth++;
        else if (tokens[k].value === ']') depth--;
        else if (depth === 1 && tokens[k].type !== 'string') isNonLiteral = true;
        k++;
      }
      if (isNonLiteral && tokens[k]?.value === '(') {
        reasons.add(`computed call "${t.value}[expr](...)" (line ${t.line})`);
      }
    }

    // Dynamic `import(...)` only when combined with suspicious protocol/concat/decode (avoids config-loader noise)
    if (t.type === 'ident' && t.value === 'import' && t1?.value === '(') {
      let depth = 1;
      let k = i + 2;
      const argTokens = [];
      while (k < tokens.length && depth > 0) {
        if (tokens[k].value === '(') depth++;
        else if (tokens[k].value === ')') depth--;
        if (depth > 0) argTokens.push(tokens[k]);
        k++;
      }
      const rawExpr = argTokens.map((x) => x.value).join(' ');
      if (/\b(?:atob|fromCharCode|Buffer)\b|data:|https?:/i.test(rawExpr) && argTokens.some((x) => x.type !== 'string')) {
        reasons.add(`suspicious dynamic import(...) (line ${t.line})`);
      }
    }
  }

  return [...reasons];
}
