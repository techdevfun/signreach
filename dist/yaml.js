/**
 * Minimal zero-dependency YAML subset parser, written for GitHub Actions
 * workflow files. Supports block maps, block lists, flow lists/maps,
 * quoted and plain scalars, block scalars (| and >), and comments.
 * Anchors, aliases and merge keys are NOT supported; a file that needs
 * them raises YamlError so callers can fail closed (UNKNOWN, never SAFE).
 */
export class YamlError extends Error {
}
function stripComment(s) {
    let quote = null;
    for (let i = 0; i < s.length; i++) {
        const c = s[i];
        if (quote) {
            if (c === quote && s[i - 1] !== "\\")
                quote = null;
        }
        else if (c === '"' || c === "'") {
            quote = c;
        }
        else if (c === "#" &&
            (i === 0 || s[i - 1] === " " || s[i - 1] === "\t")) {
            return s.slice(0, i).replace(/\s+$/, "");
        }
    }
    return s;
}
function toLines(src) {
    const out = [];
    const rawLines = src.split(/\r?\n/);
    for (let n = 0; n < rawLines.length; n++) {
        const raw = rawLines[n];
        if (/^\s*(---|\.\.\.)\s*$/.test(raw))
            continue;
        const noComment = stripComment(raw);
        if (noComment.trim() === "")
            continue;
        const indent = noComment.length - noComment.replace(/^ +/, "").length;
        if (noComment.slice(0, indent).includes("\t")) {
            throw new YamlError(`line ${n + 1}: tab indentation is not supported`);
        }
        out.push({ indent, text: noComment.trim(), raw, num: n + 1 });
    }
    return out;
}
export function parseScalar(s) {
    const t = s.trim();
    if (t === "" || t === "~" || t === "null" || t === "Null" || t === "NULL") {
        return null;
    }
    if (t === "true" || t === "True")
        return true;
    if (t === "false" || t === "False")
        return false;
    if ((t.startsWith('"') && t.endsWith('"') && t.length >= 2) ||
        (t.startsWith("'") && t.endsWith("'") && t.length >= 2)) {
        const inner = t.slice(1, -1);
        return t.startsWith('"')
            ? inner.replace(/\\"/g, '"').replace(/\\\\/g, "\\")
            : inner.replace(/''/g, "'");
    }
    if (t.startsWith("[") && t.endsWith("]")) {
        const inner = t.slice(1, -1).trim();
        if (inner === "")
            return [];
        return splitFlow(inner).map((p) => parseScalar(p));
    }
    if (t.startsWith("{") && t.endsWith("}")) {
        const inner = t.slice(1, -1).trim();
        const obj = {};
        if (inner === "")
            return obj;
        for (const part of splitFlow(inner)) {
            const idx = part.indexOf(":");
            if (idx < 0)
                throw new YamlError(`bad flow mapping entry: ${part}`);
            obj[unquoteKey(part.slice(0, idx).trim())] = parseScalar(part.slice(idx + 1));
        }
        return obj;
    }
    if (/^-?\d+$/.test(t))
        return Number.parseInt(t, 10);
    if (/^-?\d+\.\d+$/.test(t))
        return Number.parseFloat(t);
    return t;
}
function splitFlow(inner) {
    const parts = [];
    let depth = 0;
    let quote = null;
    let cur = "";
    for (let i = 0; i < inner.length; i++) {
        const c = inner[i];
        if (quote) {
            cur += c;
            if (c === quote && inner[i - 1] !== "\\")
                quote = null;
        }
        else if (c === '"' || c === "'") {
            quote = c;
            cur += c;
        }
        else if (c === "[" || c === "{") {
            depth++;
            cur += c;
        }
        else if (c === "]" || c === "}") {
            depth--;
            cur += c;
        }
        else if (c === "," && depth === 0) {
            parts.push(cur.trim());
            cur = "";
        }
        else {
            cur += c;
        }
    }
    if (cur.trim() !== "")
        parts.push(cur.trim());
    return parts;
}
function unquoteKey(k) {
    const v = parseScalar(k);
    return typeof v === "string" ? v : String(v);
}
/** Split "key: value" at the first colon that ends the key. */
function splitKey(text) {
    let quote = null;
    let depth = 0;
    for (let i = 0; i < text.length; i++) {
        const c = text[i];
        if (quote) {
            if (c === quote && text[i - 1] !== "\\")
                quote = null;
        }
        else if (c === '"' || c === "'") {
            quote = c;
        }
        else if (c === "[" || c === "{") {
            depth++;
        }
        else if (c === "]" || c === "}") {
            depth--;
        }
        else if (c === ":" && depth === 0) {
            const after = text[i + 1];
            if (after === undefined || after === " ") {
                return {
                    key: unquoteKey(text.slice(0, i).trim()),
                    rest: text.slice(i + 1).trim(),
                };
            }
        }
    }
    return null;
}
function parseBlock(cur, indent) {
    const first = cur.lines[cur.i];
    if (!first || first.indent < indent)
        return null;
    if (first.text === "-" || first.text.startsWith("- ")) {
        return parseList(cur, indent);
    }
    return parseMap(cur, indent);
}
function parseList(cur, indent) {
    const items = [];
    while (cur.i < cur.lines.length) {
        const line = cur.lines[cur.i];
        if (line.indent !== indent)
            break;
        if (!(line.text === "-" || line.text.startsWith("- ")))
            break;
        const afterDash = line.text === "-" ? "" : line.text.slice(2).trim();
        if (afterDash === "") {
            cur.i++;
            const next = cur.lines[cur.i];
            items.push(next && next.indent > indent ? parseBlock(cur, next.indent) : null);
            continue;
        }
        const kv = splitKey(afterDash);
        if (kv) {
            // Inline map start: rewrite the line as a map line at indent + 2.
            cur.lines[cur.i] = {
                indent: indent + 2,
                text: afterDash,
                raw: line.raw,
                num: line.num,
            };
            items.push(parseMap(cur, indent + 2));
        }
        else {
            items.push(parseScalar(afterDash));
            cur.i++;
        }
    }
    return items;
}
function parseMap(cur, indent) {
    const obj = {};
    while (cur.i < cur.lines.length) {
        const line = cur.lines[cur.i];
        if (line.indent !== indent)
            break;
        if (line.text === "-" || line.text.startsWith("- "))
            break;
        const kv = splitKey(line.text);
        if (!kv) {
            throw new YamlError(`line ${line.num}: expected "key: value"`);
        }
        if (kv.key === "<<" || kv.rest.startsWith("&") || kv.rest.startsWith("*")) {
            throw new YamlError(`line ${line.num}: anchors/aliases/merge keys are not supported`);
        }
        cur.i++;
        if (kv.rest === "|" || kv.rest === ">" || /^[|>][+-]?\d*$/.test(kv.rest)) {
            obj[kv.key] = parseBlockScalar(cur, indent, kv.rest.startsWith(">"));
        }
        else if (kv.rest !== "") {
            obj[kv.key] = parseScalar(kv.rest);
        }
        else {
            const next = cur.lines[cur.i];
            if (next && next.indent > indent) {
                obj[kv.key] = parseBlock(cur, next.indent);
            }
            else if (next &&
                next.indent === indent &&
                (next.text === "-" || next.text.startsWith("- "))) {
                // YAML allows a block list at the same indent as its key.
                obj[kv.key] = parseList(cur, indent);
            }
            else {
                obj[kv.key] = null;
            }
        }
    }
    return obj;
}
function parseBlockScalar(cur, indent, fold) {
    const parts = [];
    let blockIndent = null;
    while (cur.i < cur.lines.length) {
        const line = cur.lines[cur.i];
        if (line.indent <= indent)
            break;
        if (blockIndent === null)
            blockIndent = line.indent;
        const pad = " ".repeat(Math.max(0, line.indent - blockIndent));
        parts.push(pad + line.text);
        cur.i++;
    }
    return fold ? parts.join(" ") : parts.join("\n");
}
export function parseYaml(src) {
    const lines = toLines(src);
    if (lines.length === 0)
        return null;
    const cur = { lines, i: 0 };
    const value = parseBlock(cur, lines[0].indent);
    if (cur.i < lines.length) {
        const line = lines[cur.i];
        throw new YamlError(`line ${line.num}: unexpected indentation`);
    }
    return value;
}
export function asRecord(v) {
    if (v && typeof v === "object" && !Array.isArray(v))
        return v;
    return {};
}
export function asArray(v) {
    return Array.isArray(v) ? v : [];
}
export function asString(v) {
    return typeof v === "string" ? v : null;
}
