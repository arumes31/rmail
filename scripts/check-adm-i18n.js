#!/usr/bin/env node
// Admin center translations: check that web/adm/i18n.js parses cleanly, has no
// duplicate DE keys, matching {placeholder} sets, and that t("…") keys in
// web/adm/adm.js exist in DE.
// Usage: node scripts/check-adm-i18n.js   (exit 1 on a problem)
"use strict";

const fs = require("fs");
const path = require("path");

const root = path.join(__dirname, "..", "web");
const read = (file) => fs.readFileSync(path.join(root, file), "utf8");
const adm = read("adm/adm.js");
const admHtml = read("adm/index.html");
const i18n = read("adm/i18n.js");

const unquote = (literal) =>
  literal[0] === "`" && literal.includes("${")
    ? null
    : new Function(`return ${literal};`)();

const deStart = i18n.indexOf("const DE = {");
if (deStart < 0) {
  console.error("Could not find `const DE = {` in web/adm/i18n.js");
  process.exit(1);
}
const deEnd = i18n.indexOf("\n  };", deStart);
const deSource = i18n.slice(deStart, deEnd + 4);
const DE = new Function(`${deSource.replace("const DE =", "return")}`)();
const deKeys = [
  ...deSource.matchAll(
    /^ {4}("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[A-Za-z_$][\w$]*):/gm
  ),
].map((m) => (/^["']/.test(m[1]) ? unquote(m[1]) : m[1]));

const problems = [];
const duplicates = deKeys.filter((key, i) => deKeys.indexOf(key) !== i);
for (const key of new Set(duplicates)) {
  problems.push(`duplicate DE key: ${JSON.stringify(key)}`);
}

const str = `("(?:\\\\.|[^"\\\\\\n])*"|'(?:\\\\.|[^'\\\\\\n])*'|\`(?:\\\\.|[^\`\\\\])*\`)`;
const called = new Set();
const add = (literal) => {
  const key = unquote(literal);
  if (key !== null && key.trim()) called.add(key);
};
for (const m of adm.matchAll(new RegExp(`\\b(?:t|toast|button|section)\\(\\s*${str}`, "g"))) {
  add(m[1]);
}
for (const m of adm.matchAll(new RegExp(`\\b(?:field|checkbox)\\(\\s*[A-Za-z_$\\w.]+\\s*,\\s*${str}`, "g"))) {
  add(m[1]);
}
// Extract the 4th argument (help text) of field(...) respecting nested parentheses/quotes.
for (let idx = adm.indexOf("field("); idx !== -1; idx = adm.indexOf("field(", idx + 6)) {
  if (idx > 0 && /[\w$]/.test(adm[idx - 1])) continue;
  let depth = 0, arg = 0, start = -1, quote = null;
  for (let j = idx + 5; j < adm.length; j++) {
    const ch = adm[j];
    if (quote) {
      if (ch === "\\") j++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") quote = ch;
    else if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth === 0) {
        if (arg === 3 && start >= 0) {
          const lit = adm.slice(start, j).trim().match(new RegExp(`^${str}$`));
          if (lit) add(lit[1]);
        }
        break;
      }
    } else if (ch === "," && depth === 1) {
      arg++;
      if (arg === 3) start = j + 1;
    }
  }
}
for (const m of adm.matchAll(new RegExp(`\\b(?:title|confirmLabel)\\s*:\\s*${str}`, "g"))) {
  add(m[1]);
}
for (const m of adm.matchAll(new RegExp(`\\bshowConfirm\\(\\s*${str}\\s*,\\s*${str}\\s*,\\s*${str}`, "g"))) {
  add(m[1]);
  add(m[2]);
  add(m[3]);
}
for (const m of adm.matchAll(new RegExp(`\\{\\s*label:\\s*${str}`, "g"))) {
  add(m[1]);
}
// Visible text of adm/index.html title bar (translated on load).
const titleMatch = admHtml.match(/<h1 id="adm-title">([^<]+)<\/h1>/);
if (titleMatch) called.add(titleMatch[1].trim());
for (const key of called) {
  if (!Object.prototype.hasOwnProperty.call(DE, key)) {
    problems.push(`missing in DE: ${JSON.stringify(key)}`);
  }
}

const names = (text) =>
  [...text.matchAll(/\{(\w+)\}/g)]
    .map((m) => m[1])
    .sort()
    .join(",");
for (const key of Object.keys(DE)) {
  if (names(key) !== names(DE[key])) {
    problems.push(`placeholders differ: ${JSON.stringify(key)}`);
  }
}

// Flag DE keys unused anywhere in web/ (excluding web/adm/i18n.js's DE table) or crates/rmail/src/.
function walk(dir) {
  let out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out = out.concat(walk(full));
    else if (/\.(js|html|rs)$/.test(entry.name) && full !== path.join(root, "adm/i18n.js")) {
      out.push(full);
    }
  }
  return out;
}
const normalize = (s) => s.replace(/\\"/g, '"').replace(/\\'/g, "'").replace(/\\n/g, "\n");
const corpus = normalize(
  [...walk(root), ...walk(path.join(root, "..", "crates/rmail/src"))]
    .map((f) => fs.readFileSync(f, "utf8"))
    .join("\n") +
    "\n" +
    i18n.slice(deEnd)
);
for (const key of Object.keys(DE)) {
  if (!corpus.includes(key)) {
    problems.push(`unused DE key: ${JSON.stringify(key)}`);
  }
}

console.log(`${called.size} t() keys in adm.js, ${deKeys.length} DE entries`);
for (const problem of problems) console.log(problem);
process.exit(problems.length ? 1 : 0);
