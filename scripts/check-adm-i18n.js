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

const called = new Set();
for (const m of adm.matchAll(
  /\bt\(\s*("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)/g
)) {
  const key = unquote(m[1]);
  if (key !== null) called.add(key);
}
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

console.log(`${called.size} t() keys in adm.js, ${deKeys.length} DE entries`);
for (const problem of problems) console.log(problem);
process.exit(problems.length ? 1 : 0);
