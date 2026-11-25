#!/usr/bin/env node
// Webmail translations: every t("…") key in web.js and mail/js/*.js has a German entry in
// i18n.js, every English text of index.html has one, and the German table has
// no entries nobody uses. A key passed to t() through a variable counts as
// used when it appears as a string literal in web.js or passkeys.js.
// Usage: node scripts/check-webmail-i18n.js   (exit 1 on a problem)
"use strict";

const fs = require("fs");
const path = require("path");

const root = path.join(__dirname, "..", "web");
const read = (file) => fs.readFileSync(path.join(root, file), "utf8");
// web.js and its ES modules (mail/js/).
const web = [read("mail/web.js"), ...fs.readdirSync(path.join(root, "mail/js")).sort().map((file) => read(`mail/js/${file}`))].join("\n");
const i18n = read("mail/i18n.js");
const html = read("mail/index.html");
const passkeys = read("shared/passkeys.js");

// A JS string literal's value ('…', "…" or a template without ${}).
const unquote = (literal) => (literal[0] === "`" && literal.includes("${") ? null : new Function(`return ${literal};`)());

// The German table: its source between `const DE = {` and the closing `};`.
const deSource = i18n.slice(i18n.indexOf("const DE = {"), i18n.indexOf("\n  };", i18n.indexOf("const DE = {")) + 4);
const DE = new Function(`${deSource.replace("const DE =", "return")}`)();
const deKeys = [...deSource.matchAll(/^ {4}("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[A-Za-z_$][\w$]*):/gm)].map((m) => (/^["']/.test(m[1]) ? unquote(m[1]) : m[1]));

const problems = [];
const duplicates = deKeys.filter((key, i) => deKeys.indexOf(key) !== i);
for (const key of new Set(duplicates)) problems.push(`duplicate DE key: ${JSON.stringify(key)}`);

// t("…") and i18n.t("…") calls with a literal first argument.
const called = new Set();
for (const m of web.matchAll(/\bt\(\s*("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)/g)) {
  const key = unquote(m[1]);
  if (key !== null) called.add(key);
}
for (const key of called) if (!Object.prototype.hasOwnProperty.call(DE, key)) problems.push(`missing in DE: ${JSON.stringify(key)}`);

// index.html: text nodes and labels the load-time translator matches exactly.
const htmlTexts = new Set();
const body = html.slice(html.indexOf("<body"));
for (const m of body.replace(/<script[\s\S]*?<\/script>|<!--[\s\S]*?-->/g, "").matchAll(/>([^<]+)</g)) {
  const text = m[1].trim();
  if (text) htmlTexts.add(text);
}
for (const m of body.matchAll(/\s(?:title|aria-label|placeholder)="([^"]*)"/g)) if (m[1].trim()) htmlTexts.add(m[1].trim());
// Brand names stay as they are.
const KEEP_ENGLISH = new Set(["Rmail"]);
for (const text of htmlTexts) {
  if (!KEEP_ENGLISH.has(text) && !Object.prototype.hasOwnProperty.call(DE, text)) problems.push(`index.html text missing in DE: ${JSON.stringify(text)}`);
}

// Unused DE entries.
const quoted = (source, key) => source.includes(JSON.stringify(key)) || source.includes(`'${key}'`) || source.includes(`\`${key}\``);
const known = new Set([...called, ...htmlTexts]);
// passkeys.js builds this one with the host name web.js passes.
known.add("Passkeys need this page to be opened under the mail server's host name over HTTPS.");
for (const key of deKeys) {
  if (!known.has(key) && !quoted(web, key) && !quoted(passkeys, key)) problems.push(`unused DE key: ${JSON.stringify(key)}`);
}

// Placeholders must match between English and German.
const names = (text) => [...text.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort().join(",");
for (const key of Object.keys(DE)) if (names(key) !== names(DE[key])) problems.push(`placeholders differ: ${JSON.stringify(key)}`);

console.log(`${called.size} t() keys in web.js, ${htmlTexts.size} texts in index.html, ${deKeys.length} DE entries`);
for (const problem of problems) console.log(problem);
process.exit(problems.length ? 1 : 0);
