'use strict';
// Synthetic reference-data generator. Run with the copied, pinned Node runtime
// only; this script does not inspect mail, configuration, environment or network.
const fs = require('node:fs');
const crypto = require('node:crypto');

const [expectedNode, rustPath, metadataPath] = process.argv.slice(2);
if (!expectedNode || !rustPath || !metadataPath) {
  throw new Error('Usage: node generate-js-lowercase.cjs EXPECTED_NODE_VERSION RUST_PATH METADATA_PATH');
}
const expected = expectedNode.startsWith('v') ? expectedNode : 'v' + expectedNode;
if (process.version !== expected) {
  throw new Error('Reference Node version mismatch; refusing to generate tables');
}
if (!process.versions.unicode || !process.versions.icu) {
  throw new Error('Reference runtime must expose Unicode and ICU versions');
}
const cased = /^\p{Cased}$/u;
const caseIgnorable = /^\p{Case_Ignorable}$/u;
const mappings = [];
const casedRanges = [];
const ignorableRanges = [];
let casedStart = null;
let casedEnd = null;
let ignorableStart = null;
let ignorableEnd = null;
let scalarCount = 0;

function rustString(value) {
  return '"' + Array.from(value, ch => '\\u{' + ch.codePointAt(0).toString(16) + '}').join('') + '"';
}
function hex(value) { return '0x' + value.toString(16).toUpperCase(); }
for (let scalar = 0; scalar <= 0x10FFFF; scalar++) {
  // JS strings can represent isolated surrogate code units; Rust str cannot.
  // Exclude them from this table of valid Unicode scalar values.
  if (scalar >= 0xD800 && scalar <= 0xDFFF) continue;
  scalarCount++;
  const input = String.fromCodePoint(scalar);
  const lower = input.toLowerCase();
  if (lower !== input) mappings.push([scalar, lower]);
  const hasCased = cased.test(input);
  if (hasCased) {
    if (casedStart === null) casedStart = scalar;
    else if (scalar !== casedEnd + 1) {
      casedRanges.push([casedStart, casedEnd]);
      casedStart = scalar;
    }
    casedEnd = scalar;
  } else if (casedStart !== null) {
    casedRanges.push([casedStart, casedEnd]);
    casedStart = casedEnd = null;
  }
  const hasIgnorable = caseIgnorable.test(input);
  if (hasIgnorable) {
    if (ignorableStart === null) ignorableStart = scalar;
    else if (scalar !== ignorableEnd + 1) {
      ignorableRanges.push([ignorableStart, ignorableEnd]);
      ignorableStart = scalar;
    }
    ignorableEnd = scalar;
  } else if (ignorableStart !== null) {
    ignorableRanges.push([ignorableStart, ignorableEnd]);
    ignorableStart = ignorableEnd = null;
  }
}
if (casedStart !== null) casedRanges.push([casedStart, casedEnd]);
if (ignorableStart !== null) ignorableRanges.push([ignorableStart, ignorableEnd]);
function assertRanges(ranges) {
  let previous = -2;
  for (const [start, end] of ranges) {
    if (start > end || start <= previous + 1) throw new Error('Noncanonical property ranges');
    previous = end;
  }
}
assertRanges(casedRanges);
assertRanges(ignorableRanges);
if (scalarCount !== 0x110000 - 0x800) throw new Error('Scalar coverage mismatch');
const lines = [
  '// Generated from the pinned JavaScript runtime, not Rust Unicode tables.',
  '// Node ' + process.version + '; Unicode ' + process.versions.unicode + '; ICU ' + process.versions.icu + '.',
  '// Valid Unicode scalar values only. Contextual final sigma is handled separately.',
  '// Keep the reference runtime and Unicode-data license notices in distribution.',
  '',
  'pub(super) const LOWERCASE_MAPPINGS: &[(u32, &str)] = &[',
  ...mappings.map(([scalar, value]) => '    (' + hex(scalar) + ', ' + rustString(value) + '),'),
  '];',
  '',
  'pub(super) const CASED_RANGES: &[(u32, u32)] = &[',
  ...casedRanges.map(([start, end]) => '    (' + hex(start) + ', ' + hex(end) + '),'),
  '];',
  '',
  'pub(super) const CASE_IGNORABLE_RANGES: &[(u32, u32)] = &[',
  ...ignorableRanges.map(([start, end]) => '    (' + hex(start) + ', ' + hex(end) + '),'),
  '];',
  '',
];
const rust = lines.join('\n');
const metadata = {
  generator: 'generate-js-lowercase.cjs',
  generator_sha256: crypto.createHash('sha256').update(fs.readFileSync(__filename)).digest('hex'),
  runtime: { node: process.version, unicode: process.versions.unicode, icu: process.versions.icu },
  covered_scalar_values: scalarCount,
  lowercase_mappings: mappings.length,
  cased_ranges: casedRanges.length,
  case_ignorable_ranges: ignorableRanges.length,
  rust_sha256: crypto.createHash('sha256').update(rust, 'utf8').digest('hex'),
  scope: 'Pinned-runtime scalar mappings/properties; contextual final sigma and parser behavior are separate contracts',
};
// Write only after version and range validation succeeds.
fs.writeFileSync(rustPath, rust, { encoding: 'utf8' });
fs.writeFileSync(metadataPath, JSON.stringify(metadata, null, 2) + '\n', { encoding: 'utf8' });
