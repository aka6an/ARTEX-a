#!/usr/bin/env node
/**
 * validate-kql.js
 *
 * Validates every .kql file under queries/ and detections/.
 *
 *   1. Parse + semantic analysis with Microsoft's Kusto.Language library against the table schemas in
 *      schemas/ (column names and types from Microsoft's published reference).
 *   2. Repository checks: header present, the "Tables" header line matches the tables the query
 *      really uses, every file is listed in a manifest and every manifest entry has a file.
 *
 * Files under a "defender-xdr" folder are checked against the Defender XDR profile (Timestamp column,
 * XDR-only tables). Everything else is checked against the Sentinel / Log Analytics profile.
 *
 * Usage:
 *   node tools/validate-kql.js            # validate everything, exit 1 on any error
 *   node tools/validate-kql.js --json out.json
 *
 * This is static validation. It does not run the queries. See docs/validation.md.
 */
'use strict';
const fs = require('fs');
const path = require('path');
const { ROOT, loadSchemas, toGlobals, analyse } = require('./lib/kusto');

const SEARCH_DIRS = ['queries', 'detections'];

function walk(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(p));
    else if (entry.name.endsWith('.kql')) out.push(p);
  }
  return out.sort();
}

function splitHeader(text) {
  const lines = text.split(/\r?\n/);
  const header = [];
  let i = 0;
  while (i < lines.length && lines[i].startsWith('//')) header.push(lines[i++]);
  return { header, body: lines.slice(i).join('\n') };
}

// Remove comments and string literals so table names inside them are not counted as references.
function stripCommentsAndStrings(body) {
  return body
    .replace(/\/\/.*$/gm, '')
    .replace(/@"(?:[^"]|"")*"/g, '""')
    .replace(/"(?:[^"\\]|\\.)*"/g, '""')
    .replace(/'(?:[^'\\]|\\.)*'/g, "''");
}

function tablesIn(text, tableNames) {
  return tableNames.filter((t) => new RegExp(`(^|[^\\w.])${t}(?![\\w])`).test(text)).sort();
}

function headerTables(header, tableNames) {
  // The Tables line may wrap onto following comment lines, up to the next "// Label :" line.
  const start = header.findIndex((l) => /^\/\/\s*Tables\s*:/.test(l));
  if (start < 0) return null;
  let text = header[start].replace(/^\/\/\s*Tables\s*:/, '');
  for (let i = start + 1; i < header.length && !/^\/\/\s*[A-Za-z&]+\s*:/.test(header[i]); i++) text += ' ' + header[i];
  return tablesIn(text, tableNames);
}

function loadManifestFiles() {
  const listed = new Set();
  const problems = [];
  for (const m of ['queries/manifest.json', 'detections/manifest.json']) {
    const p = path.join(ROOT, m);
    if (!fs.existsSync(p)) { problems.push(`${m}: manifest not found`); continue; }
    const doc = JSON.parse(fs.readFileSync(p, 'utf8'));
    for (const item of doc.items) {
      listed.add(item.file);
      if (!fs.existsSync(path.join(ROOT, item.file))) problems.push(`${m}: ${item.id} points to missing file ${item.file}`);
    }
  }
  return { listed, problems };
}

function main() {
  const jsonAt = process.argv.indexOf('--json');
  const jsonOut = jsonAt > -1 ? process.argv[jsonAt + 1] : null;

  const schemas = loadSchemas();
  const globals = { sentinel: toGlobals(schemas.sentinel), 'defender-xdr': toGlobals(schemas['defender-xdr']) };

  const files = SEARCH_DIRS.flatMap((d) => walk(path.join(ROOT, d)));
  const { listed, problems: manifestProblems } = loadManifestFiles();

  const results = [];
  let errorCount = 0;

  for (const file of files) {
    const rel = path.relative(ROOT, file).split(path.sep).join('/');
    const profile = rel.includes('defender-xdr/') ? 'defender-xdr' : 'sentinel';
    const text = fs.readFileSync(file, 'utf8');
    const tableNames = Object.keys(schemas[profile]);
    const { header, body } = splitHeader(text);

    const { errors, warnings } = analyse(text, globals[profile]);
    const repo = [];

    if (!/^\/\/ (ARTEX (hunt|detection) |Snippet: )/.test(header[0] || '')) {
      repo.push('first line must be a "// ARTEX hunt ...", "// ARTEX detection ..." or "// Snippet: ..." title');
    }
    if (!body.trim()) repo.push('file has no query after the header');
    if (/\t/.test(text)) repo.push('contains tab characters; use spaces');
    if (!text.endsWith('\n')) repo.push('missing final newline');

    const used = tablesIn(stripCommentsAndStrings(body), tableNames);
    const declared = headerTables(header, tableNames);
    if (rel.startsWith('queries/')) {
      if (declared === null) repo.push('header has no "// Tables :" line');
      else if (declared.join(',') !== used.join(',')) {
        repo.push(`header lists tables [${declared.join(', ')}] but the query uses [${used.join(', ')}]`);
      }
    }
    if (!rel.includes('/snippets/') && !listed.has(rel)) repo.push('file is not listed in a manifest.json');

    errorCount += errors.length + repo.length;
    results.push({ file: rel, profile, tables: used, errors, warnings, repo });
  }

  // Report
  const pad = (s, n) => String(s).padEnd(n);
  console.log(`${pad('RESULT', 7)}${pad('PROFILE', 14)}FILE`);
  for (const r of results) {
    const bad = r.errors.length + r.repo.length > 0;
    console.log(`${pad(bad ? 'FAIL' : 'ok', 7)}${pad(r.profile, 14)}${r.file}`);
    for (const e of r.errors) console.log(`         ${e.code} line ${e.line}:${e.col}  ${e.message}`);
    for (const e of r.repo) console.log(`         repo check: ${e}`);
    for (const w of r.warnings) console.log(`         warning ${w.code} line ${w.line}:${w.col}  ${w.message}`);
  }
  for (const p of manifestProblems) { console.log(`FAIL   ${p}`); errorCount++; }

  const warned = results.reduce((n, r) => n + r.warnings.length, 0);
  console.log(`\n${results.length} files, ${errorCount} errors, ${warned} warnings`);
  console.log('Static validation only: queries were parsed and type-checked, not executed.');

  if (jsonOut) {
    fs.writeFileSync(jsonOut, JSON.stringify({ files: results, manifestProblems, errorCount }, null, 2) + '\n');
    console.log(`Report written to ${jsonOut}`);
  }
  process.exit(errorCount ? 1 : 0);
}

main();
