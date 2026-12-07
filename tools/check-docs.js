#!/usr/bin/env node
/**
 * check-docs.js
 *
 * Keeps the Markdown honest.
 *
 *   1. Every relative link and image in a .md file points to a file that exists.
 *   2. Every ```mermaid block is identical to a source file in diagrams/, so the SVG exports in
 *      images/ always show the same diagram GitHub draws inline.
 *   3. Every ```kql excerpt appears, whitespace aside, in a .kql file in this repository, so the
 *      guides only ever show code that has passed the validator.
 *   4. Every hunt and detection file is linked from at least one guide.
 *
 * Usage: node tools/check-docs.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const SKIP = new Set(['node_modules', '.git']);

function walk(dir, ext) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP.has(entry.name)) continue;
    const p = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(p, ext));
    else if (entry.name.endsWith(ext)) out.push(p);
  }
  return out.sort();
}

const squash = (s) => s.replace(/\s+/g, ' ').trim();
const rel = (p) => path.relative(ROOT, p).split(path.sep).join('/');

const mdFiles = walk(ROOT, '.md');
const kqlFiles = walk(ROOT, '.kql');
const kqlText = kqlFiles.map((f) => squash(fs.readFileSync(f, 'utf8')));
const diagrams = new Map(
  walk(path.join(ROOT, 'diagrams'), '.mmd').map((f) => [fs.readFileSync(f, 'utf8').trim(), rel(f)]),
);

const problems = [];
const linkedKql = new Set();
const usedDiagrams = new Set();
let links = 0;
let mermaid = 0;
let excerpts = 0;

for (const file of mdFiles) {
  const text = fs.readFileSync(file, 'utf8');
  const where = rel(file);

  // Fenced blocks first, so link syntax inside code is not mistaken for a link.
  const prose = text.replace(/^```(\w*)\n([\s\S]*?)^```\s*$/gm, (_, lang, body) => {
    if (lang === 'mermaid') {
      mermaid++;
      const source = diagrams.get(body.trim());
      if (source) usedDiagrams.add(source);
      else problems.push(`${where}: a mermaid block does not match any file in diagrams/`);
    } else if (lang === 'kql') {
      excerpts++;
      const want = squash(body);
      if (!kqlText.some((t) => t.includes(want))) {
        problems.push(`${where}: kql excerpt not found in any .kql file: "${want.slice(0, 60)}..."`);
      }
    }
    return '';
  }).replace(/`[^`\n]*`/g, '');

  if (/\{\{mermaid:/.test(text)) problems.push(`${where}: unresolved {{mermaid:...}} placeholder`);

  for (const m of prose.matchAll(/!?\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g)) {
    const target = m[1];
    if (/^(https?:|mailto:|#)/.test(target)) continue;
    links++;
    const resolved = path.resolve(path.dirname(file), target.split('#')[0]);
    if (!fs.existsSync(resolved)) problems.push(`${where}: broken link ${target}`);
    else if (resolved.endsWith('.kql')) linkedKql.add(rel(resolved));
  }
}

for (const f of kqlFiles.map(rel)) {
  if (!linkedKql.has(f)) problems.push(`${f}: not linked from any guide`);
}
for (const source of diagrams.values()) {
  if (!usedDiagrams.has(source)) problems.push(`${source}: not embedded in any Markdown file`);
  const svg = path.join(ROOT, 'images', path.basename(source, '.mmd') + '.svg');
  if (!fs.existsSync(svg)) problems.push(`${source}: no rendered images/${path.basename(svg)}. Run tools/render-diagrams.sh`);
}

for (const p of problems) console.log(`FAIL  ${p}`);
console.log(`${mdFiles.length} Markdown files, ${links} relative links, ${mermaid} mermaid blocks, ${excerpts} kql excerpts, ${problems.length} problems`);
process.exit(problems.length ? 1 : 0);
