/**
 * lib/kusto.js
 *
 * Thin wrapper around Microsoft's Kusto.Language library (the same parser and semantic analyser that
 * powers the Kusto query editors), published to npm as @kusto/language-service-next.
 *
 * It answers one question: does this query parse, and does every table, column, function and type
 * resolve against a given schema?
 *
 * It does NOT execute queries. Runtime behaviour (row counts, thresholds, memory limits, data that is
 * shaped differently in your tenant) can only be confirmed in a real workspace.
 */
'use strict';
const fs = require('fs');
const path = require('path');

// The library is compiled from C# with Bridge.NET and installs itself on the global object.
require('@kusto/language-service-next/bridge.min.js');
require('@kusto/language-service-next/Kusto.Language.Bridge.min.js');
/* global Kusto */

const ROOT = path.resolve(__dirname, '..', '..');

function loadSchemas() {
  const base = JSON.parse(fs.readFileSync(path.join(ROOT, 'schemas', 'tables.json'), 'utf8'));
  const extra = JSON.parse(fs.readFileSync(path.join(ROOT, 'schemas', 'defender-xdr-extra.json'), 'utf8'));

  const sentinel = base.tables;

  // Defender XDR profile = the same tables, plus Timestamp where Defender exposes it, plus XDR-only tables.
  const xdr = JSON.parse(JSON.stringify(base.tables));
  for (const t of extra.timestampOverlay.appliesTo) {
    if (!xdr[t]) throw new Error(`timestampOverlay names unknown table ${t}`);
    Object.assign(xdr[t], extra.timestampOverlay.column);
  }
  for (const [name, def] of Object.entries(extra.tables)) xdr[name] = def.columns;

  return { sentinel, 'defender-xdr': xdr };
}

function toGlobals(tables) {
  const S = Kusto.Language.Symbols;
  const symbols = Object.entries(tables).map(([name, columns]) => {
    const schema = '(' + Object.entries(columns).map(([c, t]) => `['${c}']: ${t}`).join(', ') + ')';
    return new S.TableSymbol.$ctor7(name, schema, null);
  });
  const db = new S.DatabaseSymbol.$ctor3('workspace', null, symbols, false);
  return Kusto.Language.GlobalState.Default.WithDatabase(db);
}

function lineCol(text, offset) {
  const before = text.slice(0, offset);
  const line = before.split('\n').length;
  const col = offset - before.lastIndexOf('\n');
  return { line, col };
}

/**
 * Analyse one query. Returns { errors: [...], warnings: [...] } where each item is
 * { code, message, line, col }.
 */
function analyse(text, globals) {
  const code = Kusto.Language.KustoCode.ParseAndAnalyze(text, globals);
  const diagnostics = code.GetDiagnostics();
  const errors = [];
  const warnings = [];
  for (let i = 0; i < diagnostics.Count; i++) {
    const d = diagnostics.getItem(i);
    const item = { code: d.Code, message: d.Message, ...lineCol(text, d.Start) };
    (d.Severity === 'Error' ? errors : warnings).push(item);
  }
  return { errors, warnings };
}

module.exports = { ROOT, loadSchemas, toGlobals, analyse };
