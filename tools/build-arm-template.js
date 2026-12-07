#!/usr/bin/env node
/**
 * build-arm-template.js
 *
 * Generates deploy/artex-sentinel-content.json, an ARM template that adds to a Microsoft Sentinel
 * workspace:
 *   - every hunt in queries/manifest.json as a saved Hunting Query
 *   - every Sentinel detection in detections/manifest.json as a scheduled analytics rule (disabled
 *     unless you pass enableRules=true)
 *
 * Defender XDR hunts use the Timestamp column. A Sentinel workspace exposes the same tables with
 * TimeGenerated instead, so hunts marked "sentinelPortable" are converted (Timestamp -> TimeGenerated)
 * and the converted text is re-validated against the Sentinel schema before it is written.
 *
 * Usage:
 *   node tools/build-arm-template.js           # write the template
 *   node tools/build-arm-template.js --check   # fail if the committed template is out of date
 *
 * The template is built and checked here. It has not been deployed to Azure by this tool: run
 * `az deployment group validate` (or what-if) against your own resource group before you deploy.
 */
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { ROOT, loadSchemas, toGlobals, analyse } = require('./lib/kusto');

const OUT = path.join(ROOT, 'deploy', 'artex-sentinel-content.json');
const REPO_NAMESPACE = '6f1d2c0e-7a41-4c1b-9d55-2b8a3e0f4c17';   // fixed, so resource names stay stable

const SENTINEL_TACTICS = new Set([
  'Reconnaissance', 'ResourceDevelopment', 'InitialAccess', 'Execution', 'Persistence',
  'PrivilegeEscalation', 'DefenseEvasion', 'CredentialAccess', 'Discovery', 'LateralMovement',
  'Collection', 'CommandAndControl', 'Exfiltration', 'Impact',
]);
const SEVERITIES = new Set(['Informational', 'Low', 'Medium', 'High']);

// Deterministic RFC 4122 version 5 UUID.
function uuidv5(name, namespace) {
  const ns = Buffer.from(namespace.replace(/-/g, ''), 'hex');
  const hash = crypto.createHash('sha1').update(ns).update(name, 'utf8').digest();
  hash[6] = (hash[6] & 0x0f) | 0x50;
  hash[8] = (hash[8] & 0x3f) | 0x80;
  const h = hash.subarray(0, 16).toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

// ISO 8601 duration (the subset Sentinel uses) to minutes.
function minutes(iso) {
  const m = /^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?$/.exec(iso);
  if (!m || iso === 'P' || iso === 'PT') throw new Error(`not an ISO 8601 duration: ${iso}`);
  return (Number(m[1] || 0) * 1440) + (Number(m[2] || 0) * 60) + Number(m[3] || 0);
}

// ARM treats a string that starts with "[" and ends with "]" as an expression. Escape it.
const armString = (s) => (s.startsWith('[') && s.endsWith(']') ? `[${s}` : s);

function fail(message) {
  console.error(`ERROR  ${message}`);
  process.exitCode = 1;
}

function checkTags(id, tactics, techniques) {
  for (const t of tactics) if (!SENTINEL_TACTICS.has(t)) fail(`${id}: "${t}" is not a Sentinel tactic name`);
  for (const t of techniques) if (!/^T\d{4}$/.test(t)) fail(`${id}: "${t}" is not an ATT&CK parent technique ID`);
}

function build() {
  const schemas = loadSchemas();
  const sentinel = toGlobals(schemas.sentinel);
  const hunts = JSON.parse(fs.readFileSync(path.join(ROOT, 'queries', 'manifest.json'), 'utf8')).items;
  const detections = JSON.parse(fs.readFileSync(path.join(ROOT, 'detections', 'manifest.json'), 'utf8')).items;
  const resources = [];
  const seenNames = new Set();

  for (const h of hunts) {
    if (h.platform === 'defender-xdr' && !h.sentinelPortable) continue;
    let query = fs.readFileSync(path.join(ROOT, h.file), 'utf8');
    if (h.platform === 'defender-xdr') {
      query = query.replace(/\bTimestamp\b/g, 'TimeGenerated')
        .replace(/^\/\/ Platform : .*$/m, '// Platform : Microsoft Sentinel (converted from the Defender XDR hunt: Timestamp -> TimeGenerated)');
    }
    const { errors } = analyse(query, sentinel);
    for (const e of errors) fail(`${h.id}: Sentinel form does not validate: ${e.code} line ${e.line}: ${e.message}`);
    checkTags(h.id, h.tactics, h.techniques);
    if (seenNames.has(h.title)) fail(`${h.id}: duplicate title "${h.title}"`);
    seenNames.add(h.title);

    const tags = [{ name: 'description', value: armString(h.description) }];
    if (h.tactics.length) tags.push({ name: 'tactics', value: h.tactics.join(',') });
    if (h.techniques.length) tags.push({ name: 'techniques', value: h.techniques.join(',') });
    resources.push({
      type: 'Microsoft.OperationalInsights/workspaces/savedSearches',
      apiVersion: '2020-08-01',
      name: `[concat(parameters('workspace'), '/${uuidv5(`hunt:${h.id}`, REPO_NAMESPACE)}')]`,
      properties: {
        category: 'Hunting Queries',
        displayName: armString(h.title),
        query: armString(query),
        version: 2,
        tags,
      },
    });
  }

  for (const d of detections) {
    if (d.platform !== 'sentinel') continue;
    const query = fs.readFileSync(path.join(ROOT, d.file), 'utf8');
    const { errors } = analyse(query, sentinel);
    for (const e of errors) fail(`${d.id}: does not validate: ${e.code} line ${e.line}: ${e.message}`);
    checkTags(d.id, d.tactics, d.techniques);
    if (!SEVERITIES.has(d.severity)) fail(`${d.id}: severity "${d.severity}" is not valid`);
    const freq = minutes(d.queryFrequency);
    const period = minutes(d.queryPeriod);
    if (freq < 5 || freq > 14 * 1440) fail(`${d.id}: queryFrequency must be between 5 minutes and 14 days`);
    if (period < 5 || period > 14 * 1440) fail(`${d.id}: queryPeriod must be between 5 minutes and 14 days`);
    if (period < freq) fail(`${d.id}: queryPeriod must be at least queryFrequency`);
    if (query.length > 10000) fail(`${d.id}: query is ${query.length} characters; Sentinel analytics rules allow 10,000`);
    for (const m of d.entityMappings) {
      for (const f of m.fieldMappings) {
        // The mapped column must be something the query really returns.
        if (!new RegExp(`\\b${f.columnName}\\b`).test(query)) fail(`${d.id}: entity column ${f.columnName} is not in the query`);
      }
    }
    if (seenNames.has(d.name)) fail(`${d.id}: duplicate name "${d.name}"`);
    seenNames.add(d.name);

    resources.push({
      type: 'Microsoft.SecurityInsights/alertRules',
      apiVersion: '2024-03-01',
      scope: "[format('Microsoft.OperationalInsights/workspaces/{0}', parameters('workspace'))]",
      name: uuidv5(`rule:${d.id}`, REPO_NAMESPACE),
      kind: 'Scheduled',
      properties: {
        displayName: armString(d.name),
        description: armString(d.description),
        severity: d.severity,
        enabled: "[parameters('enableRules')]",
        query: armString(query),
        queryFrequency: d.queryFrequency,
        queryPeriod: d.queryPeriod,
        triggerOperator: 'GreaterThan',
        triggerThreshold: 0,
        suppressionEnabled: false,
        suppressionDuration: 'PT5H',
        tactics: d.tactics,
        techniques: d.techniques,
        entityMappings: d.entityMappings,
        eventGroupingSettings: { aggregationKind: 'AlertPerResult' },
        incidentConfiguration: {
          createIncident: true,
          groupingConfiguration: {
            enabled: false,
            reopenClosedIncident: false,
            lookbackDuration: 'PT5H',
            matchingMethod: 'AllEntities',
            groupByEntities: [],
            groupByAlertDetails: [],
            groupByCustomDetails: [],
          },
        },
      },
    });
  }

  const huntCount = resources.filter((r) => r.type.endsWith('savedSearches')).length;
  const ruleCount = resources.length - huntCount;
  const template = {
    $schema: 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#',
    contentVersion: '1.0.0.0',
    metadata: {
      description: `ARTEX hunting content for Microsoft Sentinel: ${huntCount} hunting queries and ${ruleCount} scheduled analytics rules. Generated by tools/build-arm-template.js; do not edit by hand.`,
    },
    parameters: {
      workspace: {
        type: 'string',
        metadata: { description: 'Name of the Log Analytics workspace that Microsoft Sentinel is enabled on.' },
      },
      enableRules: {
        type: 'bool',
        defaultValue: false,
        metadata: { description: 'Create the analytics rules enabled. Leave false until each rule has been tuned.' },
      },
    },
    resources,
    outputs: {
      huntingQueries: { type: 'int', value: huntCount },
      analyticsRules: { type: 'int', value: ruleCount },
    },
  };
  return { text: JSON.stringify(template, null, 2) + '\n', huntCount, ruleCount };
}

function main() {
  const check = process.argv.includes('--check');
  const { text, huntCount, ruleCount } = build();
  if (process.exitCode) return;

  if (Buffer.byteLength(text) > 4 * 1024 * 1024) fail('template is larger than the 4 MB ARM limit');
  JSON.parse(text);   // must round-trip

  const rel = path.relative(ROOT, OUT);
  if (check) {
    if (!fs.existsSync(OUT)) return fail(`${rel} does not exist. Run: npm run build:arm`);
    if (fs.readFileSync(OUT, 'utf8') !== text) return fail(`${rel} is out of date. Run: npm run build:arm`);
    console.log(`ok  ${rel} is up to date (${huntCount} hunting queries, ${ruleCount} analytics rules)`);
    return;
  }
  fs.mkdirSync(path.dirname(OUT), { recursive: true });
  fs.writeFileSync(OUT, text);
  console.log(`Wrote ${rel}: ${huntCount} hunting queries, ${ruleCount} analytics rules, ${(Buffer.byteLength(text) / 1024).toFixed(0)} KB`);
}

main();
