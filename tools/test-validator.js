#!/usr/bin/env node
/**
 * test-validator.js
 *
 * Tests the validator itself. A validator that never fails is worthless, so each case below feeds it a
 * query with one known defect and checks that the expected diagnostic comes back. A final set of good
 * queries checks that it does not raise false errors.
 *
 * Usage: node tools/test-validator.js
 */
'use strict';
const { loadSchemas, toGlobals, analyse } = require('./lib/kusto');

const schemas = loadSchemas();
const g = { sentinel: toGlobals(schemas.sentinel), xdr: toGlobals(schemas['defender-xdr']) };

const mustFail = [
  ['unknown column',
    g.sentinel, 'SigninLogs | where NoSuchColumn == "x"', 'KS142'],
  ['unknown table (the AKVAuditLogs typo this repo once contained)',
    g.sentinel, 'AKVAuditLogs | take 1', 'KS204'],
  ['Timestamp does not exist in the Sentinel copy of a Defender table',
    g.sentinel, 'DeviceProcessEvents | where Timestamp > ago(1d)', 'KS142'],
  ['XDR-only table used in a Sentinel query',
    g.sentinel, 'EntraIdSpnSignInEvents | take 1', 'KS204'],
  ['assignment used where a comparison was meant',
    g.sentinel, 'SigninLogs | where ResultType = "0"', null],
  ['missing closing parenthesis',
    g.sentinel, 'SigninLogs | summarize count( by IPAddress', null],
  ['unknown function',
    g.sentinel, 'SigninLogs | extend x = not_a_function(IPAddress)', null],
  ['wrong argument count',
    g.sentinel, 'SigninLogs | extend x = datetime_diff("minute", TimeGenerated)', null],
  ['column dropped by an earlier project',
    g.sentinel, 'SigninLogs | project IPAddress | where UserAgent has "curl"', 'KS142'],
  ['undefined let variable',
    g.sentinel, 'SigninLogs | where TimeGenerated > lookback', 'KS142'],
];

const mustPass = [
  ['basic filter and summarize',
    g.sentinel, 'SigninLogs | where ResultType == "0" | summarize count() by IPAddress, bin(TimeGenerated, 1h)'],
  ['Timestamp in the Defender XDR profile',
    g.xdr, 'DeviceProcessEvents | where Timestamp > ago(1d) | summarize (Timestamp, ReportId) = arg_max(Timestamp, ReportId) by DeviceId'],
  ['XDR-only table in the Defender XDR profile',
    g.xdr, 'EntraIdSpnSignInEvents | where ErrorCode in (7000215, 7000222) | take 10'],
  ['fuzzy union with dynamic access',
    g.sentinel, 'union isfuzzy=true (AuditLogs | project A = tostring(InitiatedBy.user.userPrincipalName)), (SigninLogs | project A = UserPrincipalName) | take 1'],
  ['column_ifexists on a column the schema does not have',
    g.sentinel, 'AzureDiagnostics | extend ua = tostring(column_ifexists("userAgent_s", "")) | take 1'],
];

let failed = 0;
const say = (ok, name, detail) => {
  console.log(`${ok ? 'ok  ' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`);
  if (!ok) failed++;
};

console.log('Defective queries: the validator must report an error');
for (const [name, globals, query, code] of mustFail) {
  const { errors } = analyse(query, globals);
  const hit = errors.length > 0 && (code === null || errors.some((e) => e.code === code));
  say(hit, name, errors.length ? errors.map((e) => e.code).join(',') : 'no error reported');
}

console.log('\nCorrect queries: the validator must stay quiet');
for (const [name, globals, query] of mustPass) {
  const { errors } = analyse(query, globals);
  say(errors.length === 0, name, errors.map((e) => `${e.code} ${e.message}`).join('; '));
}

console.log(`\n${mustFail.length + mustPass.length} cases, ${failed} failed`);
process.exit(failed ? 1 : 0);
