# Step 0. Confirm you have the logs

An empty hunt proves nothing if the log was never collected, so check coverage before you hunt. Microsoft makes the same point in its ARTEX guidance.

| Query | File | Run in |
|---|---|---|
| `0` | [`queries/sentinel/0-log-coverage.kql`](../queries/sentinel/0-log-coverage.kql) | Sentinel |

## Run it

1. Paste the query into **Sentinel > Logs** and run it.
2. Treat every `MISSING` row as a blind spot. Turn on the matching connector or diagnostic setting (table below).
3. Treat every `STALE` row as a broken connector. Nothing has arrived for two days.
4. Write down how far back each table goes. If it does not reach 1 August 2026, record the gap in your findings.
5. In GCC High or Azure Government, confirm each table and connector exists in your cloud before you treat a gap as a misconfiguration.

## What to turn on

| Table | Source |
|---|---|
| `SigninLogs` `AADNonInteractiveUserSignInLogs` `AADServicePrincipalSignInLogs` `AuditLogs` | Microsoft Entra ID diagnostic settings |
| `MicrosoftGraphActivityLogs` | Microsoft Entra ID diagnostic settings (Graph activity logs) |
| `W3CIISLog` | IIS logs through the Azure Monitor Agent |
| `AppServiceHTTPLogs` | App Service diagnostic settings |
| `AGWAccessLogs` | Application Gateway diagnostic settings, resource-specific mode |
| `AzureDiagnostics` | Any resource that still logs in Azure Diagnostics mode |
| `AZKVAuditLogs` | Key Vault diagnostic settings, resource-specific mode |
| `AzureActivity` | Azure Activity connector |
| `DeviceProcessEvents` `DeviceFileEvents` `DeviceNetworkEvents` `DeviceEvents` | Microsoft Defender XDR connector |

You need either `AGWAccessLogs` or `AzureDiagnostics` for Application Gateway, and either `AZKVAuditLogs` or `AzureDiagnostics` for Key Vault. One of each pair will normally show as missing.

## How the query works

It starts from the list of tables the hunts need, then left-joins the `Usage` table, which records how much each table ingested.

```kql
| join kind=leftouter (
    Usage
    | where TimeGenerated > ago(90d)
    | summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated),
                GB = round(sum(Quantity) / 1024, 2) by DataType
  ) on DataType
```

- `kind=leftouter` keeps a row for every needed table even when `Usage` has nothing for it. That empty row is how a missing table shows up.
- `Quantity` is in megabytes, so dividing by 1024 gives gigabytes.
- `Usage` is kept for about 90 days. `FirstSeen` therefore shows the start of that window, not the true start of collection. Check the table's own oldest record if you need the real date.

## Reading the results

| Column | Meaning |
|---|---|
| `Status` | `OK`, `STALE - check connector` or `MISSING - blind spot` |
| `FirstSeen` `LastSeen` | First and last ingestion inside the last 90 days |
| `GB` | Volume ingested in that window |

Next: [Step 1](step-1-indicator-sweep.md).
