# Promoting hunts to detections

Daily batch rules are too slow for an actor that can reach privileged cloud access in under three hours. Run the high-confidence hunts on short schedules, and leave the rest as hunts until you have tuned them.

## What is ready to promote

| ID | Detection | Derived from | Where | Schedule | Severity |
|---|---|---|---|---|---|
| `D1` | [Successful sign-in from an IP that sprayed the tenant](../detections/sentinel/D1-spray-then-success.kql) | `2A` `2B` | Sentinel | Every 15 minutes over 1 day | High |
| `D2` | [ARTEX request marker against a web application](../detections/sentinel/D2-artex-web-markers.kql) | `3A` | Sentinel | Every 15 minutes over 1 hour | Medium |
| `D3` | [Service principal sign-in succeeded after failures](../detections/sentinel/D3-service-principal-secret-worked.kql) | `4A` | Sentinel | Every hour over 2 hours | High |
| `D4` | [App credential added and privileged role granted](../detections/sentinel/D4-app-credential-and-privileged-role.kql) | `4B` | Sentinel | Every 5 minutes over 2 hours | High |
| `D5` | [Web server process spawning shells in a burst](../detections/defender-xdr/D5-web-process-shell-burst.kql) | `6A` | Defender XDR | Every hour | High |
| `D6` | [Script file written into a web folder](../detections/defender-xdr/D6-script-written-to-web-folder.kql) | `6B` | Defender XDR | Every hour | High |

Leave `2C`, `2D`, `3B`, `3D`, `4C`, `4D`, `5A` to `5D`, `6C`, `6D` and `6F` as hunts until you have run them against a month of your own data. The campaign hunts `1C` to `1F` are retrospective and are not meant to become rules.

## How a detection differs from its hunt

A hunt looks back months and shows everything. A detection runs every few minutes and must alert once per event. Three changes follow.

**1. No fixed lookback.** The rule's schedule sets the window, so the `let lookback = …` line is gone.

**2. Alert once.** A rule that runs every 15 minutes over the last day would report the same sign-in 96 times. Each detection therefore computes its context over the full window but only alerts on recent events.

```kql
signins
| where TimeGenerated > ago(20m)
| where ResultType == "0"
| join kind=inner sprayIPs on IPAddress
```

In `D1` the sprayer list comes from the whole day. Only successes in the last 20 minutes raise an alert. The window is 5 minutes longer than the schedule to allow for ingestion delay.

**3. Narrower conditions.** `D2` keeps only the high-confidence markers. `D3` and `D4` keep only the `HIGH` and `CRITICAL` rows.

## Sentinel analytics rules (D1 to D4)

The [ARM template](deployment.md) creates all four, disabled. To create one by hand:

1. In **Sentinel > Analytics**, choose **Create > Scheduled query rule**.
2. Paste the query from the `.kql` file.
3. Set the frequency and period from the table above.
4. Map entities as listed in [`detections/manifest.json`](../detections/manifest.json).
5. Set **Event grouping** to trigger an alert for each event, so each account or IP gets its own alert.

**Before you enable:**

- `D1`: add your shared egress addresses (office NAT, VPN concentrator) to `trustedIPs`. A large address can reach 200 failures across 20 users in a day through ordinary mistakes.
- `D4`: add your provisioning automation to `allowedActors`.
- All four: run the query by hand over 30 days first and count the results.

## Defender XDR custom detections (D5 and D6)

These are created in the Defender portal. There is no template for them here.

1. In **Advanced hunting**, paste the query and run it.
2. Choose **Create detection rule**.
3. Set the frequency to **Every hour**. At that frequency Defender applies a fixed four-hour lookback.
4. Choose `DeviceId` as the impacted entity.

Three rules from Microsoft's [custom detection documentation](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules) shape these queries.

**Required columns.** For Defender for Endpoint tables the results must include `DeviceId` and `ReportId`, and `Timestamp` sets the alert time. A `summarize` normally drops them, so the query takes them from the latest event in each group.

```kql
| summarize (Timestamp, ReportId) = arg_max(Timestamp, ReportId),
```

**No time filter.** Microsoft advises against filtering on `Timestamp` in a custom detection, because the service already limits the data by the rule's frequency. `D5` and `D6` have none.

**Continuous (NRT) frequency.** Both queries use one table and no joins, so they are candidates. NRT rejects comment lines, so delete the header first. Microsoft's page also says `matches regex` patterns must be written as ordinary string literals for NRT, which affects `D6`. Test before relying on it.

## Tuning loop

1. Enable one rule.
2. Review every alert for two weeks.
3. Add allow-list entries for sources you can name.
4. Raise a threshold only when allow-listing cannot remove the noise.
5. Record each change in the query header so the next person knows why.
