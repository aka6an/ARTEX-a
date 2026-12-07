# Step 5. Hunt cloud control plane and Key Vault access

Once an identity works, ARTEX tests what it can do in sub-second bursts and then reads secrets in bulk.

| Query | File | Purpose | Basis |
|---|---|---|---|
| `5A` | [`5A-key-vault-bulk-reads-azurediagnostics.kql`](../queries/sentinel/5A-key-vault-bulk-reads-azurediagnostics.kql) | Bulk secret reads, `AzureDiagnostics` mode | Generic threshold |
| `5A-alt` | [`5A-alt-key-vault-bulk-reads-azkvauditlogs.kql`](../queries/sentinel/5A-alt-key-vault-bulk-reads-azkvauditlogs.kql) | Bulk secret reads, `AZKVAuditLogs` table | Generic threshold |
| `5B` | [`5B-arm-capability-probing.kql`](../queries/sentinel/5B-arm-capability-probing.kql) | Deployment validation sweeps and failed-operation bursts | Reported |
| `5C` | [`5C-blob-bulk-downloads.kql`](../queries/sentinel/5C-blob-bulk-downloads.kql) | Bulk blob downloads from Azure Storage | Judgment |
| `5D` | [`5D-m365-bulk-downloads.kql`](../queries/sentinel/5D-m365-bulk-downloads.kql) | Bulk downloads from SharePoint and OneDrive | Judgment |

## Run it

1. Check Step 0 to see which Key Vault table you have. Run `5A` for `AzureDiagnostics` or `5A-alt` for `AZKVAuditLogs`.
2. If you run few vaults, set `minVaults` to 1 and raise `minSecretReads`.
3. Match each caller against the apps and IPs from Steps 1 to 4. A match means every secret in those vaults is exposed. Rotate them.
4. Run `5B`. It flags a caller that validates five or more deployments, or fails eight or more distinct operations, in one minute.
5. Run `5C` and `5D` for data access. Match each caller against the identities and addresses already flagged. A bulk download by an identity you have not flagged is usually a backup or sync job.

## Which Key Vault table do I have?

Key Vault can log in two modes. The mode is set per diagnostic setting.

| Mode | Table | Caller column |
|---|---|---|
| Azure diagnostics | `AzureDiagnostics` | `CallerIPAddress`, `identity_claim_appid_g` |
| Resource specific | `AZKVAuditLogs` | `CallerIpAddress`, `Identity` |

Note the different capitalisation of the IP column between the two.

## Thresholds

| Query | Setting | Value | Basis |
|---|---|---|---|
| `5A` | `minSecretReads` | 20 in 15 minutes | ThreatDefence's starting point. They cite no specific intrusion for it |
| `5A` | `minVaults` | 3 | Same |
| `5B` | `minValidations` | 5 in one minute | Reported: ThreatDefence saw 11 resource types validated in about 8 seconds |
| `5B` | `minFailedOperations` | 8 distinct in one minute | Judgment |

| `5C` | `minObjects`, `minBytes` | 500 blobs or 500 MB in 15 minutes | Judgment, from a peer pack |
| `5D` | `minDownloads`, `minFiles` | 200 downloads or 100 files in 15 minutes | Judgment, from a peer pack |

Microsoft's ARTEX reporting names Key Vault and Azure Resource Manager access as observed behaviour, and describes one case in which an agent went from searching GitHub for client secrets to taking data from Key Vault in five minutes. The numbers above are tuning choices, not measurements from a named intrusion.

## How the queries work

### 5A: columns that may not exist

`AzureDiagnostics` adds a column only after some resource has sent that field. A query that names a column your workspace has never received fails to compile.

```kql
| extend CallerApp = tostring(column_ifexists("identity_claim_appid_g", "")),
```

- `column_ifexists` returns the column when it exists and the default when it does not, so the query runs in any workspace.

```kql
| summarize SecretReads = countif(OperationName == "SecretGet"),
            SecretLists = countif(OperationName == "SecretList"),
            Vaults = dcount(Resource), VaultNames = make_set(Resource, 20)
```

- `SecretList` enumerates the names. `SecretGet` reads a value. An agent typically lists, then gets each one.

### 5B: counting operations, not rows

The activity log writes several rows for one operation (started, succeeded, failed).

```kql
| summarize Validations = dcountif(CorrelationId, OperationNameValue has "deployments/validate"),
            FailedOperations = dcountif(OperationNameValue, ActivityStatusValue in~ ("Failure", "Failed")),
```

- `dcountif(CorrelationId, …)` counts distinct operations, so one validation is counted once.
- `FailedOperations` counts distinct operation names that failed. Trying many different things and failing at most of them is what permission probing looks like.

### 5C: the port in the address

`StorageBlobLogs` records the caller as address and source port together. The port changes on every connection, so grouping on the raw value splits one client into hundreds of rows and no row reaches the threshold.

```kql
| extend CallerIP = coalesce(extract(@"^(.*):\d+$", 1, CallerIpAddress), CallerIpAddress),
         Object = tostring(split(Uri, "?")[0])
```

- `extract` keeps everything before the final colon and digits. `coalesce` falls back to the raw value when there is no port.
- `Object` drops the query string, so a SAS token does not make each request look like a different blob.

`5D` uses the Microsoft 365 audit records in `OfficeActivity`. It needs the Microsoft 365 connector with SharePoint activity enabled.

## False positives

- `5C`: backup, replication and analytics jobs.
- `5D`: the OneDrive sync client on a new device.
- `5A`: backup jobs, secret rotation tools and application start-up after a scale-out read many secrets. They come from known identities and usually one vault.
- `5B`: CI/CD pipelines that run `validate` or `what-if` match. Allow-list their callers.

## Not covered

AWS. If CloudTrail is in your workspace, the [ThreatDefence repository](https://github.com/ThreatDefence/agentic-attack-detections) has hunts for the AWS patterns it reports: `DryRun` sweeps, `GetCallerIdentity`, and `FilterLogEvents` searches for secrets.

Next: [Step 6](step-6-server-post-exploitation.md).
