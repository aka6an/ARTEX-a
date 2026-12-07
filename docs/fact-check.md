# Fact-check log

Checked on 5 December 2026. Each claim in the runbook was traced to a primary source. Where no primary source could be reached, the row says so.

**Result:** 6 corrections, 5 clarifications, 7 items that could not be verified from public sources.

Version 1.1 adopted ideas from two peer packs. Every claim taken from them was re-checked against the sources below before it was used. Two of their figures did not survive that check and were left out.

## Sources used

| Ref | Source | How it was read |
|---|---|---|
| MS | Microsoft Threat Intelligence, [What defenders need to know about ARTEX](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/), 25 November 2026 | Page fetched twice with targeted questions |
| MS-Oct | Microsoft Threat Intelligence, [Storm-0940 ConnectWise advisory](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/), 21 October 2026 | Page fetched with targeted questions |
| TD | ThreatDefence, [ARTEX Agentic Attack Framework: Detection and Hunting](https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting) | Page fetched in full, in two parts |
| TD-repo | ThreatDefence, [agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) | Repository cloned; strings and thresholds searched directly |
| AM | Microsoft, [Azure Monitor table reference](https://github.com/MicrosoftDocs/azure-monitor-docs/tree/main/articles/azure-monitor/reference/tables) | Repository cloned; schemas extracted by script |
| ERR | Microsoft, [Entra authentication error codes](https://learn.microsoft.com/entra/identity-platform/reference-error-codes) | Source file read from `MicrosoftDocs/entra-docs` |
| AUD | Microsoft, [Entra audit log activity reference](https://learn.microsoft.com/entra/identity/monitoring-health/reference-audit-activities) | Source file read from `MicrosoftDocs/entra-docs` |
| ROLE | Microsoft, [Entra built-in roles](https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference) | Source file read from `MicrosoftDocs/entra-docs` |
| CD | Microsoft, [Create custom detection rules](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules) | Page fetched |
| SPN | Microsoft, [EntraIdSpnSignInEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-entraidspnsigninevents-table) | Page fetched |
| DPE | Microsoft, [DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) | Search result excerpt |

## Corrections

| # | What the first version said | What is correct | Source | Fixed in |
|---|---|---|---|---|
| 1 | The resource-specific Key Vault table is `AKVAuditLogs` | It is `AZKVAuditLogs` | AM | `0`, `5A-alt`, Step 5 guide |
| 2 | The Application Gateway snippet read `userAgent_s` and other suffixed columns directly | `AzureDiagnostics` guarantees only a base set of columns, and `userAgent_s` is not in it. A direct reference can fail to compile | AM | Snippet now uses `column_ifexists` |
| 3 | `4B` matched the activity `Add app role assignment grant to user` | That name is not in Microsoft's audit activity reference. PIM writes role assignments under `… completed …` names that were missing | AUD | Removed the unlisted name; added the PIM variants |
| 4 | The limits section said ThreatDefence's article had been read only through hunt 13 | The remaining hunts (14 to 21) were then read. They cover AWS, Kudu, Kerberoasting, DCSync and WinRM | TD | Coverage notes updated |
| 5 | The Step 1 guide said Microsoft published no IP addresses or hashes | True of the 25 November post only. The 21 October Storm-0940 advisory lists six IP addresses and three ConnectWise application IDs. Found on 5 December while comparing this pack with two others | MS-Oct | Step 1 guide corrected. Hunts `1C` to `1F` added in 1.1 |
| 6 | `4A` and `D3` treated a service principal sign-in as successful only when `ResultType` is `0` | Microsoft's table reference describes `ResultType` as "Success or Failure" and puts the error code in `ResultSignature`. Its sample queries use `0`. A workspace with the first shape would have counted every success as a failure | AM | Both shapes accepted from 1.1 |

## Clarifications

| # | Topic | Change | Source |
|---|---|---|---|
| 5 | Key Vault threshold | Was labelled "Reported". ThreatDefence states it cites no specific intrusion for this hunt. Now labelled a generic starting point | TD-repo |
| 6 | Process and file lists in `6A` to `6C` | Aligned with Microsoft's lists: added `lighttpd`, `zsh`, `perl`, `id_ecdsa`, `.my.cnf`, `sqlservr`. Author additions are now labelled | MS |
| 7 | `1A` | Added a service principal sign-in leg. That table has a `UserAgent` column and Microsoft's own hunt checks it | AM, MS |
| 8 | `4B` time window | Microsoft uses fixed one-hour bins. This repository uses a sliding 60 minutes. Documented as a deliberate difference | MS |
| 9 | Custom detections | Added: do not filter on `Timestamp`; `DeviceId` and `ReportId` are required; NRT rejects comment lines | CD |

## Claims confirmed

### About ARTEX

| Claim | Source | Result |
|---|---|---|
| Released July 2026 as open source by GitHub user Autumn-27 | MS | Confirmed |
| Actors named: Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal Typhoon, Salt Typhoon | MS | Confirmed. Microsoft introduces the list with "such as" |
| Go backend, Next.js console, PostgreSQL, agents for goals, planning, work and reporting, any LLM with provider failover | MS | Confirmed |
| No new techniques; no obfuscation by default | MS | Confirmed |
| More than 151,000 failed sign-ins, peaking at 2,900 a minute, in one Storm-0940 campaign | MS | Confirmed |
| Privileged access less than three hours after initial targeting | MS | Confirmed |
| Operators vary source IP and user agent | MS | Confirmed |
| An empty hunt is not proof of absence when logs are missing | MS | Confirmed |
| Malicious use dates to August 2026 | TD, citing the FBI and Google | Confirmed as reported |
| The FBI issued FLASH-20261113-001 on 13 November 2026 | TD | Reported by TD. The FBI document itself was not read |
| Storm-0940 used ARTEX to attempt sign-ins to more than 2,250 tenants | MS-Oct | Confirmed as attempts. Microsoft does not state that number as compromises |
| The spray produced 151,000+ failed sign-ins on 10 to 14 October, peaking at 2,900 a minute on 11 October, against 327 accounts in eight organisations, with no successful authentication observed | MS-Oct | Confirmed |
| An agent went from searching GitHub for client secrets to taking data from Key Vault in five minutes | MS | Confirmed |
| ARTEX signs in to applications through a bundled headless browser and hands MFA to the operator | TD-repo, hunt 26 | Confirmed as TD's source-code analysis |
| ARTEX's web-fetch tool sends `norma/0.4`, refuses static asset URLs, and an enrichment probe follows with `Go-http-client/1.1` | TD-repo, hunt 23; MS for the two user agent names | Confirmed |
| ARTEX's shell tool wraps multi-line input in bracketed-paste codes that a raw shell shows as `[200~` and `[201~` | TD-repo, hunt 30 | Confirmed as TD's source-code analysis. Not on Microsoft's page |
| ARTEX became closed source on 8 October 2026 | TD | Confirmed as reported |

### Indicators

| Indicator | Source | Result |
|---|---|---|
| User agents `artex-enrich/…` and `norma/…` | MS | Confirmed |
| User agents `artex-readonly`, `artex-pentest`, `artex-audit`, `artex-verify`, `artex-spawn`, `ARTEX-worker`, `scopeweaver`, `spa-api-recon`, `ReconProbe`, `azure-toolkit` | TD-repo | Each string found in the repository |
| Canary path `/zzz-nonexistent-xyz123` | TD-repo | Found |
| Unsigned JWT prefix `eyJhbGciOiJub25lIn0` | TD-repo | Found. Decodes to `{"alg":"none"}` (checked by decoding) |
| OAuth callback probe containing `notvalidb64` | TD-repo | Found |
| Artifact names `artex-probe-`, `ArtexProbe`, `artx5v`, `art18-`, `ARTEX_WRITE_PROBE`, `ARTX_PERSIST_OK`, `artex_control_marker_zz9q`, `X-ARTX-KEY`, `ARTX-AGENT` | TD-repo | Each found |
| Web shell names `cl1217.jsp`, `f1219a.jsp`, `z1219.jsp` | TD-repo | Found |
| `graphics-hook-filter64.dll`, `graphics-hook_config.bin` | TD-repo | Found |
| `webhook.site` callbacks | MS, TD-repo | Confirmed |
| `api.db-ip.com` lookups | TD-repo | Found |
| Defender Antivirus detection `Behavior:Win64/ArtexAI` | MS | Confirmed |
| Campaign addresses `144.172.64.128`, `144.172.64.99`, `144.172.64.60` | MS-Oct, TD-repo | Confirmed in both |
| VPN exits `187.15.88.186`, `187.15.90.217`, `187.15.89.186`, relevant on 15 and 16 October | MS-Oct | Confirmed |
| ConnectWise application IDs `506e08f9-…`, `24205314-…`, `0de14c77-…` and their names | MS-Oct | Confirmed. Microsoft's text mentions four IDs and lists three |
| Campaign user agents `Python-urllib/3.12`, `python-requests/2.31.0`, `python-requests/2.34.2`, `curl/7.88.1`, `azure-toolkit/1.0` | MS-Oct | Confirmed |

### Thresholds

| Threshold | Source | Result |
|---|---|---|
| Spray: 200 attempts, 20 users, median gap 2 seconds or less | TD-repo, `05-password-spray-at-a-fixed-rhythm.kql` | Confirmed |
| Web burst: 100 distinct paths and 50 client errors per client per minute | MS | Confirmed |
| Service principals: 3 or more from one IP in an hour, with a success and a failure | MS | Confirmed |
| Shell burst: 10 distinct commands in a 5-minute bin | MS | Confirmed |
| Script files: any database write, or 3 or more files in 10 minutes | MS | Confirmed |
| Secret files: 3 or more patterns in 10 minutes | MS | Confirmed |
| Graph: 100 requests or 20 denials an hour | TD-repo | Confirmed. This repository uses 20 denials plus 5 resource types |
| Key Vault: 20 reads across 3 vaults in 15 minutes | TD-repo | Confirmed as TD's number; see clarification 5 |
| Deployment validation: 5 or more in a minute | TD | Confirmed |

### Microsoft platform facts

| Claim | Source | Result |
|---|---|---|
| Every column name and type used in a query | AM, SPN | Confirmed by the validator for all 31 files |
| Result codes 50126, 50053, 50034, 50057, 50074, 50076, 50079, 50072, 50158, 53003, 7000215, 7000222 and their meanings | ERR | All twelve confirmed |
| Activity names matched in `4B` | AUD | All confirmed after correction 3 |
| Global Administrator template ID `62e90394-69f5-4237-9190-012177145e10` | ROLE | Confirmed |
| `Usage.Quantity` is in megabytes | AM | Confirmed |
| `StorageBlobLogs.CallerIpAddress` includes the source port | AM | Confirmed. `5C` strips it |
| Activity name `Consent to application` | AUD | Confirmed |
| Microsoft's own Storm-0940 hunt uses the `OAuthAppInfo` table | MS-Oct | Confirmed |
| `EntraIdSpnSignInEvents` needs Entra ID P2 and replaced `AADSpnSignInEventsBeta` | SPN, MS | Confirmed |
| Defender XDR tables use `Timestamp`; the Sentinel copies use `TimeGenerated` | DPE, AM | Confirmed |
| Custom detections on Defender for Endpoint tables need `DeviceId` and `ReportId` | CD | Confirmed |
| Hourly custom detections use a four-hour lookback | CD | Confirmed |

## Not verified from public sources

| Item | Used in | Why it could not be verified | Risk if wrong |
|---|---|---|---|
| `ActionType == "UserAccountCreated"` | `6E` | Defender `ActionType` values are documented only in the portal's built-in schema reference | That leg of `6E` returns nothing |
| `ActionType` starting `Antivirus`, and `AdditionalFields.ThreatName` | `7B` | Same | `7B` returns nothing; `7A` still catches the alert by title |
| `Company Administrator` as the legacy display name of Global Administrator | `4B`, `D4` | Not in the current roles reference. Long-standing Microsoft Graph behaviour | None: the template ID and current name are also matched |
| Result code 500121 as an MFA failure | Left out of `2D` | Not in Microsoft's error code reference file | None: it is not used |
| `OAuthAppInfo` is populated only with Defender for Cloud Apps app governance | `1E-xdr` header | Not checked in this pass | The query returns nothing in a tenant without it |
| Graph permission names used as high-privilege hints | `4D` | From the author's knowledge. They only sort results | A risky permission is not sorted to the top |
| Exact Defender alert titles | `7A`, `7C` | Microsoft's page lists them, but they were read in summary and matched as keywords | A family is missed; add keywords from your own alert queue |

## Peer-pack figures that were not adopted

| Figure | Why it was left out |
|---|---|
| "121 of 122 Microsoft detections are generic" | Not on Microsoft's 25 November page. It appears in a secondary source |
| The 151,000 failed sign-ins were service principal sign-ins | Microsoft's advisory describes a password spray on 327 accounts with lockouts |
| "2,250+ tenants" as the scope of the intrusion | Microsoft gives that number for sign-in attempts |
| Reset a compromised user's password twice | Not in Microsoft's guidance |

## ATT&CK mapping

Technique IDs in the query headers and manifests are from the author's knowledge of MITRE ATT&CK and were not re-checked against the ATT&CK site in this pass. Microsoft's page confirms T1558.003 for Kerberoasting and T1003.006 for DCSync.
