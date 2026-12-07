# Overview: what ARTEX does and where each hunt sees it

ARTEX automates the work of an intrusion team. An operator gives it a target and a goal. Its agents then plan, act, read the result and try again, using tools that defenders already know.

## Key points

- **Nothing lands on your hosts from ARTEX itself.** It runs on the attacker's server. You hunt its effects.
- **It is fast.** Microsoft measured more than 151,000 failed sign-ins in one Storm-0940 campaign, peaking at 2,900 a minute. In one case privileged access came less than three hours after first targeting. In another, an agent went from searching GitHub for client secrets to taking data from Azure Key Vault in five minutes.
- **It is noisy by default.** It does not obfuscate. It retries, it probes in bursts, and its agents pick recognisable names.
- **It is not new tradecraft.** Password spraying, SQL injection, web shells, Kerberoasting and DCSync are all familiar. The change is the tempo.

Microsoft names Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal Typhoon and Salt Typhoon among the actors that have integrated ARTEX.

## The attack chain and the hunts that cover it

```mermaid
flowchart TB
  subgraph early["From the outside in"]
    direction LR
    r["1 Reconnaissance<br/>Maps paths, harvests<br/>source maps and API docs<br/>Hunts 1A, 3A, 3B, 3D"]
    c["2 Credential attack<br/>Sprays passwords,<br/>guesses app secrets<br/>Hunts 2A, 2C, 4A"]
    i["3 Initial access<br/>Signs in, or exploits<br/>the web application<br/>Hunts 2B, 2D, 3C"]
    p["4 Privilege<br/>Adds an app credential,<br/>grants itself a role<br/>Hunts 4B, 4D"]
    r --> c --> i --> p
  end
  subgraph late["Once inside"]
    direction LR
    d["5 Discovery<br/>Enumerates Graph,<br/>probes Azure permissions<br/>Hunts 4C, 5B"]
    s["6 Secrets and data<br/>Reads vaults, secret files,<br/>blobs and documents<br/>Hunts 5A, 5C, 5D, 6C"]
    h["7 Server foothold<br/>Web process starts shells,<br/>web shells appear<br/>Hunts 6A, 6B, 6E, 6F"]
    x["8 Callback and spread<br/>Returns output by webhook,<br/>moves into Active Directory<br/>Hunts 6D, 7A, 7B, 7C"]
    d --> s --> h --> x
  end
  p --> d
```

| Stage | What ARTEX does | What it leaves | Hunts |
|---|---|---|---|
| 1 Reconnaissance | Requests hundreds of paths, pulls JavaScript bundles, source maps and API docs | Path bursts with many 404s, default user agents, canary paths, page reads that load no assets | `1A` `3A` `3B` `3D` |
| 2 Credential attack | Sprays passwords, tries client secrets across apps | Failures at a one-second rhythm, secret errors 7000215 and 7000222 | `2A` `2C` `4A` |
| 3 Initial access | Signs in with a working credential, or exploits an injection, upload or auth flaw | A success from a sprayer IP, a headless browser sign-in, 2xx on write methods after a run of errors | `2B` `2D` `3C` |
| 4 Privilege | Adds a credential to an application, assigns it a role, grants permissions | Paired audit events from one actor, consent and grant records | `4B` `4D` |
| 5 Discovery | Enumerates the directory through Graph, tests Azure permissions | Bursts of 401 and 403, deployment validation sweeps | `4C` `5B` |
| 6 Secrets and data | Reads Key Vault secrets and secret files, downloads blobs and documents | Bulk `SecretGet`, command lines naming several secret files, bulk downloads | `5A` `5C` `5D` `6C` |
| 7 Server foothold | Runs commands through the web process, writes web shells | Web process spawning shells, script files in web folders, bracketed-paste bytes | `6A` `6B` `6E` `6F` |
| 8 Callback and spread | Returns output through webhook services, moves into Active Directory | Calls to `webhook.site`, Kerberoasting and DCSync alerts | `6D` `7A` `7B` `7C` |

One named campaign has its own indicator hunts: `1C`, `1D`, `1E-xdr` and `1F-xdr` cover the addresses and ConnectWise application IDs in Microsoft's 21 October Storm-0940 advisory. See [Step 1](step-1-indicator-sweep.md).

## One intrusion, end to end

The diagram below is a composite of behaviours that Microsoft and ThreatDefence report. It is not a record of one specific intrusion. The dark notes show which hunt (`2A`) or detection (`D1`) sees each step.

```mermaid
sequenceDiagram
  autonumber
  participant A as ARTEX agents
  participant W as Web application
  participant E as Entra ID
  participant G as Microsoft Graph
  participant K as Key Vault and ARM
  participant S as Server
  A->>W: Map paths, harvest source maps and API docs
  Note over W: 3A markers<br/>3B path bursts<br/>D2
  A->>E: Password spray at a steady rhythm
  Note over E: 2A rhythm<br/>2C spikes
  E-->>A: One password works
  Note over E: 2B success from<br/>a sprayer IP<br/>D1
  A->>E: Try secrets across service principals
  Note over E: 4A sweep<br/>D3
  A->>E: Add app credential, then grant a role
  Note over E: 4B credential<br/>plus role<br/>D4
  A->>G: Enumerate users, groups and roles
  Note over G: 4C denial bursts
  A->>K: Validate deployments, read secrets in bulk
  Note over K: 5B probing<br/>5A bulk reads
  A->>W: Exploit an injection or upload flaw
  W->>S: Web process starts a shell
  Note over S: 6A shell bursts<br/>6B web shells<br/>D5, D6
  S-->>A: Command output returned through a webhook
  Note over S: 6C secret files<br/>6D callbacks<br/>6E artifacts
```

## Which logs each step needs

| Step | Tables | Where |
|---|---|---|
| 0 | `Usage` | Sentinel |
| 1 | `SigninLogs` `AADNonInteractiveUserSignInLogs` `AADServicePrincipalSignInLogs` `MicrosoftGraphActivityLogs` `W3CIISLog` `AppServiceHTTPLogs` `AGWAccessLogs` `AzureActivity`; `OAuthAppInfo` `DeviceNetworkEvents` in Defender XDR | Both |
| 2 | `SigninLogs` `AADNonInteractiveUserSignInLogs` | Sentinel |
| 3 | `W3CIISLog` `AppServiceHTTPLogs` `AGWAccessLogs` (or `AzureDiagnostics`) | Sentinel |
| 4 | `AADServicePrincipalSignInLogs` `AuditLogs` `MicrosoftGraphActivityLogs`; `EntraIdSpnSignInEvents` in Defender XDR | Both |
| 5 | `AzureDiagnostics` or `AZKVAuditLogs`, `AzureActivity`, `StorageBlobLogs`, `OfficeActivity` | Sentinel |
| 6 | `DeviceProcessEvents` `DeviceFileEvents` `DeviceNetworkEvents` `DeviceEvents` | Defender XDR |
| 7 | `AlertInfo` `AlertEvidence` `DeviceEvents` | Defender XDR |

Sentinel queries use `TimeGenerated`. Defender XDR queries use `Timestamp` and can look back 30 days. To go further back on endpoint data, use the Sentinel copies that the [ARM template](deployment.md) installs: it converts `Timestamp` to `TimeGenerated` for you.

## Where to go next

Start at [Step 0](step-0-log-coverage.md).
