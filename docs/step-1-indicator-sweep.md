# Step 1. Sweep for default indicators

A hit on an ARTEX default user agent is the fastest confirmation you will get. A clean result clears nothing, because operators change these strings at will.

| Query | File | Purpose | Basis |
|---|---|---|---|
| `1A` | [`1A-default-user-agents.kql`](../queries/sentinel/1A-default-user-agents.kql) | Find ARTEX user agents in sign-in, Graph and web logs | Reported |
| `1B` | [`1B-suspect-ip-pivot.kql`](../queries/sentinel/1B-suspect-ip-pivot.kql) | Show everything a suspect IP touched | Judgment |
| `1C` | [`1C-campaign-ip-activity.kql`](../queries/sentinel/1C-campaign-ip-activity.kql) | Activity from the Storm-0940 campaign addresses | Reported |
| `1D` | [`1D-campaign-app-activity.kql`](../queries/sentinel/1D-campaign-app-activity.kql) | Use of the ConnectWise applications named in the campaign | Reported |
| `1E-xdr` | [`1E-xdr-connectwise-app-inventory.kql`](../queries/defender-xdr/1E-xdr-connectwise-app-inventory.kql) | Whether those applications exist in the tenant | Reported |
| `1F-xdr` | [`1F-xdr-campaign-ip-endpoints.kql`](../queries/defender-xdr/1F-xdr-campaign-ip-endpoints.kql) | Devices that talked to the campaign addresses | Reported |

## Run it

1. Run `1A` in Sentinel.
2. Treat any `High` row as confirmed ARTEX contact.
3. Treat `Needs context` rows as leads. Other tools send those strings too.
4. Copy every source IP from the results into the `suspectIPs` list in `1B` and run it.
5. Keep the IP list. Steps 2 to 5 add to it and reuse it.
6. Run `1E-xdr` in Defender XDR to see whether the ConnectWise applications from Microsoft's Storm-0940 advisory exist in your tenant. If they do, run `1D`.
7. Run `1C` in Sentinel and `1F-xdr` in Defender XDR for the campaign addresses.
8. Optional: load a public indicator set such as the ThreatDefence `AGENTIC_IOCs` watchlist. Validate any address against your own telemetry before you block it, because cloud addresses get reassigned.

## The indicators

| User agent | Confidence | Source |
|---|---|---|
| `artex-enrich/…` | High | Microsoft: a short GET to a newly found web asset that reads only the page title |
| `artex-readonly/1.0` `artex-pentest/1.0` `artex-audit/1.0` `artex-verify/1.0` `artex-spawn/1` `ARTEX-worker/1.0` | High | ThreatDefence: names the agents choose at run time |
| `scopeweaver`, `Mozilla/5.0 (spa-api-recon)` | High | ThreatDefence |
| `norma/…` | Needs context | Microsoft: the agent's built-in web-fetch tool. ThreatDefence notes other tools use the same library |
| `ReconProbe/1.0` `azure-toolkit/1.0` | Needs context | ThreatDefence |

Microsoft's 25 November post lists no IP addresses or file hashes. Its 21 October Storm-0940 advisory does. Those indicators have their own hunts, described next.

## Campaign indicators: Storm-0940 and ConnectWise

Microsoft's [21 October 2026 advisory](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) describes Storm-0940 using ARTEX to attempt sign-ins to more than 2,250 tenants, in a campaign tied to the compromise of ConnectWise applications. That figure counts attempts, not confirmed compromises.

| Indicator | Type | What Microsoft says | How the hunts use it |
|---|---|---|---|
| `144.172.64.99` | IP | Password-spray infrastructure, 10 to 14 October | Matched from 1 October |
| `144.172.64.128` | IP | Sign-ins and Graph activity in environments using the ConnectWise apps | Matched from 1 October |
| `144.172.64.60` | IP | Listed without a date | Matched from 1 October |
| `187.15.88.186` `187.15.90.217` `187.15.89.186` | IP | VPN exits used to reach Graph through the compromised apps; relevant on 15 and 16 October | Matched on those two days only |
| `506e08f9-6e9a-4da4-942b-a099a03644ae` | App ID | ConnectWise Cloud Backup | `1D`, `1E-xdr` |
| `24205314-2b89-4e07-a2a4-579e898a5640` | App ID | ConnectWise - MS Teams | `1D`, `1E-xdr` |
| `0de14c77-b9b0-4137-9360-34878a929827` | App ID | ConnectWise - MS Graph | `1D`, `1E-xdr` |
| `Python-urllib/3.12` `python-requests/2.31.0` `python-requests/2.34.2` `curl/7.88.1` `azure-toolkit/1.0` | User agent | Seen in sign-ins and Graph activity in the campaign | Context flag in `1D` only |

Microsoft's text refers to four application IDs but lists three. Microsoft advises reviewing from at least 15 October, and from 1 October where records allow. The hunts start on 1 October.

**Read the results with care.**

- An application ID in your tenant means exposure. These are legitimate ConnectWise applications.
- A campaign address is a historical pivot. Do not treat it as a permanent block list: addresses are reassigned.
- The VPN exits are meaningful only on 15 and 16 October. `1C` and `1D` ignore them on any other day.
- The user agents are ordinary script clients. `1D` uses them to rank rows, never to select them.
- Defender XDR keeps 30 days. For October activity, `1F-xdr` needs the Sentinel copy that the ARM template installs.

```kql
   | where IPAddress in (coreIPs) or (IPAddress in (vpnIPs) and TimeGenerated >= vpnStart and TimeGenerated < vpnEnd)
```

This line is the time-boxing. The core addresses match at any time in the window. The VPN exits match only between `vpnStart` and `vpnEnd`.

## How the query works

Two regular expressions carry the indicator list. `uaAny` is the filter. `uaHigh` decides the confidence label.

```kql
let uaAny  = @"(?i)(artex|scopeweaver|spa-api-recon|^norma/|reconprobe/|azure-toolkit/)";
let uaHigh = @"(?i)(artex|scopeweaver|spa-api-recon)";
```

- `(?i)` makes the match case-insensitive, so `ARTEX-worker` and `artex-audit` both hit.
- `^norma/` is anchored to the start of the string so it does not match a longer word that contains "norma".
- The `@` prefix makes a verbatim string, so backslashes in a pattern do not need doubling.

Each log source is one leg of a `union`. Every leg projects the same six columns so the results line up.

```kql
union isfuzzy=true
  (SigninLogs
   | where TimeGenerated >= lookback
   | where UserAgent matches regex uaAny
```

- `isfuzzy=true` lets the query run when a table does not exist in your workspace. The missing leg is skipped.
- The filter sits inside each leg, before the union, so each table is scanned once with its own time filter.

`1B` uses placeholder addresses from the documentation range `203.0.113.0/24`. Replace them.

## Reading the results

| Column | Meaning |
|---|---|
| `Confidence` | `High` or `Needs context` |
| `Source` | Which log the hit came from |
| `IP` `UA` | Source address and the exact user agent |
| `Targets` | Up to 20 users, service principals or sites that address touched |
| `Sample` | One example request or sign-in |

## False positives

- Authorised penetration testers may run ARTEX. Check the schedule.
- The pattern `artex` matches any user agent containing that word. Artex is also a company name, so read the full string before you conclude.
- `norma/`, `ReconProbe/` and `azure-toolkit/` alone are weak. Look for the same address in Steps 2 to 4.

Next: [Step 2](step-2-password-spray.md).
