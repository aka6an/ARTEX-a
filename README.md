# ARTEX hunting for Microsoft Sentinel and Defender XDR

KQL hunts, detections and a step-by-step runbook for finding ARTEX activity in a Microsoft environment.

ARTEX is an open-source, multi-agent AI penetration testing framework. It runs on the operator's own server and attacks over the network, so there is no ARTEX file to find on a victim. Microsoft reports that state-sponsored and financially motivated groups use it to speed up reconnaissance, credential attacks and web application exploitation. Malicious use is reported from August 2026. What it leaves behind is behaviour: machine-speed bursts, repeated retries and default strings in your identity, web, cloud and endpoint logs. These hunts look for that behaviour.

| | |
|---|---|
| **Hunts** | 34 queries: 22 for Sentinel, 12 for Defender XDR |
| **Detections** | 6: 4 Sentinel analytics rules, 2 Defender XDR custom detections |
| **Validated** | Every query parses and type-checks against Microsoft's published table schemas |
| **Not validated** | Nothing here has been run against a live tenant. See [what the validation covers](docs/validation.md) |
| **Fact-checked** | 5 December 2026, against primary sources. See [the log](docs/fact-check.md) |
| **Compared** | Against two peer packs on 5 December 2026. Version 1.1 adopts their best ideas. See the [changelog](CHANGELOG.md) |

## How ARTEX works

```mermaid
flowchart LR
  op["Operator<br/>defines the target scope"]
  subgraph artex["ARTEX server, run by the attacker"]
    direction TB
    console["Web console<br/>default port 8787"]
    goals["Goals agent<br/>breaks the objective down"]
    planner["Planner agent<br/>orders the tasks"]
    workers["Worker agents<br/>run commands and retry"]
    reporter["Reporter agent<br/>writes up findings"]
    db[("PostgreSQL<br/>shared findings")]
    console --> goals --> planner --> workers --> reporter
    workers <--> db
  end
  llm["LLM pool<br/>any model provider,<br/>automatic failover"]
  tools["Standard offensive tools<br/>nmap, sqlmap, hydra,<br/>nuclei, ffuf, curl"]
  target["Your environment<br/>identity, web apps,<br/>cloud, servers"]
  op --> console
  artex -. "prompts and tool calls" .-> llm
  workers --> tools
  tools --> target
  target -- "results steer the next action" --> workers
```

The operator sets a scope. Agents plan, run ordinary offensive tools, read the results and decide the next step. ARTEX brings no new techniques. It brings speed and persistence, and by default it does not hide. That is what makes it detectable.

## The runbook

Run the steps in order. Each one moves from cheap, high-confidence indicators to behavioural hunts that need tuning.

```mermaid
flowchart TD
  s0["Step 0<br/>Log coverage check"] --> gap{"Tables missing<br/>or stale?"}
  gap -- yes --> fix["Enable the connector<br/>Record the blind spot"]
  gap -- no --> s1
  fix --> s1["Step 1<br/>Indicators and campaign<br/>1A, 1C to 1F"]
  s1 --> s2["Step 2<br/>Password spray<br/>2A to 2D"]
  s2 --> s3["Step 3<br/>Web reconnaissance<br/>3A, 3B, 3D"]
  s3 --> s4["Step 4<br/>Workload identity<br/>4A to 4D"]
  s4 --> s5["Step 5<br/>Cloud, secrets and data<br/>5A to 5D"]
  s5 --> s6["Step 6<br/>Servers<br/>6A to 6F"]
  s6 --> s7["Step 7<br/>Alert sweep and clusters<br/>7A, 7B, 7C"]
  s7 --> s8{"Step 8<br/>Score each entity"}
  s8 -- "8 or more, or two<br/>evidence types in 3 hours" --> contain["Contain now"]
  s8 -- "5 to 7" --> incident["Open an incident"]
  s8 -- "under 5" --> lead["Keep as a lead<br/>and tune"]
  pivot["Pivot queries<br/>1B for IPs<br/>3C for web clients"]
  s1 -. "suspect IPs" .-> pivot
  s2 -. "suspect IPs" .-> pivot
  s3 -. "suspect IPs" .-> pivot
  s4 -. "suspect IPs" .-> pivot
  pivot -. "identities and servers" .-> s5
```

| Step | What you hunt | Queries | Guide |
|---|---|---|---|
| 0 | Missing or stale logs | `0` | [Log coverage](docs/step-0-log-coverage.md) |
| 1 | Default user agents, and the Storm-0940 campaign indicators | `1A` to `1F` | [Indicator sweep](docs/step-1-indicator-sweep.md) |
| 2 | Password spray at a fixed rhythm, what it unlocked, headless sign-ins | `2A` to `2D` | [Password spray](docs/step-2-password-spray.md) |
| 3 | Web application mapping and probing | `3A` to `3D` | [Web reconnaissance](docs/step-3-web-recon.md) |
| 4 | Guessed app secrets, self-granted roles, consent grants, Graph enumeration | `4A` to `4D` | [Workload identity](docs/step-4-workload-identity.md) |
| 5 | Bulk secret reads, Azure permission probing, bulk data downloads | `5A` to `5D` | [Cloud control plane](docs/step-5-cloud-control-plane.md) |
| 6 | Shells, web shells, secret files and callbacks on servers | `6A` to `6F` | [Server post-exploitation](docs/step-6-server-post-exploitation.md) |
| 7 | Defender alerts that cluster on one entity | `7A` `7B` `7C` | [Alert correlation](docs/step-7-alert-correlation.md) |
| 8 | Score, respond, promote to detections | | [Triage and response](docs/step-8-triage-and-response.md) |

New to the topic? Start with the [overview](docs/overview.md). It maps each stage of an ARTEX intrusion to the hunt that sees it.

## Quick start

**Run a hunt by hand**

1. Open a file under [`queries/sentinel/`](queries/sentinel) and paste it into **Microsoft Sentinel > Logs**.
2. Open a file under [`queries/defender-xdr/`](queries/defender-xdr) and paste it into **Microsoft Defender portal > Advanced hunting**.
3. Start with [`0-log-coverage.kql`](queries/sentinel/0-log-coverage.kql). Then follow the step guides.

Every query is complete and runs on its own. Thresholds sit in `let` statements at the top.

**Install all hunts into Sentinel**

```bash
az deployment group create \
  --resource-group <resource-group> \
  --template-file deploy/artex-sentinel-content.json \
  --parameters workspace=<workspace-name>
```

This adds 32 hunting queries and 4 analytics rules. The rules are created disabled. Read the [deployment guide](docs/deployment.md) first: the template is generated and checked here but has not been deployed to Azure.

**Check the queries yourself**

```bash
npm ci
npm test
```

## Repository layout

```text
.
├── queries/
│   ├── sentinel/            22 hunts for Log Analytics (TimeGenerated), plus snippets/
│   ├── defender-xdr/        12 hunts for advanced hunting (Timestamp)
│   └── manifest.json        title, tactics and techniques for every hunt
├── detections/
│   ├── sentinel/            4 scheduled analytics rule queries
│   ├── defender-xdr/        2 custom detection queries
│   └── manifest.json        schedule, severity and entity mapping for every detection
├── deploy/
│   └── artex-sentinel-content.json   generated ARM template
├── docs/                    the runbook, one guide per step, plus validation and fact-check logs
├── diagrams/                Mermaid sources
├── images/                  SVG exports of the diagrams, and illustrations
├── schemas/                 table schemas the validator checks against
├── tools/                   validator, schema builder, ARM builder, diagram renderer
└── .github/workflows/       CI that runs the same checks on every push
```

## How to read the labels

Each query header and each guide marks where a pattern or threshold came from.

- **Reported** means it comes from Microsoft or ThreatDefence reporting on ARTEX.
- **Judgment** means the author set it. Tune it before you rely on it.

## Limits

- **Not run against a tenant.** The queries are validated for syntax, table names, column names and types. Results, thresholds and noise can only be judged on your own data. Run each query over 24 hours before widening the window.
- **Behaviour, not attribution.** Most hunts detect fast automated intrusion of any kind. Only the named strings and artifacts in `1A`, `3A`, `3D`, `6E`, `6F` and `7B` point to ARTEX specifically, and `1C` to `1F` point to one named campaign.
- **Evasion.** Operators can change user agents and source addresses, and Microsoft says they do.
- **Dual use.** ARTEX is a penetration testing tool. Check your authorised testing schedule before you escalate a hit.
- **Coverage gaps.** AWS, network sensor signatures, on-premises Active Directory event log hunts and the operator-side ARTEX console are outside this repository. The [ThreatDefence repository](https://github.com/ThreatDefence/agentic-attack-detections) covers them.
- **Sovereign clouds.** Table and connector availability in GCC High and Azure Government has not been checked table by table.

## Sources

- Microsoft Threat Intelligence, [Storm-0940 ConnectWise advisory](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/), 21 October 2026: the campaign indicators in `1C` to `1F`
- Microsoft Threat Intelligence, [What defenders need to know about ARTEX, the agentic AI framework threat actors abuse](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/), 25 November 2026
- ThreatDefence, [ARTEX Agentic Attack Framework: Detection and Hunting](https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting)
- ThreatDefence, [agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT licence). Indicator strings in this repository were checked against it. The queries here were written independently.
- Microsoft, [Azure Monitor Logs table reference](https://learn.microsoft.com/azure/azure-monitor/reference/tables-index) and [Defender XDR advanced hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables)

The full list, with what each source was used for, is in the [fact-check log](docs/fact-check.md).

## Licence

No licence file is included. Add one before you make the repository public.
