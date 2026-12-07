# Step 3. Hunt web application reconnaissance

ARTEX maps an application loudly before it attacks it. Microsoft describes hundreds of requests to learn the allowed paths, then harvesting of JavaScript bundles, source maps and API documentation, then tests for injection, file upload flaws and authentication bypass.

| Query | File | Purpose | Basis |
|---|---|---|---|
| `3A` | [`3A-web-request-markers.kql`](../queries/sentinel/3A-web-request-markers.kql) | ARTEX's own request artifacts | Reported |
| `3B` | [`3B-path-mapping-bursts.kql`](../queries/sentinel/3B-path-mapping-bursts.kql) | Clients mapping paths at machine speed | Reported |
| `3C` | [`3C-suspect-client-timeline.kql`](../queries/sentinel/3C-suspect-client-timeline.kql) | Hourly timeline for one client | Judgment |
| `3D` | [`3D-norma-page-reads-and-enrichment-probe.kql`](../queries/sentinel/3D-norma-page-reads-and-enrichment-probe.kql) | Page reads that load no assets, plus an enrichment probe | Reported |
| snippet | [`appgw-azurediagnostics-leg.kql`](../queries/sentinel/snippets/appgw-azurediagnostics-leg.kql) | Application Gateway logs in `AzureDiagnostics` | |

## Run it

1. Run `3A`. It flags a client with a high-confidence marker, or with two or more different markers against one site.
2. Run `3B`. It flags a client that requests 100 or more distinct paths with 50 or more client errors in one minute.
3. For each flagged client, paste its IP into `3C` and read the hourly timeline. Look for the hour where errors fall away and successful write requests begin. That is the likely exploitation point.
4. Run `3D`. A `High` row is a client that read pages without loading any assets and also sent an enrichment probe. Treat it like a `3A` high-confidence hit.
5. Note the server behind each flagged site. Those servers come first in [Step 6](step-6-server-post-exploitation.md).
6. If your Application Gateway logs are in `AzureDiagnostics`, replace the `AGWAccessLogs` leg in each query with the snippet.

## The markers

| Marker | What it is | Confidence |
|---|---|---|
| ARTEX user agent | The default strings from Step 1 | High |
| Canary 404 path | A request for `/zzz-nonexistent-xyz123`, used to learn what "not found" looks like on this site | High |
| Malformed OAuth callback | `code=AAAA&state=notvalidb64!!` sent to a callback endpoint | High |
| Unsigned JWT | A token that begins `eyJhbGciOiJub25lIn0.` | High |
| Source map harvest | Requests for `.js.map` files | Needs a second marker |
| Config or API doc harvest | `/assets/config.json`, `/env.js`, `/swagger…` | Needs a second marker |

All six come from ThreatDefence's reporting and were checked against its repository.

**Why the JWT prefix works.** `eyJhbGciOiJub25lIn0` is the base64url encoding of `{"alg":"none"}`. A token with that header claims to need no signature. A server that accepts it has an authentication bypass.

## How the query works

Three web log tables use three different column names for the same fields. Each query first maps them onto one shape.

```kql
let web = union isfuzzy=true
    (W3CIISLog
     | where TimeGenerated >= lookback
     | project TimeGenerated, ClientIP = cIP, UA = csUserAgent, Path = csUriStem,
               Query = csUriQuery, Status = toint(scStatus), Site = sSiteName),
```

- IIS stores the status as a string, so `toint()` converts it. App Service and Application Gateway already store an integer.
- After this block the rest of the query only uses `ClientIP`, `UA`, `Path`, `Query`, `Status` and `Site`.

`3A` then labels each request with the first marker it matches.

```kql
| extend Marker = case(
    UA matches regex uaHigh, "ARTEX user agent",
    Path contains "zzz-nonexistent", "Canary 404 path",
```

- `case()` returns the first match, so the order sets the priority.
- Requests with no marker get an empty string and are dropped by the next line.

The final filter keeps strong evidence and drops lone weak evidence.

```kql
| where HighConfidence > 0 or DistinctMarkers >= 2
```

`3B` counts in one-minute bins, using Microsoft's thresholds.

```kql
| where DistinctPaths >= minDistinctPaths and ClientErrors >= minClientErrors
```

### 3D: what the client does not request

A browser that opens a page also fetches its scripts, style sheets, images and fonts. ARTEX's web-fetch tool does not. ThreatDefence's reading of the source code shows it sends plain GET requests and refuses those asset types outright. When an agent records a new site, a separate enrichment step sends one more GET to read the page title. Microsoft names both user agents: `norma/` for the fetch tool and `artex-enrich/` for the probe. ThreatDefence adds that the probe falls back to Go's default `Go-http-client/1.1`.

```kql
    | summarize PageReads = count(), DistinctPaths = dcount(Path),
                StaticAssetRequests = countif(Path matches regex staticAsset),
                NonGetRequests = countif(Method !~ "GET"),
```

- `StaticAssetRequests == 0` is the signal. A user agent string is easy to change. Never asking for a single asset is a property of how the tool works.
- The query then looks for an enrichment GET from the same address to the same site within 30 minutes.
- Other tools built on the same library also send `norma/`. A row without the probe is a lead.

## Limits

Request headers and bodies are not in these logs. The unsigned JWT is therefore only seen when it travels in the URL. WAF logs with header capture close that gap. ARTEX markers that live in headers, such as `X-ARTX-KEY`, cannot be seen here at all.

## False positives

- Commercial vulnerability scanners and authorised testers match `3B`. Keep an allow list of their addresses.
- Developer tools and browsers fetch source maps. That is why a source map alone does not flag.
- Search engine crawlers generate many 404s, but rarely 100 distinct paths in a minute.

Next: [Step 4](step-4-workload-identity.md).
