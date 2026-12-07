# Changelog

## 1.1.0 - 2026-12-05

Merges the strongest ideas from two peer packs after comparing all three. Every borrowed claim was re-checked against primary sources first.

### Added

- Campaign hunts for Microsoft's 21 October Storm-0940 ConnectWise advisory: `1C` (campaign addresses), `1D` (ConnectWise application activity), `1E-xdr` (application inventory), `1F-xdr` (endpoint traffic).
- `2D`: headless browser sign-ins, and MFA completed after a pause.
- `3D`: page reads that load no static assets, plus the enrichment probe.
- `4D`: OAuth consent and permission grants.
- `5C` and `5D`: bulk downloads from Azure Storage and from SharePoint and OneDrive.
- `6F`: bracketed-paste bytes in command lines.
- Schemas for `StorageBlobLogs`, `OfficeActivity` and `OAuthAppInfo`.

### Fixed

- `4A` and `D3` now accept a service principal success recorded as `0` or as `Success`, and read the error code from `ResultType` or `ResultSignature`.

### Changed

- `4A` lists the credential key IDs behind each successful sign-in.
- The coverage check includes `StorageBlobLogs` and `OfficeActivity`.
- The ARM template now installs 32 hunting queries.
- The triage score, overview and diagrams cover the new hunts.

## 1.0.1 - 2026-12-05

### Fixed

- The Step 1 guide said Microsoft had published no IP addresses. Microsoft's 21 October Storm-0940 advisory lists six IP addresses and three application IDs. The guide, the fact-check log and the README now say so. Those indicators are not hunted yet.

## 1.0.0 - 2026-12-05

First repository release, exported from the ARTEX Detection and Hunting Runbook after a fact-check and validation pass.

### Added

- 24 hunts as standalone `.kql` files: 15 for Sentinel, 9 for Defender XDR.
- 6 detection queries: 4 Sentinel scheduled analytics rules and 2 Defender XDR custom detections.
- `4A-xdr`, a Defender XDR version of the service principal sweep on `EntraIdSpnSignInEvents`.
- A service principal sign-in leg in `1A`.
- An ARM template that installs 23 hunting queries and 4 analytics rules.
- A validator built on Microsoft's `Kusto.Language` library, with schemas generated from Microsoft's table reference.
- Step-by-step guides, six diagrams and a fact-check log.
- A CI workflow that runs the same checks.

### Fixed

- `AKVAuditLogs` corrected to `AZKVAuditLogs` in the coverage check and `5A-alt`.
- The Application Gateway snippet no longer fails to compile in workspaces without `userAgent_s`.
- `3B` returns a flat list of user agents instead of a list of lists.
- `4B` no longer matches an activity name that is absent from Microsoft's reference, and now matches PIM role assignments.

### Changed

- Process, extension and secret-file lists in `6A`, `6B` and `6C` now follow Microsoft's published lists, with author additions labelled.
- The Key Vault threshold is labelled a generic starting point.
- `4B` flags self-assignment by looking for the actor's service principal ID anywhere in the role event's targets.
