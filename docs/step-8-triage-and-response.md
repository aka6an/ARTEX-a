# Step 8. Triage and respond

Score each entity across the hunts. Five points or more opens an incident. Eight or more, or two evidence types on one entity inside three hours, means contain now.

```mermaid
flowchart TD
  hit["A hunt returns an entity<br/>IP, account, app or server"] --> auth{"Authorised test<br/>on the schedule?"}
  auth -- yes --> close["Record and close<br/>Allow-list the source"]
  auth -- no --> score["Add the points for every<br/>hunt that names the entity"]
  score --> two{"Two evidence types<br/>inside 3 hours?"}
  two -- yes --> contain
  two -- no --> total{"Total score"}
  total -- "8 or more" --> contain["Contain now<br/>revoke, rotate, isolate"]
  total -- "5 to 7" --> incident["Open an incident<br/>and investigate"]
  total -- "under 5" --> lead["Keep as a lead<br/>Tune the hunt"]
  contain --> preserve["Export the matching logs<br/>before retention expires"]
  incident --> preserve
```

## Triage score

The score is the author's judgment. It is a way to rank work, not a measured model. Adjust the points to your environment.

| Evidence on the entity | Hunts | Points |
|---|---|---|
| ARTEX default user agent, named artifact or ARTEX antivirus detection | `1A` High, `3A` high-confidence, `3D` High, `6E`, `7B` | 5 |
| A Storm-0940 campaign address in your logs, or using a ConnectWise application | `1C`, `1D` HIGH, `1F-xdr` | 5 |
| Successful sign-in from an IP that sprayed the tenant | `2B` SUCCESS | 5 |
| App secret worked after failures, or app changed its own access | `4A` HIGH, `4B` CRITICAL or HIGH | 5 |
| Web process shell burst, or script file written to a web folder by a database | `6A`, `6B` | 4 |
| Headless sign-in with MFA completed after a pause, or bracketed-paste bytes under a web process | `2D` HIGH, `6F` | 4 |
| Bulk Key Vault reads or bulk data downloads by an identity flagged elsewhere | `5A`, `5C`, `5D` | 4 |
| Permission grant made by an application, with a high-privilege hint | `4D` | 3 |
| Secret file harvesting or webhook callbacks from a server | `6C`, `6D` | 3 |
| Valid password stopped by MFA or Conditional Access | `2B` | 2 |
| Spray with no success, recon burst only, a lead-strength row, or one generic alert | `2A` `2C` `2D` `3B` `3D` `4C` `5B` `7A` | 1 |

**Worked example.** A source IP appears in `2A` (1 point). One account signed in from it in `2B` (5 points). The same account's session added an app credential and granted a role in `4B` (5 points). Total 11, with two evidence types inside three hours. Contain now.

## Before you escalate

Check the activity against your authorised penetration test and red team schedule. ARTEX is a dual-use tool and your own testers may be running it. A hit from an agreed source address during an agreed window is a finding for the test report, not an incident.

## Response by entity

| Entity | Actions |
|---|---|
| User account | Revoke sessions. Reset the password. Review MFA methods and OAuth grants added since the first hit |
| Service principal or app | Remove credentials you did not add. Rotate the rest. Review roles and API permissions granted since the first hit. Disable it if it has no owner |
| Server | Isolate it in Defender. Collect the web shell files and their hashes. Rotate every secret readable from that host. Rebuild |
| Key Vault | Rotate every secret in each vault the caller read |
| Source IP | Block after you validate it against your own telemetry. Put the WAF in prevention mode with rate limiting |

Export the matching log rows before retention removes them. ThreatDefence's guidance makes the same point: preserve logs first, and treat a successful sign-in or token issuance as the start of the incident.

## Hardening that removes these paths

Microsoft's ARTEX guidance centres on:

- phishing-resistant MFA for administrators, and blocking legacy authentication
- managed identities in place of application secrets, and restricted app registration and consent
- endpoint protection in block mode on web servers, with restricted outbound connections
- WAF prevention mode, rate limiting and bot protection on internet-facing applications
- Defender for Identity sensors on domain controllers

## After the hunt

Turn the high-confidence hunts into scheduled detections. See [Promoting hunts to detections](promoting-to-detections.md).
