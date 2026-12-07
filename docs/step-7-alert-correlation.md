# Step 7. Sweep Defender alerts and correlate

Microsoft maps ARTEX activity to existing Defender detections across several products, and notes that they also fire on unrelated activity. A single alert therefore means little. A cluster on one entity means a lot.

| Query | File | Purpose | Basis |
|---|---|---|---|
| `7A` | [`7A-mapped-alert-sweep.kql`](../queries/defender-xdr/7A-mapped-alert-sweep.kql) | Mapped alert families with their entities | Reported titles, selected by judgment |
| `7B` | [`7B-artex-antivirus-detection.kql`](../queries/defender-xdr/7B-artex-antivirus-detection.kql) | The ARTEX-specific antivirus detection | Reported |
| `7C` | [`7C-alert-clusters.kql`](../queries/defender-xdr/7C-alert-clusters.kql) | Entities with several different alerts in three hours | Judgment |

## Run it

1. Run `7A` in Defender XDR. It pulls the mapped alert families with their devices, accounts and IPs.
2. Run `7B`. It looks for `Behavior:Win64/ArtexAI`, the one detection name Microsoft lists that is specific to ARTEX.
3. Run `7C`. It flags any device or account with two or more different mapped alerts inside three hours.
4. Compare the entities from `7A` to `7C` with the IPs, accounts, apps and servers you collected in Steps 1 to 6. Score them in [Step 8](step-8-triage-and-response.md).

## This is where Active Directory shows up

This repository has no hand-written queries for Kerberoasting, DCSync or lateral movement. Defender for Identity already detects them from sensors on domain controllers, and Microsoft's ARTEX guidance lists those alerts. `7A` collects them. If you do not run Defender for Identity, the ThreatDefence repository has `SecurityEvent` hunts for event IDs 4769 and 4662.

## The alert families matched

| Keyword in the title | Product | What it indicates |
|---|---|---|
| `ArtexAI` | Defender Antivirus | The ARTEX-specific behaviour detection |
| `Possible Web Server compromise`, `Possible reverse shell`, `Suspicious shell command execution`, `Suspicious curl behavior`, `Suspicious port scan` | Defender for Endpoint | Server post-exploitation |
| `password spray`, `Kerberoasting`, `DCSync`, `Suspicious Entra Graph API query` | Defender for Identity | Credential attacks and directory enumeration |
| `Verified threat actor IP`, `known threat actor IP` | Entra ID Protection, Defender XDR | Sign-in from an address Microsoft attributes to an actor |
| `self-assigned Global Administrator`, `Potentially compromised OAuth application` | Defender XDR | Application privilege abuse |

These are partial title matches chosen from Microsoft's list, which is much longer. This table is a selection. Add or remove families to suit your licensing.

## How the queries work

`AlertInfo` holds one row per alert. `AlertEvidence` holds one row per entity attached to an alert. `7A` collapses the evidence to one row per alert before joining.

```kql
    | summarize Devices = make_set_if(DeviceName, isnotempty(DeviceName), 10),
                Accounts = make_set_if(AccountUpn, isnotempty(AccountUpn), 10),
                IPs = make_set_if(RemoteIP, isnotempty(RemoteIP), 10)
              by AlertId
```

- `make_set_if` collects the non-empty values only, so each alert gets a clean list of devices, accounts and addresses.

`7C` turns the evidence around: one row per alert and entity, then a count of different alert titles per entity per three-hour window.

```kql
| summarize DistinctAlerts = dcount(Title), Titles = make_set(Title, 15),
            FirstAlert = min(Timestamp), LastAlert = max(Timestamp)
          by Entity, Window = bin(Timestamp, 3h)
| where DistinctAlerts >= 2
```

- `dcount(Title)` counts different kinds of alert. Ten copies of the same alert count as one.
- The three-hour window reflects Microsoft's observation that privileged access came less than three hours after first targeting.
- The windows are fixed bins. A cluster that straddles a boundary can be split in two, so read neighbouring rows together.

`7B` reads the threat name out of the event's `AdditionalFields`.

```kql
| extend ThreatName = tostring(parse_json(AdditionalFields).ThreatName)
| where ThreatName has "ArtexAI"
```

## Limits

- The alert titles and the `ActionType` values for antivirus events are not in Microsoft's public schema pages. They are documented in the Defender portal's built-in schema reference. Confirm them there.
- A tenant without Defender for Identity or Defender for Cloud Apps will see fewer families.

Next: [Step 8](step-8-triage-and-response.md).
