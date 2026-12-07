# Step 4. Hunt workload identity abuse and privilege changes

This is where an ARTEX intrusion turns into tenant compromise: a guessed or stolen app secret, an application granting itself more access, then scripted Graph enumeration.

| Query | File | Purpose | Basis |
|---|---|---|---|
| `4A` | [`4A-service-principal-sweep.kql`](../queries/sentinel/4A-service-principal-sweep.kql) | One IP trying several service principals | Reported |
| `4A-xdr` | [`4A-xdr-service-principal-sweep.kql`](../queries/defender-xdr/4A-xdr-service-principal-sweep.kql) | The same hunt in Defender XDR | Reported |
| `4B` | [`4B-credential-plus-role-change.kql`](../queries/sentinel/4B-credential-plus-role-change.kql) | Credential added and role granted by one actor | Reported pattern |
| `4C` | [`4C-graph-denial-bursts.kql`](../queries/sentinel/4C-graph-denial-bursts.kql) | Graph enumeration with many denials | Judgment on a reported pattern |
| `4D` | [`4D-consent-and-permission-grants.kql`](../queries/sentinel/4D-consent-and-permission-grants.kql) | OAuth consent and permission grants | Judgment |

## Run it

1. Run `4A` in Sentinel, or `4A-xdr` in Defender XDR. A `HIGH` row means a secret worked after failures from the same address. Treat that service principal as compromised and go to [Step 8](step-8-triage-and-response.md).
2. Run `4B`. Work `CRITICAL` and `HIGH` rows first.
3. Build an allow list of your provisioning automation from the `Review` rows in `4B`. Expect this hunt to be noisy until you do.
4. Run `4C`. Denials spread across `users`, `groups`, `applications`, `serviceprincipals` and `rolemanagement` point to directory enumeration by a low-privilege identity.
5. Run `4D`. Review grants made by an application first, then grants with a high-privilege hint. It lists every grant, so expect volume.
6. Resolve each flagged `AppId` in **Entra admin center > Enterprise applications**. Feed its source IPs into `1B`.

## Why these three

Service principals have no MFA. A client secret is a long-lived password, often valid for months or years, and it often sits in a repository or a `.env` file. Microsoft's ARTEX reporting describes credentials added to applications, an application assigning itself Global Administrator, and directory enumeration through Graph.

## Thresholds

| Query | Setting | Value | Basis |
|---|---|---|---|
| `4A` | `minServicePrincipals` | 3 in one hour | Reported: Microsoft |
| `4A` | Secret error codes | 7000215 invalid secret, 7000222 expired secret | Reported: Microsoft; meanings from the AADSTS reference |
| `4B` | `windowMinutes` | 60 | Reported: Microsoft uses one-hour bins |
| `4C` | `minDenied` | 20 in one hour | Reported: ThreatDefence |
| `4C` | `minResources` | 5 | Judgment |

## How the queries work

### 4A: several identities from one address

```kql
| summarize ServicePrincipals = dcount(ServicePrincipalId),
            Names = make_set(ServicePrincipalName, 20),
            Failures = countif(not(Succeeded)),
            Successes = countif(Succeeded),
```

- `dcount(ServicePrincipalId)` counts how many different service principals one address tried in the hour.
- `countif` builds the failure and success counts in the same pass.
- `SucceededAs` lists the identities that got in. Those are the ones to rotate.

**Two shapes for the result.** Microsoft's table reference says `ResultType` holds "Success or Failure" and `ResultSignature` holds the error code. Microsoft's sample queries, and most tenants, show `0` for success and the error code in `ResultType`. The query accepts both.

```kql
| extend Succeeded = ResultType in~ ("0", "Success"),
         ErrorCode = iff(ResultType matches regex @"^\d+$", ResultType, ResultSignature)
```

Run `AADServicePrincipalSignInLogs | summarize count() by ResultType, ResultSignature` once to see which shape your workspace has.

`SuccessKeyIds` lists the credential key IDs behind each successful sign-in. Those are the specific secrets or certificates to rotate.

In Defender XDR the table is `EntraIdSpnSignInEvents`. Its `ErrorCode` column is an integer, so `4A-xdr` compares with `0` and not `"0"`. The table needs Microsoft Entra ID P2.

### 4B: credential plus role, same actor, sliding hour

The audit log records who acted in `InitiatedBy`, which holds either a user or an app.

```kql
    | extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName),
                              tostring(InitiatedBy.app.displayName),
                              tostring(InitiatedBy.app.servicePrincipalId)),
```

- `coalesce` takes the first value that is not empty, so `Actor` is filled whether a person or an application did it.

The credential events and the role events are then joined on that actor and filtered by time.

```kql
credAdds
| join kind=inner roleAdds on Actor
| where abs(datetime_diff("minute", RoleTime, CredTime)) <= windowMinutes
```

- `abs()` makes the order irrelevant: role first or credential first both match.
- Microsoft's own hunt groups both events into fixed one-hour bins. A pair that straddles the top of the hour would fall into two bins and be missed. The sliding window here avoids that.

Two flags rank the results.

```kql
| extend SelfAssigned = isnotempty(ActorSpId) and RoleTargets contains ActorSpId,
         GlobalAdmin = RoleTargets has_any (globalAdminMarkers)
```

- `SelfAssigned` is true when the acting application's own service principal ID appears among the targets of the role event.
- `GlobalAdmin` looks for the role's template ID `62e90394-69f5-4237-9190-012177145e10` or its display name. `Company Administrator` is the legacy display name for the same role.

**Activity names matched** (all from Microsoft's [audit activity reference](https://learn.microsoft.com/entra/identity/monitoring-health/reference-audit-activities)):

| Kind | Activity |
|---|---|
| Credential | `Add service principal credentials` |
| Credential | `Update application – Certificates and secrets management` (matched on the phrase, because the log writes an en dash) |
| Role | `Add member to role`, `Add eligible member to role`, and their PIM `… completed …` variants |
| Role | `Add app role assignment to service principal` |
| Permission | `Add delegated permission grant` |

Microsoft's hunt uses the first two credential activities and the two plain role activities. The eligible, PIM and delegated permission entries are additions (Judgment).

### 4C: breadth of denied Graph calls

```kql
| extend Resource = tolower(tostring(split(tostring(parse_url(RequestUri).Path), "/")[2]))
```

- `parse_url(...).Path` gives `/v1.0/users/…`. Splitting on `/` yields an empty first element, then the version, then the resource. Index 2 is the resource type.
- A legitimate integration hits a few resource types and is rarely denied. An agent enumerating with a low-privilege token is denied often, across many types.

### 4D: every grant, sorted for review

Microsoft's ARTEX guidance tells defenders to restrict user consent and review OAuth applications. It publishes no hunt for consent. `4D` lists three activities from the audit log: `Consent to application`, `Add delegated permission grant` and `Add app role assignment to service principal`.

```kql
| extend HighPrivilegeHint = Targets has_any (highPrivilege),
         AdminConsentHint = Targets has "IsAdminConsent" and Targets has "True"
```

- The hints sort the results. They do not filter them. Some audit records carry only permission GUIDs, so a filter on permission names would silently drop them.
- `GrantedByApp` is true when an application made the grant. An application granting permissions is the pattern to review first.

## False positives

- `4D`: lists all grants by design. Use it for review, not alerting.
- `4A`: a build agent or shared NAT that signs in as many apps will appear, but as `Medium` unless failures are followed by a success.
- `4B`: identity provisioning pipelines add credentials and roles together by design. Allow-list them by `Actor`.
- `4C`: a newly deployed app with missing consent draws denials, but usually on one or two resource types.

Next: [Step 5](step-5-cloud-control-plane.md).
