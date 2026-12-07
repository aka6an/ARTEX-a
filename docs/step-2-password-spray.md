# Step 2. Hunt password sprays and what they unlocked

ARTEX sprays at a steady machine rhythm, so the gap between attempts is a better signal than the volume alone.

![Two rows of failed sign-ins over one minute. People produce a few failures at uneven gaps. An agent loop produces one about every second.](../images/spray-rhythm.svg)

| Query | File | Purpose | Basis |
|---|---|---|---|
| `2A` | [`2A-password-spray-rhythm.kql`](../queries/sentinel/2A-password-spray-rhythm.kql) | Source IPs that spray at a fixed rhythm | Reported |
| `2B` | [`2B-sprayer-ip-successes.kql`](../queries/sentinel/2B-sprayer-ip-successes.kql) | Accounts that authenticated from a sprayer IP | Reported pattern |
| `2C` | [`2C-distributed-spray-spikes.kql`](../queries/sentinel/2C-distributed-spray-spikes.kql) | Tenant-wide failure spikes across many IPs | Judgment |
| `2D` | [`2D-headless-browser-sign-ins.kql`](../queries/sentinel/2D-headless-browser-sign-ins.kql) | Headless browser sign-ins and MFA completed after a pause | Reported |

## Run it

1. Run `2A`. It flags any IP with at least 200 failures against at least 20 users in a day, where the median gap between attempts is 2 seconds or less.
2. Run `2B`. It lists every account that signed in, or presented a valid password and was stopped by MFA or Conditional Access, from an IP that sprayed you.
3. Treat a `SUCCESS` row as a compromised account. Go to [Step 8](step-8-triage-and-response.md).
4. Treat a `Valid password, stopped by MFA or CA` row as a known password. Reset it.
5. Run `2C` to catch a spray spread across many IPs. `2A` groups by source address and misses those.
6. Run `2D`. A `HIGH` row means an MFA prompt from a headless browser was answered 1 to 15 minutes later from the same address. That is what an operator relaying a code looks like.
7. Add the sprayer IPs to your list and re-run `1B`.
8. If `2A` hits a memory limit on a large tenant, set `lookback` to 14 days ago and step backwards in slices.

## What Microsoft measured

In the Storm-0940 ConnectWise campaign Microsoft counted more than 151,000 failed sign-ins from the spray infrastructure between 10 and 14 October, peaking at 2,900 a minute on 11 October. They hit 327 accounts in eight organisations. Lockouts made up nearly all of the activity, and Microsoft observed no successful authentication from that spray. A spray at this rate is loud and mostly fails. The risk is the one account it does open, which is what `2B` looks for.

## Thresholds

| Setting | Value | Basis |
|---|---|---|
| `minAttempts` | 200 | Reported: ThreatDefence |
| `minUsers` | 20 | Reported: ThreatDefence |
| `maxMedianGapSec` | 2.0 | Reported: ThreatDefence, from the one-second rhythm Microsoft described for Storm-0940 |
| `minUsersPerMinute` in `2C` | 50 | Judgment. Raise it on a large tenant |

## The result codes

Sign-in result codes come from Microsoft's [AADSTS error reference](https://learn.microsoft.com/entra/identity-platform/reference-error-codes).

| Code | Meaning | Used as |
|---|---|---|
| 50126 | Invalid username or password | Failed attempt |
| 50053 | Account locked, or blocked for repeated attempts | Failed attempt and lockout count |
| 50034 | User account not found | Failed attempt |
| 50057 | User account disabled | Failed attempt |
| 0 | Success | Compromise |
| 50074 50076 | MFA required and not completed | Password was valid |
| 50079 50072 | MFA registration or enrolment required | Password was valid |
| 50158 | External security challenge not satisfied | Password was valid |
| 53003 | Blocked by Conditional Access | Password was valid |

The "password was valid" codes matter. They mean the first factor passed. MFA or policy stopped the sign-in, and the actor now knows a working password.

## How the query works

The core of `2A` is the gap calculation.

```kql
failures
| sort by IPAddress asc, TimeGenerated asc
| extend GapSec = iff(prev(IPAddress) == IPAddress,
                      datetime_diff("millisecond", TimeGenerated, prev(TimeGenerated)) / 1000.0,
                      real(null))
```

- `sort` puts each IP's attempts in time order. It also serializes the rows, which `prev()` needs.
- `prev(IPAddress) == IPAddress` checks that the previous row belongs to the same source. On the first row for an IP the gap is set to null so it does not pollute the median.
- The difference is taken in milliseconds and divided by 1000.0, so sub-second gaps are kept.

```kql
| summarize Attempts = count(), Users = dcount(UserPrincipalName),
            MedianGapSec = percentile(GapSec, 50),
```

- `percentile(GapSec, 50)` is the median. A median ignores the long pauses between bursts, which a mean would not.
- ThreatDefence reports spray bursts of 20 to 60 minutes. The query groups by day, so one burst lands in one row.

`2B` builds the sprayer list first, then looks for any sign-in from those addresses that got past the password check.

```kql
signins
| where IPAddress in (sprayIPs)
| where ResultType == "0" or ResultType in (validPwdCodes)
```

### 2D: the pause while a person relays the code

ARTEX has no Entra sign-in module. ThreatDefence's reading of its source code shows that it signs in to applications by driving a bundled headless browser, and hands MFA prompts to the human operator. The agent waits until the operator types the answer.

```kql
    | extend PauseMin = datetime_diff("minute", SuccessTime, InterruptTime)
    | where PauseMin between (1 .. 15)
```

- `InterruptTime` is an MFA-required result (50074, 50076 or 50079) from a `HeadlessChrome` client.
- `SuccessTime` is a later success by the same user from the same address.
- A person at their own device answers a prompt in seconds. A gap of one to fifteen minutes fits a prompt that was passed to someone else.

The `HeadlessChrome` string disappears if the operator sets a browser user agent. Your own synthetic monitoring and test automation use headless browsers too, so allow-list them.

## Reading the results

| Column | Meaning |
|---|---|
| `MedianGapSec` | Median seconds between attempts. Near 1 is the reported ARTEX rhythm |
| `Lockouts` | How many attempts hit a locked account. A high count means smart lockout engaged |
| `DurationMin` | Minutes from first to last attempt that day |
| `Outcome` in `2B` | `SUCCESS` or `Valid password, stopped by MFA or CA` |

## False positives

- A misconfigured service retrying a bad password is metronomic, but it targets one user. The 20-user threshold removes it.
- A shared egress address, such as an office NAT, can reach 200 failures in a day. Its gaps are irregular, so the median filter usually removes it. `2B` does not apply that filter, so check the address.
- Authorised password audits match all three hunts.

Next: [Step 3](step-3-web-recon.md).
