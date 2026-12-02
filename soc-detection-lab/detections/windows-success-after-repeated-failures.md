# Windows Detection: Successful Login After Repeated Failures

## Objective

Identify a successful Windows logon following at least five failed logon attempts within a rolling 15-minute window.

This behavior may indicate a successful password guess, brute-force attempt, or account compromise.

## Data Source

- Splunk index: `windows`
- Source: `WinEventLog:Security`
- Event ID 4625: Failed logon
- Event ID 4624: Successful logon

## Detection Logic

The detection uses `streamstats` to count failed logons within a rolling 15-minute window.

Two correlation approaches were tested:

### 1. Account-Level Correlation

Groups failed logons by username, regardless of source IP.

**Advantages**
- Detects repeated attempts distributed across multiple IP addresses.
- Identifies accounts experiencing concentrated authentication activity.

**Limitations**
- May combine unrelated attempts from different sources.
- Requires additional investigation to establish whether the activity is connected.

### 2. Account-and-IP Correlation

Groups failed logons by username and source IP.

**Advantages**
- Provides stronger correlation between failed attempts and the subsequent successful login.
- Reduces the likelihood of combining unrelated source activity.

**Limitations**
- May miss attacks involving multiple source IPs.
- May miss successful logins originating from a different IP than the preceding failures.

## Validation

A controlled test was performed using the local Windows account `SOC-Test`.

Five failed logons were generated, followed by a successful logon 28 seconds after the fifth failure.

- Username: SOC-Test
- Source IP: 127.0.0.1
- Logon type: 2 (Interactive)
- Failed attempts: 5
- Successful login: Confirmed

Both detection approaches identified the controlled test because all failures and the success originated from the same IP.

### Synthetic Correlation Test

A separate synthetic sequence was generated in Splunk:

| Sequence | Event | Source IP |
|---|---|---|
| 1–3 | Failed logons | 198.51.100.10 |
| 4–5 | Failed logons | 198.51.100.20 |
| 6 | Successful logon | 203.0.113.30 |

Results:

- Account-level detection: Triggered.
- Account-and-IP detection: Did not trigger.

This confirmed that account-level correlation can identify distributed attempts against one account, while strict account-and-IP correlation can miss a successful login from a new source.

## Analyst Assessment

A successful login following repeated authentication failures should be treated as suspicious activity requiring investigation, not automatic proof of account compromise.

Recommended investigation steps:

1. Review the source IPs associated with failed and successful logons.
2. Compare the successful login with the user's normal device and location history.
3. Verify MFA activity where available.
4. Review subsequent account activity for privilege changes, unusual processes, or access to sensitive resources.
5. Escalate or contain the account when supporting evidence indicates likely compromise.

## Detection Engineering Notes

- Threshold: 5 failed logons.
- Correlation window: 15 minutes.
- The threshold is a lab testing choice, not a universal production standard.
- Local interactive Windows logons in this lab reported `127.0.0.1`; this does not demonstrate detection of real remote-source activity.
- Synthetic events were generated at search time and were not ingested into the Windows telemetry index.

## Conclusion

Both correlation methods provide useful but different detection capabilities. Maintaining both as complementary signals can improve visibility into repeated authentication failures while accounting for source-IP changes.
