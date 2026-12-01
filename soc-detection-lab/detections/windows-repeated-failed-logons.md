# Windows Repeated Failed Logon Detection

**Status:** Built and tested  
**Platform:** Splunk Enterprise 10.6.1.1  
**Data Source:** Windows Security Event Log  
**Event ID:** 4625 — An account failed to log on  
**Severity:** Medium  
**Detection Threshold:** 5 failures within 10 minutes

## 1. Objective

Identify repeated failed authentication attempts against a Windows account.

Repeated failures can indicate:
- Brute-force password attempts
- Password guessing
- Unauthorized attempts to access an account
- Mistyped credentials or other legitimate user activity

The detection groups events by account and source IP to provide context and reduce unrelated events being combined into one threshold.

## 2. Detection Logic

The SPL detection performs the following operations:

1. Searches Windows Security events in Splunk.
2. Extracts Event ID 4625.
3. Extracts the target username, source IP, logon type, status, and substatus.
4. Sorts events chronologically.
5. Counts failed logons within a rolling 10-minute window, grouped by username and source IP.
6. Identifies the point at which the count reaches five.
7. Limits results to threshold crossings within the latest five minutes.

### SPL Query

```spl
index=windows source="WinEventLog:Security"
| rex field=_raw "<EventID>(?<event_id>\d+)</EventID>"
| search event_id=4625
| rex field=_raw "<Data Name='TargetUserName'>(?<target_user>[^<]+)</Data>"
| rex field=_raw "<Data Name='IpAddress'>(?<source_ip>[^<]+)</Data>"
| rex field=_raw "<Data Name='LogonType'>(?<logon_type>[^<]+)</Data>"
| rex field=_raw "<Data Name='Status'>(?<status>[^<]+)</Data>"
| rex field=_raw "<Data Name='SubStatus'>(?<substatus>[^<]+)</Data>"
| sort 0 _time
| streamstats time_window=10m count as failures_in_10m by target_user source_ip
| where failures_in_10m = 5
| where _time >= relative_time(now(), "-5m")
| table _time target_user source_ip logon_type status substatus failures_in_10m
```

## 3. Alert Configuration

The detection was saved as a scheduled Splunk alert.

| Setting | Configuration |
|---|---|
| Alert name | Windows - Repeated Failed Logons |
| Schedule | Every 5 minutes |
| Cron expression | `*/5 * * * *` |
| Search time range | Last 15 minutes |
| Trigger condition | Number of results greater than 0 |
| Trigger mode | Once |
| Alert action | Add to Triggered Alerts |
| Throttling | Disabled |
| Expiration | 24 hours |
| Severity | Medium |

The 15-minute search range provides sufficient historical context for the rolling 10-minute calculation. The additional five-minute filter restricts results to recent threshold crossings.

## 4. Testing and Validation

A temporary local Windows account named `SOC-Test` was used to generate controlled failed authentication attempts.

Five incorrect password attempts were generated to test the detection.

### Observed Detection Result

| Field | Observed Value |
|---|---|
| Account | SOC-Test |
| Source IP | 127.0.0.1 |
| Logon Type | 2 |
| Status | `0xc000006d` |
| SubStatus | `0xc000006a` |
| Failures | 5 |
| Event timestamp | 2026-12-01 16:57:18.399 UTC |

**Status interpretation:**
- `0xc000006d`: Generic logon failure.
- `0xc000006a`: Incorrect password.

The loopback address (`127.0.0.1`) and Logon Type 2 are consistent with the controlled local interactive login test.

### Scheduled Alert Validation

The scheduled alert executed successfully and returned the test detection.

The Triggered Alerts view showed two recorded alert entries:

- December 1, 2026 — 16:50 UTC
- December 1, 2026 — 17:00 UTC

The 17:00 execution returned the `SOC-Test` detection shown above.

This validated the Windows telemetry collection, SPL detection, scheduled execution, and triggered-alert recording.

## 5. Investigation Considerations

A threshold crossing should not automatically be classified as malicious.

An analyst should investigate:

- Whether the account is privileged or belongs to a standard user.
- Whether the source IP is expected for that user or endpoint.
- Whether the failures are followed by a successful authentication.
- Whether multiple accounts are targeted by the same source.
- Whether the activity occurs during normal working hours.
- Whether the authentication attempts are local or remote.

The source IP and logon type provide useful context, but neither independently establishes malicious activity.

## 6. Limitations

- Testing was performed in a controlled virtual environment using one Windows endpoint.
- The source IP was loopback because the test used local interactive logons.
- The five-failure threshold is a provisional lab threshold, not a universal production standard.
- The detection has not been validated against enterprise-scale event volume.
- A scheduled search and alert action were verified, but email or external notification delivery was not configured.
- Alert throttling and duplicate-notification behavior remain future tuning tasks.

## 7. Skills Demonstrated

- Windows Security event analysis
- Event ID 4625 investigation
- SPL field extraction using `rex`
- Rolling time-window analysis using `streamstats`
- Grouping authentication activity by username and source IP
- Scheduled alert configuration in Splunk
- Detection testing and validation
- Basic alert triage and investigation considerations

**Project milestone:** Successfully built, tested, and scheduled a Windows repeated failed-logon detection in Splunk.
