# Splunk SIEM Lab: Windows Security Monitoring and Alerting

## Overview

I built this lab to learn how a SOC analyst collects Windows security logs, searches authentication events and creates detection rules in a SIEM. I installed Splunk Enterprise on the Windows Server virtual machine from my Active Directory home lab. Instead of using only a practice dataset, I indexed security events from the virtual server, including the failed logon I generated during my incident response lab.

This was a controlled home lab. The events are lab activity, not evidence of a real attack.

## Environment

* Splunk Enterprise 10.9.0.3 (trial license)
* Windows Server 2022 and Oracle VirtualBox
* Local domain controller DC01, `iamlab.local`
* Windows Security event log and Splunk Search Processing Language (SPL)

## 1. Install Splunk Enterprise and configure log collection

I installed Splunk Enterprise in the guest virtual machine and signed into the local Splunk Web interface. I used Add Data > Monitor > Local Event Logs, selected the Security log, set the local host DC01 and submitted the input using the default index. I did not configure external data forwarding or expose the lab to the internet.

![Splunk Enterprise running locally](screenshots/01-splunk-home.png)

## 2. Search for failed Windows logons

I searched the main index for Windows Event ID 4625 with the time range set to All time. At the time of the search, Splunk returned 11 matching events from the Windows Security log.

```spl
index=main EventCode=4625
```

![Splunk search returning 11 events](screenshots/02-failed-logon-search.png)

I opened the December 30 event and correlated its timestamp, host, event code, target `soctest`, logon type and failure details with the Event Viewer investigation from my incident response lab. The event had substatus `0xC000006A`, which indicates an incorrect password, and source address `::1`, meaning local loopback.

![Failure status and local network source](screenshots/03-failure-status-source.png)

## 3. Analyze patterns and identify repeated failures

I first counted failed logons by host:

```spl
index=main EventCode=4625 | stats count by host
```

All 11 were on DC01. I then grouped events into fixed five-minute time buckets and filtered for buckets containing at least three failures.

```spl
index=main EventCode=4625
| bin _time span=5m
| stats count as failures by _time host
| where failures>=3
```

The query identified one historical five-minute bucket, beginning at 1:15 AM on December 21, 2026 (virtual machine local time), with seven failures on DC01. This is a detection signal that warrants investigation. It does not establish that the seven failures involved a single account, a single source, or a brute-force attack.

![Seven failures within a five-minute bucket](screenshots/04-repeated-failure-detection.png)

## 4. Create the scheduled detection alert

I saved the repeated-failure search as a private scheduled alert in Splunk. I configured it to run hourly, at minute zero, and trigger once when the number of matching search results is greater than zero. The alert action was Add to Triggered Alerts, with medium severity. The alert was enabled when I verified its details.

![Enabled hourly scheduled alert](screenshots/05-scheduled-alert.png)

The screenshot shows the alert was saved and enabled, but it had not fired yet. I validated the detection logic against historical data, not an actual scheduled alert delivery. In a future test I would verify the scheduler's lookback window, generate controlled new failures, confirm the alert fires, and tune the rule by account and source address. The trial license warning indicates scheduled searches will stop when the trial expires.

## What I learned

Watching the same failed authentication event appear in Event Viewer and Splunk helped me understand how a SIEM makes security logs searchable. I practiced distinguishing an individual failed logon from a pattern that might justify further triage, writing SPL queries and converting a search into an alert. A useful SOC alert requires context, a clear threshold, an appropriate time window and investigation rather than automatic assumptions about malicious activity.

## Skills demonstrated

* SIEM installation and Windows Security log ingestion
* SPL searching, filtering and aggregation
* Windows Event ID 4625 investigation and log correlation
* Time-bucketed detection logic and alert configuration
* Security monitoring, alert triage and documentation

Screenshots are from my own isolated virtual lab. One original event-detail screenshot was intentionally excluded from this public-facing evidence to avoid exposing a local administrator SID; the remaining screenshots document the search, failure details, aggregation and enabled alert.
