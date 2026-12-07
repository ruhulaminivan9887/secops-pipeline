# Case 010: Splunk detection for repeated failed Windows logons (event 4625)

| Field | Detail |
|---|---|
| Date | 8 Dec 2026 |
| Platform | Splunk Enterprise 10.6.2.5 (trial license) on the lab Ubuntu VM, with a Splunk Universal Forwarder 10.6.2.5 on the lab Windows Server domain controller `WIN-I2F3HV2KPMD` |
| Data source | Windows Security event log, index `wineventlog`, source `WinEventLog:Security` |
| Verdict | **Detection works on historical lab data.** It flagged 3 five-minute windows containing 18 of the 25 failed-logon events. Every flagged event came from `127.0.0.1`, so this is local lab testing, not an outside attacker. |
| Confidence | High that the search logic is correct. The origin of the events was **not verified**. |
| ATT&CK | T1110 Brute Force (the behaviour the rule detects) |

## 1. Why this was done
Case 009 detected repeated failed logins on Linux. Most SOC log volume comes from Windows, so the same idea needs to work on Windows Security events. This case connects the domain controller to Splunk and rebuilds the detection for event 4625.

## 2. Pipeline
1. Installed the Splunk Universal Forwarder (a small agent that ships logs) on the domain controller and pointed it at the Ubuntu Splunk server on port 9997.
2. Opened receiving port 9997 on Splunk and created a separate index, `wineventlog`, so Windows logs stay apart from the Linux ones.
3. Told the forwarder to read the Security log with a one-rule `inputs.conf` (`[WinEventLog://Security]`, `index = wineventlog`).
4. **Firewall:** Ubuntu's `ufw` was active and blocked the port, so the first connection test failed. I allowed port 9997 only from the Windows Server (`192.168.56.105`), not from everyone. My first rule had a typo (`192.168.46.105`); `Test-NetConnection` kept failing until I spotted the wrong digit and fixed it. After that it returned `TcpTestSucceeded : True`.

![Splunk showing 57,299 Windows Security events from WIN-I2F3HV2KPMD](images/010-windows-logs-in-splunk.png)

The forwarder log confirmed `Connected to idx=192.168.56.103:9997`. Within a few minutes the event count rose from 57,299 to 75,508, so the logs were flowing live.

## 3. What the data contains
55 distinct event IDs. The most common were 4907 (audit settings changed), 4688 (process created), 4624 (successful logon), 4672 (special privileges assigned) and 4634 (logoff).

![Top Windows event IDs by count](images/010-event-ids.png)

## 4. Detection
Search:

```
index=wineventlog EventCode=4625 | eval target=mvindex(Account_Name,1) | bin _time span=5m | stats count by _time, target, Source_Network_Address | where count>=3
```

How it reads:
- A 4625 event holds two account names: the account that ran the attempt, then the account that failed. `mvindex(Account_Name,1)` picks the second one (the index starts at 0), which is the target of the failed logon.
- `bin _time span=5m` groups events into 5-minute windows.
- `stats count by _time, target, Source_Network_Address` counts failures per target account and source in each window.
- `where count>=3` keeps only windows that reach the threshold.

| Window start (UTC) | Target account | Source | Failures |
|---|---|---|---|
| 25 Sep 2026, 02:10 | Administrator | 127.0.0.1 | 4 |
| 16 Nov 2026, 04:50 | fakeuser | 127.0.0.1 | 6 |
| 16 Nov 2026, 05:25 | fakeuser | 127.0.0.1 | 8 |

![Splunk detection results](images/010-detection-result.png)

Of the 25 failed-logon events, 18 fall inside these three windows (4 + 6 + 8) and 7 stayed below the threshold.

## 5. Limitations
- **Origin not verified.** I cannot say which test produced these events. The account name `fakeuser` and the source `127.0.0.1` fit my own lab testing, but I did not confirm it, and I did not investigate the 4 `Administrator` failures on 25 Sep.
- **Local source only.** A real network attack would show a remote source IP. The search groups by source, so it would separate attackers, but I have not tested that case.
- **Fixed 5-minute windows.** A burst that straddles two windows could be split below the threshold. A sliding window would avoid this.
- **Not tuned.** I did not test thresholds against normal activity, and I did not look into event 4907, which makes up about 40% of all events and looks like audit-setting noise.
- **Timestamps.** The Windows Server clock is set to US Pacific time (UTC-8). Splunk stored the events in UTC (for example, 11:50 AM on the server appears as 19:50). Correlating several hosts needs consistent time zones.
- **Lab security settings.** Splunk warned that certificate validation is off for the forwarder connection and that the default certificate is in use. That is acceptable in a lab and not in production.
- **No automatic alert in this case.** The detection is a saved search that I ran manually. As in Case 009, the trial license limits scheduled alerting after it ends.

## 6. What this case teaches
- A pipeline has several places to fail quietly: network path, firewall, permissions and index name. Test each hop on its own.
- A typo in an IP address can look like a deep networking problem. Read the address character by character.
- The same detection idea (count failures per account in a time window) works on Linux and Windows, but the field layout differs. Check the raw event before writing the search.
- Absence of an alert is not evidence of safety, and neither is the presence of one. Say how the events were generated.

## 7. Next
Run a controlled test: generate failed logons from a different machine and confirm the search reports the remote source IP, then investigate and filter the 4907 noise.
