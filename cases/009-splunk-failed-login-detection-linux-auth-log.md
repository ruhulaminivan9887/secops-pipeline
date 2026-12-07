# Case 009: Splunk detection for repeated failed logins on a Linux host

| Field | Detail |
|---|---|
| Date | Built 6 to 7 Dec 2026. Events carry the lab VM clock, 2 Dec 2026 14:35 to 14:40 UTC, because the VM was resumed from a saved state and its clock was behind real time |
| Platform | Splunk Enterprise 10.6.2.5 (60-day trial license) on the lab Ubuntu VM |
| Data source | `/var/log/auth.log`, source type `linux_secure`, host `Ubuntu`, default index |
| Verdict | **Detection works on test data.** The search flagged 4 failed `sudo` logins by `vboxuser` inside one 5-minute window. This is a controlled test, not a real incident. |
| Confidence | High that the logic works as written. Low on how it behaves on real traffic, because it was never tuned or tested at volume. |
| ATT&CK | T1110.001 Brute Force: Password Guessing (the behaviour I simulated and the one the rule detects) |

## 1. Why this was done
Wazuh is my main SIEM lab, but many SOC postings list Splunk, so I wanted to show that I can onboard a log source, search it, and turn the search into a detection. I rebuilt the same idea as my Wazuh brute-force frequency rule: several failures by one account in a short window.

## 2. Setup
1. Installed the Splunk Enterprise `.deb` on the Ubuntu VM. Splunk 10 refuses to run as root, so I created a `splunk` user, gave it ownership of `/opt/splunk`, and ran Splunk as that user.
2. Stopped the Wazuh indexer and dashboard to free memory (the VM has 5.2 GB RAM).
3. `/var/log/auth.log` is readable only by the `syslog` user and the `adm` group, so I added `splunk` to `adm` and restarted Splunk. Without this, the monitor would silently read nothing.
4. Added a continuous file monitor for `/var/log/auth.log` with source type `linux_secure`. The Splunk preview showed the real lines before indexing, and 24 events were indexed on the first search.

## 3. Test
I ran `sudo -k` to clear the cached sudo permission, then ran `sudo whoami` and typed a wrong password **4 times** on purpose.

## 4. Evidence from the search
| Step | Search | Result |
|---|---|---|
| Count failures | `source="/var/log/auth.log" "authentication failure" \| stats count by user` | `vboxuser`: 4 |
| Detection | `source="/var/log/auth.log" "authentication failure" \| bin _time span=5m \| stats count by _time, user \| where count>=3` | `2026-12-02 14:35:00`, `vboxuser`, count 4 |

![Splunk Statistics table: vboxuser, 4 failed logins in the 14:35 window](images/009-detection-result.png)

How the detection reads: `bin _time span=5m` groups events into 5-minute windows, `stats count by _time, user` counts failures per user per window, and `where count>=3` keeps only windows that reach the threshold.

The log lines for each failed attempt are `pam_sss(sudo:auth): authentication failure`, `unix_chkpwd: password check failed for user (vboxuser)` and `pam_sss: received for user vboxuser: 10 (User not known to the underlying authentication module)`. Only the first one is matched by the search, so each attempt counts once.

## 5. Alert
Saved the search as a scheduled alert: `Brute force - 3+ failed logins in 5 min`, runs every hour, triggers when the result count is greater than 0, action: add to Triggered Alerts.

![Splunk confirmation that the alert was saved, with the trial-license warning](images/009-alert-saved.png)

## 6. Limitations
- **Test data only.** I generated the failures myself on one host. No real attacker traffic was involved.
- **Trial license.** Splunk warned that the scheduled search will not run after the trial ends, and the free license has no alerting. The saved search remains valid, but automatic firing would need a paid license.
- **Hourly schedule.** A real alert for this should run more often, and the 5-minute window is a starting guess that I did not tune.
- **Only the sudo path was tested.** SSH failed logins, `su` and graphical logins write different lines and were not tested.
- **Not connected to Windows.** I have not yet forwarded Windows Server event logs (4625 failed logons) into Splunk, which is the next step.
- **The VM clock was behind real time.** Different hosts with different clocks would make correlation unreliable, so a real deployment needs time sync.

## 7. What this case teaches
- A log source can fail silently. File permissions decide whether the data arrives, so I checked the preview before indexing.
- A detection is a search plus a threshold plus a time window. Changing any of the three changes what it catches.
- The same log also recorded my own admin actions (`useradd splunk`, `chown`), which shows why auth logs are useful for audit as well as detection.
- Compare tools by idea, not by name: this is the same logic as my Wazuh frequency rule, written in a different language.

## 8. Next
Forward the Windows Server security log with the Splunk Universal Forwarder and write the same detection for event 4625.
