# Case 008: Nmap exposure scan of the lab Windows Server domain controller

| Field | Detail |
|---|---|
| Date | 2 Dec 2026, 13:37 to 13:44 UTC (3 Dec, 00:07 to 00:14 Adelaide time) |
| Target | `192.168.56.105`, host `WIN-I2F3HV2KPMD`, Active Directory domain `itest.com` (lab domain controller) |
| Scanner | Nmap 7.98 on the Ubuntu VM, same host-only lab network |
| Scan type | Unauthenticated, from the network side only |
| Verdict | **No known-vulnerability finding from these scans.** Exposed services match a domain controller. Three hardening notes below. |
| Confidence | Medium. Unauthenticated scans cannot see patch level, and two checks failed to run (see section 5). |
| ATT&CK | T1046 Network Service Discovery (the technique I performed, and the one a defender would want to detect) |

## 1. Why this was done
To measure what the domain controller exposes to the network and to look for obvious weaknesses, the way a junior analyst or support engineer would before a hardening review. I planned to use OpenVAS, but its vulnerability feed import had not finished after several days of lab time, so I used Nmap instead and kept the claims limited to what Nmap can prove.

## 2. Scan 1: ports and services
Command: `nmap -sV -Pn -oN case008-nmap-sv.txt 192.168.56.105` (28 seconds).

Result: **13 ports open, 987 filtered** (no response, consistent with the Windows firewall dropping the rest).

| Port | Service | Role |
|---|---|---|
| 53 | DNS (Simple DNS Plus) | AD DNS |
| 88 | Kerberos | AD authentication |
| 135, 593 | RPC, RPC over HTTP | Windows remote procedure calls |
| 139 | NetBIOS session | Legacy file-sharing transport |
| 389, 636 | LDAP, LDAPS | Directory queries |
| 445 | SMB | File sharing, AD replication and Group Policy delivery |
| 464 | Kerberos password change | AD |
| 3268, 3269 | Global Catalog LDAP, LDAPS | AD |
| 3389 | RDP | Remote Desktop |
| 5985 | WinRM (HTTP) | Remote management |

Reading: this is the expected port set for a domain controller. Nmap identified the domain as `itest.com`.

## 3. Scan 2: security checks on SMB, RDP and WinRM
Command: `nmap -Pn -p 139,445,3389,5985 --script vuln,smb2-security-mode,rdp-enum-encryption -oN case008-nmap-scripts.txt 192.168.56.105` (43 seconds).

| Check | Result | Reading |
|---|---|---|
| SMB signing (SMB 3.1.1) | "enabled and required" | Good. Stops SMB relay attacks. |
| RDP security layer | CredSSP (NLA) SUCCESS, with Early User Auth, plus RDSTLS | Good. Users must authenticate before a session opens. |
| `smb-vuln-ms10-054` | false | Not vulnerable. |
| `samba-vuln-cve-2012-1182` | ERROR: could not negotiate a connection | **Inconclusive**, not "safe". |
| `smb-vuln-ms10-061` | ERROR: could not negotiate a connection | **Inconclusive**, not "safe". |

## 4. Scan 3: EternalBlue (MS17-010)
Command: `nmap -Pn -p 445 --script smb-vuln-ms17-010 -oN case008-ms17-010.txt 192.168.56.105` (5 seconds).

Result: the script returned no vulnerability report. This scan reports a finding only when it detects the flaw, so the absence of output is "not detected", and I record it that way. It is not a proof of a patched system.

## 5. Limitations
- Unauthenticated scan: no patch level, no installed-software list, no local configuration. A credentialed scan (OpenVAS or Nessus with a scan account) would show those.
- The two ERROR checks above did not complete, so those two issues are unverified.
- LDAP signing, SMBv1 status and the Windows Firewall rules were not tested.
- Single host in a lab network. Results say nothing about production.

## 6. Hardening notes (what I would do next)
1. **RDP (3389) and WinRM (5985):** restrict by firewall rule to the admin workstation instead of the whole network. WinRM is on plain HTTP by default. Its messages are encrypted at the protocol level with Kerberos or NTLM, but HTTPS on 5986 is the stronger setup.
2. **Check SMBv1 is off:** `Get-SmbServerConfiguration | Select EnableSMB1Protocol` in PowerShell. Nmap's SMB2 check does not prove it.
3. **Port 139 (NetBIOS)** is legacy. If nothing needs it, disable NetBIOS over TCP/IP.
4. Re-run the scan after changes and compare the port list.

## 7. What this case teaches
- "Open port" is not "vulnerable". The port list is the attack surface, and each port needs a reason to be open.
- A failed script is **inconclusive**. Write it as unverified, never as clean.
- Unauthenticated and credentialed scans answer different questions, so the report must say which one was used.
- Choose the tool that finishes and state its limits, instead of leaving a case open waiting for a bigger tool.

## 8. Detection idea (not deployed)
A scan like this produces many connection attempts to different ports from one source in seconds. With Windows Firewall logging on, that appears as a burst of dropped-packet events (Windows Filtering Platform event 5152) from a single IP. A Wazuh frequency rule on that event, keyed on source IP, could flag it. I have not built or tested this.
