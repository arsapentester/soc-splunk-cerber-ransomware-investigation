# Cerber Ransomware Investigation (Splunk, BOTSv1)

Practice investigation using the public Boss of the SOC v1 dataset.

## Summary
On 24 August 2016, a USB drive (`MIRANDA_PRI`) was connected to `we8105desk` (192.168.250.100). A Word template on drive `D:` was opened, and Word launched `cmd.exe`, which built and ran an obfuscated VBScript. The host then requested `/mhtr.jpg` from a suspicious domain and raised Cerber ransomware alerts. A ransom note script ran at 22:45.

**Verdict:** True positive | **Severity:** Critical | **Action:** Escalate


## Screenshots

**Process chain**
<img width="1680" height="1050" alt="Screenshot From 2026-12-27 14-21-11" src="https://github.com/user-attachments/assets/c34a901a-f719-40da-83ff-244e87902389" />





**Ransomware alerts**

<img width="1680" height="1050" alt="Screenshot From 2026-12-27 14-01-38" src="https://github.com/user-attachments/assets/f62cc3fe-1121-48d2-9c1e-d73ceb031b0c" />


## Timeline
Times are as displayed in Splunk (IST).

| Time | Event | Source |
|---|---|---|
| 22:12:17 | USB `MIRANDA_PRI` registered | WinRegistry |
| 22:13:12 | Word opens `D:\Miranda_Tate_unveiled.dotm` | Sysmon |
| 22:13:21 | `WINWORD.EXE` > `cmd.exe` > `wscript.exe` runs `20429.vbs` | Sysmon |
| 22:18:12 | DNS query for `solidaritedeproximite[.]org` | stream:dns |
| 22:19:24 | Alert: Cerber check-in to `85.93.0.0` | Suricata |
| 22:20:25 | Alert: external IP lookup (`ipinfo.io`) | Suricata |
| 22:45:12 | Alert: Cerber onion domain lookup | Suricata |
| 22:45:12 | `osk.exe` in AppData runs `# DECRYPT MY FILES #.vbs` | Sysmon |

## Indicators
- Document: `Miranda_Tate_unveiled.dotm`
- Script: `%APPDATA%\20429.vbs`
- Domain: `solidaritedeproximite[.]org`
- URI: `/mhtr.jpg`
- IP range: `85.93.0.x`
- Masquerading file: `osk.exe` running from AppData

## MITRE ATT&CK
| Technique | ID |
|---|---|
| Replication Through Removable Media (suspected) | T1091 |
| User Execution: Malicious File | T1204.002 |
| Windows Command Shell | T1059.003 |
| Visual Basic | T1059.005 |
| Obfuscated Files or Information | T1027 |
| Ingress Tool Transfer | T1105 |
| Masquerading | T1036.005 |
| Data Encrypted for Impact | T1486 |

## Recommended actions
1. Isolate `we8105desk`.
2. Block the domain and, after checking it, `85.93.0.0/24`.
3. Secure the USB drive as evidence.
4. Check file shares and other hosts for encryption.
5. Disable or reset the `bob.smith` account.
6. Reimage the host and restore from clean backups.

## Limitations and next steps
- That the document came from the USB drive (inferred from the `D:` path and timing).
- The contents of `mhtr.jpg`, or that it became `osk.exe`.
- How many files were encrypted, locally or on shares.
