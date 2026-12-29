# SOC Home Lab — Brute-Force Detection

A home security lab that simulates a network brute-force attack against a Windows host and detects it in Splunk using Windows Event ID 4625.

## Lab Architecture

| Role | Machine | IP |
|------|---------|-----|
| Attacker | Kali Linux | 192.168.82.128 |
| Victim | Windows 11 | 192.168.82.129 |
| SIEM | Ubuntu Server + Splunk | 192.168.82.131 |

All three VMs run in VMware Workstation on a single NAT network, isolated from the host network. The Windows victim runs **Sysmon** and a **Splunk Universal Forwarder**, shipping logs to Splunk over port 9997.

**Flow:** Kali attacks the victim over SMB → the victim logs each attempt → the forwarder ships logs to Splunk → a detection rule flags the pattern.

## 1. Attack (Kali)

```bash
nano passwords.txt                                    # build a small password list
nmap -Pn -p 445 192.168.82.129                        # confirm SMB (445) is reachable
nxc smb 192.168.82.129 -u victim -p ~/passwords.txt   # brute-force the SMB login
```

The attack produced five failed attempts (`-`) and one success (`+`) when it reached the correct password.

![Kali brute-force attack](01-kali-attack.png)

## 2. Enable Logging (Windows victim)

```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
```

Windows does not record failed logons by default. This turns that auditing on, so each rejected password writes an Event ID **4625**.

## 3. Detection (Splunk)

**All failed logons** — `4625` is the Windows failed-logon code:
```
index=main EventCode=4625
```
![Failed logons in Splunk](02-Splunk-4625.png)

**Group by account and source** — reveals the attacker's IP (the Kali box, 192.168.82.128):
```
index=main EventCode=4625 | stats count by Account_Name, Source_Network_Address
```
![Failures grouped by source](03-splunk-stats.png)

**The detection rule** — fires only when one source produces four or more failures:
```
index=main EventCode=4625 | stats count by Account_Name, Source_Network_Address | where count >= 4
```
![Brute-force detection rule](04-splunk-detection.png)

## What This Demonstrates

- Building and networking a multi-VM lab (attacker / victim / SIEM)
- Log collection with Sysmon and a Splunk forwarder
- Running a real network brute-force and reading the resulting telemetry
- Writing a threshold-based detection on Event ID 4625

## Key Concepts (not tool-specific)

1. **Brute force** — guessing credentials until one works.
2. **Every service is a door** — SMB, RDP, SSH all have logins that can be attacked.
3. **Every attempt is logged** — the attack's value to a defender is the trail it leaves.
4. **Detection is pattern, not event** — one failure is noise; many failures fast from one source is the signal.

## Next Steps

- Convert the final search into a scheduled Splunk **alert**.
- Add RDP brute-force as a second detection.
- Tune the threshold against normal login behavior to reduce false positives.
