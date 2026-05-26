# Windows Memory Forensics Investigation – [Incident Name]

> Analyst: [Your Name]  
> Date: [YYYY-MM-DD]  
> Incident Type: Memory Forensics / Malware Investigation  
> Severity: High / Critical  
> Status: Investigating / Contained / Resolved  
> Memory Image: [memory.raw / memdump.mem]  
> Hostname: [HOSTNAME]  
> OS Version: [Windows 10 / Server 2019]  

---

# Executive Summary

A Windows memory forensic investigation was conducted following suspicious activity observed on a corporate endpoint. The objective was to identify malicious processes, persistence mechanisms, credential theft activity, network connections, and attacker behavior resident in memory.

Analysis of the memory image revealed evidence of:
- Suspicious PowerShell execution
- Malicious process injection
- Network communication with external infrastructure
- Possible credential dumping activity
- Registry persistence mechanisms
- Malware artifacts loaded in memory

Volatility3 and supporting forensic tools were used to analyze running processes, network artifacts, injected code, loaded DLLs, registry hives, and command-line execution history.

The investigation successfully reconstructed attacker activity and identified several Indicators of Compromise (IOCs) for containment and threat hunting.

---

# Investigation Scope

## Objectives

- Identify malicious processes
- Detect injected code or process hollowing
- Extract attacker command execution
- Analyze network connections
- Identify persistence mechanisms
- Recover malware artifacts
- Identify credential access activity
- Map attacker behavior to MITRE ATT&CK

---

# Environment & Tools Used

| Category | Tools |
|---|---|
| Memory Analysis | Volatility3 |
| Registry Analysis | RegRipper |
| Threat Intel | VirusTotal, MalwareBazaar |
| IOC Analysis | CyberChef |
| Hashing | HashMyFiles, sha256sum |
| Timeline Analysis | Plaso / Timesketch |
| Malware Analysis | PEStudio, FLOSS |
| Network Analysis | Wireshark |
| OSINT | AbuseIPDB, Whois |

---

# Incident Overview

| Category | Details |
|---|---|
| Hostname | WIN10-CLIENT01 |
| Username | jdoe |
| Operating System | Windows 10 Enterprise |
| Memory Image | memory.raw |
| Suspected Malware | AsyncRAT / Cobalt Strike / RedLine |
| Initial Detection | Defender XDR Alert |
| Investigation Type | Live Memory Analysis |

---

# Investigation Timeline

| Time (UTC) | Event |
|---|---|
| 08:12 | Suspicious PowerShell execution detected |
| 08:14 | Outbound connection to malicious IP |
| 08:15 | Encoded PowerShell command observed |
| 08:16 | Suspicious process injection identified |
| 08:18 | Registry persistence created |
| 08:20 | Memory acquisition performed |

---

# Initial Triage

## Why Was This Suspicious?

The endpoint exhibited several high-confidence malicious behaviors:

- Encoded PowerShell execution
- Unusual parent-child process relationships
- External network communication
- Memory-resident payloads
- Suspicious DLL injection
- Persistence via registry Run keys

These behaviors strongly indicated active compromise and warranted full memory forensic analysis.

---

# Memory Acquisition Details

| Item | Value |
|---|---|
| Acquisition Tool | FTK Imager / WinPMEM |
| Memory Size | 16 GB |
| Acquisition Time | 2026-03-14 08:20 UTC |
| SHA256 | [HASH] |
| Integrity Verified | Yes |

---

# System Information Analysis

## Volatility Image Info

```bash
vol.py -f memory.raw windows.info
```

## Findings

| Artifact | Value |
|---|---|
| OS | Windows 10 x64 |
| Kernel Base | [VALUE] |
| System Time | [TIME] |
| Architecture | x64 |

---

# Process Analysis

# Running Processes

## Command Used

```bash
vol.py -f memory.raw windows.pslist
```

## Suspicious Processes Identified

| Process | PID | Parent PID | Notes |
|---|---|---|---|
| powershell.exe | 4120 | 2980 | Encoded command |
| rundll32.exe | 5022 | 4120 | Suspicious DLL execution |
| svchost.exe | 6100 | 4 | Injected memory region |

---

# Process Tree Analysis

## Command Used

```bash
vol.py -f memory.raw windows.pstree
```

## Key Findings

- powershell.exe spawned from WINWORD.exe
- rundll32.exe launched suspicious DLL
- Multiple child processes created rapidly

[Insert Screenshot]

---

# Command Line Analysis

## Command Used

```bash
vol.py -f memory.raw windows.cmdline
```

## Suspicious Commands

```powershell
powershell.exe -enc SQBFAFgA...
```

## Analyst Notes

The encoded PowerShell command was decoded using CyberChef and revealed download-and-execute behavior associated with malware staging.

---

# Network Connections Analysis

## Command Used

```bash
vol.py -f memory.raw windows.netscan
```

## Suspicious Connections

| Process | Local IP | Remote IP | Port | Notes |
|---|---|---|---|---|
| powershell.exe | 192.168.1.5 | 107.175.x.x | 443 | C2 Communication |
| svchost.exe | 192.168.1.5 | 45.x.x.x | 8080 | Suspicious Beaconing |

---

# DLL & Module Analysis

## Command Used

```bash
vol.py -f memory.raw windows.dlllist
```

## Suspicious DLLs

| Process | DLL | Path |
|---|---|---|
| rundll32.exe | payload.dll | AppData\Roaming |
| explorer.exe | unknown.dll | Temp directory |

---

# Code Injection Analysis

## Command Used

```bash
vol.py -f memory.raw windows.malfind
```

## Findings

Malfind detected executable memory regions containing:
- RWX permissions
- Shellcode indicators
- Injected PE headers
- Suspicious memory patterns

## Evidence

[Insert Screenshot]

---

# Persistence Analysis

## Registry Run Keys

### Command Used

```bash
vol.py -f memory.raw windows.registry.printkey
```

## Findings

| Registry Key | Value |
|---|---|
| HKCU\Software\Microsoft\Windows\CurrentVersion\Run | updater.exe |

---

# Credential Access Investigation

## LSASS Analysis

### Commands Used

```bash
vol.py -f memory.raw windows.pslist
vol.py -f memory.raw windows.handles
```

## Findings

- Suspicious access to lsass.exe observed
- Possible credential dumping attempt
- Abnormal handle access detected

---

# Malware Artifact Extraction

## Extracted Files

| Artifact | Description |
|---|---|
| payload.dll | Injected malware |
| powershell.txt | Decoded commands |
| suspicious.bin | Memory dump region |

## Hashes

| Type | Value |
|---|---|
| SHA256 | [HASH] |
| MD5 | [HASH] |

---

# Indicators of Compromise (IOCs)

## IP Addresses

```text
107.175.x.x
45.x.x.x
```

## Domains

```text
malicious-domain.com
c2-update.net
```

## File Names

```text
payload.dll
updater.exe
```

## Registry Keys

```text
HKCU\Software\Microsoft\Windows\CurrentVersion\Run
```

---

# MITRE ATT&CK Mapping

| Tactic | Technique | ID |
|---|---|---|
| Execution | PowerShell | T1059.001 |
| Defense Evasion | Process Injection | T1055 |
| Credential Access | OS Credential Dumping | T1003 |
| Persistence | Registry Run Keys | T1547.001 |
| Command & Control | Web Protocols | T1071.001 |
| Discovery | System Information Discovery | T1082 |

---

# Threat Assessment

## Potential Impact

The attacker likely achieved:
- Remote code execution
- Persistence
- Credential theft
- C2 communication
- Malware staging

Potential business risks included:
- Lateral movement
- Data exfiltration
- Privilege escalation
- Domain compromise

---

# Detection Opportunities

# Microsoft Sentinel KQL

```kql
DeviceProcessEvents
| where FileName =~ "powershell.exe"
| where ProcessCommandLine contains "-enc"
```

# EDR Hunt Opportunities

- rundll32.exe spawning network connections
- RWX memory allocations
- WINWORD.exe spawning PowerShell
- Suspicious access to lsass.exe

---

# Containment Actions

- Isolated affected endpoint
- Blocked malicious IPs/domains
- Terminated malicious processes
- Removed persistence artifacts
- Reset compromised credentials
- Initiated IOC sweep

---

# Recommendations

## Endpoint Security

- Restrict PowerShell abuse
- Enable ASR rules
- Monitor LSASS access
- Detect unsigned DLL execution

## Monitoring

- Alert on process injection
- Monitor registry persistence
- Detect encoded PowerShell

## Threat Hunting

- Search for similar network indicators
- Hunt for registry Run keys
- Investigate suspicious rundll32 activity

---

# Lessons Learned

- Memory analysis provides visibility unavailable in disk forensics
- Encoded PowerShell remains a major attack vector
- Process injection is a strong compromise indicator
- Parent-child process anomalies are valuable detection opportunities

---

# Conclusion

The memory forensic investigation identified active malicious activity involving suspicious PowerShell execution, process injection, registry persistence, and outbound communication with attacker-controlled infrastructure.

Through Volatility-based analysis, malicious processes, injected memory regions, and attacker behaviors were successfully identified and documented. The investigation provided actionable IOCs and detection opportunities to improve future detection and response capabilities.

---

# Appendix

# Key Volatility Commands Used

```bash
vol.py -f memory.raw windows.pslist
vol.py -f memory.raw windows.pstree
vol.py -f memory.raw windows.cmdline
vol.py -f memory.raw windows.netscan
vol.py -f memory.raw windows.malfind
vol.py -f memory.raw windows.dlllist
```

---

# Screenshots

- Process Tree
- Malfind Output
- Netscan Results
- Registry Persistence
- PowerShell Decoding
- DLL Injection Evidence

---

# References

- MITRE ATT&CK
- Volatility Foundation
- Microsoft Threat Intelligence
- MalwareBazaar
- SANS DFIR Resources

---

# Analyst Notes

Document:
- assumptions
- limitations
- false positives investigated
- additional hunting opportunities
