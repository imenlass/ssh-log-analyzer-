# SSH Log Analyzer – MITRE ATT&CK Mapping

A lightweight Python tool that analyzes Linux SSH authentication logs (`auth.log` / `secure`), detects suspicious activity and maps every alert to a **MITRE ATT&CK** technique, the way a SOC analyst would triage it.

No external dependencies: only the Python standard library.

## Detection rules

| Rule | What it detects | Severity | MITRE ATT&CK |
|------|-----------------|----------|--------------|
| Brute force | Many failed logins on the same account from one IP | Medium | T1110.001 – Password Guessing |
| Password spraying / user enumeration | Failed logins on several or invalid accounts from one IP | High | T1110.003 – Password Spraying |
| Success after failures | Successful login from an IP that had a burst of failures (Critical if the IP is public) | Critical | T1078 – Valid Accounts |
| Privilege escalation | A possibly compromised account opens a root shell with `sudo` | Critical | T1548.003 – Sudo |

## Usage

```bash
python log_analyzer.py samples/auth.log
python log_analyzer.py /var/log/auth.log --threshold 3 --json report.json
```

| Option | Description |
|--------|-------------|
| `logfile` | Path to the log file to analyze |
| `-t, --threshold` | Number of failed attempts before an alert is raised (default: 5) |
| `--json FILE` | Export the alerts to a JSON file (e.g. to feed a SIEM) |

## Example output

```
======================================================================
 SSH LOG ANALYSIS REPORT
======================================================================
 Failed logins     : 17
 Successful logins : 3
 Unique source IPs : 5
 Alerts raised     : 5
----------------------------------------------------------------------
 [CRITICAL] Dec  4 10:30:15  91.240.118.20
   Successful login as 'deploy' after 5 failures
   MITRE ATT&CK: T1078 - Valid Accounts

 [CRITICAL] Dec  4 10:31:00  -
   User 'deploy' (possibly compromised) ran '/bin/bash' as root
   MITRE ATT&CK: T1548.003 - Abuse Elevation Control: Sudo

 [HIGH    ] Dec  4 08:20:01  45.95.147.12
   5 failed logins on 5 different accounts (5 invalid users)
   MITRE ATT&CK: T1110.003 - Brute Force: Password Spraying
...
```

## Project structure

```
ssh-log-analyzer/
├── log_analyzer.py     # Parser, detection rules and report
├── samples/auth.log    # Sample log with simulated attacks
└── README.md
```

## Possible improvements

- Time-window correlation (e.g. 5 failures within 60 seconds)
- GeoIP enrichment and threat intelligence lookups (AbuseIPDB)
- Export to Sigma rules or a SIEM (Wazuh, Splunk, ELK)

## Author

**Imen Lassoued**: Network Security student at ISET'COM, Tunisia
