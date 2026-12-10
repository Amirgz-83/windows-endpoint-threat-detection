# Detection Rule Reference

**Milestone 2 | Offline prototype | Version 0.1.0 | 10 December 2026**


Configuration: `rules/baseline_rules.yaml` and `configs/correlation.yaml` (schema version 1).

| ID | Event | Conditions (all required) | Severity |
|---|---|---|---|
| WETD-001 | 1 | Image ends with `\powershell.exe`, `\pwsh.exe` or `\cmd.exe` | low |
| WETD-002 | 3 | DestinationIp equals `127.0.0.1` AND DestinationPort equals `8080` | low |
| WETD-003 | 11 | TargetFilename begins with `C:\WETD-Lab\` AND ends with `.exe` or `.dll` | low |
| WETD-C001 | multiple | Same host and ProcessGuid; at least two distinct configured indicators in 30 seconds (inclusive) | medium |

Severity is a qualitative research label, not a calibrated risk score. These are laboratory-specific indicators, not general malware signatures. A loopback connection or an executable extension alone is not evidence of malicious activity. No formal MITRE ATT&CK coverage is claimed; any future mapping must be justified by the actual behavior and evidence rather than by a rule name alone.

Configuration files are local trusted inputs. Keep their exact hashes and the code commit with each experiment. Changes after the pilot must be logged and frozen before held-out evaluation.


Repository: https://github.com/Amirgz-83/windows-endpoint-threat-detection

Academic archive (access restricted during development): https://drive.google.com/drive/folders/1vcCu7sao8M2fW5ifkm5WlCWDy2no5Z76?usp=sharing
