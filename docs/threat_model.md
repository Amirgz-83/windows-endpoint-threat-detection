# Threat Model and Research Limitations

**Milestone 2 | Offline prototype | Version 0.1.0 | 10 December 2026**


## Assets and trust boundaries
Assets include the integrity of normalized telemetry, rule/configuration provenance, experiment labels, evidence and user privacy. Local configuration files and synthetic fixtures are trusted research inputs. Windows Event Log is assumed trustworthy for the scope of the study; privileged tampering is not modeled. XML and YAML validation reduce selected input errors but do not constitute a hardened untrusted-input service.

## In-scope behavior
The study examines predefined combinations of process creation, loopback network connections and file creation. The positive class refers to simulated suspicious behavioral patterns, not confirmed malware. Benign workloads may share the same indicators, including legitimate command interpreter use or local development activity.

## Exclusions and controls
No real malware, external targets, exploitation, evasion testing, privilege escalation, kernel attacks, blocking or remediation. Keep Defender enabled. Live collection must use an isolated, supported and security-updated Windows environment with authorized access, loopback-only traffic and a dedicated test directory. The current development host's unsupported Windows build is not approved for live experiments. If a suitable lab is unavailable, report an explicitly offline synthetic evaluation instead.

## Privacy and validity
Raw logs, full host identifiers, command lines and unsanitized evidence remain private. Publish only reviewed, sanitized examples and aggregate statistics. Treat private repository and archive access as separate controls; verify links using a permitted viewer account before sharing. Limited telemetry, fixed rules, synthetic workload design, single-host scope and small repeated samples constrain generalizability. No real-world malware detection, production readiness or universal superiority is claimed.


Repository: https://github.com/Amirgz-83/windows-endpoint-threat-detection

Academic archive (access restricted during development): https://drive.google.com/drive/folders/1vcCu7sao8M2fW5ifkm5WlCWDy2no5Z76?usp=sharing
