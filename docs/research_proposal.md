# Windows Endpoint Threat Detection Using Behavioral Analysis and Event Correlation

**Independent experimental research | Protocol v0.1.0 | 10 December 2026**

Status: Proposed study; implementation and results pending.

## 1. Motivation and scope
Single-event alerts may lack context. This study evaluates whether linking endpoint events improves detection of predefined suspicious behavior in a controlled Windows environment. The contribution is a reproducible comparative evaluation, not a claim of a novel detection algorithm or production-ready EDR. The prototype is read-only and does not block or remediate activity.

## 2. Research questions and hypotheses
- RQ1: Does multi-event correlation improve scenario-level F1 relative to single-event detection? H1: F1 increases.
- RQ2: Does correlation reduce false positives on benign activity? H2: scenario-level false positive rate decreases.
- RQ3: What latency and resource overhead does correlation introduce? H3: correlation adds measurable overhead; report its magnitude rather than assume acceptability.

## 3. Design and threat model
Use standalone Microsoft Sysmon on Windows 10 (compatibility to be verified), Python, Intel Core i5-9400F and 16 GB RAM. Collect XML events 1 (process creation), 3 (network connection, explicitly enabled) and 11 (file creation). Normalize timestamps to UTC and correlate by ProcessGuid, with bounded time windows. The baseline uses individual event predicates; the proposed detector combines the same predicates across events. Both receive identical event streams. Assume trusted telemetry and no privileged adversary tampering. Kernel attacks, evasion resistance, remediation and enterprise deployment are out of scope.

## 4. Experimental protocol
Use harmless local scripts that create temporary test files and connect only to a local test server; no real malware or external targets. Define three positive behavior patterns using combinations of process, file and network events, and three matched benign patterns including isolated component events and ordinary combinations. Labels represent simulated patterns, not verified malware. Use 5 pilot runs per pattern for rule and window selection; freeze rules before 10 held-out runs per pattern (60 evaluation runs). Randomize run order with a recorded seed; vary harmless workload details. Record start/end UTC times, run ID and expected label independently of detector output. Preserve identical replay input for both methods. Evaluate candidate windows of 5, 15 and 30 seconds on pilot data only. Log any deviations.

## 5. Evaluation and reproducibility
Primary unit: one labeled scenario run, positive if at least one relevant alert matches its run interval and process lineage. Report TP, FP, TN, FN, precision, recall, F1 and FPR for each method, plus paired outcome differences. Report alert counts separately. Detection latency is alert time minus first relevant event time for successful detections; also report misses and median/p95 latency. Benchmark baseline and correlation in separate repeated replays (at least five each) with identical inputs; report elapsed time, CPU time and peak process RSS, and distinguish replay timing from live detection. Save raw measurements, configuration, commit hash, OS build, tool versions, seed and commands. No tuning on evaluation runs. If sample sizes permit, report uncertainty using paired bootstrap by scenario run; acknowledge dependence between repeated patterns.

## 6. Ethics, limitations and deliverables
Keep raw logs private; publish sanitized examples only, removing usernames, hostnames, sensitive paths, command arguments and addresses. Keep Defender enabled. Use a dedicated test directory and loopback networking. Verify Windows security update status before live collection. Single-host synthetic scenarios, limited telemetry, rule-dependent results and small sample size constrain external validity. No claim of real-world malware detection or general superiority. Deliver source code, tests, configuration, reproducible evaluation scripts, figures, technical report and one-page academic summary. Document at four milestones only; collect evidence continuously.

## 7. Initial references
1. Microsoft. Sysmon (Sysinternals). https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
2. MITRE. ATT&CK Analytics. https://attack.mitre.org/analytics/
3. SigmaHQ. Sigma Rules Specification. https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html

These are initial technical references, not a completed literature review.
