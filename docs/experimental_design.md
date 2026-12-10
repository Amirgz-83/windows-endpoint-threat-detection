# Experimental Research Design — Pre-evaluation Draft

**Milestone 2 | Offline prototype | Version 0.1.0 | 10 December 2026**


## Research questions
RQ1: Compare scenario-level F1. H1: correlation improves F1. RQ2: compare scenario-level false positive rate. H2: correlation reduces FPR. RQ3: quantify latency and resource overhead. H3: correlation adds measurable overhead. Hypotheses are not findings.

## Study design
Use paired inputs: both methods receive exactly the same normalized, deduplicated event batch for each labeled run. Record run ID, pattern, independent ground-truth label, UTC interval, host, relevant ProcessGuid, seed, input hash, event counts and any deviations. Determine labels before viewing detector outputs. The original proposal specifies three benign and three simulated suspicious patterns, five pilot runs per pattern (30) and ten held-out runs per pattern (60). Candidate windows are 5, 15 and 30 seconds, explored only on pilot data; document the selection criterion and freeze rule hashes, window, threshold, attribution and commit before held-out evaluation.

## Candidate scenario families (not yet executed)
| ID | Label | Intended harmless pattern |
|---|---|---|
| B1 | Benign | Isolated command-interpreter activity |
| B2 | Benign | Ordinary local network and test-file activity, with independent process identities |
| B3 | Benign | Legitimate same-process combination of two indicators (hard negative) |
| P1 | Simulated suspicious | Predeclared command-interpreter plus laboratory network pattern |
| P2 | Simulated suspicious | Predeclared command-interpreter plus executable-name test-file pattern |
| P3 | Simulated suspicious | Predeclared network plus executable-name test-file pattern |

These families are draft specifications, not data. Positive and benign patterns must be distinguished by independently documented scenario intent, not by whether a rule fires. Include overlap, missing indicators, varied gaps and ordinary combinations; do not make positives tautologically satisfy the correlation threshold. Use harmless inert files and loopback only; do not execute created files. Validate feasibility and same-process telemetry in the pilot. If offline-only, explicitly label records as generated synthetic telemetry rather than measured Windows activity.

## Outcomes and measurement
Primary unit: one scenario run. A positive prediction is at least one relevant alert in the predefined interval for the designated host and ProcessGuid. The initial proposal mentions process lineage; the implemented detector is same-process only, so the common attribution is a proposed clarification to be frozen before pilot analysis. Use a single shared input normalization/deduplication policy; record rejected and unsupported events and treat failed or incomplete runs using predeclared criteria, not by silent exclusion.

Compute TP, FP, TN, FN; precision = TP/(TP+FP), recall = TP/(TP+FN), F1 = 2TP/(2TP+FP+FN), FPR = FP/(FP+TN). Report undefined denominators as undefined. Report paired per-run outcome differences and alert volume separately. If feasible, report uncertainty with paired bootstrap resampling within scenario patterns; repeated synthetic patterns are not independent real-world attacks.

Detection latency: first relevant alert event timestamp minus first relevant event timestamp for detected runs; report misses separately, median and p95 when sample size permits. Benchmark computation with separate repeated identical replays (at least five per method), measuring elapsed wall time, process CPU time and peak RSS under the same benchmark boundary. Do not equate event-time evidence span, compute time or CI duration with live detection latency. Record OS, versions, hardware and measurement method.

## Reproducibility and gate
Randomize run order with a recorded seed; isolate pilot and held-out datasets; preserve manifests and hashes. Do not tune on held-out data. Before live work, verify supported Windows, authorization and safe lab isolation. If unavailable, revise the protocol to explicitly offline-only, retaining limitations. No held-out results exist at this milestone.


Repository: https://github.com/Amirgz-83/windows-endpoint-threat-detection

Academic archive (access restricted during development): https://drive.google.com/drive/folders/1vcCu7sao8M2fW5ifkm5WlCWDy2no5Z76?usp=sharing
