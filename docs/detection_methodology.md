# Detection Methodology and Algorithm Design

**Milestone 2 | Offline prototype | Version 0.1.0 | 10 December 2026**


## Baseline (Method A)
Each normalized event is evaluated independently against applicable rules. All conditions in one rule must match; values are compared case-insensitively. Each match produces an alert with rule ID, event record ID, timestamp, host, ProcessGuid and matched field names. The detector is stateless across events.

## Correlation (Method B)
Use exactly the same predicate implementation and rule set. Sort events chronologically; normalize host identity; deduplicate records by host and record ID; group by host and ProcessGuid. Maintain a deque of matching indicator alerts per group. Expire evidence older than the configured inclusive window. When the number of distinct configured indicator IDs reaches the threshold, emit a single alert per process per batch with evidence record IDs and first/last evidence timestamps. Batch state is reset for every call.

Initial configuration: WETD-C001, 30 seconds, at least two distinct indicators, severity medium. This is a preliminary design, not an empirically optimized setting. Current rules are one per event type, so two indicators require two records; future rule changes must preserve or explicitly revise this assumption.

## Interpretation and comparability
The correlation method is a stricter aggregation of baseline indicators, not an independent classifier. Under identical deduplicated inputs and consistent scenario-level attribution, a correlation-positive run must also be baseline-positive; correlation cannot increase recall under these assumptions. It can reduce false positives or recall, and F1 may increase or decrease. Raw alert counts are not scenario-level classification outcomes. A two-second evidence span is not measured computation latency. The current implementation links a single process, not a process tree; use the same host/ProcessGuid attribution for both methods and record this clarification to the initial proposal before pilot testing.


Repository: https://github.com/Amirgz-83/windows-endpoint-threat-detection

Academic archive (access restricted during development): https://drive.google.com/drive/folders/1vcCu7sao8M2fW5ifkm5WlCWDy2no5Z76?usp=sharing
