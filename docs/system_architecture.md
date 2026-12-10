# System Architecture

**Milestone 2 | Offline prototype | Version 0.1.0 | 10 December 2026**


## Scope and interfaces
WETD is a read-only, Windows-oriented research prototype, not a production EDR. The offline path has been verified; the Windows Event Log collector has been tested with mocked APIs only. No live Sysmon validation is claimed.

```mermaid
flowchart TD
  A[Windows Event Log — live validation pending] --> B[Collector]
  C[Offline XML fixtures] --> D[Replay]
  B --> E[XML parser and normalized event model]
  D --> E
  E --> F[Accepted events and ingestion counters]
  F --> G[Single-event predicates]
  G --> H[Baseline alerts]
  G --> I[Host and ProcessGuid temporal correlation]
  I --> J[Correlated alerts]
  H --> K[CLI JSON output]
  J --> K
```

| Component | Location | Responsibility |
|---|---|---|
| Sysmon configuration | `configs/sysmon.xml` | Capture target events 1, 3, 11 in the intended lab |
| Normalization | `models.py`, `parser.py` | Immutable event model, UTC timestamps, typed identity and input validation |
| Ingestion | `collector.py`, `replay.py` | Read bounded Windows batches or local XML; count accepted, rejected and unsupported records |
| Rule loading | `rule_loader.py` | Local YAML configuration and field/operator validation |
| Baseline | `detector.py`, `alerts.py` | Match individual events and return structured evidence |
| Correlation | `correlation.py` | Link indicators by host and ProcessGuid within a time window |
| CLI | `__main__.py` | Replay, collect, detect and JSON export |
| Verification | `tests/`, `.github/workflows/ci.yml` | Unit and integration tests; Windows CI |

Python modules are under `src/wetd/`. The parser rejects unsupported event types, malformed or oversized XML and selected invalid fields. The replay sorts normalized events by timestamp, computer and record ID. The collector reads existing logs; it does not subscribe continuously. CLI output files are created exclusively, not overwritten. Full alerts include host and process identifiers and must be treated as potentially sensitive.

## Architectural limitations
Batch processing, one correlation alert per process per batch, no cross-process lineage correlation, no continuous state eviction, no remediation. The deduplication key assumes one Sysmon channel per host and a consistent record-ID namespace within a batch. For comparative evaluation, deduplicate once before both methods and reject conflicting duplicate identities. Live collection, event loss, clock behavior and platform support remain unverified.


Repository: https://github.com/Amirgz-83/windows-endpoint-threat-detection

Academic archive (access restricted during development): https://drive.google.com/drive/folders/1vcCu7sao8M2fW5ifkm5WlCWDy2no5Z76?usp=sharing
