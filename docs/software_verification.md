# WETD — Software Verification Report

**Project:** Windows Endpoint Threat Detection Using Behavioral Analysis and Event Correlation

**Milestone:** 2 — Offline Prototype Implementation Complete

**Verification Date:** 10 December 2026

**Software Version:** 0.1.0

**Implementation Commit:** `6e21f12`

---

## 1. Purpose

This report documents the software verification activities performed
during the development of the WETD research prototype.

The verification process evaluates implementation correctness,
configuration validation, deterministic event processing, error
handling, and reproducibility across local and independent
execution environments.

Software verification does not establish real-world threat
detection effectiveness.

---

## 2. Local Development Environment

| Component | Specification |
|---|---|
| Operating System | Windows 10 Pro for Workstations |
| Windows Build | 19043 |
| System Architecture | x64 |
| Processor | Intel Core i5-9400F |
| Memory | 16 GB RAM |
| Python | 3.12.2 |
| Pytest | 9.2.0 |
| pytest-cov | 7.1.0 |
| Ruff | 0.17.6 |
| Sysmon Binary | 15.3 |
| Sysmon Configuration Schema | 4.91 |

The Sysmon executable was previously validated.

Sysmon was not installed or activated during this offline
implementation milestone.

---

## 3. Verification Methodology

The software verification process includes:

- Development environment validation.
- Sysmon configuration validation.
- Immutable event model testing.
- XML parsing and input validation.
- Mock-based Windows Event Log API testing.
- Deterministic offline event replay.
- Detection rule validation.
- Independent event detection testing.
- Multi-event behavioral correlation testing.
- Command-line interface testing.
- JSON output validation.
- Existing evidence file overwrite protection.
- Static code analysis.
- Dependency consistency verification.
- Independent continuous integration.

All functional detection demonstrations use synthetic telemetry.

---

## 4. Automated Test Results

| Test Suite | Passed Tests |
|---|---:|
| Development Environment | 5 |
| Sysmon Configuration | 10 |
| Event Data Models | 15 |
| XML Parser | 29 |
| Telemetry Collector | 13 |
| Offline Replay | 9 |
| Rule Loader | 12 |
| Baseline Detection Engine | 16 |
| Behavioral Correlation Engine | 39 |
| Command-Line Interface | 15 |
| **Total** | **163** |

### Local Test Summary

| Metric | Result |
|---|---:|
| Total Tests | 163 |
| Passed Tests | 163 |
| Failed Tests | 0 |
| Combined Coverage | 96.58% |
| Static Analysis | Passed |
| Dependency Consistency | Passed |

---

## 5. Code Coverage Results

| Module | Combined Coverage |
|---|---:|
| Package Initialization | 100% |
| Event Data Models | 100% |
| XML Parser | 100% |
| Domain Exceptions | 100% |
| Alert Models | 100% |
| Baseline Detection Engine | 100% |
| Offline Replay | 100% |
| Telemetry Collector | 98% |
| Integrated CLI | 98% |
| Behavioral Correlation Engine | 97% |
| Rule Loader | 86% |

Module-level coverage percentages are rounded values
from the software coverage report.

### Exact Coverage Measurements

| Metric | Covered | Total | Coverage |
|---|---:|---:|---:|
| Executable Lines | 516 | 527 | 97.91% |
| Branch Outcomes | 161 | 174 | 92.53% |
| Combined | 677 | 701 | 96.58% |

### Coverage Acceptance Criterion

The continuous integration workflow requires a minimum
combined coverage of 90%.

The measured combined coverage of 96.58% satisfies
this engineering acceptance criterion.

---

## 6. Independent Continuous Integration

The project uses GitHub Actions to verify software behavior
in an independent execution environment.

| Parameter | Value |
|---|---|
| Platform | GitHub Actions |
| Workflow | WETD Continuous Integration |
| Runner | Windows Server 2022 |
| Python | 3.12.2 |
| Dependency Strategy | Locked dependency versions |
| Implementation Commit | 6e21f12 |
| Run Identifier | 48519749617 |
| Execution Status | Success |
| Execution Duration | 1 minute and 20 seconds |

### Independent Verification Results

| Metric | Result |
|---|---:|
| Total Tests | 163 |
| Passed Tests | 163 |
| Failed Tests | 0 |
| Errors | 0 |
| Skipped Tests | 0 |
| Line Coverage | 97.91% |
| Branch Coverage | 92.53% |
| Combined Coverage | 96.58% |
| Static Code Analysis | Passed |
| Dependency Consistency | Passed |
| Functional Detection Demonstrations | Passed |
| Verification Artifact Upload | Successful |

### Independent Verification Source

https://github.com/Amirgz-83/windows-endpoint-threat-detection/actions/runs/48519749617

---

## 7. Local and Independent Reproducibility

| Verification Metric | Local Environment | Independent CI |
|---|---:|---:|
| Total Tests | 163 | 163 |
| Passed Tests | 163 | 163 |
| Failed Tests | 0 | 0 |
| Covered Executable Lines | 516 | 516 |
| Total Executable Lines | 527 | 527 |
| Covered Branch Outcomes | 161 | 161 |
| Total Branch Outcomes | 174 | 174 |
| Line Coverage | 97.91% | 97.91% |
| Branch Coverage | 92.53% | 92.53% |
| Combined Coverage | 96.58% | 96.58% |
| Ruff Analysis | Passed | Passed |
| Dependency Consistency | Passed | Passed |

The independent GitHub Actions execution reproduced the
local automated test results and coverage measurements.

These results support software reproducibility within
the tested Windows execution environments.

---

## 8. Functional Detection Demonstrations

### Demonstration A — Original Synthetic XML Fixtures

| Metric | Result |
|---|---:|
| Events Processed | 3 |
| Accepted Events | 3 |
| Rejected Events | 0 |
| Baseline Alerts | 1 |
| Correlation Alerts | 0 |
| Alert Volume Reduction | 100% |

The original synthetic fixtures contained one matching
baseline indicator.

The configured minimum threshold of two distinct indicators
was not satisfied.

### Demonstration B — Modified Synthetic Indicators

| Metric | Result |
|---|---:|
| Events Processed | 3 |
| Baseline Alerts | 3 |
| Correlation Alerts | 1 |
| Alert Volume Reduction | 66.67% |
| Evidence Duration | 2 seconds |

The modified synthetic sequence contained three matching
baseline indicators.

The correlation engine generated one correlated alert
after observing two distinct indicators associated with
the same process within the configured temporal window.

### Interpretation

These demonstrations confirm the functional behavior
of both detection engines.

Alert volume reduction must not be interpreted as
false-positive rate reduction.

The two-second evidence duration represents a difference
between event timestamps rather than computational
processing latency.

Neither demonstration establishes real-world detection
effectiveness.

---

## 9. Reproduction Commands

The following commands can reproduce the offline software
verification from the repository root in Windows PowerShell.

```powershell
$env:PYTHONPATH = "$PWD\src"

.\.venv\Scripts\python.exe -m pip check

.\.venv\Scripts\python.exe -m ruff check .

.\.venv\Scripts\python.exe -m pytest `
    --cov=wetd `
    --cov-branch `
    --cov-report=term-missing `
    --cov-fail-under=90

.\.venv\Scripts\python.exe -m wetd detect tests\fixtures --mode compare

.\.venv\Scripts\python.exe experiments\compare_detectors.py
```

A running Sysmon installation is not required for
these offline verification commands.

---

## 10. Verification Evidence

The following evidence artifacts are retained in the
restricted local research evidence archive.

| Artifact | Description |
|---|---|
| sysmon_validation.json | Sysmon binary validation |
| sysmon_schema.txt | Sysmon schema information |
| sysmon_config_validation.json | Configuration validation evidence |
| phase04_tests.xml | Event model and parser testing |
| phase04_coverage.json | Phase 04 coverage report |
| phase05_tests.xml | Collector and replay testing |
| phase05_coverage.json | Phase 05 coverage report |
| phase05_replay_summary.json | Offline replay demonstration |
| phase06_tests.xml | Baseline detection testing |
| phase06_coverage.json | Phase 06 coverage report |
| phase06_baseline_output.json | Baseline detection demonstration |
| phase07_tests.xml | Correlation engine testing |
| phase07_coverage.json | Phase 07 coverage report |
| phase07_comparison.json | Comparative functional demonstration |
| phase08_tests.xml | Integrated software verification |
| phase08_coverage.json | Phase 08 coverage report |
| phase08_cli_comparison.json | Integrated CLI comparison |
| ci/test-results.xml | Independent automated test results |
| ci/coverage.xml | Independent coverage report |
| ci/ci_success.png | Independent workflow execution evidence |
| ci/wetd-verification-results.zip | Original CI artifact package |

Raw evidence is retained locally and excluded from
the public source-code repository.

Only reviewed and appropriately sanitized evidence
will be distributed for academic evaluation.

---

## 11. Technical Maintenance Note

The independent GitHub Actions execution reported a
Node.js 20 deprecation warning affecting workflow
dependencies.

The warning did not prevent successful execution.

The affected GitHub Actions versions should be reviewed
before the final public release.

---

## 12. Verification Limitations

- Current functional demonstrations use synthetic telemetry.
- Live Sysmon integration remains unverified.
- Windows Event Log collection has been mock-tested.
- Automated tests do not establish comprehensive software security.
- Code coverage does not measure threat detection accuracy.
- Real-world precision, recall, and F1-score remain unmeasured.
- False-positive rate remains unmeasured.
- Detection latency and resource overhead remain unmeasured.
- Statistical significance has not yet been evaluated.

The controlled experimental evaluation will address
detection effectiveness within the defined research scope.

---

## 13. Conclusion

The WETD offline research prototype successfully completed
local and independent software verification at Milestone 2.

All 163 automated tests passed in both environments,
with identical combined coverage of 96.58%.

Static analysis, dependency consistency verification,
offline detection demonstrations, and structured evidence
generation were successfully completed.

The implementation is ready for development of the
experimental evaluation framework.

Live telemetry validation and controlled scientific
evaluation remain pending.

---

## 14. Research Resources

**Technical Repository**

https://github.com/Amirgz-83/windows-endpoint-threat-detection

**Academic Research Archive**

https://drive.google.com/drive/folders/1vcCu7sao8M2fW5ifkm5WlCWDy2no5Z76?usp=sharing

**Independent CI Verification**

https://github.com/Amirgz-83/windows-endpoint-threat-detection/actions/runs/48519749617

---

**Report Version:** Milestone 2

**Last Updated:** 10 December 2026