# Windows Endpoint Threat Detection Using Behavioral Analysis and Event Correlation (WETD)

**Independent Experimental Research Project — Cybersecurity**

![Version](https://img.shields.io/badge/version-0.1.0-blue)
![Python](https://img.shields.io/badge/Python-3.12.2-blue)
![Platform](https://img.shields.io/badge/platform-Windows-blue)
![Tests](https://img.shields.io/badge/tests-163%20passed-brightgreen)
![Coverage](https://img.shields.io/badge/coverage-96.58%25-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)
[![Continuous Integration](https://github.com/Amirgz-83/windows-endpoint-threat-detection/actions/workflows/ci.yml/badge.svg)](https://github.com/Amirgz-83/windows-endpoint-threat-detection/actions/workflows/ci.yml)

---

## 1. Overview

Windows Endpoint Threat Detection (WETD) is an independent experimental
cybersecurity research project investigating the effectiveness of
behavioral analysis and multi-event correlation for Windows endpoint
threat detection using Microsoft Sysmon telemetry.

The research focuses on comparing conventional single-event detection
with multi-event behavioral correlation under controlled and
reproducible experimental conditions.

Both detection methods operate on identical normalized endpoint
telemetry and utilize a shared set of declarative detection rules.

The primary objective is to investigate the trade-off between detection
effectiveness, false-positive behavior, alert volume, detection latency,
and computational overhead.

WETD is a research prototype rather than a production-grade Endpoint
Detection and Response (EDR) system.

---

## 2. Research Objectives

- Design and implement a modular Windows endpoint threat detection system.
- Develop a single-event detection engine as a comparative baseline.
- Develop a multi-event behavioral correlation engine.
- Investigate scenario-level detection effectiveness.
- Evaluate false-positive behavior during benign Windows activities.
- Analyze the effect of temporal correlation on security alert volume.
- Measure detection latency and computational overhead.
- Establish a transparent and reproducible experimental methodology.
- Document the system architecture, algorithms, experimental procedures,
  and research limitations.

---

## 3. Research Questions

### RQ1 — Detection Effectiveness

How does multi-event behavioral correlation affect precision, recall,
and F1-score compared with single-event detection?

### RQ2 — False-Positive Behavior

Can temporal correlation reduce false-positive detections during
controlled benign Windows activities?

### RQ3 — Computational Performance

What computational overhead and detection latency are introduced
by multi-event behavioral correlation?

### Research Hypotheses

The following hypotheses will be investigated during the controlled
experimental evaluation:

- **H1:** Multi-event correlation may improve precision by requiring
  multiple distinct behavioral indicators before generating an alert.
- **H2:** Multi-event correlation may reduce false-positive detections
  and security alert volume under selected benign scenarios.
- **H3:** Multi-event correlation introduces additional computational
  overhead compared with independent event evaluation.
- **H4:** Requiring multiple behavioral indicators may reduce recall
  when suspicious activity produces insufficient matching evidence.

These hypotheses have not yet been experimentally validated.

---

## 4. Current Project Status

**Milestone 2 — Offline Prototype Implementation Complete**

**Milestone date:** 10 December 2026

**Implementation version:** 0.1.0

**Implementation commit:** `6e21f12`

| Project Component                      | Status                         |
| -------------------------------------- | ------------------------------ |
| Research foundation                    | Completed                      |
| Development environment                | Completed                      |
| Sysmon binary verification             | Completed                      |
| Research-specific Sysmon configuration | Completed — Offline validation |
| Event data models                      | Completed                      |
| XML event parser                       | Completed                      |
| Windows telemetry collector            | Implemented — Mock-tested      |
| Offline event replay                   | Completed                      |
| Declarative rule loader                | Completed                      |
| Single-event detection engine          | Completed                      |
| Multi-event correlation engine         | Completed                      |
| Integrated command-line interface      | Completed                      |
| Automated software verification        | Completed                      |
| Independent continuous integration     | Completed                      |
| Live Sysmon integration                | Pending                        |
| Experimental evaluation framework      | Pending                        |
| Controlled pilot experiments           | Pending                        |
| Held-out experimental evaluation       | Pending                        |
| Statistical analysis                   | Pending                        |
| Final research report                  | Pending                        |
| Public release                         | Pending                        |

The current implementation has been verified using synthetic telemetry,
automated tests, and an independent GitHub Actions environment.

Real-world threat detection effectiveness has not yet been established.

---

## 5. System Architecture

WETD follows a modular architecture that separates telemetry collection,
event normalization, rule evaluation, behavioral correlation, and
structured alert generation.

```mermaid
flowchart TD
    A["Windows Event Logs / Sysmon"] --> C["Telemetry Collector"]
    B["Offline XML Fixtures"] --> D["Offline Event Replay"]
    C --> E["XML Parser and Input Validation"]
    D --> E
    E --> F["Normalized Sysmon Events"]
    G["Declarative YAML Rules"] --> H["Baseline Detection Engine"]
    F --> H
    F --> I["Behavioral Correlation Engine"]
    H --> I
    J["Correlation Configuration"] --> I
    H --> K["Single-Event Alerts"]
    I --> L["Correlated Alerts"]
    K --> M["Structured JSON Output"]
    L --> M
    M --> N["Planned Comparative Evaluation"]
```

### Architectural Components

| Component              | Responsibility                                                 |
| ---------------------- | -------------------------------------------------------------- |
| Telemetry Collector    | Read bounded batches of Windows Event Log records              |
| Offline Replay         | Load and chronologically organize XML telemetry                |
| XML Parser             | Parse, validate, and normalize Sysmon events                   |
| Event Data Models      | Represent endpoint telemetry using immutable data structures   |
| Rule Loader            | Load and validate declarative detection rules                  |
| Baseline Detector      | Evaluate independent events against detection rules            |
| Correlation Engine     | Associate behavioral indicators across multiple events         |
| Alert Models           | Generate structured and traceable security alerts              |
| CLI                    | Provide replay, collection, detection, and comparison commands |
| Continuous Integration | Automate independent software verification                     |

The Windows telemetry collector has been implemented and mock-tested.
Integration with a running Sysmon installation remains pending.

Detailed architecture:

[System Architecture Documentation](docs/system_architecture.md)

---

## 6. Supported Sysmon Telemetry

The current research prototype processes three Sysmon event types:

| Event ID | Event Type         | Research Purpose              |
| -------- | ------------------ | ----------------------------- |
| 1        | Process Creation   | Process execution analysis    |
| 3        | Network Connection | Network activity analysis     |
| 11       | File Creation      | File-system activity analysis |

### Normalized Event Attributes

The shared event representation includes:

- Event type.
- Event record identifier.
- UTC timestamp.
- Process GUID.
- Process identifier.
- Executable image.
- Endpoint identity.
- Event-specific attributes.

Process GUID and endpoint identity are used to associate behavioral
indicators belonging to the same process.

The current implementation does not correlate complete parent-child
process trees.

---

## 7. Detection Methodology

### 7.1 Method A — Single-Event Detection

The baseline detection engine evaluates each normalized event
independently using declarative YAML rules.

An alert is generated when the event type and all required rule
conditions match.

The baseline detector does not maintain behavioral history or
associate separate events.

### Baseline Detection Characteristics

- Independent event processing.
- Declarative detection rules.
- Case-insensitive string matching.
- Logical conjunction of rule conditions.
- Structured security alert generation.
- Traceable event record identifiers.

### 7.2 Method B — Multi-Event Behavioral Correlation

The correlation engine uses the same baseline indicators but associates
matching observations according to endpoint identity, process GUID,
and a configurable temporal window.

A correlated alert is generated when the configured minimum number
of distinct indicators is observed within the temporal window.

### Correlation Characteristics

- Chronological event processing.
- Endpoint-specific correlation.
- Process GUID-based association.
- Sliding temporal windows.
- Distinct indicator counting.
- Event record deduplication.
- Independent batch state.
- Traceable correlation evidence.
- Maximum of one correlated alert per process per batch.

### Initial Correlation Configuration

| Parameter                   | Value                                      |
| --------------------------- | ------------------------------------------ |
| Correlation Rule ID         | WETD-C001                                  |
| Time Window                 | 30 seconds                                 |
| Minimum Distinct Indicators | 2                                          |
| Identity Key                | Computer and ProcessGuid                   |
| Alert Severity              | Medium                                     |
| Processing Mode             | Offline batch                              |
| Duplicate Handling          | Host and event record identifier           |
| Alert Policy                | One correlated alert per process per batch |

These parameters represent preliminary implementation settings.

The final experimental configuration will be selected during pilot
evaluation and frozen before held-out experiments.

Because the correlation engine requires additional conditions on
shared baseline indicators, it may reduce false-positive detections
at the cost of missing suspicious scenarios with insufficient evidence.

Detailed methodology:

[Detection Methodology and Algorithm Design](docs/detection_methodology.md)

---

## 8. Detection Rules

The initial research rule set contains three independent detection
rules and one behavioral correlation rule.

| Rule ID   | Rule Name                              | Event ID | Severity |
| --------- | -------------------------------------- | -------: | -------- |
| WETD-001  | Command Interpreter Execution          |        1 | Low      |
| WETD-002  | Laboratory Network Connection          |        3 | Low      |
| WETD-003  | Laboratory Executable File Creation    |       11 | Low      |
| WETD-C001 | Multi-Indicator Behavioral Correlation | Multiple | Medium   |

### Rule Configuration

Baseline detection rules:

```text
rules/baseline_rules.yaml
```

Behavioral correlation configuration:

```text
configs/correlation.yaml
```

Sysmon telemetry configuration:

```text
configs/sysmon.xml
```

The rules represent experimental behavioral indicators rather than
confirmed evidence of malicious activity.

Legitimate Windows activities may satisfy individual rule conditions.

MITRE ATT&CK is intended to provide a technical reference framework.
Formal technique mappings require further literature-based validation.

Detailed rule documentation:

[Detection Rule Reference](docs/detection_rules.md)

---

## 9. Technology Stack

| Technology            | Purpose                                      |
| --------------------- | -------------------------------------------- |
| Python                | Core software implementation                 |
| Microsoft Sysmon      | Endpoint telemetry source                    |
| Windows Event Log API | Windows telemetry collection                 |
| pywin32               | Windows API integration                      |
| XML                   | Endpoint event representation                |
| YAML                  | Declarative rule configuration               |
| PyYAML                | YAML parsing and validation                  |
| JSON                  | Structured alert and evidence representation |
| psutil                | Planned computational resource measurement   |
| Pytest                | Automated software testing                   |
| pytest-cov            | Code and branch coverage measurement         |
| Ruff                  | Static code analysis                         |
| Git                   | Version control                              |
| GitHub                | Source code and technical documentation      |
| GitHub Actions        | Continuous integration                       |
| Google Drive          | Academic research archive                    |
| MITRE ATT&CK          | Planned threat behavior reference framework  |

---

## 10. Research Environment

### Local Development Environment

| Component                   | Specification                   |
| --------------------------- | ------------------------------- |
| Operating System            | Windows 10 Pro for Workstations |
| System Architecture         | x64                             |
| Processor                   | Intel Core i5-9400F             |
| Memory                      | 16 GB RAM                       |
| Python                      | 3.12.2                          |
| Sysmon Binary Version       | 15.3                            |
| Sysmon Configuration Schema | 4.91                            |
| Development IDE             | Visual Studio Code              |
| Shell                       | Windows PowerShell              |
| Version Control             | Git and GitHub                  |
| Current Evaluation Data     | Synthetic Sysmon XML fixtures   |

The existing development host is used for offline implementation
and software verification.

Live endpoint security experiments require a supported, authorized,
and isolated Windows environment.

### Independent Verification Environment

| Component                 | Specification              |
| ------------------------- | -------------------------- |
| Platform                  | GitHub Actions             |
| Runner                    | Windows Server 2022        |
| Python                    | 3.12.2                     |
| Dependency Management     | Locked dependency versions |
| Testing Framework         | Pytest                     |
| Static Analysis           | Ruff                       |
| Minimum Required Coverage | 90%                        |

---

## 11. Repository Structure

```text
windows-endpoint-threat-detection/
|
|-- .github/
|   `-- workflows/
|       `-- ci.yml
|
|-- configs/
|   |-- sysmon.xml
|   `-- correlation.yaml
|
|-- data/
|   |-- raw/
|   `-- sanitized_samples/
|
|-- dashboard/
|
|-- docs/
|   |-- research_proposal.md
|   |-- system_architecture.md
|   |-- threat_model.md
|   |-- detection_methodology.md
|   |-- detection_rules.md
|   |-- experimental_design.md
|   `-- software_verification.md
|
|-- experiments/
|   `-- compare_detectors.py
|
|-- results/
|   |-- metrics/
|   |-- figures/
|   `-- tables/
|
|-- rules/
|   `-- baseline_rules.yaml
|
|-- src/
|   `-- wetd/
|       |-- __init__.py
|       |-- __main__.py
|       |-- alerts.py
|       |-- collector.py
|       |-- correlation.py
|       |-- detector.py
|       |-- exceptions.py
|       |-- models.py
|       |-- parser.py
|       |-- replay.py
|       `-- rule_loader.py
|
|-- tests/
|   |-- fixtures/
|   |-- test_cli.py
|   |-- test_collector.py
|   |-- test_correlation.py
|   |-- test_detector.py
|   |-- test_environment.py
|   |-- test_models.py
|   |-- test_parser.py
|   |-- test_replay.py
|   |-- test_rule_loader.py
|   `-- test_sysmon_config.py
|
|-- .gitignore
|-- pyproject.toml
|-- requirements.txt
|-- requirements-dev.txt
|-- requirements-lock.txt
`-- README.md
```

Private evidence, raw telemetry, local configurations, and the Python
virtual environment are excluded from version control.

Some directories are reserved for later experimental and reporting
phases and may not yet contain tracked files.

---

## 12. Installation and Usage

### 12.1 Prerequisites

- Windows operating system.
- Python 3.12.2 for reproducing the current verified environment.
- Git.
- Windows PowerShell.

A running Sysmon installation is not required for offline testing
or synthetic detection demonstrations.

### 12.2 Clone the Repository

```powershell
git clone https://github.com/Amirgz-83/windows-endpoint-threat-detection.git

Set-Location windows-endpoint-threat-detection
```

Repository access requires appropriate permissions while the project
remains private.

### 12.3 Create the Python Environment

```powershell
python --version

python -m venv .venv

.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
```

### 12.4 Configure the Source Path

```powershell
$env:PYTHONPATH = "$PWD\src"
```

This environment variable applies to the current PowerShell session.

### 12.5 Verify Installation

```powershell
.\.venv\Scripts\python.exe -m wetd --version

.\.venv\Scripts\python.exe -m pip check
```

Expected software version:

```text
0.1.0
```

### 12.6 Display CLI Help

```powershell
.\.venv\Scripts\python.exe -m wetd --help

.\.venv\Scripts\python.exe -m wetd detect --help
```

### 12.7 Offline Event Replay

```powershell
.\.venv\Scripts\python.exe -m wetd replay tests\fixtures
```

Expected collection summary:

```json
{
  "total": 3,
  "accepted": 3,
  "rejected": 0,
  "unsupported": 0
}
```

### 12.8 Single-Event Detection

```powershell
.\.venv\Scripts\python.exe -m wetd detect tests\fixtures --mode baseline
```

### 12.9 Multi-Event Behavioral Correlation

```powershell
.\.venv\Scripts\python.exe -m wetd detect tests\fixtures --mode correlation
```

### 12.10 Comparative Detection

```powershell
.\.venv\Scripts\python.exe -m wetd detect tests\fixtures --mode compare
```

### 12.11 Custom Rule and Configuration Paths

```powershell
.\.venv\Scripts\python.exe -m wetd detect tests\fixtures `
    --mode compare `
    --rules rules\baseline_rules.yaml `
    --config configs\correlation.yaml
```

### 12.12 Export Detection Results

```powershell
.\.venv\Scripts\python.exe -m wetd detect tests\fixtures `
    --mode compare `
    --output results\private\comparison.json
```

The output file is created using exclusive file creation mode.

Existing evidence files are not overwritten automatically.

### 12.13 Synthetic Multi-Indicator Demonstration

```powershell
.\.venv\Scripts\python.exe experiments\compare_detectors.py
```

The demonstration modifies synthetic event objects in memory.

It does not execute malware, launch command interpreters, create
executable files, or establish real network connections.

### Live Collection Notice

The Windows Event Log collection interface has been implemented,
but live Sysmon integration has not yet been validated.

Do not activate the research-specific Sysmon configuration on an
unsupported, unauthorized, or non-isolated production endpoint.

---

## 13. Automated Software Verification

### 13.1 Run the Complete Test Suite

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

### 13.2 Run Coverage Analysis

```powershell
.\.venv\Scripts\python.exe -m pytest `
    --cov=wetd `
    --cov-branch `
    --cov-report=term-missing `
    --cov-fail-under=90
```

### 13.3 Run Static Code Analysis

```powershell
.\.venv\Scripts\python.exe -m ruff check .
```

### 13.4 Verify Dependency Consistency

```powershell
.\.venv\Scripts\python.exe -m pip check
```

### 13.5 Verified Test Distribution

| Test Suite                    | Passed Tests |
| ----------------------------- | -----------: |
| Development Environment       |            5 |
| Sysmon Configuration          |           10 |
| Event Data Models             |           15 |
| XML Parser                    |           29 |
| Telemetry Collector           |           13 |
| Offline Replay                |            9 |
| Rule Loader                   |           12 |
| Baseline Detection Engine     |           16 |
| Behavioral Correlation Engine |           39 |
| Command-Line Interface        |           15 |
| **Total**                     |      **163** |

### 13.6 Verified Module Coverage

| Module                 |   Coverage |
| ---------------------- | ---------: |
| Event Data Models      |       100% |
| XML Parser             |       100% |
| Alert Models           |       100% |
| Baseline Detector      |       100% |
| Offline Replay         |       100% |
| Telemetry Collector    |        98% |
| Integrated CLI         |        98% |
| Behavioral Correlation |        97% |
| Rule Loader            |        86% |
| **Combined Coverage**  | **96.58%** |

Individual module percentages are rounded values from the coverage
report. Combined coverage is calculated using covered executable
lines and branch outcomes.

These verification results correspond to implementation
commit `6e21f12`.

---

## 14. Continuous Integration

The project uses GitHub Actions to independently verify software
behavior and reproducibility.

The continuous integration workflow includes:

1. Repository checkout.
2. Python environment configuration.
3. Installation of locked dependencies.
4. Dependency consistency verification.
5. Static code analysis.
6. Automated testing.
7. Code and branch coverage analysis.
8. Baseline detection verification.
9. Correlation detection verification.
10. Integrated comparative detection.
11. Synthetic multi-indicator demonstration.
12. Verification artifact generation.

### Independent Verification Results

**Verification date:** 10 December 2026

**Implementation commit:** `6e21f12`

**CI run identifier:** `48519749617`

**Workflow status:** Success

**Execution duration:** 1 minute and 20 seconds

| Verification Metric      | Local Environment | Independent CI |
| ------------------------ | ----------------: | -------------: |
| Total Tests              |               163 |            163 |
| Passed Tests             |               163 |            163 |
| Failed Tests             |                 0 |              0 |
| Covered Executable Lines |               516 |            516 |
| Total Executable Lines   |               527 |            527 |
| Covered Branch Outcomes  |               161 |            161 |
| Total Branch Outcomes    |               174 |            174 |
| Line Coverage            |            97.91% |         97.91% |
| Branch Coverage          |            92.53% |         92.53% |
| Combined Coverage        |            96.58% |         96.58% |
| Ruff Static Analysis     |            Passed |         Passed |
| Dependency Consistency   |            Passed |         Passed |

The independent GitHub Actions execution reproduced the local
software verification results.

### Coverage Calculation

```text
Line coverage:
516 / 527 x 100 = 97.91%

Branch coverage:
161 / 174 x 100 = 92.53%

Combined coverage:
(516 + 161) / (527 + 174) x 100 = 96.58%
```

### Verification Evidence

The independent workflow execution is available at:

[Milestone 2 — Independent CI Verification](https://github.com/Amirgz-83/windows-endpoint-threat-detection/actions/runs/48519749617)

The original verification artifacts are retained in the private
research evidence archive.

A Node.js 20 deprecation warning was reported for workflow
dependencies. It did not prevent successful verification.
Affected GitHub Actions versions require review before final release.

Software verification demonstrates implementation behavior under
tested conditions. It does not establish real-world detection accuracy.

Detailed verification report:

[Software Verification Report](docs/software_verification.md)

---

## 15. Functional Demonstration Results

Two functional demonstrations have been completed using synthetic
endpoint telemetry.

### Demonstration A — Original XML Fixtures

| Metric                 | Result |
| ---------------------- | -----: |
| Events Processed       |      3 |
| Accepted Events        |      3 |
| Rejected Events        |      0 |
| Baseline Alerts        |      1 |
| Correlation Alerts     |      0 |
| Alert Volume Reduction |   100% |

Only one independent indicator matched the original synthetic
telemetry.

The minimum distinct indicator threshold was not satisfied,
so no correlated alert was generated.

### Demonstration B — Modified Synthetic Indicators

| Metric                        |    Result |
| ----------------------------- | --------: |
| Events Processed              |         3 |
| Baseline Alerts               |         3 |
| Correlation Alerts            |         1 |
| Alert Volume Reduction        |    66.67% |
| Correlation Evidence Duration | 2 seconds |

The modified synthetic sequence satisfied multiple independent
detection indicators.

The correlation engine associated the first two matching indicators
using endpoint identity, ProcessGuid, and event timestamps.

### Interpretation

These demonstrations confirm functional differences between the
implemented detection methods.

They do not establish:

- Improved real-world detection accuracy.
- Reduced false-positive rate.
- Improved precision or recall.
- Statistical significance.
- Effectiveness against actual malware.
- Production endpoint protection capabilities.

The observed evidence duration is an event timestamp difference,
not a measurement of computational processing latency.

---

## 16. Experimental Research Design

The proposed research methodology compares the two detection
approaches using identical telemetry associated with controlled
benign and simulated suspicious scenarios.

### Experimental Variables

| Variable             | Description                                                           |
| -------------------- | --------------------------------------------------------------------- |
| Independent Variable | Detection method                                                      |
| Method A             | Single-event detection                                                |
| Method B             | Multi-event behavioral correlation                                    |
| Controlled Input     | Identical normalized endpoint telemetry                               |
| Dependent Variables  | Detection effectiveness, latency, resource overhead, and alert volume |

### Proposed Experimental Structure

| Parameter                              | Planned Value |
| -------------------------------------- | ------------: |
| Benign Scenario Families               |             3 |
| Simulated Suspicious Scenario Families |             3 |
| Pilot Runs per Scenario Family         |             5 |
| Held-out Runs per Scenario Family      |            10 |
| Total Pilot Runs                       |            30 |
| Total Held-out Runs                    |            60 |
| Total Planned Scenario Runs            |            90 |

Each recorded scenario run will be evaluated by both detection
methods to support paired comparative analysis.

The experimental design remains subject to final protocol
confirmation before pilot evaluation.

### Experimental Procedure

1. Finalize scenario definitions and ground-truth labeling.
2. Establish an authorized and isolated evaluation environment.
3. Validate telemetry collection or explicitly define offline data sources.
4. Conduct pilot experiments.
5. Select correlation parameters using pilot data only.
6. Freeze detection rules and evaluation parameters.
7. Conduct held-out experimental evaluation.
8. Calculate detection effectiveness and computational metrics.
9. Perform comparative statistical analysis.
10. Document findings and research limitations.

Pilot data will remain separate from held-out evaluation data.

Final evaluation data will not be used to tune detection rules
or select correlation parameters.

### Planned Evaluation Metrics

| Metric                   | Purpose                                            |
| ------------------------ | -------------------------------------------------- |
| True Positives (TP)      | Correctly detected suspicious scenarios            |
| True Negatives (TN)      | Correctly classified benign scenarios              |
| False Positives (FP)     | Benign scenarios incorrectly flagged               |
| False Negatives (FN)     | Suspicious scenarios not detected                  |
| Precision                | Proportion of positive detections that are correct |
| Recall                   | Proportion of suspicious scenarios detected        |
| F1-Score                 | Harmonic mean of precision and recall              |
| False Positive Rate      | Proportion of benign scenarios incorrectly flagged |
| Detection Latency        | Event-time delay until the defined detection point |
| Execution Time           | Computational processing duration                  |
| CPU Time and Utilization | Computational overhead                             |
| Peak RSS                 | Peak process memory consumption                    |
| Alert Volume             | Number of generated security alerts                |

Detection effectiveness will be evaluated using a consistent
scenario-level decision and alert attribution policy.

Undefined metrics, missing telemetry, and incomplete scenario runs
will be handled according to the finalized evaluation protocol.

No final experimental results have been produced at this milestone.

Detailed experimental protocol:

[Experimental Research Design](docs/experimental_design.md)

---

## 17. Research Reproducibility

The project incorporates several measures to support transparent
and reproducible research:

- Version-controlled source code.
- Locked Python dependency versions.
- Declarative detection rule configuration.
- Version-controlled correlation parameters.
- Synthetic XML test fixtures.
- Deterministic offline event replay.
- Independent batch processing.
- Automated unit and integration tests.
- Independent continuous integration.
- Structured JSON detection outputs.
- Recorded software verification evidence.
- Separation of pilot and held-out evaluation data.
- Planned configuration freezing before final evaluation.

Experimental results will be associated with the relevant source
code revision, configuration, dataset, and evaluation environment.

---

## 18. Threat Model and Research Scope

The current prototype investigates selected behavioral indicators
observable through process creation, network connection, and file
creation events.

### In Scope

- Authorized Windows endpoint telemetry.
- Independent event-based detection.
- Temporal behavioral correlation.
- Same-host and same-process indicator association.
- Synthetic and controlled experimental scenarios.
- Comparative detection evaluation.
- Computational resource measurement.

### Out of Scope

- Production-grade endpoint protection.
- Real malware execution.
- Kernel-level threat detection.
- Automated threat containment.
- Automated process termination.
- Live incident response.
- Cross-host attack reconstruction.
- Complete process-tree correlation.
- Real-time streaming detection.
- Claims of comprehensive MITRE ATT&CK coverage.

Detailed threat model:

[Threat Model and Research Scope](docs/threat_model.md)

---

## 19. Research Limitations

The following limitations are explicitly recognized:

- Current functional demonstrations use synthetic telemetry.
- Live Sysmon integration remains unverified.
- The existing development operating system is unsuitable for
  unsupported live security experimentation.
- The detection rule set is intentionally limited.
- Individual behavioral indicators are not necessarily malicious.
- Laboratory-specific predicates may limit external validity.
- Correlation is limited to the same endpoint and ProcessGuid.
- Complete parent-child process relationships are not modeled.
- The current implementation processes offline event batches.
- Continuous real-time monitoring is not implemented.
- Correlation emits at most one alert per process per batch.
- Multiple distinct indicator requirements may reduce recall.
- High software test coverage does not guarantee software security.
- Synthetic functional verification does not establish detection
  effectiveness in real operational environments.
- Formal MITRE ATT&CK mappings require further validation.
- Generalization to other operating systems and endpoint
  environments has not yet been evaluated.

These limitations will be reconsidered and documented throughout
the controlled experimental evaluation.

---

## 20. Ethics and Responsible Use

This project is intended exclusively for defensive cybersecurity
research and educational purposes.

Experiments will use authorized, controlled, and non-destructive
scenarios.

The research does not require the execution of real malware or
unauthorized activity against external systems.

Endpoint telemetry may contain sensitive information, including
usernames, system identifiers, file paths, process command lines,
and network information.

Consequently:

- Raw telemetry will remain in restricted local storage.
- Personally identifiable information will not be published.
- Experimental evidence will be reviewed before distribution.
- Public samples will be synthetic or appropriately sanitized.
- Private configuration and evidence files will remain excluded
  from version control.
- All research claims will be supported by recorded evidence.
- Software verification results will remain distinct from
  experimental detection effectiveness.

---

## 21. Technical Documentation

The following technical and research documents are maintained
within the repository:

| Document                                               | Description                                         |
| ------------------------------------------------------ | --------------------------------------------------- |
| [Research Proposal](docs/research_proposal.md)         | Original research objectives and proposed protocol  |
| [System Architecture](docs/system_architecture.md)     | System components and architectural design          |
| [Threat Model](docs/threat_model.md)                   | Threat assumptions, research scope, and limitations |
| [Detection Methodology](docs/detection_methodology.md) | Detection methods and algorithm design              |
| [Detection Rule Reference](docs/detection_rules.md)    | Baseline and correlation rule definitions           |
| [Experimental Design](docs/experimental_design.md)     | Proposed controlled evaluation methodology          |
| [Software Verification](docs/software_verification.md) | Local and independent verification evidence         |

The original research proposal is retained to preserve the
development history of the research methodology.

---

## 22. Academic Documentation

The accompanying academic documentation is maintained in a
dedicated research archive.

### Academic Research Archive

[Open the Academic Research Archive — Google Drive](https://drive.google.com/drive/folders/1vcCu7sao8M2fW5ifkm5WlCWDy2no5Z76?usp=sharing)

### Archive Structure

```text
Windows Endpoint Security Research/
|
|-- 00_Project_Index/
|-- 01_Research_Proposal/
|-- 02_Literature_Review/
|-- 03_Research_Design/
|-- 04_Experimental_Evidence/
|-- 05_Final_Research_Report/
`-- 06_Academic_Application/
```

The academic archive is intended to contain:

- Original research proposal.
- Literature review and technical references.
- Research methodology.
- System architecture documentation.
- Threat model.
- Experimental research design.
- Software verification records.
- Curated experimental evidence.
- Final academic research report.
- Supporting academic application materials.

The GitHub repository serves as the technical and reproducibility
archive, while Google Drive serves as the academic documentation
archive.

Technical and academic documentation are synchronized at defined
research milestones.

Access remains restricted during development. Reviewed materials
will be made available for academic evaluation when appropriate.

---

## 23. Research Milestones

| Milestone   | Description                                              | Status    |
| ----------- | -------------------------------------------------------- | --------- |
| Milestone 1 | Research Foundation and Repository Initialization        | Completed |
| Milestone 2 | Offline Prototype Implementation and Verification        | Completed |
| Milestone 3 | Controlled Experimental Evaluation and Research Findings | Pending   |
| Milestone 4 | Final Academic Documentation and Public Release          | Pending   |

---

## 24. Future Work

The next research phases will focus on:

- Completing the literature review.
- Finalizing the experimental evaluation framework.
- Designing and documenting controlled scenario families.
- Establishing ground-truth labeling procedures.
- Validating telemetry collection in an approved environment.
- Conducting pilot experiments.
- Selecting and freezing experimental parameters.
- Conducting held-out experimental evaluation.
- Measuring detection effectiveness and resource overhead.
- Performing comparative statistical analysis.
- Generating experimental tables and figures.
- Completing the final academic research report.
- Reviewing research evidence for publication.
- Preparing the final public release.

---

## 25. Author and Repository

**Project Type:** Independent Experimental Cybersecurity Research

**Research Area:** Windows Endpoint Security, Behavioral Analysis,
Threat Detection, and Event Correlation

**GitHub:** [Amirgz-83](https://github.com/Amirgz-83)

**Technical Repository:**

https://github.com/Amirgz-83/windows-endpoint-threat-detection

**Academic Research Archive:**

https://drive.google.com/drive/folders/1vcCu7sao8M2fW5ifkm5WlCWDy2no5Z76?usp=sharing

---

## 26. License

This project is licensed under the MIT License.

The project is provided for defensive cybersecurity research,
educational use, and reproducible experimental evaluation.

---

**Windows Endpoint Threat Detection (WETD)**

Independent Experimental Cybersecurity Research Project

**Current Version:** 0.1.0

**Documentation Milestone:** Milestone 2

**Last Updated:** 10 December 2026
