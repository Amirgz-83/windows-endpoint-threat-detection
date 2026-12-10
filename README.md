# Windows Endpoint Threat Detection Using Behavioral Analysis and Event Correlation

**Independent Experimental Research Project — Cybersecurity**

## Overview

This project investigates the effectiveness of behavioral analysis and multi-event correlation for Windows endpoint threat detection using Microsoft Sysmon telemetry.

The research focuses on comparing conventional single-event detection with correlation-based detection under controlled and reproducible experimental conditions.

## Research Objectives

- Design a modular Windows endpoint threat detection system.
- Implement single-event and multi-event detection approaches.
- Investigate detection effectiveness and false-positive behavior.
- Evaluate detection latency and computational overhead.
- Establish a reproducible experimental methodology.

## Research Questions

- **RQ1:** Does multi-event correlation improve detection effectiveness compared with single-event detection?
- **RQ2:** Can behavioral event correlation reduce false-positive alerts during benign Windows activities?
- **RQ3:** What computational overhead and detection latency are introduced by event correlation?

## Technology Stack

- Python
- Microsoft Sysmon
- Windows Event Logs
- YAML
- Pytest
- GitHub Actions
- MITRE ATT&CK

## Research Environment

| Component | Specification |
|---|---|
| Operating System | Windows 10 |
| Processor | Intel Core i5-9400F |
| Memory | 16 GB RAM |
| Telemetry Source | Microsoft Sysmon |

## Research Methodology

The study compares two detection approaches using identical telemetry collected from controlled benign and simulated suspicious scenarios.

The evaluation will consider precision, recall, F1-score, false-positive rate, detection latency, CPU utilization, and memory consumption.

## Project Status

**Phase 01 — Research and Repository Initialization**

The project is currently under development. Experimental results and performance claims will be published only after the evaluation phase has been completed.

## Ethics and Responsible Use

This project is intended exclusively for defensive cybersecurity research and educational purposes. Experiments will use authorized, controlled, and non-destructive scenarios.

Sensitive endpoint telemetry and personally identifiable information will not be included in the public repository.
## Academic Documentation

The accompanying academic documentation is maintained in a dedicated research archive, providing access to the research proposal, literature review, experimental methodology, evaluation evidence, and final research report.

[Academic Research Archive — Google Drive](https://drive.google.com/drive/folders/1vcCu7sao8M2fW5ifkm5WlCWDy2no5Z76?usp=sharing)

### Research Protocol

- [Research Proposal and Experimental Protocol](docs/research_proposal.md)

The GitHub repository serves as the technical and reproducibility archive, while Google Drive serves as the academic documentation archive.
## License

This project is licensed under the MIT License.
