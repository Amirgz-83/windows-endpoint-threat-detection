# WETD Academic Literature Synthesis

## Document Information

- Project: Windows Endpoint Threat Detection (WETD)
- Research Protocol: WETD-EXP-002
- Document ID: WETD-LIT-001
- Research Stage: Pre-evaluation literature synthesis
- Review Type: Targeted narrative literature review
- Language: English
- Held-out Detection Results: Not observed

## 1. Research Title

Evaluating Lightweight Temporal Event Correlation for
Windows Endpoint Threat Detection: A Controlled
Empirical Study Using DEDALE

## 2. Research Context

Endpoint threat detection systems analyze host-level
telemetry to identify potentially malicious behavior.
Individual security events may provide limited evidence
because similar activities can occur during legitimate
system operation.

Behavioral correlation attempts to improve the
interpretation of security events by combining multiple
observations associated with a common execution context.

Existing research includes information-flow analysis,
causal graphs, sequence learning, provenance-based
detection, and statistical or rule-based approaches.

WETD investigates a deliberately restricted form of
temporal event correlation. Its objective is to quantify
the trade-offs introduced by combining predefined
behavioral indicators rather than introducing a new
general-purpose intrusion detection algorithm.

## 3. Literature Review Method

This document presents a targeted narrative synthesis
of selected academic publications and authoritative
technical documentation.

Sources were selected according to their relevance to:

- Host-based behavioral threat detection.
- Security event correlation.
- Provenance-based intrusion detection.
- Experimental validity in computer security.
- Computational complexity and efficiency.
- Publicly available security evaluation datasets.

The review draws on publication abstracts, bibliographic
records, official project documentation, and research
institution reports.

It does not constitute a systematic literature review
or an exhaustive full-text assessment of the field.

No claim of algorithmic novelty is derived from the
absence of an identical method in the selected sources.

## 4. Behavioral Correlation and Attack Investigation

### 4.1 HOLMES

HOLMES investigates advanced persistent threat
detection through relationships between suspicious
information flows [1].

Its approach motivates the consideration of combined
security evidence instead of treating every suspicious
observation as an independent indication of compromise.

WETD adopts a substantially narrower interpretation
of behavioral correlation.

Its research configuration correlates two distinct
indicator families associated with an identical host
and process identifier within a predefined time window.

Unlike HOLMES, WETD does not reconstruct enterprise-wide
information flows or complete multi-stage attacks.

HOLMES therefore provides conceptual motivation rather
than a directly comparable experimental baseline.

### 4.2 ATLAS

ATLAS investigates attack reconstruction through
sequence learning and relationships derived from
system audit logs [2].

The study illustrates how contextual relationships
among observations can support attack investigation.

WETD does not employ machine learning, causal graph
reconstruction, or attack-story generation.

Instead, it evaluates the incremental effect of a
deterministic temporal correlation condition applied
to a shared set of behavioral indicators.

The distinction is important because the two systems
address different detection and investigation objectives.

## 5. Provenance-Based Intrusion Detection

### 5.1 KAIROS

KAIROS investigates intrusion detection and
investigation using whole-system provenance [4].

The research considers the scope of detection,
generalization to unfamiliar attacks, processing
timeliness, and attack reconstruction.

These dimensions demonstrate that detection accuracy
alone is insufficient to characterize a security
system's practical value.

WETD adopts a restricted evaluation scope focusing on:

- Detection decisions.
- Alert volume.
- Detection latency.
- Computational processing costs.
- Sensitivity to incomplete telemetry.

WETD does not reproduce the provenance representation,
learning architecture, or investigation capabilities
of KAIROS.

### 5.2 Sometimes Simpler is Better

Bilot et al. investigate limitations of contemporary
provenance-based intrusion detection systems using
a unified comparative framework [5].

Their experimental findings demonstrate that greater
architectural complexity does not necessarily produce
better detection performance under the evaluated
conditions.

The study provides motivation for examining whether
restricted detection mechanisms offer useful
trade-offs between effectiveness and computational
cost.

However, its findings cannot be transferred directly
to WETD because the evaluated algorithms, datasets,
representations, and detection objectives differ.

WETD therefore evaluates its own predefined comparison
without assuming that either method will outperform
the other.

## 6. Experimental Methodology in Computer Security

Arp et al. identify methodological weaknesses that
can lead to unrealistic performance estimates in
machine-learning-based security research [3].

Although WETD is not a machine learning system,
several underlying evaluation principles remain
applicable.

These include:

- Separating calibration and evaluation data.
- Avoiding optimization against final evaluation results.
- Documenting data selection procedures.
- Using consistent experimental populations.
- Reporting limitations and potential sources of bias.
- Preserving unfavorable experimental findings.

WETD implements these principles through a predefined
experimental matrix, a retained calibration decision,
fingerprinted input evidence, and configuration freeze
enforcement.

The held-out population was previously inspected for
dataset qualification and annotation consistency.

Consequently, the evaluation should not be described
as completely blind.

However, held-out detector performance was not used
to optimize the research rules before final evaluation.

## 7. DEDALE and RESCOUSSE

### 7.1 Dataset Selection

DEDALE is associated with the RESCOUSSE testbed and
provides security telemetry intended to support the
evaluation of intrusion detection systems [6, 7].

Its combination of system logs and attack annotations
makes it relevant to controlled endpoint detection
research.

WETD uses a selectively acquired subset of Windows
Sysmon telemetry from two client hosts.

The selected event types are:

- Event ID 1: Process creation.
- Event ID 11: File creation.

Network connection events are excluded from the final
research comparison because no corresponding target
events were available in the qualified annotation
population.

### 7.2 Temporal Evaluation Design

The official PIRAT activity report describes an initial
two-week benign period, an eight-day attack period,
and a final six-day period without attacks [8].

WETD uses:

- One selected hour from the initial period for pilot
  calibration.
- Seventeen annotation-containing hours from the
  attack period.
- Eighteen predefined hours from the final period
  for negative-control evaluation.

The negative-control schedule was fixed before
held-out detector evaluation.

However, the attack-period selection was informed by
the availability of target annotations.

The resulting population is therefore enriched for
annotated attack-related observations and should not
be interpreted as a representative operational
population.

### 7.3 Annotation Interpretation

The study distinguishes between two annotation
profiles:

- Strict: class_1.
- Extended: class_1_and_2.

The strict profile is the primary evaluation profile.

The extended profile is used to examine sensitivity
to broader attack-related annotations.

Unlabelled units from the attack-period cohort are
classified as unknown rather than automatically benign.

Negative-control units are classified as assumed
negative according to their documented temporal
context.

Their individual benign status has not been
independently verified.

## 8. Technical Foundations

### 8.1 Sysmon Telemetry

Microsoft Sysmon provides detailed system activity
telemetry, including process creation and file
creation records [9].

WETD normalizes supported events into a common
representation containing timestamps, host identity,
process identity, event identity, and event-specific
attributes.

The study uses offline replay rather than live
endpoint monitoring.

Consequently, it does not evaluate collection
overhead, real-time ingestion latency, or operational
endpoint protection effectiveness.

### 8.2 Behavioral Indicators

The research rules are informed by documented
behavioral techniques and event semantics [9, 10].

The selected indicator families concern:

- Execution of command or script interpreters.
- Creation of executable or script files in selected
  filesystem locations.

These are deliberately broad research heuristics.

Neither indicator alone establishes malicious intent.

The custom rules are not presented as official
MITRE ATT&CK detection rules or independently
validated production security signatures.

### 8.3 Temporal Correlation

Sigma correlation documentation provides a technical
reference for combining event matches under temporal
conditions [11].

WETD implements its own restricted correlation
mechanism rather than a complete Sigma-compatible
correlation engine.

The research configuration requires two distinct
indicator families within a predefined time window.

Both indicators must belong to the same host and
process identity within one observed process-hour.

## 9. Research Positioning

The selected literature provides motivation for
behavioral correlation, controlled security evaluation,
and comparative analysis of detection complexity.

WETD does not claim that temporal correlation is
a novel detection principle.

Its research contribution is a documented empirical
comparison of two restricted detection methods under
controlled experimental conditions.

The comparison isolates the introduction of a
temporal correlation condition while preserving:

- Input telemetry.
- Baseline indicator definitions.
- Evaluation unit identities.
- Ground truth annotations.
- Experimental population.
- Attribution boundaries.

The study is therefore positioned as a focused
experimental investigation rather than a new
state-of-the-art intrusion detection architecture.

## 10. Research Questions

### RQ1

How does temporal event correlation affect the
false-positive rate on assumed-negative
observed process-hours?

### RQ2

What trade-offs arise between precision, recall,
F1-score, and other detection metrics when
temporal correlation is introduced?

### RQ3

How sensitive are correlation-based detection
decisions to changes in the temporal window?

### RQ4

How sensitive are both detection methods to
simulated telemetry loss?

### RQ5

What computational and detection-latency costs
are associated with temporal correlation?

## 11. Experimental Design Implications

### 11.1 Controlled Comparison

Both detection methods use identical baseline
indicator definitions.

The multi-event method introduces additional
correlation requirements.

Under this architecture, correlation-positive
units must also be baseline-positive units.

Therefore, the correlation mechanism cannot
increase recall relative to the baseline on the
same evaluation population.

It also cannot increase the false-positive rate
under identical attribution and annotation
conditions.

The empirical objective is to quantify these
trade-offs rather than demonstrate an
unconstrained improvement in detection accuracy.

### 11.2 Evaluation Unit

The evaluation unit is an observed process-hour
(OPHU).

It represents observed telemetry associated with
a host, process identifier, cohort, and source
hour.

It does not necessarily represent a complete
process lifetime or an independent attack sample.

Correlation state is restricted to the boundaries
of each observed process-hour.

### 11.3 Calibration

The pilot contains 286 observed process-hours
and 14,087 supported events.

The initial predefined rules produced:

- 948 baseline alerts.
- 55 baseline-positive units.
- Zero correlation alerts.

No pilot unit contained both indicator families.

These findings were reproduced without changing
the detection rules.

Because the pilot does not provide verified
positive units, recall-based calibration was
not possible.

The absence of correlation alerts does not
establish superior detection effectiveness.

The initial research configuration was retained
before held-out detector evaluation.

### 11.4 Temporal Sensitivity

The primary correlation window is 30 seconds.

Additional windows of 5, 15, 60, and 120 seconds
are evaluated using identical original telemetry.

Baseline decisions should remain unchanged
across these configurations.

Increasing the correlation window should not
remove previously detected correlation-positive
units under the predefined detection model.

### 11.5 Telemetry Robustness

Telemetry loss is simulated using uniform
sampling without replacement.

Removal levels are 0, 5, 10, 20, 30, and 50
percent of the original event population.

Ten predefined random seeds are used for each
nonzero removal level.

The same retained event subset is supplied to
both detection methods.

Original evaluation units and annotations remain
unchanged even when all events associated with
a unit are removed.

This model provides a controlled robustness
experiment rather than a comprehensive model
of operational telemetry failure.

### 11.6 Computational Evaluation

Computational measurements are collected from
twenty sequential Python worker processes
organized into ten counterbalanced pairs.

Each worker processes the complete held-out
telemetry population once.

The benchmark records wall-clock time, CPU time,
memory measurements, and processing throughput.

Dataset loading and ground truth scoring are
excluded from the timed detector execution scope.

Peak resident memory includes the worker's
complete memory footprint.

It must not be interpreted as the memory
allocation of the detection algorithm alone.

## 12. Threats to Validity

### 12.1 Internal Validity

Potential limitations include:

- Broad heuristic indicator definitions.
- Incomplete telemetry coverage.
- Dataset annotation uncertainty.
- Duplicate source event identities.
- Hour-boundary restrictions.
- Runtime measurement variability.

Mitigations include deterministic deduplication,
fingerprinted input evidence, validated evaluation
models, paired execution, and reproducible
experimental configurations.

### 12.2 External Validity

The study uses two Windows hosts from one
experimental dataset.

The available annotated observations relate to
one documented attack campaign.

Results cannot establish general effectiveness
across unrelated organizations, attack campaigns,
operating systems, or endpoint workloads.

### 12.3 Construct Validity

An observed process-hour is a restricted
representation of process behavior.

A positive detection decision within an annotated
unit does not prove that the matched event itself
is malicious.

The first labelled event is not independently
verified as the actual beginning of an attack.

The assumed-negative control population does not
provide independently verified benign labels for
every individual unit.

### 12.4 Statistical Conclusion Validity

Evaluation units may be dependent because they
share hosts, processes, activity patterns, and
attack contexts.

The study does not assume independent and
identically distributed evaluation observations.

Analysis emphasizes descriptive paired effects,
cohort-specific metrics, stratification, seed
variability, and benchmark repeatability.

Population confidence intervals and formal
significance claims are not planned.

### 12.5 Selection and Prevalence Bias

Attack-period hours were selected according to
the availability of target annotations.

The resulting class distribution is not an
estimate of operational attack prevalence.

Precision and related prevalence-dependent
metrics must be interpreted conditionally on
the selected evaluation cohorts.

## 13. Research Integrity Statement

The detection rules, correlation thresholds,
evaluation populations, annotation profiles,
experimental configurations, and analysis
policies are defined before held-out detector
evaluation.

Unfavorable results, including the possibility
of zero correlation recall, remain valid
experimental outcomes.

No parameter changes will be justified solely
by a desire to improve the final reported
performance.

Any subsequent exploratory investigation must
be documented separately from the predefined
primary experimental comparison.

## 14. Literature Review Limitations

This review is targeted rather than systematic.

It does not establish exhaustive coverage of
all contemporary endpoint detection research.

The selected publications are used to motivate
the research design and delimit the study's
claims.

The study does not directly reproduce or
benchmark the systems described in the selected
academic publications.

Reported performance metrics from unrelated
studies are not used as directly comparable
WETD baselines.

## References

[1] S. M. Milajerdi, R. Gjomemo, B. Eshete,
R. Sekar, and V. N. Venkatakrishnan.
HOLMES: Real-Time APT Detection through
Correlation of Suspicious Information Flows.
IEEE Symposium on Security and Privacy, 2019.
https://ieeexplore.ieee.org/document/8835390/

[2] A. Alsaheel et al.
ATLAS: A Sequence-based Learning Approach
for Attack Investigation.
30th USENIX Security Symposium, 2021.
https://www.usenix.org/conference/usenixsecurity21/presentation/alsaheel

[3] D. Arp et al.
Dos and Don'ts of Machine Learning in
Computer Security.
31st USENIX Security Symposium, 2022.
https://www.usenix.org/conference/usenixsecurity22/presentation/arp

[4] Z. Cheng et al.
KAIROS: Practical Intrusion Detection and
Investigation using Whole-system Provenance.
IEEE Symposium on Security and Privacy, 2024.
https://doi.org/10.1109/SP54263.2024.00005

[5] T. Bilot et al.
Sometimes Simpler is Better: A Comprehensive
Analysis of State-of-the-Art Provenance-Based
Intrusion Detection Systems.
34th USENIX Security Symposium, 2025.
https://www.usenix.org/conference/usenixsecurity25/presentation/bilot

[6] M. Lanvin and F. Majorczyk.
Get Out of DEDALE with RESCOUSSE:
A New Dataset and Testbed for Evaluating
the Detection of APT Attacks Among
Network and System Logs.
Computer Security: ESORICS 2025 International Workshops.
Lecture Notes in Computer Science, Springer, 2026.
https://doi.org/10.1007/978-3-032-16092-8_1

[7] M. Lanvin and F. Majorczyk.
DEDALE: Dataset for Evaluating Detection
of APT among Logs and Events.
Recherche Data Gouv, 2026.
https://doi.org/10.57745/Y5JLDG

[8] Inria PIRAT Research Team.
Annual Activity Report 2025.
Section: DEDALE: a New Dataset and Testbed
for Evaluating the Detection of APT Attacks
among Network and System Logs.
https://radar.inria.fr/report/2025/pirat/index.html

[9] Microsoft.
Sysmon - Windows Sysinternals.
https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon

[10] MITRE ATT&CK.
Command and Scripting Interpreter (T1059).
https://attack.mitre.org/techniques/T1059/

[11] SigmaHQ.
Sigma Correlation Rules Specification.
https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html

## Document Status

Targeted pre-evaluation literature synthesis.

This document does not authorize held-out
execution and does not constitute the final
research report.
