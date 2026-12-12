# Experimental Evaluation Methodology

**Project:** Windows Endpoint Threat Detection (WETD)
**Document ID:** WETD-METHOD-001
**Research Milestone:** Milestone 3
**Evaluation Protocol:** WETD-EXP-002
**Document Version:** 1.1
**Status:** Completed experimental evaluation

---

## 1. Research Title

**Evaluating Lightweight Temporal Event Correlation for Windows
Endpoint Threat Detection: A Controlled Empirical Study Using DEDALE**

---

## 2. Research Purpose

This study investigates the detection effectiveness, false-positive
behavior, temporal sensitivity, telemetry-loss sensitivity, and
computational costs of lightweight temporal event correlation
compared with single-event detection.

Both detection methods operate on identical normalized Windows
endpoint telemetry and share the same behavioral indicators.

The study does not assume that temporal correlation necessarily
improves detection effectiveness.

Instead, it evaluates the empirical trade-off between requiring
additional behavioral evidence and preserving detection coverage.

WETD is an experimental research prototype rather than a
production-grade Endpoint Detection and Response system.

---

## 3. Final Research Questions

The final research questions supersede the preliminary questions
described in the original research proposal.

### RQ1 — False-Positive Reduction

To what extent does temporal event correlation reduce false-positive
detections relative to single-event detection within the selected
negative-control population?

### RQ2 — Detection Effectiveness Trade-off

How does requiring multiple behavioral indicators affect precision,
recall, F1-score, and alert volume compared with single-event detection?

### RQ3 — Temporal Window Sensitivity

How sensitive are correlation-based detection decisions to changes
in the temporal correlation window?

### RQ4 — Telemetry Loss Sensitivity

How sensitive are both detection methods to simulated random
telemetry loss?

### RQ5 — Computational Cost and Detection Latency

What computational costs and event-time detection delays are
associated with lightweight temporal event correlation compared
with single-event detection?

---

## 4. Experimental Design

The research uses a controlled paired comparative design.

The two detection methods are evaluated on the same observed
process-hour units and the same retained telemetry within each
experimental configuration.

This design controls differences in input data when comparing
the implemented detection approaches.

It does not establish statistical independence between evaluation
units, endpoints, or repeated experimental observations.

### 4.1 Independent Variables

The predefined experimental factors are:

- Detection method.
- Temporal correlation window.
- Simulated telemetry loss percentage.
- Telemetry loss random seed.
- Ground-truth profile used for scoring.

Ground-truth profile changes affect outcome classification rather
than detector input or decision generation.

### 4.2 Dependent Variables

The measured outcomes include:

- True-positive count.
- True-negative count.
- False-positive count.
- False-negative count.
- Precision.
- Recall.
- Specificity.
- F1-score.
- False-positive rate.
- False-negative rate.
- Accuracy.
- Balanced accuracy.
- Matthews correlation coefficient.
- Alert volume.
- Event-time detection delay.
- Label-relative detection offset.
- Wall-clock execution time.
- CPU execution time.
- Process memory consumption.
- Event processing throughput.

### 4.3 Controlled Conditions

The comparison preserves the following conditions where applicable:

- Qualified dataset population.
- Evaluation unit identities.
- Behavioral detection indicators.
- Ground-truth definitions.
- Event normalization procedure.
- Deduplication policy.
- Alert attribution policy.
- Hardware and software environment.
- Retained telemetry within each paired experiment.

Only the factors specified by the predefined experiment
configuration are varied.

---

## 5. Evaluation Population

The study uses a qualified subset of DEDALE Windows Sysmon telemetry.

The held-out population consists of:

| Property                       |   Count |
| ------------------------------ | ------: |
| Windows endpoints              |       2 |
| Qualified unique events        | 359,599 |
| Observed process-hour units    |  11,755 |
| Attack-period units            |   6,066 |
| Assumed-negative control units |   5,689 |

The selected event families are:

- Sysmon Event ID 1: Process Creation.
- Sysmon Event ID 11: File Creation.

Although WETD supports network connection events, Sysmon Event ID 3
is outside the final DEDALE evaluation scope.

Detailed acquisition, qualification, normalization, deduplication,
and ground-truth alignment procedures are documented separately.

See [Dataset Qualification](dataset_qualification.md).

---

## 6. Evaluation Unit and Processing Boundaries

The evaluation unit is the observed process-hour unit (OPHU).

An OPHU groups qualified events according to:

- Evaluation cohort.
- Normalized endpoint identity.
- Process GUID.
- UTC source hour.

Each unit represents observed activity within a half-open
one-hour interval.

Events are processed chronologically within the unit.

Correlation state is initialized independently for every unit.

Consequently, correlation does not extend across:

- Different endpoints.
- Different process GUIDs.
- Different source-hour intervals.
- Different evaluation cohorts.

The evaluation unit is not a complete process lifetime,
complete attack scenario, or independent attack campaign.

---

## 7. Compared Detection Methods

### 7.1 Method A — Single-Event Baseline

The baseline detector evaluates individual normalized events
against declarative behavioral rules.

An alert is generated whenever an event satisfies the event
type and all required conditions of a detection rule.

Each event is evaluated independently.

The detector does not require evidence from additional events
before producing an alert.

At the OPHU level, a unit is predicted positive when at least
one baseline alert is attributed to that unit.

### 7.2 Method B — Temporal Event Correlation

The correlation detector uses the same underlying behavioral
indicators as the baseline.

It associates matching indicators according to endpoint identity,
process GUID, and a predefined temporal window.

A correlated alert requires both distinct research indicators
to occur within the configured temporal window.

No fixed ordering between the two indicators is required.

The temporal window boundary is inclusive.

Repeated matches of the same indicator do not independently
satisfy the distinct-indicator threshold.

The correlation detector emits at most one correlated alert
for each evaluated process-hour unit.

At the OPHU level, a unit is predicted positive when the
correlation detector produces a qualifying alert.

### 7.3 Structural Relationship Between Methods

The correlation method imposes additional requirements on
indicators already available to the baseline detector.

For identical input telemetry:

P(correlation) is a subset of P(baseline).

Here, P represents the set of evaluation units predicted positive.

Under the adopted unit-level attribution policy, correlation
cannot introduce a positive unit that the baseline did not
already predict positive.

Consequently, relative to the baseline:

- True-positive count cannot increase.
- False-positive count cannot increase.
- Recall cannot increase.
- False-positive rate cannot increase.

These relationships follow from the detector design rather
than representing independently discovered empirical effects.

The scientific question is therefore the magnitude and practical
importance of the resulting detection trade-off.

Precision and F1-score are not guaranteed to improve merely
because the number of positive predictions decreases.

---

## 8. Research-Specific Detection Rules

The final DEDALE research rules are separate from the laboratory
rules used during initial prototype verification.

### 8.1 Process Execution Indicator

**Rule ID:** WETD-R001

**Event family:** Sysmon Event ID 1

The rule matches the following executable image suffixes:

- `\cmd.exe`
- `\powershell.exe`
- `\pwsh.exe`
- `\wscript.exe`
- `\cscript.exe`

The implementation matches the corresponding Windows path
suffixes using case-insensitive comparison.

This indicator describes selected command and script interpreter
execution.

Such execution is not inherently malicious.

### 8.2 File Creation Indicator

**Rule ID:** WETD-R002

**Event family:** Sysmon Event ID 11

The rule requires both a selected directory-path substring
and a selected filename extension.

Selected directory-path substrings:

- `\appdata\local\temp\`
- `\windows\temp\`
- `\downloads\`
- `\appdata\roaming\`

Selected filename extensions:

- .exe
- .dll
- .ps1
- .bat
- .cmd
- .vbs
- .js

This indicator describes selected executable and script-related
file creation activity in user-associated or temporary locations.
Path matching does not verify effective write permissions, and a
filename extension does not establish executable file content.

It is a behavioral indicator rather than verified evidence of
malicious file creation.

### 8.3 Correlation Configuration

| Parameter                          | Value                     |
| ---------------------------------- | ------------------------- |
| Correlation rule                   | WETD-RC001                |
| Required indicator families        | WETD-R001 and WETD-R002   |
| Minimum distinct indicators        | 2                         |
| Primary temporal window            | 30 seconds                |
| Fixed indicator ordering           | Not required              |
| Identity association               | Endpoint and Process GUID |
| Processing boundary                | Observed process-hour     |
| Maximum correlated alerts per unit | 1                         |

The two indicator rules apply to different event families.

Consequently, satisfying both indicators requires evidence
from distinct source events.

### 8.4 Configuration References

- [Research Rules](../../rules/dedale_research_rules.yaml)
- [Correlation Configuration](../../configs/dedale_correlation.yaml)
- [Research Rule Rationale](../../experiments/dedale_ruleset_rationale.json)

---

## 9. Ground-Truth Profiles

Two ground-truth definitions are used.

### 9.1 Strict Profile

The strict profile uses the qualified Class 1 target-event labels.

It is the primary ground-truth definition.

### 9.2 Extended Profile

The extended profile uses the qualified combined Class 1 and
Class 2 target-event labels.

It is used to assess sensitivity to the ground-truth definition.
Class 2 includes attack-related activity that is not necessarily
inherently malicious.

### 9.3 Unit-Level Classification

A unit belongs to one of three categories:

- Positive.
- Assumed negative.
- Unknown.

An attack-period unit is positive if it contains at least one
qualified event belonging to the selected ground-truth profile.

A nonempty unit from the predefined temporal negative-control
cohort is classified as assumed negative.

Individual benign status is not independently verified.

Attack-period units without matching labels remain unknown.

Unknown units contribute to alert-volume measurements but
are excluded from binary classification metrics.

### 9.4 Ground-Truth Accounting

| Property                     | Strict | Extended |
| ---------------------------- | -----: | -------: |
| Positive units               |     94 |      131 |
| Assumed-negative units       |  5,689 |    5,689 |
| Unknown units                |  5,972 |    5,935 |
| Binary evaluation units      |  5,783 |    5,820 |
| Complete held-out population | 11,755 |   11,755 |

Both profiles reuse the same detector predictions.

The extended profile does not require the detection engines
to be executed again.

---

## 10. Pilot Evaluation and Calibration

The pilot population was separated from the final held-out
evaluation population.

It contains:

- 14,087 qualified events.
- 286 observed process-hour units.
- Telemetry from one selected source hour.

The pilot was used to verify research-rule behavior and the
comparative evaluation pipeline.

The observed pilot results were:

| Property                   | Result |
| -------------------------- | -----: |
| Baseline alerts            |    948 |
| Baseline-positive units    |     55 |
| Correlation alerts         |      0 |
| Correlation-positive units |      0 |

No pilot unit contained both indicator families (14 process-only,
41 file-only, 231 with neither indicator). Positive recall-based
calibration was unavailable. The predefined research rules and
primary 30-second correlation window were retained following
pilot evaluation; the window is not an empirically established optimum.

No parameter optimization was performed after observing the
held-out detector outcomes.

The pilot units were not individually verified benign.
Pilot alert counts therefore do not establish a pilot
false-positive rate.

Earlier dataset qualification included label inventories and
aggregate temporal inspection of selected labelled process groups.

The held-out detector results were not used for parameter
selection, but the dataset cannot be described as entirely
unseen before final evaluation.

The calibration decision is retained as a version-controlled
research record.

See [Calibration Decision](../../experiments/dedale_calibration_decision.json).

---

## 11. Configuration Freeze

Before the final held-out detection experiments, the evaluation
configuration was bound to a specific Git revision and registered
input fingerprints.

**Freeze ID:** WETD-FREEZE-002

**Experimental Git revision:**

ac6c71477afc5bf35fc7cfd6680cacc754104060

**Experimental Git tag:**

wetd-experiment-v1.0

**Configuration Freeze SHA-256:**

58a6322d8ca7024236e0941bfe01243e5b65556ca576b70b776ecd95d2e774b7

The freeze binds the registered experimental implementation,
dataset artifacts, configurations, protocol, and prerequisite
research evidence.

The original freeze is retained as historical execution evidence.

Later documentation changes do not replace the experimental
revision.

A separately registered Windows compatibility adapter was
required for the computational benchmark.

That correction did not modify the original detection
configuration or previously completed detection experiments.

The adapter and its authorization are additional components
of the benchmark execution provenance.

---

The protocol (revision 2), matrix, calibration decision, negative-control
plan and ruleset rationale are preserved pre-execution snapshots. Fields
such as `final_design_pending_freeze`, `configuration_frozen: false` and
`approved_for_final_evaluation: false` describe their creation stage,
not the later execution status. The subsequent internal research
authorization, accepted freeze, receipts and consolidated report record
the later state. Historical files are not retroactively edited.

---

## 12. Predefined Experiment Matrix

Six experimental components were defined.

| Experiment | Objective                   | Additional detector configurations |
| ---------- | --------------------------- | ---------------------------------: |
| EXP-01     | Primary paired comparison   |                                  1 |
| EXP-02     | Temporal window sensitivity |                                  4 |
| EXP-03     | Telemetry loss sensitivity  |                                 50 |
| EXP-04     | Ground-truth sensitivity    |                                  0 |
| EXP-05     | Stratified analysis         |                                  0 |
| EXP-06 | Computational benchmark | 0 (20 separate benchmark workers) |

The complete detection matrix contains 55 configurations.

EXP-04 and EXP-05 reuse predictions from EXP-01.

The computational benchmark is accounted for separately from
the detection configuration matrix.

See [Experiment Matrix](../../experiments/dedale_experiment_matrix.json).

---

## 13. EXP-01 — Primary Paired Comparison

The primary comparison evaluates the complete held-out population
under the following conditions:

| Parameter             | Value               |
| --------------------- | ------------------- |
| Configuration ID      | EXP-01-W030-L000    |
| Correlation window    | 30 seconds          |
| Telemetry loss        | 0 percent           |
| Evaluation units      | 11,755              |
| Input events          | 359,599             |
| Ground-truth profiles | Strict and extended |

Both detection methods receive identical qualified telemetry.

Unit-level predictions, alert counts, confusion matrices,
and event-time latency measurements are recorded.

The primary configuration provides the reference for the
subsequent sensitivity analyses.

---

## 14. EXP-02 — Temporal Window Sensitivity

The evaluated correlation windows are:

- 5 seconds.
- 15 seconds.
- 30 seconds.
- 60 seconds.
- 120 seconds.

The primary 30-second configuration is reused rather than
executed again.

Four additional detection configurations are executed.

The dataset, ground-truth profiles, research rules, and
evaluation units remain unchanged.

Baseline decisions are expected to remain invariant because
the baseline does not use a temporal correlation window.

For the evaluated correlation design, positive predictions
under a shorter window must remain positive under a larger
window when the input telemetry is unchanged.

This monotonic relationship concerns binary decisions.
It does not require identical alert timestamps.

The analysis checks decision-set consistency rather than
relying exclusively on equality of aggregate metrics.

---

## 15. EXP-03 — Telemetry Loss Sensitivity

Telemetry degradation is simulated through uniform random
event removal without replacement.

The removal population consists of the complete qualified
held-out event inventory.

The removal identity is `(computer_casefold, record_id)`. Event
identities are sorted in ascending order by these fields before
sampling with `random.Random(seed).sample` in Python 3.12.2.
This removal identity is distinct from the earlier qualification
deduplication identity, which also includes the event channel.

### 15.1 Loss Percentages

| Loss level | Removed events | Retained events |
| ---------: | -------------: | --------------: |
|         0% |              0 |         359,599 |
|         5% |         17,979 |         341,620 |
|        10% |         35,959 |         323,640 |
|        20% |         71,919 |         287,680 |
|        30% |        107,879 |         251,720 |
|        50% |        179,799 |         179,800 |

The number of removed events is calculated as:

N_removed = floor(N_original \* loss_percentage / 100)

### 15.2 Predefined Random Seeds

42, 73, 101, 137, 211, 307, 401, 503, 601, 701

Each nonzero loss percentage is evaluated using all ten seeds.

This produces 50 additional paired detection configurations.

The zero-loss reference reuses the primary experiment once.
It is not represented as ten independently repeated observations.

### 15.3 Shared Removal Masks

Both detectors receive the same retained events within each
loss configuration.

The removal mask is generated without using ground-truth labels
or detector outcomes.

The event population and removed event identities are associated
with recorded fingerprints.

### 15.4 Evaluation Unit Preservation

Original evaluation unit identities and labels remain unchanged
after event removal.

Units whose complete telemetry is removed remain members of the
evaluation population.

Such units cannot produce a detector alert.

This policy avoids artificially improving recall by excluding
positive units that lose all their observable evidence.

### 15.5 Decision Consistency

For the selected rules and correlation design, deleting events
cannot introduce new positive detection decisions relative
to the corresponding full-telemetry reference.

The correlation-positive set must also remain a subset of
the baseline-positive set within each loss configuration.

Removal masks across different loss percentages are not
required to be nested.

Therefore, individual seed outcomes are not assumed to be
monotonic across loss levels.

### 15.6 Statistical Aggregation

For each nonzero loss level, results are summarized across the
ten predefined seeds using:

- Minimum.
- Maximum.
- Median.
- First quartile.
- Third quartile.
- Interquartile range.

Quartiles use the inclusive calculation method.

Undefined metrics are excluded from numerical aggregation,
while the number of undefined observations is retained.

Paired method differences are calculated before aggregation.

Seed-related dispersion is descriptive and is not interpreted
as a population confidence interval.

### 15.7 Interpretation Boundary

Uniform random event loss is one controlled degradation model.

It does not represent every operational telemetry-loss mechanism,
such as provider failure, burst loss, selective event suppression,
or endpoint disconnection.

---

## 16. EXP-04 — Ground-Truth Sensitivity

Ground-truth sensitivity is assessed by rescoring the same primary
detector predictions under the strict and extended profiles.

Detector execution and telemetry input remain unchanged.

This analysis isolates differences associated with the selected
ground-truth definition.

It does not establish that either label profile provides complete
knowledge of all malicious activity.

---

## 17. EXP-05 — Stratified Analysis

Primary experiment outcomes are grouped using four predefined
stratification dimensions:

1. Endpoint identity.
2. UTC calendar date.
3. UTC source hour.
4. Weekday versus weekend.

Each dimension partitions the same underlying population.

Per-stratum results include applicable confusion-matrix counts,
detection metrics, and alert-volume measurements.

A metric remains undefined when its denominator is zero.

Strata without positive units cannot provide recall estimates.

Strata without assumed-negative units cannot provide
false-positive rate estimates.

Calendar date and cohort membership are confounded by the
sampling design.

Endpoint coverage and class composition also vary across strata.

The analysis is descriptive and does not establish independent
causal effects of time, date, or endpoint identity.

---

## 18. Detection Effectiveness Metrics

Binary classification metrics are calculated only for positive
and assumed-negative evaluation units.

### 18.1 Confusion Matrix

| Outcome | Definition                               |
| ------- | ---------------------------------------- |
| TP      | Positive unit predicted positive         |
| TN      | Assumed-negative unit predicted negative |
| FP      | Assumed-negative unit predicted positive |
| FN      | Positive unit predicted negative         |

The FP and TN definitions depend on the assumed-negative
control policy rather than independently verified benign status.

### 18.2 Metric Definitions

Precision:

TP / (TP + FP)

Recall:

TP / (TP + FN)

Specificity:

TN / (TN + FP)

False-positive rate:

FP / (FP + TN)

False-negative rate:

FN / (FN + TP)

Accuracy:

(TP + TN) / (TP + TN + FP + FN)

F1-score:

2 _ TP / (2 _ TP + FP + FN)

Balanced accuracy:

(Recall + Specificity) / 2

Matthews correlation coefficient:

(TP _ TN - FP _ FN) /
sqrt((TP + FP) _ (TP + FN) _ (TN + FP) \* (TN + FN))

Metrics with zero denominators are represented as undefined.

Undefined values are not automatically replaced by zero.

### 18.3 Cohort-Conditional Interpretation

The selected positive and assumed-negative populations are not
representative of general enterprise class prevalence.

Reported precision, accuracy, and related metrics must therefore
be interpreted within the selected evaluation cohorts.

---

## 19. Alert Attribution and Paired Effects

Each detector prediction is attributed to the corresponding
observed process-hour unit.

A positive unit may contain both labelled and unlabelled events.

An alert attributed to a positive unit is not necessarily a
direct match to a labelled source event.

The unit-level classification does not establish that every
alert identifies the specific malicious action.

The paired comparison measures:

- False positives removed by correlation.
- True positives lost by correlation.
- Absolute false-positive rate reduction.
- Absolute recall reduction.
- Relative false-positive count reduction.
- Relative true-positive count reduction.
- Precision change.
- F1-score change.
- Matthews correlation coefficient change.
- Alert-volume reduction.

False-positive count reduction is calculated as:

(FP_baseline - FP_correlation) / FP_baseline \* 100

Relative reductions remain undefined when the reference
denominator is zero.

Alert volume includes alerts from unknown units.

Unit-level positive predictions and individual alert counts
are reported separately.

---

## 20. Detection Latency

Detection latency is evaluated using event timestamps rather
than computational execution time.

### 20.1 Observed Detection Delay

Detection delay is defined as:

First detection timestamp - First observed event timestamp

For the primary full-telemetry analysis, the reference is the first
qualified event in the evaluation unit. No event-time latency
conclusion under simulated loss is drawn in the published results.

### 20.2 Label-Relative Detection Offset

For detected positive units, the signed offset is defined as:

First detection timestamp - First labelled event timestamp

A negative offset indicates that the attributed alert precedes
the first labelled event.

A zero offset indicates equal timestamps.

A positive offset indicates a later detection timestamp.

The first labelled event is not independently established as
the true beginning of an attack.

### 20.3 Missing Detection Latency

Units that do not produce a qualifying alert have undefined
detection latency.

Missing detection latency is not represented as zero seconds.

Latency summaries are conditional on successful detection.

### 20.4 Paired Detection Latency

Direct latency comparison between the two methods is restricted
to positive units detected by both methods.

Additional correlation delay is calculated as:

Correlation detection delay - Baseline detection delay

If no common detected positive units exist, the paired latency
comparison is unavailable.

---

## 21. EXP-06 — Computational Benchmark

The computational benchmark compares detector processing costs
under the primary full-telemetry configuration.

### 21.1 Workload

| Parameter                      | Value      |
| ------------------------------ | ---------- |
| Evaluation units per worker    | 11,755     |
| Events per worker              | 359,599    |
| Correlation window             | 30 seconds |
| Telemetry loss                 | 0 percent  |
| Benchmark pairs                | 10         |
| Baseline workers               | 10         |
| Correlation workers            | 10         |
| Total worker processes         | 20         |
| Workload iterations per worker | 1          |

The pilot population is excluded from the benchmark.

Each worker processes the same complete held-out population.

### 21.2 Process Isolation

Every benchmark worker is executed in a separate Python process.

Workers are launched sequentially rather than concurrently.

The benchmark validates worker identity, workload accounting,
configuration provenance, and expected alert counts.

A Windows virtual-environment compatibility adapter validates
the actual launcher and worker process hierarchy.

### 21.3 Counterbalanced Execution

The method order alternates across ten paired repetitions.

| Pair category       | First method | Second method |
| ------------------- | ------------ | ------------- |
| Odd-numbered pairs  | Baseline     | Correlation   |
| Even-numbered pairs | Correlation  | Baseline      |

Each method executes first in five pairs.

Counterbalancing reduces systematic execution-order imbalance
but does not eliminate all operating-system and hardware noise.

### 21.4 Measurement Boundaries

The timed workload includes:

- Detection-rule evaluation.
- Per-unit detector state initialization.
- Temporal correlation operations where applicable.
- Alert generation and collection.

The timed workload excludes:

- Dataset acquisition.
- Dataset loading.
- Dataset integrity verification.
- Configuration freeze verification.
- Initial detector and rule construction.
- Ground-truth scoring.
- Evidence export.
- Subprocess startup.

The benchmark therefore measures detector processing on
previously loaded telemetry.

It does not measure end-to-end live telemetry ingestion.

### 21.5 Timing Metrics

Wall-clock execution time is measured using a high-resolution
performance counter.

CPU execution time is measured using process CPU time.

The two measurements represent different computational
properties and are reported separately.

Event processing throughput is calculated as:

Processed events / Wall-clock execution time in seconds

### 21.6 Memory Metrics

The recorded process memory metrics include:

- Initial resident set size.
- Final resident set size.
- Peak resident set size.

Peak RSS reflects the worker process lifetime.

It may include dataset loading, Python runtime overhead,
validation activity, and compatibility adapter memory.

It must not be interpreted as isolated detector-only memory
allocation.

### 21.7 Paired Computational Effects

For each repetition, relative wall-time overhead is calculated as:

(T_correlation - T_baseline) / T_baseline \* 100

Relative CPU-time overhead is calculated in the same manner.

Peak RSS differences are calculated as:

RSS_correlation - RSS_baseline

Paired effects are calculated before statistical aggregation.

The median paired overhead is distinct from the percentage
difference between the two independent method medians.

### 21.8 Benchmark Environment

| Component                        | Specification                   |
| -------------------------------- | ------------------------------- |
| Operating system                 | Windows 10 Pro for Workstations |
| Operating system build           | 19043                           |
| Architecture                     | x64                             |
| Processor                        | Intel Core i5-9400F             |
| Physical cores                   | 6                               |
| Logical processors               | 6                               |
| Installed memory available to OS | Approximately 15.94 GiB         |
| Python                           | 3.12.2                          |
| Execution mode                   | Offline batch processing        |

The development host was used only for offline research
processing and software verification.

No live endpoint protection effectiveness was evaluated.

---

## 22. Evidence Generation

Every completed detection configuration produces structured
private research evidence.

The evidence includes:

- Configuration summary.
- Unit-level outcome records.
- Evidence manifest.
- Execution receipt.

The primary configuration also contains the predefined
scientific analysis output.

Each unit-level outcome is represented separately for both
detectors and both ground-truth profiles.

Consequently, each detection configuration produces:

11,755 _ 2 _ 2 = 47,020 outcome rows.

Across 55 configurations, the total is:

55 \* 47,020 = 2,586,100 outcome rows.

These rows contain repeated observations of the same underlying
evaluation population.

They must not be treated as independent experimental samples.

The computational benchmark produces 20 worker reports,
a benchmark summary, an evidence manifest, and an execution
receipt.

Evidence files are retained without overwriting previously
accepted experimental outputs.

---

## 23. Scientific Validation

Recorded validation procedures examine:

- Expected configuration inventory.
- Evaluation unit preservation.
- Ground-truth consistency.
- Paired telemetry accounting.
- Evidence fingerprints.
- Detector decision relationships.
- Confusion-matrix reconstruction.
- Telemetry-loss aggregation.
- Temporal-window decision consistency.
- Benchmark worker identity.
- Benchmark measurement reconstruction.
- Historical configuration provenance.

The principal post-execution validation reports recorded:

| Validation activity               | Passed checks |
| --------------------------------- | ------------: |
| Temporal sensitivity              |         72/72 |
| Detection matrix                  |       390/390 |
| Telemetry loss analysis           |   2,023/2,023 |
| Primary scientific results        |         91/91 |
| Final benchmark validation        |       270/270 |
| Scientific evidence consolidation |         42/42 |

These checks validate recorded evidence and implemented
consistency conditions.

They are distinct from software unit tests, independent
experimental replications, and statistical hypothesis tests.

---

## 24. Statistical Interpretation

The experimental analysis is primarily descriptive and paired.

Repeated telemetry-loss configurations and benchmark workers
provide information about variation under the evaluated
conditions.

The study does not treat all process-hour observations as
independent statistical samples.

No population confidence intervals or formal significance
tests were used to support the primary conclusions.

Results are interpreted using:

- Observed confusion matrices.
- Paired decision differences.
- Absolute and relative effect sizes.
- Median and interquartile range.
- Ground-truth sensitivity.
- Descriptive stratified comparisons.
- Explicit methodological limitations.

The analysis does not claim statistical generalization to
unobserved endpoints, attack campaigns, or production systems.

---

## 25. Research Integrity

The original experimental revision and configuration freeze
are retained separately from later documentation revisions.

Two execution infrastructure incidents occurred during
the research process:

- Incomplete configuration freeze input validation.
- Windows benchmark process-identity incompatibility.

Both incidents were investigated, corrected, and documented.

The first incident was resolved before the accepted held-out
detection executions.

The second incident was resolved after the detection experiments
but before accepted benchmark measurements were produced.

The computational benchmark was restarted using the registered
compatibility adapter.

The original failed measurement was not reused.

No detector rules, ground-truth definitions, or experimental
parameters were modified to improve the observed held-out
detection results.

The benchmark adapter and later evidence-analysis scripts are
disclosed as additions outside the original frozen revision.

---

## 26. Experimental Completion

The completed research execution includes:

| Property                                 |     Count |
| ---------------------------------------- | --------: |
| Research questions                       |         5 |
| Experimental components                  |         6 |
| Detection configurations                 |        55 |
| Individual detector executions in matrix |       110 |
| Detection outcome rows                   | 2,586,100 |
| Benchmark pairs                          |        10 |
| Benchmark workers                        |        20 |
| Experimental receipts                    |        56 |

The recorded findings are consolidated in the private
scientific evidence report WETD-RESULTS-001.

The completed evaluation supports the predefined comparative
research objectives within the selected experimental scope.

It does not establish production-grade endpoint protection
effectiveness, universal detector superiority, or independent
academic validation.

---

## 27. Related Research Materials

- [Dataset Qualification](dataset_qualification.md)
- [Original Research Proposal](../research_proposal.md)
- [Historical Experimental Design](../experimental_design.md)
- [Detection Methodology](../detection_methodology.md)
- [Final Evaluation Protocol](../../experiments/dedale_evaluation_protocol_final.json)
- [Experiment Matrix](../../experiments/dedale_experiment_matrix.json)
- [Research Approval](../../experiments/dedale_research_approval.json)
- [Calibration Decision](../../experiments/dedale_calibration_decision.json)
- [Literature Review](../../experiments/dedale_literature_review.md)

The final DEDALE protocol supersedes the proposed scenario-based
evaluation described in the original research documents.


### Cross-platform documentation

[Technical repository](https://github.com/Amirgz-83/windows-endpoint-threat-detection) · [Academic research archive](https://drive.google.com/drive/folders/1vcCu7sao8M2fW5ifkm5WlCWDy2no5Z76?usp=sharing).

The academic counterpart is mapped by document ID and version.
The documentation commit and exact document link will be recorded
in the academic project index after the documentation commit.

---

**WETD — Independent Experimental Cybersecurity Research**

**Document:** WETD-METHOD-001
**Milestone:** 3
**Version:** 1.1
