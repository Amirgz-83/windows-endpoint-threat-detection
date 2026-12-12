# Threats to Validity and Scientific Limitations

**Project:** Windows Endpoint Threat Detection (WETD)
**Document ID:** WETD-VALIDITY-001
**Research Milestone:** Milestone 3
**Evaluation Protocol:** WETD-EXP-002
**Consolidated Evidence:** WETD-RESULTS-001
**Document Version:** 1.1
**Status:** Completed experimental evaluation

---

## 1. Research Title

**Evaluating Lightweight Temporal Event Correlation for Windows
Endpoint Threat Detection: A Controlled Empirical Study Using DEDALE**

---

## 2. Purpose

This document identifies the principal threats to validity
associated with the completed WETD experimental study.

The evaluation compares single-event behavioral detection
with lightweight temporal event correlation using a
qualified subset of DEDALE Windows endpoint telemetry.

The purpose of this document is to establish appropriate
boundaries for the interpretation of the observed results.

The analysis distinguishes between:

- Internal validity.
- External validity.
- Construct validity.
- Conclusion validity.
- Reproducibility and evidence-integrity limitations.

For each principal threat, the document identifies the
potential scientific impact, implemented mitigation,
and remaining uncertainty.

The implemented controls reduce selected sources of
uncertainty but do not eliminate every threat to validity.

---

## 3. Experimental Context

The completed held-out evaluation consists of:

| Property                        |   Value |
| ------------------------------- | ------: |
| Windows endpoints               |       2 |
| Qualified unique events         | 359,599 |
| Observed process-hour units     |  11,755 |
| Strict positive units           |      94 |
| Extended positive units         |     131 |
| Assumed-negative units          |   5,689 |
| Detection configurations        |      55 |
| Computational benchmark pairs   |      10 |
| Computational benchmark workers |      20 |

The selected event families are Sysmon Event ID 1
and Event ID 11.

Both detectors receive identical qualified telemetry
within each paired experimental configuration.

The study evaluates recorded telemetry rather than a
deployed endpoint protection system.

The principal empirical finding is that the evaluated
correlation configuration substantially reduced false
positives and alert volume while eliminating all
true-positive detections achieved by the baseline.

This finding is interpreted within the boundaries
defined in this document.

---

## 4. Validity Assessment Framework

### 4.1 Internal Validity

Internal validity concerns whether the observed differences
can reasonably be attributed to the evaluated detection
methods under the implemented experimental conditions.

### 4.2 External Validity

External validity concerns the extent to which the
observations may generalize to other datasets, endpoints,
attack behaviors, rule configurations, and operational
environments.

### 4.3 Construct Validity

Construct validity concerns whether the implemented
evaluation units, labels, metrics, and measurement
procedures adequately represent the intended concepts.

### 4.4 Conclusion Validity

Conclusion validity concerns whether the scientific
interpretations are appropriately supported by the
observed evidence and analysis procedures.

### 4.5 Reproducibility Boundaries

Reproducibility concerns whether the experimental
configuration, inputs, procedures, and outputs can be
identified and reconstructed under documented conditions.

Internal evidence validation is distinct from independent
external replication.

---

## 5. Internal Validity

### 5.1 Differences in Detector Input

Threat:

Different input telemetry could create apparent detection
performance differences unrelated to the evaluated methods.

Potential impact:

Observed differences in detection effectiveness could
reflect unequal evidence availability.

Implemented mitigation:

Both detectors receive the same qualified event population
within each paired configuration.

The same evaluation unit identities and ground-truth
definitions are retained.

Telemetry-loss configurations provide both methods with
identical retained events.

Residual limitation:

The comparison controls recorded input differences but
does not establish that the source telemetry completely
represents the underlying endpoint activity.

### 5.2 Post-Evaluation Parameter Tuning

Threat:

Adjusting detection rules or correlation parameters after
observing held-out outcomes could introduce optimistic
performance estimates.

Potential impact:

Reported results could reflect optimization against the
evaluation population rather than performance under
predefined conditions.

Implemented mitigation:

The final detection configuration, rules, protocol,
and experiment matrix were registered before accepted
held-out execution.

The observed negative correlation results were retained.

No post-evaluation rule optimization was performed
to improve the accepted results.

Residual limitation:

Earlier dataset qualification included label inventories
and aggregate temporal examination.

The held-out population was not completely unknown before
the final detector evaluation.

### 5.3 Selection of Attack-Period Source Hours

Threat:

Attack-period source hours were selected using the
available target-event labels.

Potential impact:

The selected population may overrepresent activities
associated with the targeted ground-truth records.

Detector effectiveness measurements may differ from
measurements obtained using randomly selected source hours.

Implemented mitigation:

The selection policy and resulting evaluation population
are explicitly documented.

Unlabelled attack-period units are classified as unknown
rather than automatically treated as benign.

Residual limitation:

Label-informed sampling remains a property of the
experimental design.

The resulting estimates are conditional on the selected
evaluation cohorts.

### 5.4 Temporal Negative-Control Selection

Threat:

Temporal controls without known target-label overlap
may still contain unlabelled suspicious activity.

Potential impact:

Some detections classified as false positives could
correspond to genuinely suspicious behavior that is
not represented in the available ground truth.

Implemented mitigation:

The negative-control population was selected using a
predefined temporal sampling grid.

Known target-label and labelled-process overlap was
examined.

The control units are explicitly described as
assumed negative.

Residual limitation:

Individual benign status was not independently verified.

The measured false-positive rates must be interpreted
according to the adopted negative-control policy.

### 5.5 Cohort and Calendar-Date Confounding

Threat:

The selected attack-period and negative-control cohorts
occupy different calendar dates.

Potential impact:

Differences in activity patterns, system conditions,
or monitoring coverage may be associated with both
cohort membership and date.

Implemented mitigation:

Calendar-date stratification is reported descriptively.

Class composition and missing metric denominators are
considered when interpreting the results.

Residual limitation:

The independent effects of cohort membership and calendar
date cannot be isolated using the selected design.

### 5.6 Event Identity and Duplicate Handling

Threat:

Repeated or conflicting event records could alter
alert counts and temporal indicator relationships.

Potential impact:

Duplicate observations could inflate the apparent
amount of behavioral evidence.

Conflicting identities could invalidate event attribution.

Implemented mitigation:

The adopted deduplication policy uses normalized endpoint
identity, event channel, event record identifier, and
canonical record fingerprints.

Equivalent duplicate records are removed.

Conflicting duplicates cause qualification failure.

The policy does not use detector predictions or
ground-truth labels.

Residual limitation:

The original cause of duplicate records was not
independently established.

The adopted identity definition may not capture every
possible semantic duplication in recorded telemetry.

### 5.7 Timestamp Qualification

Threat:

Incorrect or inconsistent timestamps could create
artificial temporal relationships between events.

Potential impact:

Correlation decisions and event-time detection delays
could be affected by timestamp interpretation errors.

Implemented mitigation:

The selected Sysmon timestamps were qualified against
the corresponding source-record timestamps.

UTC interpretation was retained throughout preparation
and evaluation.

Residual limitation:

Matching recorded timestamps does not independently
establish the accuracy of the original endpoint clocks.

The source timestamps remain observations provided
by the dataset.

### 5.8 Evaluation Unit Boundaries

Threat:

Hourly segmentation may divide related events
belonging to the same process.

Potential impact:

Behavioral indicators occurring across a source-hour
boundary cannot satisfy the evaluated within-unit
correlation requirement.

Implemented mitigation:

The observed process-hour definition is explicit.

Both methods are evaluated using the same unit
boundaries.

Correlation state is reset independently for each unit.

Residual limitation:

The evaluation may underestimate the detection coverage
of alternative correlation designs that preserve state
across source-hour boundaries.

The effect of continuous cross-hour correlation was
not independently evaluated.

### 5.9 Benchmark Execution Order

Threat:

Execution order, runtime initialization, operating-system
scheduling, and background activity may influence
computational measurements.

Potential impact:

One detection method could appear more expensive because
of execution conditions unrelated to its implementation.

Implemented mitigation:

The benchmark uses ten paired repetitions.

Method order alternates across consecutive pairs.

Each measurement is performed in a separate worker
process, and workers execute sequentially.

Residual limitation:

Counterbalancing does not eliminate every source of
hardware and operating-system variation.

The experiment does not establish perfectly controlled
processor temperature, frequency, cache state, or
background resource usage.

### 5.10 Benchmark Compatibility Correction

Threat:

The accepted benchmark uses a compatibility adapter
introduced after the original configuration freeze.

Potential impact:

Additional imports and changes to the execution path
may affect process memory and runtime conditions.

Implemented mitigation:

The original measurement implementation was preserved.

The adapter was separately fingerprinted, tested,
registered, and authorized.

The failed initial measurement was excluded.

All accepted benchmark workers were executed using
the corrected mechanism.

Residual limitation:

No separate experiment isolated the performance cost
of the compatibility adapter.

The accepted benchmark characterizes the corrected
execution environment.

---

## 6. External Validity

### 6.1 Single Dataset Distribution

Threat:

The study evaluates a selected subset of one research
dataset (DEDALE version 3.0), covering one documented attack
campaign.

Potential impact:

The observed detection behavior may depend on the
particular activity composition and telemetry properties
of DEDALE.

Implemented mitigation:

The dataset version, selected population, qualification
procedure, and prepared artifact fingerprints are
documented.

Residual limitation:

Cross-dataset generalization has not been demonstrated.

The rejected LMD-2023 CSV representation does not
constitute a completed second-dataset experiment.

### 6.2 Limited Endpoint Population

Threat:

Only two Windows client endpoints are represented.

Potential impact:

The observations may not represent the diversity of
enterprise endpoint configurations, user behavior,
administrative activity, or software installations.

Implemented mitigation:

Endpoint-specific descriptive results are reported.

The study does not present the selected endpoints
as a representative population.

Residual limitation:

Generalization to other Windows endpoints remains
unverified.

### 6.3 Limited Sysmon Event Families

Threat:

The final DEDALE evaluation includes only Process
Creation and File Creation events.

Potential impact:

Relevant behavioral evidence from other event families
is unavailable to the evaluated detectors.

Implemented mitigation:

The event-family scope is explicitly registered.

The final research rules are separate from the
initial laboratory rules.

Residual limitation:

The results do not characterize detection methods
using broader telemetry, such as network activity,
registry changes, or additional process relationships.

### 6.4 Limited Behavioral Indicators

Threat:

The final research rule set contains two selected
behavioral indicators.

Potential impact:

The detector may fail to identify suspicious behavior
that does not satisfy those specific predicates.

Implemented mitigation:

The detection-rule rationale and configuration files
are retained.

Both methods use the same underlying indicators.

Residual limitation:

The study evaluates a particular restricted
correlation design.

It does not establish the performance of other
rule sets or richer behavioral models.

### 6.5 Limited Process Association Model

Threat:

Correlation is restricted to the same endpoint,
process GUID, and observed source hour.

Potential impact:

Related activity distributed across parent-child
processes, different endpoints, or separate source
hours cannot be associated.

Implemented mitigation:

The association policy and its boundaries are
documented explicitly.

Residual limitation:

The research does not evaluate complete attack
graphs, process trees, cross-host correlation,
or long-lived behavioral state.

### 6.6 Offline Processing Environment

Threat:

Offline replay does not reproduce every condition
of continuous operational endpoint monitoring.

Potential impact:

Real-time collection overhead, buffering, scheduling,
event arrival disorder, and resource contention may
affect deployed performance.

Implemented mitigation:

The evaluation is explicitly described as offline
batch processing.

Computational measurements are separated from
event-time detection delay.

Residual limitation:

Production deployment effectiveness and end-to-end
live processing capacity remain unverified.

### 6.7 Single Hardware and Software Environment

Threat:

Computational benchmarking was performed on one
local Windows environment.

Potential impact:

Timing, throughput, and memory measurements may vary
across processors, operating systems, runtime versions,
and system configurations.

Implemented mitigation:

The experimental environment is recorded.

Paired repetitions and descriptive dispersion
measurements are reported.

Residual limitation:

The measured computational overhead is specific to
the evaluated implementation and environment.

Cross-platform and cross-hardware performance
generalization has not been demonstrated.

### 6.8 Simulated Telemetry Loss

Threat:

Uniform random removal without replacement may not
represent realistic telemetry degradation mechanisms.

Potential impact:

Detection behavior under burst loss, provider failure,
selective suppression, or monitoring interruption
could differ from the observed random-loss results.

Implemented mitigation:

Five nonzero loss percentages and ten predefined
random seeds are evaluated.

Original unit identities and labels remain fixed.

Both methods receive the same retained telemetry
within each configuration.

Residual limitation:

The study evaluates one controlled event-loss model.

Operational telemetry-loss robustness is not established.

---

## 7. Construct Validity

### 7.1 Observed Process-Hour Units

Threat:

An observed process-hour unit is not equivalent to
a complete process lifetime, attack scenario, or
independent attack campaign.

Potential impact:

Unit-level precision and recall may differ from
scenario-level, event-level, or attack-level measures.

Implemented mitigation:

The OPHU definition is explicit.

The attribution policy is applied consistently
to both detectors.

Residual limitation:

The reported effectiveness metrics characterize
observed process-hour classification.

They must not be interpreted as attack-level
detection probabilities.

### 7.2 Positive Unit Attribution

Threat:

A unit is labelled positive when it contains at
least one event from the applicable target-label set.

Potential impact:

An alert attributed to a positive unit may be
triggered by another event within the same unit.

A true-positive unit classification therefore does
not necessarily demonstrate identification of the
specific labelled malicious action.

Implemented mitigation:

Event-level alert attribution and unit-level
classification are distinguished.

The evaluation policy is documented.

Residual limitation:

The reported true positives measure detection of
label-associated process-hour units rather than
verified recognition of every malicious event.

### 7.3 Ground-Truth Completeness

Threat:

Available ground-truth records may not identify
every malicious or suspicious activity.

Potential impact:

Unlabelled activity could be omitted from positive
classification or included in assumed-negative
controls.

Implemented mitigation:

Two predefined ground-truth profiles are evaluated.

Unlabelled attack-period units remain unknown.

Ground-truth sensitivity is explicitly measured.

Residual limitation:

Neither profile establishes complete knowledge of
the maliciousness of all recorded endpoint activity. Class 2
includes attack-related activity that is not necessarily
inherently malicious; extending the positive definition also
changes the construct being measured.

### 7.4 Exclusion of Unknown Units

Threat:

A substantial proportion of the selected held-out
population has unknown binary ground truth.

Potential impact:

Binary effectiveness metrics characterize only the
label-qualified scoring population.

They may not represent detection behavior across
all observed units.

Implemented mitigation:

Unknown units are excluded from binary classification
metrics but retained in alert-volume accounting.

The denominator and label distribution are reported
for both ground-truth profiles.

Residual limitation:

The performance of either method on unknown units
cannot be established from the available labels.

### 7.5 Assumed-Negative False-Positive Measurement

Threat:

False-positive and true-negative classifications
depend on the temporal control assumption.

Potential impact:

Measured false-positive rates may differ from
rates calculated using independently verified
benign activity.

Implemented mitigation:

The negative-control terminology and classification
policy are maintained consistently.

The limitations of the assumed-negative definition
are disclosed.

Residual limitation:

Operational false-positive rates are not established.

### 7.6 Alert Count Versus Positive Unit Count

Threat:

Baseline and correlation alerts use different
generation policies.

The baseline can emit multiple alerts within one
evaluation unit, whereas correlation emits at most
one alert per unit.

Potential impact:

Large alert-volume reductions may partly reflect
aggregation and suppression behavior rather than
improved classification quality.

Implemented mitigation:

Individual alert counts and unit-level confusion
matrices are reported separately.

Detection coverage and effectiveness metrics are
interpreted jointly with alert volume.

Residual limitation:

Alert reduction alone does not measure analyst
workload, operational utility, or detection accuracy.

### 7.7 Structural Positive-Set Relationship

Threat:

Correlation imposes additional conditions on
indicators already used by the baseline detector.

Potential impact:

A reduction in false positives could be incorrectly
presented as an independently discovered improvement,
even though non-increasing false-positive count
follows from the detector structure.

Implemented mitigation:

The structural subset relationship is explicitly
documented.

Empirical interpretation focuses on the magnitude
of false-positive reduction and true-positive loss.

Residual limitation:

The experiment characterizes a restrictive filter
over shared indicators.

It does not test every possible form of behavioral
correlation.

### 7.8 Conventional Accuracy

Threat:

The binary evaluation population is highly imbalanced.

Potential impact:

A detector may achieve high accuracy by producing
few or no positive predictions.

Implemented mitigation:

Precision, recall, F1-score, false-positive rate,
balanced accuracy, and Matthews correlation
coefficient are reported.

An always-negative reference is considered when
interpreting the primary strict accuracy.

Residual limitation:

No single classification metric completely
represents operational security utility.

### 7.9 Event-Time Detection Delay

Threat:

Detection latency is calculated from recorded
event timestamps.

Potential impact:

A zero-second event-time delay could be incorrectly
interpreted as instantaneous software execution.

Implemented mitigation:

Event-time latency is reported separately from
wall-clock and CPU processing costs.

The first-observed-event reference is defined
explicitly.

Residual limitation:

The latency metric does not measure end-to-end
operational alert-delivery delay.

### 7.10 Label-Relative Detection Offset

Threat:

The first labelled event may not correspond to
the actual beginning of suspicious activity.

Potential impact:

A label-relative timing value could be incorrectly
interpreted as verified time from attack onset.

Implemented mitigation:

The metric is described as a signed offset relative
to the first labelled event.

No verified attack-onset interpretation is made.

Residual limitation:

Actual attack initiation time is not independently
established by this evaluation.

### 7.11 Detection-Conditional Latency

Threat:

Latency can only be observed for successfully
detected units.

Potential impact:

Comparing latency summaries without considering
detection coverage could favor a detector that
detects fewer or easier positive units.

Implemented mitigation:

Detected and missed positive unit counts are
reported.

Paired latency comparisons require positive units
detected by both methods.

Undefined latency is not replaced with zero.

Residual limitation:

The correlation detector produced no true positives.

A paired positive-unit latency comparison is
therefore unavailable.

### 7.12 Computational Throughput

Threat:

Detector processing time excludes dataset loading
and other end-to-end processing stages.

Potential impact:

Offline events-per-second measurements may be
incorrectly interpreted as sustainable operational
monitoring capacity.

Implemented mitigation:

The measurement boundaries and workload are
documented explicitly.

Residual limitation:

Live ingestion, continuous monitoring, and
end-to-end processing capacity remain unmeasured.

### 7.13 Whole-Worker Peak RSS

Threat:

Peak resident set size reflects the entire worker
process rather than detector-specific allocation.

Potential impact:

Similar whole-worker RSS measurements could obscure
differences in algorithm-specific memory requirements.

Implemented mitigation:

Initial, final, and peak RSS are reported separately.

The memory measurement boundary and possible adapter
overhead are disclosed.

Residual limitation:

The experiment does not isolate detector-only
memory allocation.

---

## 8. Conclusion Validity

### 8.1 Non-Independence of Observations

Threat:

Multiple evaluation units may originate from related
processes, endpoints, activities, or attack scenarios.

The same population is also reused across experimental
configurations.

Potential impact:

Treating every exported outcome row as an independent
observation would overstate the statistical information
available.

Implemented mitigation:

The evaluation population and repeated configuration
accounting are reported separately.

No independent-sample interpretation is assigned to
the 2,586,100 exported outcome rows.

Residual limitation:

The underlying dependency structure has not been
fully modeled.

### 8.2 Limited Positive Population

Threat:

The strict binary evaluation includes 94 positive units,
while the extended profile includes 131.

Potential impact:

Effectiveness measurements may be sensitive to
individual positive classifications and the selected
ground-truth definition.

Implemented mitigation:

Exact confusion-matrix counts are reported.

Both ground-truth profiles are evaluated.

Residual limitation:

The selected positive population does not establish
stable detection estimates for unobserved attack
families or endpoint environments.

### 8.3 Small Stratified Populations

Threat:

Some endpoint or temporal strata contain few
positive units.

Potential impact:

Large apparent percentage differences may result
from a small number of classification changes.

Implemented mitigation:

Stratum-specific population counts are reported.

Stratified comparisons are interpreted descriptively.

Residual limitation:

The study does not establish independent endpoint,
weekday, weekend, or time-of-day effects.

### 8.4 Missing Metric Denominators

Threat:

Some temporal strata contain no positive or
assumed-negative units.

Potential impact:

Undefined metrics could be mistaken for zero
error or perfect detection performance.

Implemented mitigation:

Metrics with missing denominators are reported
as undefined.

Interpretation considers the scoring population
within each stratum.

Residual limitation:

Some stratum-specific effectiveness comparisons
remain unavailable.

### 8.5 Seed-Related Dispersion

Threat:

The ten removal seeds represent a finite set of
random event-removal configurations.

Potential impact:

Descriptive medians and interquartile ranges could
be misinterpreted as population uncertainty estimates.

Implemented mitigation:

The predefined seeds, loss levels, and aggregation
policy are documented.

Seed-related dispersion is explicitly described as
descriptive.

Residual limitation:

The experiment does not provide population-level
confidence intervals for telemetry-loss effects.

### 8.6 Correlation Recall Floor Effect

Threat:

Correlation recall is already zero without simulated
telemetry loss.

Potential impact:

The absence of additional recall deterioration could
be incorrectly interpreted as robustness to event loss.

Implemented mitigation:

The zero-recall floor effect is explicitly reported.

Alert-volume reduction is not treated as sufficient
evidence of improved robustness.

Residual limitation:

The study cannot establish positive-detection
robustness for the evaluated correlation configuration.

### 8.7 Temporal Window Interpretation

Threat:

Identical detection decisions across the evaluated
windows could be interpreted as evidence that temporal
window selection is generally irrelevant.

Potential impact:

A conditional observation could become an unsupported
claim about all correlation systems.

Implemented mitigation:

The evaluated window range and exact research
configuration are specified.

Possible explanatory factors are presented as
interpretations rather than established causal findings.

Residual limitation:

The experiment does not characterize other time windows,
indicator sets, association models, or datasets.

### 8.8 Absence of Formal Significance Testing

Threat:

Observed differences may be interpreted as statistically
generalizable effects without an appropriate inference
model.

Potential impact:

Descriptive results could be represented as formal
population-level evidence.

Implemented mitigation:

The study reports exact counts, paired differences,
medians, interquartile ranges, and observed effect sizes.

No formal significance tests or population confidence
intervals are used to support the primary conclusions.

Residual limitation:

Population-level statistical significance and
generalization remain unestablished.

### 8.9 Benchmark Memory Equivalence

Threat:

Small differences in observed peak RSS could be
interpreted as proof of equivalent memory requirements.

Potential impact:

Descriptive similarity could be overstated as
statistical or algorithmic equivalence.

Implemented mitigation:

Paired RSS differences and descriptive dispersion
are reported.

No formal equivalence claim is made.

Residual limitation:

The benchmark does not establish a predefined
memory-equivalence margin.

### 8.10 Interpretation of Negative Empirical Findings

Threat:

Failure of the selected correlation configuration
could be generalized to all temporal correlation
approaches.

Potential impact:

The research conclusion could exceed the scope of
the evaluated algorithm, dataset, and rule configuration.

Implemented mitigation:

The conclusion is restricted to the implemented
research configuration and selected evaluation population.

Alternative correlation designs are identified as
future research rather than evaluated solutions.

Residual limitation:

The study does not establish universal superiority
of single-event detection.

---

## 9. Reproducibility and Evidence Limitations

### 9.1 Selective Source Archive Acquisition

The complete DEDALE system log archive was not
downloaded or independently checksum-verified.

Selected member integrity and prepared artifact
fingerprints support verification of the acquired
research inputs.

They do not establish independently verified
integrity of the complete source distribution.

### 9.2 Private Experimental Artifacts

Raw telemetry, individual process-hour outcomes,
detailed worker identities, and unsanitized incident
records remain restricted.

Aggregate results alone are insufficient to
reconstruct all detector decisions.

A reviewed reproduction package remains necessary
for wider external examination.

### 9.3 Post-Freeze Benchmark Adapter

The accepted benchmark requires a separately
registered Windows compatibility adapter.

The original Git tag alone does not contain every
component required for the accepted execution.

The additional adapter and authorization must
be included in any complete provenance description.

### 9.4 Post-Execution Analysis Utilities

Several evidence-validation and scientific analysis
utilities were implemented after detector outputs
became available.

Their provenance is registered separately.

They must not be described as having been part
of the original frozen implementation.

### 9.5 Telemetry Removal Mask Verification

Recorded telemetry-loss population and mask
fingerprints were examined during post-execution
validation.

Every removal mask was not independently reconstructed
from the original random sampling implementation.

This limitation is distinct from verifying the
recorded consistency and decision relationships.

### 9.6 Independent External Replication

The completed validation procedures were performed
within the project research process.

Independent external replication has not been
completed.

The reported evidence therefore supports internal
traceability and consistency rather than externally
established reproducibility.

### 9.7 Evidence Fingerprint Boundaries

SHA-256 fingerprints identify registered artifact
contents.

Matching fingerprints do not independently establish
scientific correctness, external authorization,
ground-truth completeness, or freedom from
implementation defects.

### 9.8 Independent Academic Review

The study has not undergone independent academic
peer review.

Internal project authorization does not constitute
institutional ethics approval or independent
methodological certification.

---

## 10. Consolidated Validity Assessment

The following table summarizes principal residual
limitations and the corresponding interpretation
boundaries.

| Threat                          | Category                   | Interpretation boundary                       |
| ------------------------------- | -------------------------- | --------------------------------------------- |
| Label-informed hour selection   | Internal                   | Cohort-conditional effectiveness              |
| Assumed-negative controls       | Internal / construct       | Benign status not independently verified      |
| Date and cohort confounding     | Internal                   | No independent calendar-date effect           |
| Prior dataset inspection        | Internal                   | Held-out data not completely unseen           |
| Hourly segmentation             | Internal / construct       | No continuous cross-hour correlation          |
| Benchmark compatibility adapter | Internal / reproducibility | Corrected execution environment only          |
| Two observed endpoints          | External                   | No enterprise-wide generalization             |
| Two Sysmon event families       | External                   | Restricted telemetry scope                    |
| Two behavioral indicators       | External                   | Specific rule configuration only              |
| Offline replay                  | External / construct       | No live deployment effectiveness              |
| One benchmark environment       | External                   | Hardware-specific computational results       |
| Uniform random event loss       | External                   | One controlled degradation model              |
| Process-hour attribution        | Construct                  | Unit-level rather than attack-level detection |
| Unknown-unit exclusion          | Construct                  | Label-qualified binary evaluation only        |
| Alert aggregation differences   | Construct                  | Alert reduction is not detection improvement  |
| Recorded event timestamps       | Construct                  | Not end-to-end alert latency                  |
| Whole-worker RSS                | Construct                  | Not detector-only memory allocation           |
| Repeated observations           | Conclusion                 | No independent-sample interpretation          |
| Small positive strata           | Conclusion                 | Descriptive comparison only                   |
| Zero-recall floor effect        | Conclusion                 | No positive-detection robustness claim        |
| No formal significance tests    | Conclusion                 | No population inference                       |
| Private reproduction artifacts  | Reproducibility            | Complete external package pending             |
| No external replication         | Reproducibility            | Internal validation only                      |

The validity categories are not mutually exclusive.

Several limitations affect more than one aspect
of experimental interpretation.

No numerical risk scores are assigned because
the study does not contain independently calibrated
probability or severity estimates for these threats.

---

## 11. Supported Scientific Claims

The completed evidence supports the following
conditional conclusions.

### 11.1 False-Positive Behavior

The evaluated correlation configuration reduced
false-positive unit classifications from 633 to 20
within the selected assumed-negative population.

The corresponding relative reduction was
approximately 96.84 percent.

### 11.2 Detection Coverage

The evaluated correlation configuration failed to
preserve any of the 48 true-positive detections
achieved by the baseline.

This finding applies to the selected process-hour
population and adopted ground-truth definitions.

### 11.3 Temporal Sensitivity

No binary decision changes were observed across
the evaluated 5-to-120-second correlation windows.

The result does not imply that other correlation
windows or configurations are universally ineffective.

### 11.4 Telemetry-Loss Sensitivity

Under the evaluated uniform random event-removal
model, baseline median strict recall decreased from
approximately 51.06 percent to 27.13 percent at
50 percent telemetry loss.

The zero correlation recall represents a floor
effect rather than demonstrated robustness.

### 11.5 Computational Cost

The evaluated correlation implementation exhibited
a median paired wall-time overhead of approximately
44.59 percent and CPU-time overhead of 43.96 percent.

These measurements concern the recorded offline
execution environment.

### 11.6 Detection Latency

The baseline produced event-time latency observations
for 48 detected positive units.

A paired positive-unit detection-latency comparison
was unavailable because correlation detected no
ground-truth-positive units.

---

## 12. Unsupported or Unestablished Claims

The completed research does not establish:

- Universal superiority of single-event detection.
- Universal ineffectiveness of temporal correlation.
- Production-grade endpoint protection.
- General enterprise false-positive rates.
- Detection of complete attack campaigns.
- Complete ground-truth accuracy.
- Statistical independence of all evaluation units.
- Population-level statistical significance.
- Generalization to all Windows endpoints.
- Cross-dataset detection effectiveness.
- Cross-platform computational performance.
- Sustainable live event-ingestion throughput.
- Equivalent detector-only memory requirements.
- Operational telemetry-loss robustness.
- Complete independent reproducibility.
- Independent academic peer review.
- Institutional research or ethics approval.

These boundaries apply to the technical repository,
academic report, research presentations, and
academic application materials.

---

## 13. Future Research Priorities

The observed limitations motivate several possible
extensions.

### 13.1 Broader Dataset Evaluation

Evaluate the same predefined detection approaches
on additional qualified endpoint telemetry datasets.

### 13.2 Broader Endpoint Coverage

Increase the number and diversity of evaluated
Windows endpoints and activity environments.

### 13.3 Improved Ground-Truth Design

Investigate additional methods for validating
positive and benign observations.

Distinguish event-level, process-level, and
scenario-level evaluation objectives.

### 13.4 Expanded Behavioral Context

Evaluate additional event families and association
models, including process-tree relationships and
continuous temporal state.

### 13.5 Alternative Correlation Strategies

Investigate correlation as an enrichment or
prioritization mechanism rather than a restrictive
replacement for single-event alerts.

### 13.6 Alternative Telemetry-Loss Models

Evaluate burst loss, event-family-specific loss,
and other controlled degradation mechanisms.

### 13.7 Expanded Computational Benchmarking

Evaluate additional compatible hardware and
software environments.

Investigate detector-specific memory allocation
and end-to-end processing costs.

### 13.8 Independent Replication

Prepare a reviewed reproduction package and
enable external examination of the methodology,
implementation, and recorded findings.

All future experimental changes should be
registered separately from WETD-EXP-002.

They must not retrospectively replace the
accepted results of the completed study.

---

## 14. GitHub and Google Drive Documentation Alignment

### 14.1 Technical Repository

The version-controlled version of this document
belongs to the WETD technical repository.

[WETD Technical Repository](https://github.com/Amirgz-83/windows-endpoint-threat-detection)

Repository document path:

docs/research/threats_to_validity.md

### 14.2 Academic Research Archive

The corresponding academic document is intended
for the Google Drive research archive.

[WETD Academic Research Archive](https://drive.google.com/drive/folders/1vcCu7sao8M2fW5ifkm5WlCWDy2no5Z76?usp=sharing)

Academic archive destination:

03_Research_Design/

Academic document title:

Threats to Validity and Scientific Limitations

### 14.3 Shared Provenance

Both technical and academic documentation
should identify:

| Property              | Identifier           |
| --------------------- | -------------------- |
| Document              | WETD-VALIDITY-001    |
| Document version      | 1.1                  |
| Evaluation protocol   | WETD-EXP-002         |
| Consolidated evidence | WETD-RESULTS-001     |
| Experimental freeze   | WETD-FREEZE-002      |
| Experimental tag      | wetd-experiment-v1.0 |

The academic project index should also identify
the documentation Git revision and corresponding
technical document link.

### 14.4 Synchronization Boundary

The technical and academic versions should remain
consistent in their substantive scientific claims
and disclosed limitations.

Formatting differences between platforms are
acceptable when document identity and version
alignment remain traceable.

At this documentation stage, academic archive
synchronization remains pending.

---

## 15. Experimental Provenance

### 15.1 Historical Experimental Revision

Git commit:

ac6c71477afc5bf35fc7cfd6680cacc754104060

Git tag:

wetd-experiment-v1.0

### 15.2 Accepted Configuration Freeze

Freeze identifier:

WETD-FREEZE-002

SHA-256:

58a6322d8ca7024236e0941bfe01243e5b65556ca576b70b776ecd95d2e774b7

### 15.3 Consolidated Scientific Evidence

Evidence identifier:

WETD-RESULTS-001

SHA-256:

2d85cf1557a5b0bea0b39afac23cac2d7eab891d6f9a357ba18334e58d0a09ef

### 15.4 Benchmark Compatibility

Compatibility identifier:

WETD-BENCH-COMPAT-001

Authorization SHA-256:

799989b46ac346d73f796fb5659de1d88e81d66ccec0479da4106c73ce422114

The experimental revision and additional benchmark
compatibility provenance remain distinct from
subsequent documentation revisions.

---

## 16. Validity Conclusion

The completed WETD study provides a controlled
empirical comparison of single-event detection
and one lightweight temporal correlation design.

The experiment uses identical qualified telemetry
for paired detector comparisons and preserves
the predefined evaluation population and research
configuration.

Nevertheless, the findings remain conditional on
the selected dataset, ground-truth policy,
behavioral indicators, process-hour boundaries,
telemetry-loss model, and computational environment.

The negative empirical outcome is retained
without post-evaluation rule optimization.

The research does not establish universal
detector superiority, operational endpoint
protection effectiveness, or population-level
statistical generalization.

The documented validity boundaries support
appropriately scoped scientific interpretation.

Independent external replication and academic
peer review remain outstanding.

---

## 17. Related Research Materials

- [Dataset Qualification](dataset_qualification.md)
- [Experimental Evaluation Methodology](experimental_evaluation.md)
- [Scientific Results](scientific_results.md)
- [Research Reproducibility](reproducibility.md)
- [Research Integrity](research_integrity.md)
- [Historical Threat Model](../threat_model.md)
- [Original Research Proposal](../research_proposal.md)
- [Final DEDALE Evaluation Protocol](../../experiments/dedale_evaluation_protocol_final.json)
- [Literature Review](../../experiments/dedale_literature_review.md)

---

**WETD — Independent Experimental Cybersecurity Research**

**Document:** WETD-VALIDITY-001
**Milestone:** 3
**Version:** 1.1
