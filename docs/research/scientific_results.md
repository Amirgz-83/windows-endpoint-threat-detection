# Scientific Results and Empirical Findings

**Project:** Windows Endpoint Threat Detection (WETD)
**Document ID:** WETD-FINDINGS-001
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

## 2. Executive Summary

This study evaluated single-event behavioral detection and lightweight
temporal event correlation using identical qualified Windows endpoint
telemetry from the DEDALE dataset.

The held-out evaluation consisted of 359,599 qualified events distributed
across 11,755 observed process-hour units from two Windows endpoints.

The experimental program included 55 detection configurations and
20 isolated computational benchmark workers.

Temporal correlation reduced the false-positive count by 96.84 percent
and total alert volume by 99.75 percent relative to the single-event
baseline.

However, it eliminated all 48 true-positive detections achieved by
the baseline.

Increasing the temporal window from 5 to 120 seconds did not change
the observed binary detection decisions.

The correlation method also introduced a median paired wall-clock
overhead of 44.59 percent and CPU-time overhead of 43.96 percent.

These findings constitute a negative empirical result concerning the
evaluated correlation configuration.

The study demonstrates that substantial alert suppression does not
necessarily indicate improved detection effectiveness.

---

## 3. Experimental Accounting

### 3.1 Evaluation Population

| Property                                       |   Count |
| ---------------------------------------------- | ------: |
| Windows endpoints                              |       2 |
| Held-out qualified events                      | 359,599 |
| Observed process-hour units                    |  11,755 |
| Attack-period units                            |   6,066 |
| Assumed-negative control units                 |   5,689 |
| Pilot events excluded from held-out evaluation |  14,087 |
| Pilot units excluded from held-out evaluation  |     286 |

### 3.2 Experimental Execution

| Property                                 |     Count |
| ---------------------------------------- | --------: |
| Research questions                       |         5 |
| Experimental components                  |         6 |
| Primary detection configurations         |         1 |
| Additional temporal configurations       |         4 |
| Additional telemetry-loss configurations |        50 |
| Total detection configurations           |        55 |
| Individual detector executions in matrix |       110 |
| Exported detection outcome rows          | 2,586,100 |
| Computational benchmark pairs            |        10 |
| Computational benchmark workers          |        20 |
| Completed experimental receipts          |        56 |

The exported outcome rows contain repeated observations of the
same underlying evaluation population.

They must not be interpreted as independent statistical samples.

---

## 4. Ground-Truth Accounting

| Label category               | Strict | Extended |
| ---------------------------- | -----: | -------: |
| Positive                     |     94 |      131 |
| Assumed negative             |  5,689 |    5,689 |
| Unknown                      |  5,972 |    5,935 |
| Binary evaluation population |  5,783 |    5,820 |
| Complete population          | 11,755 |   11,755 |

Unknown units contribute to alert-volume measurements but are
excluded from binary classification metrics.

The assumed-negative units are temporal controls rather than
individually verified benign observations.

Both ground-truth profiles reuse the same detector predictions.

---

## 5. Primary Comparative Evaluation — EXP-01

The primary comparison uses a 30-second correlation window
and the complete held-out telemetry without simulated loss.

### 5.1 Strict Ground-Truth Confusion Matrices

#### Single-Event Baseline

| Actual category  | Predicted positive | Predicted negative |
| ---------------- | -----------------: | -----------------: |
| Positive         |                 48 |                 46 |
| Assumed negative |                633 |              5,056 |

#### Temporal Correlation

| Actual category  | Predicted positive | Predicted negative |
| ---------------- | -----------------: | -----------------: |
| Positive         |                  0 |                 94 |
| Assumed negative |                 20 |              5,669 |

### 5.2 Strict Ground-Truth Metrics

| Metric | Baseline | Correlation |
| --- | ---: | ---: |
| True positives | 48 | 0 |
| True negatives | 5,056 | 5,669 |
| False positives | 633 | 20 |
| False negatives | 46 | 94 |
| Precision | 7.0485% | 0.0000% |
| Recall | 51.0638% | 0.0000% |
| F1-score | 12.3871% | 0.0000% |
| False-positive rate | 11.1267% | 0.3516% |
| Specificity | 88.8733% | 99.6484% |
| Accuracy | 88.2587% | 98.0287% |
| Balanced accuracy | 69.9685% | 49.8242% |
| Matthews correlation coefficient | 0.1567 | -0.0076 |

The increase in conventional accuracy does not establish improved
detection effectiveness.

The selected evaluation population contains substantially more
assumed-negative units than positive units.

An always-negative classifier would achieve approximately 98.37
percent accuracy under the strict ground-truth definition.

Its accuracy would therefore exceed the observed correlation
accuracy.

This comparison illustrates why accuracy must not be interpreted
in isolation in an imbalanced evaluation population.

---

## 6. RQ1 — False-Positive Reduction

The temporal correlation method reduced the false-positive count
from 633 to 20.

| Effect                                  |            Observed value |
| --------------------------------------- | ------------------------: |
| Baseline false positives                |                       633 |
| Correlation false positives             |                        20 |
| False positives removed                 |                       613 |
| Relative false-positive count reduction |                  96.8404% |
| Baseline false-positive rate            |                  11.1267% |
| Correlation false-positive rate         |                   0.3516% |
| Absolute false-positive rate reduction  | 10.7752 percentage points |

The relative false-positive reduction is calculated as:

(633 - 20) / 633 \* 100 = 96.8404%

The observed reduction concerns the selected assumed-negative
control population.

It does not establish an equivalent reduction in operational
false-positive rates across other endpoint environments.

### 6.1 Structural Interpretation

The correlation detector requires additional evidence from
behavioral indicators shared with the baseline.

Its positive prediction set is therefore a subset of the
baseline-positive prediction set.

A non-increasing false-positive count follows from this
structural relationship.

The empirical contribution is the measured magnitude of the
reduction and its associated detection coverage cost.

### 6.2 Answer to RQ1

Temporal correlation substantially reduced false-positive detections
within the selected negative-control population.

However, the reduction cannot be interpreted independently of
the corresponding loss of true-positive detections.

---

## 7. RQ2 — Detection Effectiveness Trade-off

### 7.1 True-Positive Preservation

| Property                            | Count |
| ----------------------------------- | ----: |
| Baseline-detected positive units    |    48 |
| Correlation-detected positive units |     0 |
| Common detected positive units      |     0 |
| Baseline true positives lost        |    48 |
| Relative true-positive loss         |  100% |

Correlation did not preserve any positive unit detected by
the baseline.

Under strict ground truth, recall decreased from 51.06 percent
to zero.

Precision and F1-score also decreased to zero.

### 7.2 Alert Volume

| Metric                                      | Baseline | Correlation |
| ------------------------------------------- | -------: | ----------: |
| Total alerts                                |   17,937 |          44 |
| Alerts attributed to strict positive units  |       85 |           0 |
| Alerts attributed to assumed-negative units |    8,623 |          20 |
| Alerts attributed to strict unknown units   |    9,229 |          24 |

Total alerts removed:

17,937 - 44 = 17,893

Relative alert-volume reduction:

17,893 / 17,937 \* 100 = 99.7547%

Alert counts are distinct from the number of evaluation
units predicted positive.

Multiple baseline alerts may be attributed to one unit.

The correlation method emits at most one alert per
evaluated process-hour unit.

### 7.3 Detection Effectiveness Interpretation

The observed alert suppression was not accompanied by an
improvement in precision, recall, F1-score, balanced accuracy,
or Matthews correlation coefficient.

The correlation detector removed all baseline true positives
while retaining a small number of assumed-negative detections.

The resulting behavior does not support a claim of improved
detection effectiveness.

### 7.4 Answer to RQ2

Requiring both research indicators introduced a severe
detection coverage trade-off.

Although correlation substantially reduced false positives
and total alert volume, it eliminated every true-positive
detection achieved by the baseline.

---

## 8. RQ3 — Temporal Window Sensitivity

### 8.1 Evaluated Windows

The evaluated correlation windows were 5, 15, 30, 60, and
120 seconds.

The primary 30-second configuration was reused.

Four additional detection configurations were executed.

### 8.2 Strict Ground-Truth Results

| Window |  TP |    TN |  FP |  FN | Recall |     FPR | Alerts |
| -----: | --: | ----: | --: | --: | -----: | ------: | -----: |
|    5 s |   0 | 5,669 |  20 |  94 |     0% | 0.3516% |     44 |
|   15 s |   0 | 5,669 |  20 |  94 |     0% | 0.3516% |     44 |
|   30 s |   0 | 5,669 |  20 |  94 |     0% | 0.3516% |     44 |
|   60 s |   0 | 5,669 |  20 |  94 |     0% | 0.3516% |     44 |
|  120 s |   0 | 5,669 |  20 |  94 |     0% | 0.3516% |     44 |

Under extended ground truth, the corresponding false-negative
count is 131 for every window.

The remaining confusion-matrix counts are unchanged.

### 8.3 Decision-Set Verification

Baseline decisions remained invariant across the evaluated
correlation windows.

Correlation decision-set monotonicity was verified.

The observed correlation-positive sets were identical across
the five evaluated windows.

This finding is stronger than equality of aggregate metrics
alone.

It does not establish equality of individual alert timestamps.

### 8.4 Answer to RQ3

No change in binary detection decisions was observed across
the evaluated temporal windows.

Increasing the window from 5 to 120 seconds did not restore
positive detection coverage.

A plausible explanation is insufficient co-occurrence of the
required behavioral indicator families within the selected
process-hour contexts.

The exact cause was not independently isolated through a
separate causal experiment.

---

## 9. RQ4 — Telemetry Loss Sensitivity

### 9.1 Experimental Conditions

Telemetry loss was simulated by uniform random event removal
without replacement.

The evaluated loss levels were 0, 5, 10, 20, 30, and 50 percent.

Each nonzero loss level was evaluated using ten predefined
random seeds.

The zero-loss reference reuses the primary experiment once.

Original evaluation unit identities and ground-truth labels
were preserved.

### 9.2 Baseline Results — Strict Ground Truth

Values for nonzero loss levels are medians across ten seeds.

| Loss | TP | FP | Precision | Recall | F1-score | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0% | 48 | 633 | 7.05% | 51.06% | 12.39% | 11.13% |
| 5% | 46 | 623.5 | 6.87% | 48.94% | 12.04% | 10.96% |
| 10% | 44.5 | 611.5 | 6.76% | 47.34% | 11.83% | 10.75% |
| 20% | 40.5 | 590.5 | 6.40% | 43.09% | 11.15% | 10.38% |
| 30% | 36 | 565 | 5.98% | 38.30% | 10.34% | 9.93% |
| 50% | 25.5 | 514.5 | 4.79% | 27.13% | 8.14% | 9.04% |

Each metric is aggregated independently across seeds.

Metrics calculated from median confusion-matrix counts do
not necessarily equal the median of the corresponding metrics.

Fractional count medians reflect aggregation across ten
repetitions rather than fractional evaluation units.

### 9.3 Baseline Recall Dispersion

| Loss | Median recall | Q1 | Q3 | IQR (pp) |
| --- | ---: | ---: | ---: | ---: |
| 0% | 51.06% | 51.06% | 51.06% | 0.00 |
| 5% | 48.94% | 48.14% | 49.73% | 1.60 |
| 10% | 47.34% | 46.81% | 47.87% | 1.06 |
| 20% | 43.09% | 40.69% | 44.41% | 3.72 |
| 30% | 38.30% | 35.37% | 40.16% | 4.79 |
| 50% | 27.13% | 26.60% | 29.52% | 2.93 |

The zero-loss reference contains one observation.

Its reported zero spread does not establish absence of
operational variation.

The interquartile ranges for nonzero loss levels describe
variation across the selected random removal seeds.

They are not population confidence intervals.

### 9.4 Baseline Recall Degradation

At 50 percent telemetry loss:

| Effect                            |                     Value |
| --------------------------------- | ------------------------: |
| Original strict recall            |                  51.0638% |
| Median strict recall              |                  27.1277% |
| Absolute recall reduction         | 23.9362 percentage points |
| Relative recall reduction         |                  46.8750% |
| Relative original recall retained |                  53.1250% |

### 9.5 Correlation Results

| Loss | Median TP | Median FP | Median FPR | Median alerts |
| --- | ---: | ---: | ---: | ---: |
| 0% | 0 | 20 | 0.3516% | 44 |
| 5% | 0 | 18 | 0.3164% | 39.5 |
| 10% | 0 | 16 | 0.2812% | 35 |
| 20% | 0 | 13 | 0.2285% | 29.5 |
| 30% | 0 | 10 | 0.1758% | 22 |
| 50% | 0 | 5 | 0.0879% | 11.5 |

Correlation recall remained zero across all evaluated
loss levels and seeds.

Its F1-score also remained zero.

Precision is zero when false-positive predictions exist
without true positives, and undefined when no positive
predictions exist in the binary evaluation population.

### 9.6 Fully Removed Evaluation Units

| Loss | Median fully removed units |
| --- | ---: |
| 0% | 0 |
| 5% | 440.5 |
| 10% | 880.5 |
| 20% | 1,798.5 |
| 30% | 2,732.5 |
| 50% | 4,684.5 |

At 50 percent telemetry loss, approximately 39.85 percent
of the original evaluation units lost all selected telemetry
in the median observation.

These units remained members of the evaluation population.

They were not silently excluded from classification metrics.

### 9.7 Extended Ground-Truth Recall

| Loss | Strict baseline recall | Extended baseline recall | Extended baseline F1-score |
| --- | ---: | ---: | ---: |
| 0% | 51.06% | 36.64% | 11.82% |
| 5% | 48.94% | 35.11% | 11.49% |
| 10% | 47.34% | 33.97% | 11.27% |
| 20% | 43.09% | 30.92% | 10.61% |
| 30% | 38.30% | 27.48% | 9.82% |
| 50% | 27.13% | 19.47% | 7.69% |

Correlation recall remained zero under both ground-truth
profiles.

### 9.8 Floor Effect

The correlation method already exhibited zero recall
without simulated telemetry loss.

The absence of further recall deterioration therefore
represents a floor effect.

It does not demonstrate superior robustness.

A reduction in alert count under degraded telemetry
may instead reflect loss of observable evidence.

### 9.9 Answer to RQ4

The baseline exhibited decreasing median detection effectiveness
across the evaluated random telemetry-loss levels. Individual seed
outcomes need not be monotonic because masks need not be nested.

At 50 percent loss, its median recall was reduced by
46.875 percent relative to the original recall.

Correlation remained unable to identify positive units.

The findings are restricted to the predefined event-removal
model and selected evaluation population.

---

## 10. Ground-Truth Sensitivity — EXP-04

### 10.1 Comparative Results

| Metric         | Baseline strict | Baseline extended | Correlation strict | Correlation extended |
| -------------- | --------------: | ----------------: | -----------------: | -------------------: |
| Positive units |              94 |               131 |                 94 |                  131 |
| TP             |              48 |                48 |                  0 |                    0 |
| TN             |           5,056 |             5,056 |              5,669 |                5,669 |
| FP             |             633 |               633 |                 20 |                   20 |
| FN             |              46 |                83 |                 94 |                  131 |
| Precision      |           7.05% |             7.05% |                 0% |                   0% |
| Recall         |          51.06% |            36.64% |                 0% |                   0% |
| F1-score       |          12.39% |            11.82% |                 0% |                   0% |
| FPR            |          11.13% |            11.13% |              0.35% |                0.35% |

### 10.2 Interpretation

The extended profile adds 37 positive evaluation units. Class 2
includes attack-related activity that is not necessarily inherently
malicious; the profiles therefore define different scoring targets.

Neither detector identified any of these additional
positive units.

Baseline recall therefore decreased by approximately
14.42 percentage points.

The detector predictions themselves remained unchanged.

This result demonstrates the sensitivity of measured
detection effectiveness to ground-truth definitions.

The central negative empirical finding remains unchanged
under the extended label profile.

---

## 11. Stratified Analysis — EXP-05

Stratified analysis reuses the primary detector predictions.

The evaluated dimensions are endpoint, UTC date, UTC source
hour, and weekday versus weekend.

### 11.1 Endpoint-Level Results

Strict ground truth:

| Metric | Endpoint A | Endpoint B |
| --- | ---: | ---: |
| Evaluation units | 6,413 | 5,342 |
| Positive units | 42 | 52 |
| Assumed-negative units | 3,189 | 2,500 |
| Baseline TP | 21 | 27 |
| Baseline FP | 330 | 303 |
| Baseline recall | 50.00% | 51.92% |
| Baseline FPR | 10.35% | 12.12% |
| Correlation TP | 0 | 0 |
| Correlation FP | 12 | 8 |
| Correlation recall | 0% | 0% |
| Correlation FPR | 0.376% | 0.320% |

Endpoint aliases are used in this document instead of
the original endpoint identifiers.

Correlation exhibited zero recall on both endpoints.

The two observed endpoints do not establish generalization
to other Windows systems.

### 11.2 UTC Hour Results

| UTC hour | Positive units | Baseline recall | Baseline FPR | Correlation recall | Correlation FPR |
| --- | ---: | ---: | ---: | ---: | ---: |
| 08 | 14 | 50.00% | 3.04% | 0% | 0.71% |
| 10 | 4 | 75.00% | N/A | 0% | N/A |
| 11 | 33 | 45.45% | 19.62% | 0% | 0.00% |
| 15 | 43 | 53.49% | 18.46% | 0% | 0.00% |

All 44 correlation alerts occurred in the 08:00 UTC
source-hour stratum.

The baseline produced 13,076 alerts in the 11:00 UTC
stratum, representing approximately 72.90 percent
of its total alert volume.

The hour-specific results are descriptive.

Different activity composition and non-random source-hour
selection prevent an independent causal interpretation.

### 11.3 Weekday and Weekend Results

| Metric | Weekday | Weekend |
| --- | ---: | ---: |
| Evaluation units | 9,865 | 1,890 |
| Strict positive units | 88 | 6 |
| Baseline TP | 46 | 2 |
| Baseline recall | 52.27% | 33.33% |
| Baseline FPR | 11.14% | 11.05% |
| Correlation recall | 0% | 0% |
| Correlation FPR | 0.348% | 0.368% |

The weekend stratum contains only six strict positive units.

The observed recall difference is insufficient to establish
an independent weekday or weekend effect.

### 11.4 Calendar-Date Interpretation

The selected attack-period dates range from 6 January 2025
through 13 January 2025.

The selected negative-control dates range from 14 January 2025
through 19 January 2025.

Calendar date and cohort membership are therefore confounded.

Some strata lack positive units, assumed-negative units,
or both relevant metric denominators.

A precision value of 100 percent in an attack-period stratum
does not demonstrate absence of false alerts when that
stratum contains no assumed-negative evaluation units.

The complete date-specific results are retained in the
private scientific evidence reports. The extended-profile strata
retain zero correlation true positives; baseline recall is 36.84
percent and 36.49 percent on endpoints A and B, respectively.
FPR is unchanged because the assumed-negative population and
predictions remain unchanged.

### 11.5 Stratified Analysis Conclusion

Correlation failed to identify positive units across both
observed endpoints and all evaluated temporal strata
containing positive units.

The observed weakness was not confined to a single
endpoint or evaluated source-hour group.

This conclusion remains limited to the selected strata
and research configuration.

---

## 12. RQ5 — Computational Cost

### 12.1 Benchmark Accounting

| Property                       |     Value |
| ------------------------------ | --------: |
| Benchmark pairs                |        10 |
| Baseline workers               |        10 |
| Correlation workers            |        10 |
| Total isolated workers         |        20 |
| Events per worker              |   359,599 |
| Units per worker               |    11,755 |
| Total event observations       | 7,191,980 |
| Workload iterations per worker |         1 |

All workers reproduced the expected alert counts from
the primary comparison.

### 12.2 Computational Performance

| Metric | Baseline | Correlation |
| --- | ---: | ---: |
| Median wall time | 1,455.14 ms | 2,140.58 ms |
| Wall-time IQR | 53.28 ms | 98.38 ms |
| Median CPU time | 1,453.12 ms | 2,117.19 ms |
| CPU-time IQR | 46.88 ms | 97.66 ms |
| Median initial RSS | 470.50 MiB | 471.14 MiB |
| Median final RSS | 470.62 MiB | 471.23 MiB |
| Median peak RSS | 534.43 MiB | 534.62 MiB |
| Peak RSS IQR | 0.61 MiB | 0.58 MiB |
| Median throughput | 247,169.94 events/s | 167,991.18 events/s |

Computational performance measurements concern offline
processing of previously loaded telemetry.

They do not represent end-to-end live endpoint throughput.

### 12.3 Paired Computational Overhead

| Statistic | Wall-time overhead | CPU-time overhead |
| --------- | -----------------: | ----------------: |
| Minimum   |             37.37% |            37.89% |
| Q1        |             43.20% |            42.93% |
| Median    |             44.59% |            43.96% |
| Q3        |             45.62% |            46.42% |
| Maximum   |             51.54% |            51.09% |
| IQR       |            2.42 pp |           3.49 pp |

Correlation required more wall-clock time in all ten
benchmark pairs.

It also required more CPU time in all ten pairs.

The overhead values are medians of paired relative
differences rather than ratios of the independent
method medians.

### 12.4 Memory Consumption

Paired peak RSS differences are calculated as correlation
peak RSS minus baseline peak RSS.

| Statistic | Difference in bytes |
| --------- | ------------------: |
| Minimum   |            -942,080 |
| Q1        |            -304,128 |
| Median    |             -65,536 |
| Q3        |             110,592 |
| Maximum   |             643,072 |
| IQR       |             414,720 |

The median paired difference is -0.0625 MiB.

Whole-worker peak memory consumption was descriptively
similar for the two evaluated methods.

No formal equivalence test was performed.

Peak RSS includes the worker lifetime, dataset loading,
Python runtime, and possible compatibility adapter overhead.

The measurements do not establish equivalent detector-only
memory requirements.

### 12.5 Throughput Interpretation

The correlation method exhibited approximately 32.03
percent lower median throughput than the baseline.

This difference concerns the specific implementation,
workload, hardware, and software environment.

It should not be generalized to all correlation algorithms.

---

## 13. RQ5 — Detection Latency

### 13.1 Baseline Detection Delay

The following values apply to the detected positive units
under both ground-truth profiles. The 48 baseline detections are
conditional on unit-level attribution, not proof of recognition
of each labelled event.

| Metric                        |         Value |
| ----------------------------- | ------------: |
| Detected positive units       |            48 |
| Minimum observed delay        |     0 seconds |
| Median observed delay         |     0 seconds |
| Maximum observed delay        | 73.71 seconds |
| Observed delay IQR            |     0 seconds |
| Median label-relative offset  |     0 seconds |
| Maximum label-relative offset | 73.71 seconds |

### 13.2 Label-Relative Timing

| First attributed alert timing | Units |
| ----------------------------- | ----: |
| Before first labelled event   |     0 |
| At first labelled event       |    37 |
| After first labelled event    |    11 |

Of the 48 detected positive units, approximately 77.08
percent had their first attributed alert at the timestamp
of the first labelled event.

A zero event-time delay does not mean zero computational
processing time.

The first labelled event is not independently established
as the actual beginning of an attack.

### 13.3 Correlation Detection Latency

The correlation method detected no ground-truth-positive
evaluation units.

Its positive-unit detection delay is therefore undefined.

Under both ground-truth profiles:

- Common detected positive units: 0.
- Paired detection latency: unavailable.
- Additional correlation delay: undefined.

The absence of detected positive units must not be
represented as zero-second detection latency.

### 13.4 Answer to RQ5

The evaluated temporal correlation implementation introduced
additional computational processing costs without a
corresponding improvement in detection effectiveness.

Whole-worker memory measurements remained descriptively
similar.

A direct paired comparison of positive-unit detection
latency was unavailable because the correlation method
produced no true-positive detections.

---

## 14. Consolidated Research Question Findings

| Question | Principal finding                                                                                        |
| -------- | -------------------------------------------------------------------------------------------------------- |
| RQ1      | False-positive count reduced by 96.84%                                                                   |
| RQ2      | All 48 baseline true positives were lost                                                                 |
| RQ3      | No binary decision changes across 5–120-second windows                                                   |
| RQ4      | Baseline median recall reduced by 46.875% at 50% telemetry loss                                          |
| RQ5      | Wall-time overhead of 44.59%; CPU-time overhead of 43.96%; paired positive detection latency unavailable |

These findings are conditional on the selected dataset,
behavioral indicators, process-hour attribution policy,
and experimental environment.

---

## 15. Scientific Validation

| Validation activity                   | Passed checks |
| ------------------------------------- | ------------: |
| Temporal sensitivity validation       |         72/72 |
| Detection matrix validation           |       390/390 |
| Telemetry loss scientific analysis    |   2,023/2,023 |
| Primary scientific results validation |         91/91 |
| Final benchmark evidence validation   |       270/270 |
| Scientific evidence consolidation     |         42/42 |
| Total recorded checks                 |   2,888/2,888 |

These are implemented validation conditions recorded in
the corresponding research evidence reports.

They are not independent experimental replications,
statistical significance tests, or software test counts.

The benchmark statistics were reconstructed from
the stored worker measurements.

The final consolidation did not rerun detection experiments
or benchmark workers.

---

## 16. Discussion

### 16.1 Alert Suppression Versus Detection Effectiveness

Reducing the number of generated alerts is often desirable
in security monitoring.

However, alert reduction is not intrinsically equivalent
to improved detection quality.

The evaluated correlation detector demonstrated substantial
alert suppression while losing all observed true positives.

This distinction is particularly important when evaluating
behavioral detection systems under incomplete telemetry
and imbalanced ground-truth populations.

### 16.2 Structural Detection Constraints

The evaluated correlation method acts as a restrictive
filter over indicators available to the baseline detector.

Its design guarantees that positive unit predictions
cannot exceed the corresponding baseline-positive set.

The empirical findings quantify the severity of the
resulting detection coverage trade-off.

They do not demonstrate that every temporal correlation
method necessarily exhibits the same behavior.

### 16.3 Temporal Window Limitations

The invariance of observed decisions across the evaluated
windows suggests that increasing the window alone was
insufficient to recover positive detection coverage.

Insufficient co-occurrence of the selected indicator
families is a plausible explanation.

Other possible contributing factors include the selected
rule predicates, process association boundaries, hourly
segmentation, and limited event-family coverage.

These explanations remain interpretive rather than
independently verified causal findings.

### 16.4 Operational Implications

An alert-reduction mechanism should be evaluated jointly
with detection coverage, precision, false-positive behavior,
computational cost, and telemetry completeness.

A restrictive correlation configuration may be unsuitable
as a standalone replacement for broader detection coverage.

Alternative designs could retain single-event alerts while
using correlation to enrich, prioritize, or contextualize
selected observations.

Such alternative designs were not evaluated in the
completed experiment matrix.

### 16.5 Research Contribution

The contribution of this study is a controlled empirical
characterization of one lightweight correlation design.

The research combines:

- Explicit dataset qualification.
- Paired detector evaluation.
- Predefined temporal sensitivity analysis.
- Seeded telemetry-loss experiments.
- Ground-truth sensitivity analysis.
- Descriptive stratified comparisons.
- Isolated computational benchmarking.
- Versioned experimental provenance.
- Transparent reporting of negative findings.

The study does not claim invention of temporal correlation
or universal superiority of single-event detection.

---

## 17. Interpretation Boundaries

The results must be interpreted subject to the following
principal conditions:

1. Label-informed selection of attack-period source hours.
2. Assumed-negative rather than individually verified
   benign control units.
3. Exclusion of unknown units from binary classification metrics.
4. Limited endpoint and event-family coverage.
5. Process-hour rather than complete process-lifetime evaluation.
6. Dependence between observations and repeated configurations.
7. Cohort-conditional precision and accuracy.
8. Descriptive rather than causal stratified analysis.
9. A predefined random telemetry-removal model.
10. A zero-recall floor effect for correlation.
11. Detection latency conditional on successful detection.
12. Offline rather than live processing measurements.
13. Whole-worker rather than detector-only memory measurements.
14. A separately registered post-freeze benchmark adapter.
15. Absence of independent external replication and peer review.

No formal statistical significance or population-level
confidence claims are made.

---

## 18. Research Evidence Provenance

### 18.1 Experimental Revision

Git tag:

wetd-experiment-v1.0

Git commit:

ac6c71477afc5bf35fc7cfd6680cacc754104060

Configuration freeze:

WETD-FREEZE-002

Configuration freeze SHA-256:

58a6322d8ca7024236e0941bfe01243e5b65556ca576b70b776ecd95d2e774b7

### 18.2 Consolidated Evidence

Evidence identifier:

WETD-RESULTS-001

Consolidated scientific results SHA-256:

2d85cf1557a5b0bea0b39afac23cac2d7eab891d6f9a357ba18334e58d0a09ef

### 18.3 Benchmark Compatibility

Compatibility identifier:

WETD-BENCH-COMPAT-001

Compatibility authorization SHA-256:

799989b46ac346d73f796fb5659de1d88e81d66ccec0479da4106c73ce422114

The benchmark execution additionally depends on the
registered Windows compatibility adapter.

This adapter is not part of the original frozen Git revision.

---

## 19. Conclusion

Within the evaluated DEDALE population, lightweight
temporal event correlation substantially reduced
false-positive detections and total alert volume.

However, these reductions were accompanied by complete
loss of the true-positive detections achieved by the
single-event baseline.

Increasing the temporal window did not restore detection
coverage.

Correlation also introduced measurable wall-clock and
CPU-time overhead.

The evaluated configuration therefore did not demonstrate
improved detection effectiveness relative to the baseline.

These results support the importance of jointly evaluating
alert suppression, detection coverage, telemetry quality,
and computational cost.

The negative empirical outcome is retained as a central
scientific finding rather than being removed through
post-evaluation rule tuning.

---

## 20. Related Research Materials

- [Dataset Qualification](dataset_qualification.md)
- [Experimental Evaluation Methodology](experimental_evaluation.md)
- [Final DEDALE Evaluation Protocol](../../experiments/dedale_evaluation_protocol_final.json)
- [Experiment Matrix](../../experiments/dedale_experiment_matrix.json)
- [Literature Review](../../experiments/dedale_literature_review.md)

### Academic Research Archive

The corresponding academic documentation, research
report, and reviewed experimental materials are
maintained in the Google Drive research archive.

[WETD Academic Research Archive](https://drive.google.com/drive/folders/1vcCu7sao8M2fW5ifkm5WlCWDy2no5Z76?usp=sharing)

The technical repository and academic archive are
synchronized at defined research milestones.

Private event-level evidence is excluded from public
documentation.


### Cross-platform documentation

[Technical repository](https://github.com/Amirgz-83/windows-endpoint-threat-detection) · [Academic research archive](https://drive.google.com/drive/folders/1vcCu7sao8M2fW5ifkm5WlCWDy2no5Z76?usp=sharing).

The academic counterpart is mapped by document ID and version.
The documentation commit and exact document link will be recorded
in the academic project index after the documentation commit.

---

**WETD — Independent Experimental Cybersecurity Research**

**Document:** WETD-FINDINGS-001
**Milestone:** 3
**Version:** 1.1
