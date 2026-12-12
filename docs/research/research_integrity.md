# Research Integrity and Experimental Change Control

**Project:** Windows Endpoint Threat Detection (WETD)
**Document ID:** WETD-INTEGRITY-001
**Research Milestone:** Milestone 3
**Evaluation Protocol:** WETD-EXP-002
**Consolidated Evidence:** WETD-RESULTS-001
**Document Version:** 1.1
**Status:** Experimental execution and internal validation completed

---

## 1. Research Title

**Evaluating Lightweight Temporal Event Correlation for Windows
Endpoint Threat Detection: A Controlled Empirical Study Using DEDALE**

---

## 2. Purpose

This document describes the research integrity principles,
methodological decisions, experimental change-control procedures,
execution incidents, corrective actions, and evidence-preservation
practices adopted during the WETD research project.

Its purpose is to establish a transparent distinction between:

- Original research intentions.
- Dataset qualification decisions.
- Pre-execution methodological changes.
- Frozen experimental requirements.
- Execution infrastructure corrections.
- Accepted experimental measurements.
- Post-execution scientific analysis.
- Subsequent documentation and publication activities.

Research integrity requires accurate reporting of both successful
and unsuccessful experimental activities.

An unsuccessful execution attempt must not be silently removed
from the research history when it affects the provenance or
interpretation of accepted results.

---

## 3. Research Integrity Principles

The following principles guide the completed experimental study.

### 3.1 Transparency

Research decisions, experimental configurations, observed
limitations, and relevant execution incidents are documented.

The technical implementation and scientific interpretation
remain distinguishable.

### 3.2 Traceability

Accepted experimental results are associated with registered
source revisions, dataset artifacts, configuration fingerprints,
execution receipts, and scientific evidence reports.

### 3.3 Preservation of Historical Evidence

Historical research records are retained rather than rewritten
to create the appearance of an uninterrupted successful
experimental process.

### 3.4 Methodological Consistency

The predefined evaluation population, detection rules,
ground-truth definitions, and experimental parameters are
preserved throughout accepted experimental execution.

### 3.5 Honest Scientific Interpretation

Observed results are reported regardless of whether they
support the anticipated advantages of temporal correlation.

### 3.6 Responsible Evidence Handling

Sensitive telemetry and detailed experimental records remain
restricted until an appropriate disclosure review has been
completed.

### 3.7 Accurate Research Claims

Internal software verification and scientific evidence
validation are not presented as independent peer review,
external replication, or institutional research approval.

---

## 4. Evolution of the Research Methodology

### 4.1 Original Research Proposal

The original research proposal described a controlled
scenario-based comparison of single-event detection and
multi-event behavioral correlation.

The proposed evaluation involved locally collected
Windows endpoint telemetry.

The original proposal remains part of the version-controlled
research history.

It is not represented as the final executed methodology.

### 4.2 Transition to Offline Evaluation

The existing development host was not suitable for
authorized, isolated live endpoint security experimentation.

The research methodology was therefore revised to use
recorded telemetry from publicly available research datasets.

The accepted experimental study uses offline processing
rather than live attack execution.

This methodological decision was established before the
accepted held-out detection experiments.

### 4.3 Dataset Qualification Decisions

The investigated labelled CSV representation of LMD-2023
did not satisfy the required event-identity and temporal
qualification conditions.

The selected DEDALE subset was subsequently qualified
for the final comparative evaluation.

This decision concerns suitability for the specific WETD
research requirements rather than universal dataset quality.

### 4.4 Final Evaluation Protocol

The finalized DEDALE methodology is identified by:

```text
WETD-EXP-002
```

The protocol establishes the final research questions,
evaluation unit, ground-truth profiles, research rules,
experimental factors, and measurement policies.

The original scenario-based proposal is superseded by
the finalized DEDALE evaluation protocol.

See [Final Evaluation Protocol](../../experiments/dedale_evaluation_protocol_final.json).

---

The protocol (revision 2), matrix, calibration decision, negative-control
plan and ruleset rationale are preserved pre-execution snapshots. Fields
such as `final_design_pending_freeze`, `configuration_frozen: false` and
`approved_for_final_evaluation: false` describe their creation stage,
not the later execution status. The subsequent internal research
authorization, accepted freeze, receipts and consolidated report record
the later state. Historical files are not retroactively edited.

---

## 5. Research Authorization

### 5.1 Internal Research Authorization

The finalized evaluation protocol was associated with
an internal research authorization record.

Authorization identifier:

```text
WETD-APPROVAL-001
```

Registered SHA-256:

```text
d5fa7ce1607436646cb43a332537093369d79284b6b0fb8f34d054c8c8d316a2
```

The authorization records the internal decision to
proceed with the defined experimental methodology.

### 5.2 Authorization Boundaries

The internal authorization must not be represented as:

- University ethics committee approval.
- Independent academic supervision.
- External institutional research authorization.
- Independent methodological certification.
- Formal academic peer review.

The project is an independent experimental research
activity.

### 5.3 Research Scope

The accepted evaluation is restricted to defensive
cybersecurity research using recorded telemetry.

No live malware execution or unauthorized activity
against external systems was required.

See [Research Approval Record](../../experiments/dedale_research_approval.json).

---

## 6. Calibration and Held-Out Evaluation Separation

The pilot population was excluded from final held-out
effectiveness evaluation and computational benchmarking.

The pilot was used to verify research-rule behavior
and the experimental processing pipeline.

The predefined research rules and primary 30-second
correlation window were retained.

No post-evaluation rule optimization was performed
using the accepted held-out detector outcomes.

However, earlier dataset qualification included
label inventories and aggregate temporal inspection
of selected labelled process groups.

The held-out population must therefore not be
described as completely unseen before evaluation.

The study distinguishes between prior dataset
qualification and optimization based on final
detector performance.

See [Calibration Decision](../../experiments/dedale_calibration_decision.json).

---

## 7. Configuration Freeze and Change Control

### 7.1 Purpose of the Freeze

The configuration freeze binds the accepted experimental
execution to a specific implementation revision and
registered research inputs.

The freeze is intended to prevent unnoticed changes to
the experimental configuration during accepted execution.

### 7.2 Protected Experimental Components

The protected experimental provenance includes:

- Source code revision.
- Registered software environment.
- Prepared dataset artifacts.
- Ground-truth definitions.
- Research detection rules.
- Correlation configuration.
- Evaluation protocol.
- Experiment matrix.
- Prerequisite research evidence.

### 7.3 Change-Control Policy

Changes affecting scientific parameters after observing
held-out detector outcomes would require explicit
methodological disclosure and a separate experimental
revision.

Execution infrastructure corrections must be documented
independently from changes to scientific methodology.

A correction must not be used to conceal unfavorable
experimental results.

### 7.4 Historical Freeze Preservation

Later documentation revisions do not replace the
experimental Git revision.

The original accepted configuration freeze remains
a historical execution record.

It must not be rewritten merely to accommodate
subsequent documentation changes.

---

## 8. Incident Inventory

Two principal execution infrastructure incidents are
documented in the completed research history.

| Incident          | Description                                        | Final disposition      |
| ----------------- | -------------------------------------------------- | ---------------------- |
| WETD-INCIDENT-001 | Incomplete configuration freeze input validation   | Corrected and archived |
| WETD-INCIDENT-002 | Windows benchmark process-identity incompatibility | Corrected and archived |

Both incidents concern experimental infrastructure.

They did not require modification of the selected
scientific research rules, ground-truth definitions,
evaluation population, or predefined experimental
parameters.

The incidents are described separately because they
occurred at different stages of the research process.

---

## 9. WETD-INCIDENT-001: Configuration Freeze Validation

### 9.1 Incident Classification

| Property                            | Description                                    |
| ----------------------------------- | ---------------------------------------------- |
| Incident identifier                 | WETD-INCIDENT-001                              |
| Affected component                  | Configuration freeze generation and validation |
| Incident category                   | Experimental provenance validation             |
| Research stage                      | Before accepted held-out detector execution    |
| Accepted detector outcomes affected | None                                           |
| Final disposition                   | Corrected and archived                         |

### 9.2 Affected Revision

The unsuccessful initial freeze attempt was associated
with the preceding research revision identified by:

```text
9b08280
```

The initial freeze artifact contained incomplete
required input information.

In particular, required provenance inputs were not
correctly populated.

### 9.3 Root Cause

The freeze-generation implementation contained a
control-flow and indentation defect affecting the
construction of required freeze inputs.

The existing validation behavior did not adequately
reject the incomplete input structure.

This represented a provenance-validation weakness
rather than a change in detector methodology.

### 9.4 Scientific Risk

Accepting an incomplete freeze could prevent reliable
association of later experimental evidence with the
required source revision, configuration, and inputs.

Such a record would provide insufficient provenance
for the intended experimental change-control policy.

### 9.5 Corrective Actions

The corrective work included:

1. Investigation of the incomplete input structure.
2. Correction of the freeze-generation implementation.
3. Explicit rejection of incomplete required freeze inputs.
4. Verification of the complete freeze lifecycle.
5. Execution of the software regression test suite.
6. Registration of the corrected experimental revision.
7. Preservation of the unsuccessful freeze attempt.
8. Generation and verification of a new configuration freeze.

### 9.6 Corrected Experimental Revision

The corrected experimental implementation is identified by:

```text
ac6c71477afc5bf35fc7cfd6680cacc754104060
```

The associated commit message is:

```text
fix: reject incomplete research freeze inputs and verify full freeze lifecycle
```

The final revision contained 55 Git commits.

### 9.7 Corrected Revision Verification

The corrected revision underwent local software
verification and final experimental readiness checks.

The recorded verification results included:

| Verification property              |              Result |
| ---------------------------------- | ------------------: |
| Automated software tests           |        1,269 passed |
| Final revision verification        | 18/18 checks passed |
| Working tree at accepted execution |               Clean |

The corrected revision was accepted before the final
held-out detection experiments.

### 9.8 Historical Incident Preservation

The unsuccessful freeze attempt and its associated
incident record are retained in restricted research
storage.

The incident record SHA-256 is:

```text
4ac800912f92c246c21947f1ffea545cc1b20d6ce95316aaa7e1381e3fec5330
```

The failed freeze was not substituted for the
subsequently accepted configuration freeze.

### 9.9 Scientific Impact

The correction strengthened experimental provenance
validation before accepted detector execution.

It did not introduce post-evaluation tuning of the
detection rules or correlation parameters.

No accepted held-out detector measurement depended
on the invalid initial freeze.

---

## 10. Accepted Configuration Freeze

### 10.1 Freeze Identification

The corrected and accepted configuration freeze is
identified by:

```text
WETD-FREEZE-002
```

Registered SHA-256:

```text
58a6322d8ca7024236e0941bfe01243e5b65556ca576b70b776ecd95d2e774b7
```

Experimental Git revision:

```text
ac6c71477afc5bf35fc7cfd6680cacc754104060
```

Experimental Git tag:

```text
wetd-experiment-v1.0
```

### 10.2 Accepted Execution Boundary

The accepted freeze was established before the final
held-out detection experiment matrix was executed.

The detection experiment receipts and associated
evidence refer to this accepted freeze.

### 10.3 Subsequent Preservation

The accepted freeze remained unchanged throughout
the completed detection experiments, benchmark
compatibility investigation, accepted benchmark
execution, and final scientific evidence consolidation.

The later Git tag identifies the historical revision
without modifying its contents.

---

## 11. WETD-INCIDENT-002: Windows Benchmark Compatibility

### 11.1 Incident Classification

| Property                                   | Description                          |
| ------------------------------------------ | ------------------------------------ |
| Incident identifier                        | WETD-INCIDENT-002                    |
| Affected experiment                        | EXP-06                               |
| Affected component                         | Benchmark worker identity validation |
| Research stage                             | After accepted detection experiments |
| Accepted benchmark measurements at failure | 0                                    |
| Final disposition                          | Corrected and archived               |

### 11.2 Incident Description

The original benchmark runner expected each measurement
worker to have a direct parent-process relationship
with the benchmark runner.

The first baseline worker was executed, but its
returned evidence failed the process-identity
validation condition.

The failed validation condition was:

```text
worker_process_identity
```

The benchmark stopped without accepting the
measurement.

No accepted worker report, benchmark summary, or
completed benchmark receipt was generated by that
attempt.

### 11.3 Root Cause Investigation

On the evaluated Windows installation, launching
the Python virtual-environment executable introduced
an intermediate launcher process.

The observed process relationship consisted of:

```text
Benchmark runner
    |
    +-- Windows virtual-environment redirector
            |
            +-- Python measurement worker
```

The actual measurement worker was therefore not
a direct child of the benchmark runner.

The original validation logic did not account for
this observed process relationship.

The failure concerned process-identity validation
rather than an established failure of the detector
measurement implementation.

### 11.4 Scientific Risk

Removing process-identity validation entirely would
weaken the benchmark evidence requirements.

Accepting a failed measurement without correction
would create uncertainty concerning worker isolation
and experimental provenance.

The original process identities also needed to be
preserved without silently rewriting the stored
historical evidence.

### 11.5 Corrective Design

A separate Windows compatibility adapter was created
outside the original frozen experimental revision.

The adapter was designed to:

- Validate direct-child and observed redirector-mediated
  process relationships.
- Record the actual launcher and worker identities.
- Validate the worker's recorded process ancestry.
- Associate each invocation with a unique nonce.
- Check Python executable and environment consistency.
- Verify registered source fingerprints.
- Preserve the original worker identity evidence.
- Reuse the original measurement implementation.
- Enforce the separately registered compatibility
  authorization.

### 11.6 Legacy Validation Adaptation

The original benchmark runner includes a direct-parent
assumption in its worker validation procedure.

After validating the actual process relationship,
the compatibility adapter supplies a temporary
adapted document to that legacy validator.

Only the parent-process field required by the
legacy check is adapted in that temporary document.

The original worker evidence retains the observed
process identities and recorded ancestry.

This mechanism preserves the remaining legacy
validation checks while accommodating the observed
Windows launcher behavior.

The process identity evidence is based on locally
recorded operating-system process information.

It is not an independent cryptographic attestation
of process execution.

### 11.7 Corrective Scope

The compatibility correction did not modify:

- The accepted DEDALE dataset.
- The evaluation unit definitions.
- The research detection rules.
- The correlation window.
- Ground-truth classification policies.
- The benchmark workload.
- The number of paired repetitions.
- The counterbalanced execution schedule.
- The original measurement implementation.
- Previously accepted detection outcomes.
- The accepted configuration freeze.

The compatibility adapter nevertheless changes the
benchmark execution path and must therefore be
included in its provenance.

---

## 12. Benchmark Compatibility Verification

### 12.1 Compatibility Regression Tests

The compatibility adapter was verified using a
separate regression test suite.

The tests included:

- Direct-child process acceptance.
- Redirector-mediated process acceptance.
- Invalid process identifier rejection.
- Invalid ancestry rejection.
- Invocation nonce validation.
- Executable and environment consistency.
- Preservation of original worker evidence.
- Temporary legacy validation adaptation.
- Compatibility authorization enforcement.
- Probe execution without detector processing.

### 12.2 Verification Results

| Verification activity          |     Recorded result |
| ------------------------------ | ------------------: |
| Compatibility regression tests |        32/32 passed |
| Static analysis                |              Passed |
| Real subprocess verification   |              Passed |
| Compatibility registration     | 31/31 checks passed |

The regression tests and real subprocess probe were
completed before the accepted benchmark restart.

### 12.3 Real Subprocess Probe

The real subprocess probe confirmed the observed
Windows virtual-environment process relationship.

The accepted probe mode was:

```text
windows_venv_redirector
```

The probe did not load held-out telemetry or
execute either detector.

It verified the compatibility execution mechanism
rather than producing a benchmark measurement.

### 12.4 Compatibility Source Fingerprints

Adapter source SHA-256:

```text
a9643129b006c040d24dbf364f3acd43e5aa6c588355767466402172cf8cca18
```

Compatibility regression test SHA-256:

```text
52bbdc5051303a5505407963473779fed3ecef2d19a6c8eecef73ebbeb3de05e
```

Compatibility verification record SHA-256:

```text
65487e496dc57a77d8bc110c8ff770592c7023545149919870eaed13cf11ffaa
```

Compatibility registration script SHA-256:

```text
2bc542bd3af9e020c0d71f7af8c06458ce7b17108749cee86f5a205ccf9af6fb
```

---

## 13. Benchmark Compatibility Authorization

### 13.1 Authorization Identification

The corrected benchmark execution was associated
with a separately registered internal authorization.

Compatibility identifier:

```text
WETD-BENCH-COMPAT-001
```

Authorization SHA-256:

```text
799989b46ac346d73f796fb5659de1d88e81d66ccec0479da4106c73ce422114
```

### 13.2 Authorized Scope

The authorization was restricted to EXP-06 under
the predefined primary experimental conditions.

| Parameter                   | Authorized value |
| --------------------------- | ---------------: |
| Evaluation units            |           11,755 |
| Events per worker           |          359,599 |
| Correlation window          |       30 seconds |
| Telemetry loss              |               0% |
| Paired repetitions          |               10 |
| Total workers               |               20 |
| Expected baseline alerts    |           17,937 |
| Expected correlation alerts |               44 |

The failed initial measurement was not authorized
for reuse.

A complete fresh benchmark execution was required.

### 13.3 Authorization Boundary

The compatibility authorization represents an
internal research change-control record.

It does not constitute independent approval of
the correction or its scientific implications.

---

## 14. Historical Benchmark Attempt Preservation

The unsuccessful benchmark attempt was archived
before the corrected benchmark was executed.

The archived attempt directory contained no
accepted worker reports.

The associated incident record documents the
observed failure, corrective action, and
scientific impact assessment.

Incident record SHA-256:

```text
cd5f198129dd5954e69d433f784be135809b8ebfb8b4551cde21713f42827eec
```

An empty archived output directory does not
independently prove all circumstances of the
original failure.

The incident description also relies on the
recorded operator console evidence and the
subsequent process-identity investigation.

No discarded timing value from the unsuccessful
attempt is included in the accepted benchmark
statistics.

---

## 15. Accepted Benchmark Execution

### 15.1 Fresh Execution

The corrected benchmark was executed from the
beginning under the registered compatibility
authorization.

Twenty separate worker reports were accepted.

The predefined alternating method order was
preserved across all ten benchmark pairs.

### 15.2 Accepted Evidence Validation

| Validation property                   |  Result |
| ------------------------------------- | ------: |
| Baseline workers                      |   10/10 |
| Correlation workers                   |   10/10 |
| Distinct worker instances             |      20 |
| Distinct invocation nonces            |      20 |
| Recorded process identity validation  |   20/20 |
| Compatibility authorization matches   |   20/20 |
| Final benchmark validation conditions | 270/270 |

All accepted workers reproduced the expected
primary experiment alert counts.

The benchmark statistics were subsequently
reconstructed from the stored worker measurements.

### 15.3 Accepted Benchmark Evidence

Benchmark receipt SHA-256:

```text
1e55d97e55800cd815fb9c4a2993197354c445f456db3f6fabb8cbb17451d687
```

Final benchmark validation SHA-256:

```text
3b1e7625666217531fab0a927aace01128621aaaa0a9134414151c8788f19179
```

### 15.4 Methodological Disclosure

The compatibility adapter was introduced after
the original experimental configuration freeze.

It is not contained in the frozen experimental
Git revision.

The accepted benchmark must therefore be
attributed to both:

- The original frozen experimental implementation.
- The separately registered compatibility adapter
  and authorization.

Reporting the benchmark as having been executed
using only the original frozen revision would
be incomplete.

### 15.5 Potential Measurement Impact

The compatibility adapter introduces additional
execution-path and import activity.

Although the original timed measurement
implementation is reused, the adapter may
contribute to whole-worker memory consumption
or influence runtime conditions indirectly.

No separate experiment isolated the adapter's
individual performance contribution.

The accepted benchmark therefore characterizes
the corrected execution environment rather than
a hypothetical adapter-free execution.

---

## 16. Experimental Provenance Timeline

The following sequence describes the principal
research and execution milestones.

```mermaid
flowchart TD
    A["Original research proposal"] --> B["Offline methodology adoption"]
    B --> C["Dataset qualification"]
    C --> D["Final DEDALE protocol"]
    D --> E["Internal research authorization"]
    E --> F["Initial freeze attempt"]
    F --> G["Incident 001 investigation"]
    G --> H["Corrected experimental revision"]
    H --> I["Accepted configuration freeze"]
    I --> J["55 detection configurations"]
    J --> K["Detection evidence validation"]
    K --> L["Initial benchmark attempt"]
    L --> M["Incident 002 investigation"]
    M --> N["Compatibility adapter verification"]
    N --> O["Compatibility authorization"]
    O --> P["20 accepted benchmark workers"]
    P --> Q["Benchmark evidence validation"]
    Q --> R["Scientific evidence consolidation"]
    R --> S["Historical experimental Git tag"]
    S --> T["Milestone 3 documentation"]
```

The diagram represents the principal order of
research activities.

It does not imply that every supporting
qualification or software-verification activity
occurred only once.

---

## 17. Post-Execution Scientific Analysis

Additional analysis utilities were developed
after the accepted detector outputs became
available.

These utilities were used to:

- Reconstruct confusion matrices.
- Verify experimental outcome accounting.
- Summarize telemetry-loss effects.
- Analyze ground-truth sensitivity.
- Summarize detection latency.
- Construct descriptive stratified comparisons.
- Reconstruct benchmark statistics.
- Consolidate scientific evidence.

The analysis utilities were not part of the
original frozen experimental source revision.

Their fingerprints are recorded separately.

They reuse previously generated evidence rather
than replacing accepted detector predictions.

The final analysis scripts must not be described
as having been independently preregistered or
frozen before every experimental observation.

The distinction between predefined analysis
objectives and later analysis implementations
is retained explicitly.

See [Research Reproducibility](reproducibility.md).

---

## 18. Prevention of Post-Hoc Parameter Tuning

The completed held-out evaluation uses the
predefined DEDALE research rules and experiment
matrix.

The accepted experimental record does not
include subsequent rule optimization intended
to improve the reported held-out results.

The observed zero recall of the correlation
method was retained.

Temporal sensitivity results were reported
for every predefined correlation window.

Telemetry-loss results were retained for all
predefined loss levels and seeds.

Potential future detection improvements must
be evaluated under a separately documented
experimental revision.

They must not retrospectively replace the
results of WETD-EXP-002.

This policy preserves the distinction between
evaluating the predefined configuration and
developing a new configuration after observing
its weaknesses.

---

## 19. Preservation of Negative Empirical Findings

The correlation method produced a substantial
reduction in false-positive detections and
overall alert volume.

However, it failed to preserve any of the
48 true-positive detections achieved by the
single-event baseline.

It also introduced additional computational
processing costs.

The principal findings include:

| Scientific property                     | Observed result |
| --------------------------------------- | --------------: |
| Relative false-positive count reduction |          96.84% |
| Relative alert-volume reduction         |          99.75% |
| Baseline true positives lost            |        48 of 48 |
| Correlation strict recall               |              0% |
| Median paired wall-time overhead        |          44.59% |
| Median paired CPU-time overhead         |          43.96% |

These findings do not support a claim of
improved detection effectiveness for the
evaluated correlation configuration.

The negative empirical outcome is retained
as a principal scientific finding.

The study does not claim that all temporal
correlation approaches are ineffective.

See [Scientific Results](scientific_results.md).

---

## 20. Scientific Evidence Validation

The accepted research evidence underwent
multiple post-execution validation procedures.

| Validation activity                | Recorded successful checks |
| ---------------------------------- | -------------------------: |
| Temporal sensitivity               |                      72/72 |
| Detection matrix                   |                    390/390 |
| Telemetry loss scientific analysis |                2,023/2,023 |
| Primary scientific results         |                      91/91 |
| Final benchmark validation         |                    270/270 |
| Scientific evidence consolidation  |                      42/42 |
| Total                              |                2,888/2,888 |

These conditions include related and overlapping
evidence checks.

They are not independent statistical observations.

Their successful execution does not establish
the absence of every possible methodological,
software, or measurement defect.

The validation inventory is reported separately
from software regression test counts.

---

## 21. Consolidated Research Evidence

The final private scientific evidence report
is identified by:

```text
WETD-RESULTS-001
```

Registered SHA-256:

```text
2d85cf1557a5b0bea0b39afac23cac2d7eab891d6f9a357ba18334e58d0a09ef
```

The report consolidates:

- All five research question findings.
- The completed experimental accounting.
- Primary effectiveness results.
- Temporal sensitivity findings.
- Telemetry-loss analysis.
- Ground-truth sensitivity.
- Stratified analysis.
- Detection latency.
- Computational benchmark results.
- Evidence fingerprints.
- Scientific limitations.
- Research integrity disclosures.

The final consolidation did not execute
additional detection experiments or benchmark
workers.

---

## 22. Evidence Integrity and Trust Boundaries

Cryptographic fingerprints support verification
of byte-level artifact identity.

They do not independently establish:

- Scientific correctness.
- Complete ground-truth accuracy.
- External authorization.
- Independent authorship.
- Freedom from implementation defects.
- Authenticity beyond the recorded trust context.

The project's provenance architecture combines
fingerprints with Git history, configuration
records, execution receipts, incident records,
and documented research procedures.

Independent external examination remains a
separate research activity.

---

## 23. Ethics and Responsible Research Conduct

The project is intended for defensive
cybersecurity research and education.

The completed experimental evaluation relies
on recorded research telemetry.

The research does not require execution of
real malware on the development host.

Sensitive artifacts may include:

- Original endpoint identifiers.
- Event record identities.
- Process GUIDs.
- Original command-line contents.
- Local filesystem paths.
- Process identity records.
- Detailed execution environment information.

Such artifacts remain restricted pending
appropriate review.

Published documentation should use aggregate
statistics, reviewed fingerprints, and
sanitized examples.

Dataset licensing and attribution obligations
remain distinct from the WETD software license.

No claim of institutional ethics approval
or independent academic supervision is made.

---

## 24. GitHub and Google Drive Research Integrity

### 24.1 Technical Repository

GitHub maintains the technical research
history and version-controlled documentation.

[WETD Technical Repository](https://github.com/Amirgz-83/windows-endpoint-threat-detection)

The repository identifies the historical
experimental revision and subsequent
documentation revisions separately.

### 24.2 Academic Research Archive

Google Drive maintains the corresponding
academic research documentation.

[WETD Academic Research Archive](https://drive.google.com/drive/folders/1vcCu7sao8M2fW5ifkm5WlCWDy2no5Z76?usp=sharing)

The corresponding academic version of this
document is intended for:

```text
04_Experimental_Evidence/
```

Academic document title:

```text
Research Integrity and Experimental Change Control
```

Document identifier:

```text
WETD-INTEGRITY-001
```

### 24.3 Cross-Platform Traceability

The technical and academic records should
maintain consistent references to:

- Research document identifiers.
- Document versions.
- Experimental Git revision.
- Experimental Git tag.
- Documentation Git revision.
- Consolidated evidence identifier.
- Compatibility authorization identifier.
- Historical execution incidents.

The GitHub README links to the academic
research archive.

The Google Drive project index must maintain
the corresponding link to the technical
repository.

### 24.4 Historical Record Preservation

Academic documents should not silently
replace earlier research proposals or
historical execution records.

Superseded documents must be identifiable
as historical versions.

The academic archive should distinguish
accepted scientific results from earlier
proposals and unsuccessful execution
attempts.

### 24.5 Synchronization Status

Cross-platform synchronization is performed
at defined research milestones.

The corresponding academic document and
updated project index remain pending until
Milestone 3 documentation synchronization
has been completed.

---

## 25. Independent Review Status

| Review activity                         | Status        |
| --------------------------------------- | ------------- |
| Internal software verification          | Completed     |
| Internal dataset qualification          | Completed     |
| Internal experimental validation        | Completed     |
| Internal incident documentation         | Completed     |
| Internal statistical reconstruction     | Completed     |
| Independent external replication        | Not performed |
| Independent academic peer review        | Not performed |
| Complete public reproducibility release | Pending       |

The project must be represented according
to its actual verification and review status.

Successful internal validation must not
be described as independent academic
certification.

---

## 26. Research Integrity Conclusion

The completed WETD experimental study
preserves the relationship between the
predefined research methodology, accepted
experimental implementation, qualified
dataset, generated evidence, and subsequent
scientific analysis.

Two execution infrastructure incidents were
investigated and corrected.

Their historical records were preserved.

The configuration freeze incident was
resolved before accepted held-out detector
execution.

The Windows benchmark incident was resolved
after detection evaluation but before
accepted benchmark measurements were
produced.

The benchmark compatibility correction is
explicitly disclosed as an addition outside
the original frozen experimental revision.

The observed negative empirical findings
were retained without post-evaluation
parameter tuning.

These practices support transparency and
internal traceability while preserving the
distinction between documented research
integrity and independent external validation.

---

## 27. Related Research Materials

- [Original Research Proposal](../research_proposal.md)
- [Dataset Qualification](dataset_qualification.md)
- [Experimental Evaluation Methodology](experimental_evaluation.md)
- [Scientific Results](scientific_results.md)
- [Research Reproducibility](reproducibility.md)
- [Final DEDALE Evaluation Protocol](../../experiments/dedale_evaluation_protocol_final.json)
- [Research Approval](../../experiments/dedale_research_approval.json)
- [Calibration Decision](../../experiments/dedale_calibration_decision.json)
- [Experiment Matrix](../../experiments/dedale_experiment_matrix.json)

---

**WETD — Independent Experimental Cybersecurity Research**

**Document:** WETD-INTEGRITY-001
**Milestone:** 3
**Version:** 1.1
