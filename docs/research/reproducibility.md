# Research Reproducibility and Evidence Provenance

**Project:** Windows Endpoint Threat Detection (WETD)
**Document ID:** WETD-REPRO-001
**Research Milestone:** Milestone 3
**Evaluation Protocol:** WETD-EXP-002
**Consolidated Evidence:** WETD-RESULTS-001
**Document Version:** 1.1
**Status:** Experimental execution and evidence validation completed

---

## 1. Research Title

**Evaluating Lightweight Temporal Event Correlation for Windows
Endpoint Threat Detection: A Controlled Empirical Study Using DEDALE**

---

## 2. Purpose

This document describes the reproducibility architecture,
experimental provenance, software environment, configuration
fingerprints, execution requirements, and evidence-validation
procedures associated with the completed WETD study.

The objective is to establish a transparent relationship between:

- The experimental implementation.
- The selected dataset.
- Detection rules and correlation configurations.
- The predefined evaluation protocol.
- Executed experimental configurations.
- Generated experimental evidence.
- Subsequent scientific analyses.
- Academic research documentation.

Reproducibility is treated as an explicit research requirement
rather than an assumed consequence of source code availability.

---

## 3. Reproducibility Status

The completed research distinguishes between software verification,
experimental execution, evidence validation, statistical
reconstruction, and independent external replication.

| Reproducibility activity                  | Status                 |
| ----------------------------------------- | ---------------------- |
| Version-controlled implementation         | Completed              |
| Dependency version registration           | Completed              |
| Dataset qualification                     | Completed              |
| Prepared dataset fingerprint registration | Completed              |
| Configuration freeze                      | Completed              |
| Predefined experiment matrix              | Completed              |
| Held-out detection execution              | Completed              |
| Computational benchmark execution         | Completed              |
| Experimental evidence validation          | Completed              |
| Benchmark statistical reconstruction      | Completed              |
| Scientific evidence consolidation         | Completed              |
| Public reproducibility package            | Pending release review |
| Independent external replication          | Not performed          |
| Independent academic peer review          | Not performed          |

The completed internal validation procedures support traceability
and consistency of the recorded research.

They do not establish that an independent researcher has
successfully reproduced the complete study.

---

## 4. Experimental Revision

### 4.1 Software Version

WETD implementation version:

0.1.0

### 4.2 Frozen Git Revision

The accepted held-out detection experiments are associated
with the following Git commit:

```text
ac6c71477afc5bf35fc7cfd6680cacc754104060
```

The experimental revision contains 55 commits.

### 4.3 Experimental Git Tag

An annotated Git tag identifies the frozen experimental revision:

```text
wetd-experiment-v1.0
```

Tag object identifier:

```text
6ffe4b6c878bff7892b4d6f4a4bcd2e070c04738
```

The tag identifies the historical implementation used for the
accepted detection experiments.

It is not a declaration of a production-ready software release.

The tag annotation also identifies the separately registered
benchmark compatibility requirement.

### 4.4 Documentation Revisions

Documentation developed after experimental execution may belong
to later Git commits.

Such commits do not replace the historical experimental revision.

The original configuration freeze is retained without rewriting
its registered Git commit or input fingerprints.

### 4.5 Experimental Revision Boundary

The computational benchmark additionally depends on a Windows
compatibility adapter created after the original freeze.

Post-execution scientific analysis scripts were also created
outside the frozen experimental revision.

These additions are identified through separate evidence
fingerprints.

The experimental Git tag alone is therefore insufficient to
reproduce every stage of the completed research.

---

## 5. Experimental Environment

### 5.1 Hardware and Operating System

| Component                          | Specification                   |
| ---------------------------------- | ------------------------------- |
| Operating system                   | Windows 10 Pro for Workstations |
| Operating system build             | 19043                           |
| System architecture                | AMD64 / x64                     |
| Processor                          | Intel Core i5-9400F             |
| Physical CPU cores                 | 6                               |
| Logical CPU processors             | 6                               |
| System memory                      | Approximately 16 GB             |
| Memory visible to operating system | Approximately 15.94 GiB         |
| Execution environment              | Local Windows host              |
| Experimental processing mode       | Offline batch replay            |

The host was used for offline data processing, software
verification, and computational measurements.

No live malware execution or production endpoint protection
experiment was performed.

The recorded operating system is a historical description of
the experimental environment, not a recommendation to deploy
an unsupported operating system.

### 5.2 Software Environment

| Component  | Recorded version |
| ---------- | ---------------- |
| Python     | 3.12.2           |
| pip        | 24.0             |
| WETD       | 0.1.0            |
| pywin32    | 312              |
| PyYAML     | 6.0.4            |
| psutil     | 7.2.2            |
| pytest     | 9.2.0            |
| pytest-cov | 7.1.0            |
| Ruff       | 0.17.6           |

Dependency versions are recorded in the historical source
revision and associated research evidence.

The version-controlled dependency definitions remain the
authoritative installation reference.

### 5.3 Environment Portability

Detection outcomes are associated with the qualified telemetry,
registered rules, and experimental implementation.

Computational benchmark measurements additionally depend on
hardware, operating-system scheduling, Python runtime behavior,
memory accounting, and background system activity.

Equivalent detector decisions on another platform do not imply
identical execution times or memory measurements.

---

## 6. Software Verification

### 6.1 Frozen Experimental Revision

The final experimental revision was locally verified using
the automated software test suite.

| Verification property  | Recorded result   |
| ---------------------- | ----------------- |
| Automated tests passed | 1,269             |
| Combined coverage      | Approximately 96% |
| Static analysis        | Passed            |

The coverage percentage is reported as a rounded value.

Software verification demonstrates behavior under the
implemented test conditions.

It does not establish operational detection effectiveness
or absence of undiscovered software defects.

### 6.2 Benchmark Compatibility Tests

The Windows compatibility adapter was verified separately.

| Verification property             | Recorded result |
| --------------------------------- | --------------- |
| Compatibility regression tests    | 32/32 passed    |
| Static analysis                   | Passed          |
| Real subprocess probe             | Passed          |
| Compatibility registration checks | 31/31 passed    |

The compatibility tests are not included in the original
1,269-test frozen revision total.

### 6.3 Continuous Integration

The project uses GitHub Actions for automated software
verification.

Historical continuous integration results from earlier
implementation milestones are retained.

A successful workflow for an earlier Git revision must not
be represented as independent verification of a later
experimental revision.

Continuous integration does not independently reproduce
the private DEDALE experimental population.

---

## 7. Dataset Reproducibility

### 7.1 Dataset Source

The experimental telemetry originates from DEDALE version 3.0,
with the exact source archive identified in
[Dataset Qualification](dataset_qualification.md).

Official download documentation:

https://dedale.inria.fr/download.html

Dataset persistent identifier:

https://doi.org/10.57745/Y5JLDG

Additional dataset description:

https://fkie-cad.github.io/COMIDDS/content/datasets/dedale/

The selected system log archive was acquired selectively
through remote archive-member retrieval.

The full source archive was not downloaded or independently
checksum-verified.

### 7.2 Selected Dataset Artifacts

The accepted prepared population contains three cohorts:

| Cohort           |  Events | Observed process-hour units |
| ---------------- | ------: | --------------------------: |
| Pilot            |  14,087 |                         286 |
| Attack period    | 180,654 |                       6,066 |
| Negative control | 178,945 |                       5,689 |
| Total            | 373,686 |                      12,041 |

The held-out population excludes the pilot cohort.

It consists of 359,599 qualified events and 11,755
observed process-hour units.

### 7.3 Dataset Preparation Requirements

Reconstructing the prepared dataset requires:

1. Obtaining the corresponding DEDALE source distribution.
2. Acquiring the selected system log members.
3. Obtaining the appropriate ground-truth records.
4. Qualifying event identity and timestamp semantics.
5. Applying the registered normalization policy.
6. Applying the label-independent deduplication policy.
7. Matching qualified target-event labels.
8. Applying the predefined temporal negative-control plan.
9. Verifying cohort isolation.
10. Constructing the observed process-hour evaluation units.
11. Verifying the prepared dataset manifest and fingerprints.

Dataset availability and exact distribution versions must
be checked before attempting reconstruction.

### 7.4 Dataset Qualification Boundary

The selected dataset artifacts are retained in restricted
research storage.

Raw telemetry is not included in the public-facing
documentation package.

A researcher with access only to aggregate results cannot
fully reconstruct event-level detector predictions.

See [Dataset Qualification](dataset_qualification.md).

---

## 8. Prepared Dataset Fingerprints

The following SHA-256 values identify the accepted prepared
dataset artifacts.

### 8.1 Prepared Dataset Manifest

```text
52c1b96cb448f787cfc0889342d6241914959d7cd1c5e61c95970c7966650f2c
```

### 8.2 Pilot Dataset

```text
d62acdb6cebca45261bbbc89e87bbb4534f176a25116719b1e04b8e1bf21ee30
```

### 8.3 Attack-Period Dataset

```text
7c9232c9eae17b038e207704f46aee5992b045c855a00e1c9081796afae155ab
```

### 8.4 Negative-Control Dataset

```text
9c33246b8300814e80208c57a1371ef0a6f6f20ca5d11d453f675a87cbcffa79
```

### 8.5 Ground-Truth Records

Strict ground-truth source artifact:

```text
5cf5bb782f2d6304752f6b03d19e8544e1e4b21ba91372c7e15067553f1e01a6
```

Extended ground-truth source artifact:

```text
2e74057014bf62a9b1d055d70fab03d5931b41a2600eab6fead3916c780b2a52
```

These fingerprints identify the exact registered artifact
contents.

Matching a fingerprint supports byte-level identity
verification.

It does not independently establish correctness of the
underlying ground-truth labels.

---

## 9. Experimental Configuration Fingerprints

### 9.1 DEDALE Research Rules

File:

```text
rules/dedale_research_rules.yaml
```

SHA-256:

```text
4443ee9776a0500fc923e1db573bb903bee7d095b27cd56c54678f898aeae170
```

### 9.2 Correlation Configuration

File:

```text
configs/dedale_correlation.yaml
```

SHA-256:

```text
ce29f405282020458076a635463eaf6f9b39a062104b602ba498d61361c7f158
```

### 9.3 Final Evaluation Protocol

File:

```text
experiments/dedale_evaluation_protocol_final.json
```

SHA-256:

```text
79ec66cc8a7b0950506a1851676a03eaf9796dbe7900660f75c085dbcaedaea8
```

### 9.4 Experiment Matrix

File:

```text
experiments/dedale_experiment_matrix.json
```

SHA-256:

```text
a5a9c4fcf82747e8d56ef1587684e21ce0a0fb1978b016076842e89fb9c431a0
```

### 9.5 Research Approval

Research approval identifier:

```text
WETD-APPROVAL-001
```

SHA-256:

```text
d5fa7ce1607436646cb43a332537093369d79284b6b0fb8f34d054c8c8d316a2
```

The research approval is an internal project authorization.

It must not be interpreted as approval issued by an
independent university ethics committee or academic reviewer.

---

The protocol (revision 2), matrix, calibration decision, negative-control
plan and ruleset rationale are preserved pre-execution snapshots. Fields
such as `final_design_pending_freeze`, `configuration_frozen: false` and
`approved_for_final_evaluation: false` describe their creation stage,
not the later execution status. The subsequent internal research
authorization, accepted freeze, receipts and consolidated report record
the later state. Historical files are not retroactively edited.

---

## 10. Configuration Freeze

### 10.1 Accepted Freeze

Freeze identifier:

```text
WETD-FREEZE-002
```

Registered freeze artifact:

```text
results/private/dedale_configuration_freeze.json
```

SHA-256:

```text
58a6322d8ca7024236e0941bfe01243e5b65556ca576b70b776ecd95d2e774b7
```

The configuration freeze associates the accepted experimental
execution with registered source code, environment properties,
dataset artifacts, rule definitions, protocol information,
and prerequisite research evidence.

### 10.2 Freeze Enforcement

The experimental runner verifies the registered configuration
freeze before accepted experimental execution.

A mismatch in a required fingerprint or frozen provenance
condition prevents normal authorized execution.

The historical freeze is not updated merely to accommodate
later documentation changes.

### 10.3 Working Tree Requirements

The original freeze verification requires the expected
experimental Git revision and a clean working tree.

Later documentation changes may therefore cause freeze
verification to reject the current working tree.

This behavior is intentional.

A historical experimental reproduction must use an appropriate
clean checkout of the frozen revision together with the
required private research artifacts.

The freeze verifier must not be weakened to accommodate
unrelated documentation changes.

---

## 11. Preparing a Reproduction Environment

The following procedure describes a separate research
environment for future reproduction.

It is not an instruction to modify the original experimental
host or overwrite existing research evidence.

### 11.1 Obtain the Source Code

Repository:

https://github.com/Amirgz-83/windows-endpoint-threat-detection

After the experimental tag has been made available to the
authorized researcher, the historical revision can be
obtained using:

```powershell
git clone https://github.com/Amirgz-83/windows-endpoint-threat-detection.git

Set-Location windows-endpoint-threat-detection

git fetch --tags

git checkout --detach wetd-experiment-v1.0

git rev-parse HEAD

git status --short
```

The expected experimental commit is:

```text
ac6c71477afc5bf35fc7cfd6680cacc754104060
```

Repository access remains subject to the project owner's
access and release policy.

### 11.2 Prepare the Python Environment

For a compatible reproduction environment with Python 3.12.2:

```powershell
python --version

python -m venv .venv

.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt

.\.venv\Scripts\python.exe -m pip check
```

The resulting dependency versions should be compared with
the recorded experimental environment.

### 11.3 Verify the Software

```powershell
.\.venv\Scripts\python.exe -m ruff check .

.\.venv\Scripts\python.exe -m pytest -v
```

Coverage verification:

```powershell
.\.venv\Scripts\python.exe -m pytest `
    --cov=wetd `
    --cov-branch `
    --cov-report=term-missing `
    --cov-fail-under=90
```

Passing software tests does not establish that the private
experimental dataset or benchmark evidence is available.

### 11.4 Obtain Required Research Artifacts

The reproduction environment additionally requires the
registered dataset artifacts and prerequisite research
evidence referenced by the freeze.

These materials are not automatically retrieved by cloning
the technical repository.

The availability of a reviewed reproduction package is a
separate release consideration.

---

## 12. Dataset Reconstruction Entry Points

The frozen experimental revision contains version-controlled
dataset acquisition and qualification utilities.

Relevant entry points include:

| Script                               | Purpose                                |
| ------------------------------------ | -------------------------------------- |
| acquire_dedale_remote_members.py     | Selective source acquisition           |
| inventory_dedale_label_hours.py      | Label-associated source-hour inventory |
| profile_dedale_labels.py             | Ground-truth qualification             |
| validate_dedale_adapter.py           | Event adapter validation               |
| validate_dedale_timestamps.py        | Timestamp qualification                |
| analyze_dedale_duplicates.py         | Duplicate investigation                |
| validate_dedale_deduplication.py     | Deduplication verification             |
| acquire_dedale_negative_control.py   | Negative-control acquisition           |
| validate_dedale_negative_control.py  | Negative-control qualification         |
| validate_dedale_cohort_isolation.py  | Cohort separation verification         |
| prepare_dedale_evaluation_dataset.py | Evaluation dataset construction        |
| validate_dedale_prepared_dataset.py  | Prepared dataset verification          |

The authoritative implementations are contained in the
[experiments directory](../../experiments/).

Command-line arguments and prerequisite inputs must be
checked against the historical source revision.

The existence of these utilities does not establish that
a complete public end-to-end reconstruction package has
already been released.

---

## 13. Experimental Execution Reconstruction

### 13.1 Final Protocol

The authoritative experimental design is recorded in:

[Final DEDALE Evaluation Protocol](../../experiments/dedale_evaluation_protocol_final.json)

The expected detection configuration inventory is recorded in:

[Experiment Matrix](../../experiments/dedale_experiment_matrix.json)

The original research proposal is retained as a historical
description rather than the executed protocol.

### 13.2 Freeze Verification Command

After the required research artifacts have been placed in
a compatible clean experimental environment, the registered
freeze can be checked using:

```powershell
$freezeHash = "58a6322d8ca7024236e0941bfe01243e5b65556ca576b70b776ecd95d2e774b7"

$env:PYTHONPATH = (Resolve-Path "src").Path

try {
    .\.venv\Scripts\python.exe experiments/run_dedale_research.py verify --freeze-sha256 $freezeHash

    if ($LASTEXITCODE -ne 0) {
        throw "Experimental freeze verification failed."
    }
}
finally {
    Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
}
```

The command verifies the registered research configuration.

It does not execute the held-out detector experiments.

The original freeze may contain environment-specific
requirements that prevent direct reuse on another host.

Such limitations must be documented rather than bypassed
silently.

### 13.3 Detection Experiment Accounting

The accepted detection experiment matrix consists of:

- One primary comparison.
- Four additional temporal-window configurations.
- Fifty additional telemetry-loss configurations.

Ground-truth sensitivity and stratified analyses reuse
the primary predictions.

The final detector configuration count is 55.

Each configuration is associated with its own evidence
manifest and execution receipt.

### 13.4 Historical Results Preservation

Completed historical evidence is retained separately from
any future reproduction attempt.

A reproduction must not overwrite previously accepted
experimental outputs.

New measurements must be identified as a separate
execution or replication attempt.

---

## 14. Telemetry Loss Reproducibility

The telemetry-loss experiments use uniform random event
removal without replacement.

The complete qualified held-out event inventory is
the removal population.

Canonical event ordering precedes seeded sampling.

### 14.1 Loss Levels

```text
0%, 5%, 10%, 20%, 30%, 50%
```

### 14.2 Random Seeds

```text
42, 73, 101, 137, 211, 307, 401, 503, 601, 701
```

The ten seeds are reused across the five nonzero
loss levels.

The zero-loss reference reuses the primary experiment
rather than creating ten artificial repetitions.

### 14.3 Removal Mask Requirements

Within each loss configuration:

- Both detectors receive identical retained telemetry.
- Original evaluation unit identities are preserved.
- Original ground-truth labels are preserved.
- Fully removed units remain in the evaluation population.
- Removed event counts follow the predefined floor policy.

The recorded evidence associates each removal configuration
with population and mask fingerprints.

The post-execution validation confirmed the recorded
consistency conditions and distinct mask fingerprints.

It did not independently reconstruct every removal mask
from the original random sampling implementation.

### 14.4 Expected Output Inventory

| Property                                |     Count |
| --------------------------------------- | --------: |
| Nonzero loss levels                     |         5 |
| Seeds per nonzero level                 |        10 |
| Additional loss configurations          |        50 |
| Loss configurations including reference |        51 |
| Outcome rows across loss configurations | 2,398,020 |

These observations reuse the same underlying evaluation
population and are not independent statistical samples.

---

## 15. Computational Benchmark Reproducibility

### 15.1 Original Benchmark Implementation

The original benchmark runner is retained in the frozen
experimental revision.

File:

```text
experiments/run_dedale_benchmark.py
```

SHA-256:

```text
6a5cf0bb70a52467709858ea9b7f2b79c8caf2d0664508fa41a5ef6a1e4069c2
```

Benchmark-specific implementation:

```text
src/wetd/dedale_benchmark.py
```

SHA-256:

```text
c9006498ce658b80be69a5441b2a55daf986ff1160d44468ce29e31f06e77338
```

Measurement implementation:

```text
src/wetd/benchmark.py
```

SHA-256:

```text
3a181ae107c8c357506b43d5d030d1db913fb2f3e24737a1a4988d9c2cc57bfc
```

### 15.2 Windows Compatibility Adapter

The accepted benchmark required a separately registered
Windows compatibility adapter.

Compatibility identifier:

```text
WETD-BENCH-COMPAT-001
```

Adapter source fingerprint:

```text
a9643129b006c040d24dbf364f3acd43e5aa6c588355767466402172cf8cca18
```

Compatibility regression test fingerprint:

```text
52bbdc5051303a5505407963473779fed3ecef2d19a6c8eecef73ebbeb3de05e
```

Compatibility verification fingerprint:

```text
65487e496dc57a77d8bc110c8ff770592c7023545149919870eaed13cf11ffaa
```

Compatibility authorization fingerprint:

```text
799989b46ac346d73f796fb5659de1d88e81d66ccec0479da4106c73ce422114
```

The adapter validates the actual Windows virtual-environment
launcher and worker process relationship.

It preserves the original process identity evidence and
reuses the original measurement implementation.

The adapter was introduced after the detection experiments
had completed but before any benchmark measurement had
been accepted.

The original failed benchmark measurement was excluded.

### 15.3 Benchmark Adapter Availability

At this documentation stage, the registered adapter and
its detailed authorization evidence remain in the private
research archive.

A complete reproduction of the accepted benchmark execution
requires access to those additional artifacts.

The experimental Git tag does not contain the adapter.

A reviewed release package must explicitly address this
reproducibility dependency.

### 15.4 Historical Benchmark Invocation

The accepted benchmark used the following invocation
with the registered private adapter and authorization:

```powershell
$freezeHash = "58a6322d8ca7024236e0941bfe01243e5b65556ca576b70b776ecd95d2e774b7"

$compatibilityHash = "799989b46ac346d73f796fb5659de1d88e81d66ccec0479da4106c73ce422114"

$env:PYTHONPATH = (Resolve-Path "src").Path

try {
    .\.venv\Scripts\python.exe results/private/run_dedale_benchmark_windows.py run --freeze-sha256 $freezeHash --compatibility-sha256 $compatibilityHash

    if ($LASTEXITCODE -ne 0) {
        throw "Compatible benchmark execution failed."
    }
}
finally {
    Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
}
```

This command documents the historical accepted execution.

It must not be rerun against the existing completed
benchmark output directory.

### 15.5 Benchmark Schedule

The accepted benchmark consists of ten paired repetitions.

Each repetition contains one baseline worker and one
correlation worker.

Method order alternates between successive pairs.

All workers execute sequentially in separate processes.

### 15.6 Benchmark Measurement Boundaries

The timed workload concerns detector processing of
previously loaded telemetry.

Dataset loading and ground-truth scoring are excluded.

Peak resident set size covers the worker process lifetime
rather than isolated detector memory allocation.

The compatibility adapter may contribute to whole-worker
memory consumption.

Exact computational measurements are not expected to
remain identical across different execution environments.

---

## 16. Experimental Evidence Architecture

### 16.1 Detection Evidence

Each completed detection configuration produces:

- A configuration summary.
- Unit-level outcome records.
- An evidence manifest.
- An execution receipt.

The primary configuration additionally includes the
predefined scientific analysis output.

### 16.2 Benchmark Evidence

The completed benchmark produces:

| Evidence artifact          | Count |
| -------------------------- | ----: |
| Baseline worker reports    |    10 |
| Correlation worker reports |    10 |
| Benchmark summary          |     1 |
| Evidence manifest          |     1 |
| Benchmark receipt          |     1 |
| Total                      |    23 |

The manifest records the accepted worker and summary
file fingerprints.

The execution receipt binds the completed benchmark
to the corresponding manifest and experimental freeze.

### 16.3 Scientific Evidence

Post-execution validation reports include:

- Temporal sensitivity validation.
- Detection matrix validation.
- Telemetry-loss scientific analysis.
- Primary scientific results validation.
- Final benchmark evidence validation.
- Consolidated scientific results.

The evidence reports retain their corresponding source
references and analysis-script fingerprints.

---

## 17. Principal Experimental Evidence Fingerprints

### 17.1 Primary Comparison Receipt

```text
fa424a33a3456af52fd60a69d5f8a5ea440b284c021539b5449bf6ffe92b33c9
```

### 17.2 Primary Comparison Evidence Manifest

```text
241fb0948655f39b0d28538196c7f937f2ed29ccc2df92772dfacc24da0ed553
```

### 17.3 Temporal Sensitivity Validation

```text
ebad789e3136b2cd1f0f8f7e25eb935d9a2fdc2beb481daf897c90fe1eea1241
```

### 17.4 Detection Matrix Validation

```text
9de39f11cbcbed7b373c2b0b45c60fbc783287870cba5c22853098b5bcd96df5
```

### 17.5 Telemetry Loss Scientific Analysis

```text
3d93c67d4605579b34d01bffdb1b7ded5cb3cf776d0c809ee1d6e3c8a1f13743
```

### 17.6 Primary Scientific Results Validation

```text
d63c745266c9c4104b0aca908c58267ff029d7cf9836626f35a60fff4df5eece
```

### 17.7 Benchmark Summary

```text
24ecb427345c18933144512ace591b6f02d38a6d223a350b8294d27d96eedb6d
```

### 17.8 Benchmark Evidence Manifest

```text
32e5c37523c8b07157b97e6e3cd560fffde6f01c369d4edfe400403cc3c7d905
```

### 17.9 Benchmark Receipt

```text
1e55d97e55800cd815fb9c4a2993197354c445f456db3f6fabb8cbb17451d687
```

### 17.10 Final Benchmark Validation

```text
3b1e7625666217531fab0a927aace01128621aaaa0a9134414151c8788f19179
```

### 17.11 Consolidated Scientific Results

Evidence identifier:

```text
WETD-RESULTS-001
```

SHA-256:

```text
2d85cf1557a5b0bea0b39afac23cac2d7eab891d6f9a357ba18334e58d0a09ef
```

The consolidated report contains the principal scientific
findings, validation inventory, limitations, and
registered evidence references.

The report remains private pending release review.

---

## 18. Post-Execution Analysis Provenance

The following analysis utilities were created outside the
original frozen experimental revision.

| Analysis utility                             | Purpose                                           |
| -------------------------------------------- | ------------------------------------------------- |
| analyze_dedale_telemetry_loss.py             | Telemetry-loss outcome reconstruction             |
| analyze_dedale_primary_scientific_results.py | Ground-truth, stratified, and latency analysis    |
| validate_dedale_benchmark_evidence.py        | Benchmark evidence and statistical reconstruction |
| consolidate_dedale_scientific_results.py     | Consolidated scientific evidence generation       |

Their registered SHA-256 fingerprints are:

### 18.1 Telemetry Loss Analysis Script

```text
e60bd5639a24efe5bacada42685724d31e1a1f9bf4b04ddf16f76f338cbffa4f
```

### 18.2 Primary Scientific Results Analysis Script

```text
4041825e612da58f600f978a847da1a0255b42378ad9ead9a4435a4365669412
```

### 18.3 Benchmark Final Validation Script

```text
5da52e7c06eb72e7162ccbfe51ec65add97faa6b4aeeb8111b18b605fcd6d759
```

### 18.4 Scientific Evidence Consolidation Script

```text
a9c07381708a7e34b88c1641366d4cf39d588421ac458bc0f80e3de7314b4eae
```

These scripts reuse previously generated experimental
outputs.

They do not replace the original experiment matrix
or modify accepted detector predictions.

---

## 19. Evidence Validation and Reconstruction

### 19.1 Validation Inventory

| Validation report                 | Passed checks |
| --------------------------------- | ------------: |
| Temporal sensitivity              |         72/72 |
| Detection matrix                  |       390/390 |
| Telemetry loss analysis           |   2,023/2,023 |
| Primary scientific results        |         91/91 |
| Benchmark final validation        |       270/270 |
| Scientific evidence consolidation |         42/42 |
| Total recorded conditions         |   2,888/2,888 |

The total represents recorded validation conditions across
the identified reports.

Some conditions examine related or overlapping evidence.

They must not be interpreted as independent statistical
observations or software unit tests.

### 19.2 Statistical Reconstruction

The benchmark validation reconstructed descriptive statistics
from the accepted worker measurements.

Paired wall-clock overhead, CPU-time overhead, and peak
RSS differences were recalculated from the stored
measurements.

Primary scientific analysis reconstructed confusion matrices
and latency summaries from the stored unit-level outcomes.

### 19.3 Reconstruction Boundaries

Reconstructing statistics from accepted output files is
distinct from executing the detectors again.

Neither the final benchmark validation nor the final
scientific evidence consolidation performed a new
benchmark execution.

Independent external replication has not been performed.

---

## 20. Evidence Integrity and SHA-256 Verification

Recorded SHA-256 fingerprints can be compared with the
corresponding files using PowerShell.

Example:

```powershell
Get-FileHash `
    "results\private\dedale_configuration_freeze.json" `
    -Algorithm SHA256
```

Expected fingerprint:

```text
58a6322d8ca7024236e0941bfe01243e5b65556ca576b70b776ecd95d2e774b7
```

Matching fingerprints indicate that the inspected bytes
match the previously registered fingerprint.

SHA-256 fingerprints do not independently establish:

- Scientific validity of the experimental design.
- Correctness of all ground-truth labels.
- Absence of software defects.
- Independent authorship or external authorization.
- Authenticity of evidence beyond the recorded trust context.

The fingerprint inventory supports traceability when
combined with version history, execution records,
and documented research procedures.

---

## 21. GitHub and Google Drive Integration

### 21.1 Technical Repository

GitHub serves as the technical and version-controlled
research repository.

Repository:

[WETD Technical Repository](https://github.com/Amirgz-83/windows-endpoint-threat-detection)

Its responsibilities include:

- Source code.
- Configuration files.
- Experiment implementations.
- Software verification.
- Technical documentation.
- Historical Git revisions.
- Reviewed scientific results.
- Release and reproducibility references.

### 21.2 Academic Research Archive

Google Drive serves as the corresponding academic
research archive.

Archive:

[WETD Academic Research Archive](https://drive.google.com/drive/folders/1vcCu7sao8M2fW5ifkm5WlCWDy2no5Z76?usp=sharing)

Its responsibilities include:

- Academic research proposal.
- Literature review.
- Research design documentation.
- Reviewed experimental evidence.
- Academic report.
- Supporting academic application materials.

### 21.3 Document Correspondence

| GitHub document            | Academic archive destination |
| -------------------------- | ---------------------------- |
| dataset_qualification.md   | 03_Research_Design           |
| experimental_evaluation.md | 03_Research_Design           |
| scientific_results.md      | 04_Experimental_Evidence     |
| reproducibility.md         | 04_Experimental_Evidence     |
| research_integrity.md      | 04_Experimental_Evidence     |
| threats_to_validity.md     | 03_Research_Design           |
| README.md                  | 00_Project_Index             |

The table defines the planned document correspondence.

It does not assert that every corresponding academic file
has already been uploaded.

### 21.4 Bidirectional References

The GitHub README maintains a direct reference to the
academic research archive.

The academic project index maintains a direct reference
to the GitHub repository.

The academic index should identify:

- The research title.
- The current milestone.
- The experimental Git tag.
- The frozen experimental commit.
- The documentation revision.
- The consolidated scientific results identifier.
- Relevant document identifiers and versions.
- The status of the reproducibility package.

### 21.5 Milestone-Based Synchronization

Technical and academic documentation are synchronized
at defined research milestones.

Synchronization includes document review, version
alignment, link verification, and evidence-release
approval.

It is a controlled documentation workflow rather than
an automated file replication system.

Milestone 3 documentation synchronization remains pending
until the corresponding GitHub and Google Drive updates
have been completed and checked.

---

## 22. Research Evidence Access Policy

The project distinguishes between reviewed research
materials and restricted experimental evidence.

| Artifact category                   | Access policy                    |
| ----------------------------------- | -------------------------------- |
| Source code                         | Eligible for reviewed release    |
| Methodology documents               | Eligible for reviewed release    |
| Aggregate scientific metrics        | Eligible for reviewed release    |
| Research figures and tables         | Eligible for reviewed release    |
| Registered fingerprints             | Eligible after disclosure review |
| Compatibility adapter               | Requires release review          |
| Post-execution analysis utilities   | Requires release review          |
| Raw telemetry                       | Restricted research storage      |
| Individual evaluation-unit outcomes | Restricted research storage      |
| Detailed worker identity evidence   | Restricted research storage      |
| Unsanitized execution records       | Restricted research storage      |

The public availability of the original dataset does not
remove the need for careful handling of locally generated
research artifacts.

A complete release package must state which reproduction
requirements are available and which remain restricted.

---

## 23. Expected Reproducibility Outcomes

A compatible reconstruction should examine the following
principal reference outcomes.

| Metric                 | Baseline | Correlation |
| ---------------------- | -------: | ----------: |
| Strict true positives  |       48 |           0 |
| Strict false positives |      633 |          20 |
| Strict true negatives  |    5,056 |       5,669 |
| Strict false negatives |       46 |          94 |
| Alert count            |   17,937 |          44 |
| Strict recall          | 51.0638% |          0% |

These reference values identify the accepted primary
detector evaluation.

A future experiment using different datasets, rules,
unit definitions, or execution conditions must not be
presented as an exact reproduction.

Computational benchmark results are expected to vary
with the execution environment.

The reproduced decision outcomes and computational
measurements should therefore be evaluated separately.

---

## 24. Remaining Reproducibility Requirements

The following activities remain outside the completed
internal experimental validation:

- Review and packaging of the benchmark compatibility adapter.
- Review and packaging of post-execution analysis utilities.
- Preparation of a complete reproduction instruction sequence.
- Review of dataset acquisition and redistribution conditions.
- Independent reproduction on a compatible environment.
- External review of the experimental design.
- Publication of the final academic research report.

The availability of source code and registered fingerprints
provides a foundation for reproducibility.

It does not, by itself, establish that a complete
independently executable research package is available.

---

## 25. Conclusion

The completed WETD study maintains explicit provenance
for the experimental implementation, qualified dataset,
predefined protocol, accepted detector configurations,
benchmark execution, and scientific analyses.

The original frozen Git revision remains separately
identifiable from subsequent documentation changes.

The computational benchmark additionally depends on a
registered post-freeze Windows compatibility adapter.

The recorded validation procedures support internal
consistency and reconstruction of the accepted evidence.

Independent external replication and public reproducibility
package completion remain future research activities.

These boundaries are retained explicitly to avoid
overstating the reproducibility status of the study.

---

## 26. Related Research Materials

- [Dataset Qualification](dataset_qualification.md)
- [Experimental Evaluation Methodology](experimental_evaluation.md)
- [Scientific Results](scientific_results.md)
- [Final DEDALE Evaluation Protocol](../../experiments/dedale_evaluation_protocol_final.json)
- [Experiment Matrix](../../experiments/dedale_experiment_matrix.json)
- [Research Rules](../../rules/dedale_research_rules.yaml)
- [Correlation Configuration](../../configs/dedale_correlation.yaml)
- [Original Benchmark Runner](../../experiments/run_dedale_benchmark.py)
- [Historical Software Verification](../software_verification.md)
- [Academic Research Archive](https://drive.google.com/drive/folders/1vcCu7sao8M2fW5ifkm5WlCWDy2no5Z76?usp=sharing)

---

**WETD — Independent Experimental Cybersecurity Research**

**Document:** WETD-REPRO-001
**Milestone:** 3
**Version:** 1.1
