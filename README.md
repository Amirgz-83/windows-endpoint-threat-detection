# Windows Endpoint Threat Detection (WETD)

**Independent empirical cybersecurity research | WETD 0.1.0 | Python 3.12 | Windows | MIT software license**

## Research study

**Evaluating Lightweight Temporal Event Correlation for Windows Endpoint Threat Detection: A Controlled Empirical Study Using DEDALE**

WETD is a defensive research prototype that compares single-event behavioral detection with a restrictive temporal correlation design using recorded Windows Sysmon telemetry. It is not a production EDR system. The final study uses offline replay; no live malware execution is required.

**Status:** Research implementation, experimental evaluation, internal evidence validation and author-approved academic reporting completed. [WETD Research Artifacts v1.0](https://github.com/Amirgz-83/windows-endpoint-threat-detection/releases/tag/wetd-research-artifacts-v1.0) was released on 13 December 2026. Final academic archive synchronization and access checks are separate from release publication. Independent replication and peer review have not been performed. The software version remains 0.1.0.

## Main findings

The held-out DEDALE version 3.0 population contains 359,599 qualified events in 11,755 observed process-hour units (OPHUs) from two Windows endpoints. The strict binary scoring population contains 94 positive and 5,689 assumed-negative units. The remaining 5,972 units have unknown labels and contribute to alert volume but not binary metrics.

| Strict ground truth | Single-event baseline | Temporal correlation |
|---|---:|---:|
| True positives | 48 | 0 |
| True negatives | 5,056 | 5,669 |
| False positives | 633 | 20 |
| False negatives | 46 | 94 |
| Precision | 7.05% | 0% |
| Recall | 51.06% | 0% |
| F1-score | 12.39% | 0% |
| False-positive rate | 11.13% | 0.35% |
| Total alerts (all units) | 17,937 | 44 |
| Median wall time | 1,455.14 ms | 2,140.58 ms |
| Median CPU time | 1,453.13 ms | 2,117.19 ms |
| Median whole-worker peak RSS | 534.43 MiB | 534.62 MiB |

**Central finding:** the evaluated correlation design reduced false positives by 96.84% and total alert volume by 99.75%, but lost all 48 baseline true positives. It introduced a median paired wall-time overhead of 44.59% and CPU-time overhead of 43.96%. This is a negative empirical finding, not evidence that correlation generally fails.

## Research questions

| Question | Observed result |
|---|---|
| RQ1 — False positives | 613 of 633 false-positive units removed in the selected assumed-negative controls. |
| RQ2 — Effectiveness trade-off | All baseline true positives lost; alert suppression did not improve detection effectiveness. |
| RQ3 — Temporal sensitivity | No binary decision changes across the tested 5, 15, 30, 60 and 120 s windows. |
| RQ4 — Telemetry loss | At 50% uniform random loss, median baseline strict recall fell to 27.13% (46.875% relative reduction). Zero correlation recall is a floor effect. |
| RQ5 — Computational cost and latency | Additional processing overhead; no common detected positive units, so paired positive-unit latency is undefined. |

## Experimental design

Both methods receive identical qualified Sysmon Event ID 1 and 11 telemetry within each OPHU. The research rules are separate from the laboratory demonstration rules. The baseline emits alerts for individual matching events; correlation requires both distinct research indicators within the same endpoint, process GUID and source-hour context. Its positive decision set is a subset of the baseline positive set by design. The primary window is 30 s; correlation state resets per unit.

| Component | Design |
|---|---|
| EXP-01 | Primary paired comparison at 30 s, no simulated loss |
| EXP-02 | Four additional temporal windows; primary reused |
| EXP-03 | Five nonzero random-loss levels × ten predefined seeds; zero-loss reference reused |
| EXP-04 | Strict versus extended ground-truth rescoring of primary predictions |
| EXP-05 | Descriptive endpoint, UTC date/hour and weekday/weekend strata |
| EXP-06 | Ten counterbalanced pairs of isolated benchmark workers |

The 55 detector configurations generated 2,586,100 outcome rows across two methods and two scoring profiles. These are repeated observations, not independent samples. The benchmark comprises 20 separate workers and 7,191,980 event observations. The project retains 56 experimental receipts.

## Research documentation

The following documents describe the completed DEDALE study and supersede the preliminary scenario-based evaluation plan where they conflict. All six research documents are version 1.1 (post-execution documentation review); the experimental software and evidence are unchanged.

| Document | Reference |
|---|---|
| Dataset qualification | [WETD-DATA-001](docs/research/dataset_qualification.md) |
| Experimental methodology | [WETD-METHOD-001](docs/research/experimental_evaluation.md) |
| Scientific results | [WETD-FINDINGS-001](docs/research/scientific_results.md) |
| Reproducibility | [WETD-REPRO-001](docs/research/reproducibility.md) |
| Research integrity | [WETD-INTEGRITY-001](docs/research/research_integrity.md) |
| Threats to validity | [WETD-VALIDITY-001](docs/research/threats_to_validity.md) |
| Final evaluation protocol | [WETD-EXP-002](experiments/dedale_evaluation_protocol_final.json) |
| Experiment matrix | [Configuration inventory](experiments/dedale_experiment_matrix.json) |
| Targeted literature review | [Literature review](experiments/dedale_literature_review.md) |
| Research rules and correlation | [Rules](rules/dedale_research_rules.yaml) / [Configuration](configs/dedale_correlation.yaml) |

### Historical engineering documentation

The original [research proposal](docs/research_proposal.md), [experimental design](docs/experimental_design.md), [system architecture](docs/system_architecture.md), [threat model](docs/threat_model.md), [detection methodology](docs/detection_methodology.md), [laboratory rules](docs/detection_rules.md) and [software verification](docs/software_verification.md) are retained for historical context. Their earlier test counts, hypotheses and proposed scenarios are not the final DEDALE evaluation results.

The protocol, experiment matrix and calibration/design records are preserved pre-execution snapshots. Their original pending-approval or pending-freeze flags are historical; later authorization, the accepted freeze and execution receipts establish the completed experimental state.

## Technical overview

The prototype implements event normalization, declarative rule matching, temporal correlation, offline replay, evaluation metrics, benchmark measurement and structured evidence export. Source code is in `src/wetd/`, tests in `tests/`, configurations in `configs/`, rules in `rules/`, and experimental utilities in `experiments/`. Live collection interfaces are not evidence of validated production deployment.

## Offline demonstration and verification

For a separate compatible Windows development environment with Python 3.12.2, Git and appropriate repository access:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
.\.venv\Scripts\python.exe -m pip check
```

The following commands use synthetic fixtures, not the private DEDALE dataset. No running Sysmon installation is required for these demonstrations.

```powershell
$env:PYTHONPATH = (Resolve-Path "src").Path
try {
    .\.venv\Scripts\python.exe -m wetd --version
    .\.venv\Scripts\python.exe -m wetd --help
    .\.venv\Scripts\python.exe -m wetd detect tests\fixtures --mode compare
    .\.venv\Scripts\python.exe -m pytest -v
    .\.venv\Scripts\python.exe -m ruff check .
}
finally {
    Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
}
```

Recorded local verification of the frozen revision: 1,269 passing software tests and approximately 96% coverage. An additional 32 compatibility regression tests were executed separately outside the frozen revision. Six post-execution scientific reports recorded 2,888 successful consistency checks; these are neither independent samples nor software tests. Historical CI success is not asserted for the current documentation revision.

## Reproducibility and research provenance

| Record | Identifier |
|---|---|
| Experimental commit | `ac6c71477afc5bf35fc7cfd6680cacc754104060` |
| Annotated experimental tag | `wetd-experiment-v1.0` |
| Final protocol | `WETD-EXP-002` |
| Accepted configuration freeze | `WETD-FREEZE-002` |
| Benchmark compatibility authorization | `WETD-BENCH-COMPAT-001` |
| Consolidated scientific evidence | `WETD-RESULTS-001` |

Accepted freeze SHA-256: `58a6322d8ca7024236e0941bfe01243e5b65556ca576b70b776ecd95d2e774b7`

Consolidated results SHA-256: `2d85cf1557a5b0bea0b39afac23cac2d7eab891d6f9a357ba18334e58d0a09ef`

The benchmark required a separately registered Windows compatibility adapter introduced after the detection experiments and before any benchmark measurement was accepted. The experimental tag alone is insufficient to reproduce that benchmark. Original freeze records and both execution incidents are preserved. See the [reproducibility document](docs/research/reproducibility.md) for fingerprints, prerequisites and limitations. The [curated research artifact release](https://github.com/Amirgz-83/windows-endpoint-threat-detection/releases/tag/wetd-research-artifacts-v1.0) provides historical analysis utilities, configurations, aggregate statistics, an MIT software license, academic documentation and verification tools. It supports aggregate statistical reconstruction, not independent end-to-end experimental replication. Cloning the repository does not retrieve restricted data or private execution evidence. Historical documentation and pre-execution flags remain unchanged. Do not overwrite accepted historical evidence.

## Research artifact release

[WETD Research Artifacts v1.0](https://github.com/Amirgz-83/windows-endpoint-threat-detection/releases/tag/wetd-research-artifacts-v1.0) is a research-artifact release, not a software v1.0.0 release. The release tag `wetd-research-artifacts-v1.0` references the documentation revision `c7415f21d88441b758c76abf9863cf37aa22dab7`; the historical experiment remains at `ac6c71477afc5bf35fc7cfd6680cacc754104060` (`wetd-experiment-v1.0`).

| Artifact | Version / purpose |
|---|---|
| `WETD_Research_Report_v1.0.pdf` | Author-approved independent research report (WETD-REPORT-001) |
| `WETD_Final_Research_Protocol_v1.0.pdf` | Retrospective documentation of the executed protocol |
| `WETD_Reproducibility_Package_v1.0.zip` | Curated aggregate reconstruction and provenance |
| `WETD_Research_Poster_v1.0.pdf` | Academic poster |
| `WETD_Personal_Research_Summary_v1.0.pdf` | One-page academic summary |
| `SHA256SUMS.txt` | Release asset integrity checks |

Reproducibility archive SHA-256: `fc47a3fb9602448f46b3f26277ef52523edbc07a1d271444ccc7e64f3c278ecc`.

Access depends on repository and archive sharing permissions. The release does not establish peer review, full independent replication, or production readiness.

## Interpretation and limitations

The results apply to the selected DEDALE population, two endpoints, two event families and two behavioral indicators. Attack-period hours were label-informed; negative controls are assumed negative, not independently verified benign. OPHUs are not complete process lifetimes or attack campaigns. Binary metrics exclude unknown labels; precision is cohort-conditional. Calendar date and cohort are confounded. Random loss does not represent every operational degradation mechanism. Offline throughput excludes dataset loading, and peak RSS describes the whole worker, not detector-only allocation. No population significance tests or independent replication support broader claims. See [Threats to Validity](docs/research/threats_to_validity.md).

## Academic documentation

The [Google Drive academic research archive](https://drive.google.com/drive/folders/1vcCu7sao8M2fW5ifkm5WlCWDy2no5Z76?usp=sharing) complements this [GitHub technical repository](https://github.com/Amirgz-83/windows-endpoint-threat-detection). The Milestone 4 academic index records document identifiers and versions, the experimental tag and commit, the release source revision, and the evidence identifier. The [main academic portfolio](https://drive.google.com/drive/folders/1TVQPGc762U7eifwYbsXaxr45KKrOTgXE) provides navigation to the study alongside the other research projects. The index and academic document links must be checked against the corresponding committed GitHub files. Both platforms are aligned at defined milestones; synchronization is manual and remains subject to access and disclosure review. Raw telemetry and individual outcome or worker identity records remain restricted.

## Dataset attribution and license

The study uses DEDALE: [dataset DOI](https://doi.org/10.57745/Y5JLDG), [download documentation](https://dedale.inria.fr/download.html), and [COMIDDS description](https://fkie-cad.github.io/COMIDDS/content/datasets/dedale/). Dataset terms and attribution are distinct from the WETD software license. See [LICENSE](LICENSE) for the software MIT license. No third-party telemetry is redistributed with this documentation.
