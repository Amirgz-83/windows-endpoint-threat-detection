# Dataset Qualification and Evaluation Population

**Project:** Windows Endpoint Threat Detection (WETD)
**Document ID:** WETD-DATA-001
**Research Milestone:** Milestone 3
**Evaluation Protocol:** WETD-EXP-002
**Prepared Dataset:** WETD-DEDALE-OPHU-V1
**Document Version:** 1.1
**Status:** Completed experimental evaluation

---

## 1. Purpose

This document describes the dataset selection, acquisition, qualification,
normalization, ground-truth alignment, and evaluation population used in
the WETD experimental study.

The study investigates the effectiveness and computational costs of
single-event detection and lightweight temporal event correlation using
identical Windows endpoint telemetry.

Dataset qualification was treated as a methodological prerequisite
rather than an administrative preprocessing task.

The objective was to establish a traceable evaluation population with
consistent event identities, reliable timestamps, explicit ground-truth
semantics, and controlled separation between calibration and held-out
evaluation data.

---

## 2. Transition to Offline Dataset Evaluation

The original research proposal described controlled Windows activity
scenarios involving locally collected endpoint telemetry.

The final methodology instead adopted offline replay of publicly
available research telemetry.

This transition was necessary because the existing development
environment was not suitable for authorized, isolated live endpoint
security experimentation.

No live malware execution or local attack simulation was required for
the completed experimental evaluation.

The resulting study evaluates detection behavior on recorded telemetry
rather than the operational effectiveness of a deployed endpoint
protection system.

The original research proposal is retained as a historical document.

---

## 3. Initial Dataset Investigation

### 3.1 Lateral Movement Dataset 2023

The Lateral Movement Dataset 2023 (LMD-2023) was investigated as an
initial candidate for the experimental evaluation.

The qualification process examined:

- Event identity consistency.
- Event record identifier semantics.
- Timestamp availability.
- Timestamp interpretation.
- Process association requirements.
- Compatibility with the normalized WETD event representation.

The investigated labelled CSV representation contained substantial
repetition of host and event record identities.

Approximately 97.69 percent of observations represented repeated
identities under the investigated identity definition.

Incomplete timestamp information and unresolved time-zone semantics
also prevented reliable reconstruction of the required temporal
relationships.

Consequently, the investigated CSV representation was not accepted
for the final WETD evaluation.

This decision does not constitute a general rejection of LMD-2023 or
other representations of that dataset.

### 3.2 Dataset Selection Decision

A dataset with stronger event-level identity, timestamp, and
ground-truth alignment properties was required.

DEDALE was subsequently selected for detailed qualification and
experimental evaluation.

---

## 4. Selected Dataset: DEDALE

DEDALE is a cybersecurity research dataset containing recorded
system and network activity together with scenario-related
ground-truth information.

The WETD evaluation uses a qualified subset of DEDALE version 3.0
Windows system telemetry from one documented attack campaign.

### 4.1 Dataset References

Official dataset website:

https://dedale.inria.fr/

Dataset download documentation:

https://dedale.inria.fr/download.html

Dataset persistent identifier:

https://doi.org/10.57745/Y5JLDG

COMIDDS dataset description:

https://fkie-cad.github.io/COMIDDS/content/datasets/dedale/

The selected system log archive and ground-truth materials are
associated with the DEDALE dataset distribution.

Dataset licensing and attribution are distinct from the MIT license
applicable to the WETD software implementation.

### 4.2 Selected Telemetry Scope

| Parameter           | Selected scope                 |
| ------------------- | ------------------------------ |
| Operating system    | Windows                        |
| Endpoint population | Two client endpoints           |
| Telemetry provider  | Microsoft Windows Sysmon       |
| Process creation    | Event ID 1                     |
| File creation       | Event ID 11                    |
| Network connection  | Excluded from final evaluation |
| Collection source   | Recorded DEDALE system logs    |
| Processing mode     | Offline replay                 |

The WETD prototype supports Sysmon Event ID 3, but the selected
DEDALE evaluation does not include that event family.

Therefore, the final experimental findings concern the selected
process-creation and file-creation indicators rather than the
complete set of event types supported by the software.

---

## 5. Selective Dataset Acquisition

The source distribution is DEDALE version 3.0, as recorded in
[WETD-NEG-001](../../experiments/dedale_negative_control_plan.json).

| Archive property | Registered value |
|---|---|
| Archive filename | `system_logs_winlogbeat.zip` |
| Dataverse file ID | `717892` |
| Published archive size | 27,123,250,952 bytes |
| Publisher MD5 | `7af54ba2977f7535d4c07beb6b1ec657` |

The publisher MD5 identifies the source distribution; it is not a
locally verified full-archive checksum.

The complete DEDALE system log archive was not downloaded.

Instead, the required compressed hourly members were identified
and selectively acquired from the published archive.

The acquisition procedure included:

- Archive membership verification.
- Bounded remote data retrieval.
- HTTP range-response validation.
- Compressed member size verification.
- ZIP member CRC verification.
- BZip2 decompression verification.
- Local SHA-256 fingerprint registration.
- Exclusive evidence file creation.

The complete archive checksum was not independently verified
because the complete archive was not acquired.

Integrity claims therefore apply to the selected members and the
recorded local acquisition evidence rather than to an independently
verified copy of the complete archive.

---

## 6. Ground-Truth Qualification

Two ground-truth profiles were retained for the evaluation.

### 6.1 Strict Ground Truth

The strict profile uses the DEDALE Class 1 event labels.

These labels form the primary experimental ground-truth definition.

### 6.2 Extended Ground Truth

The extended profile uses the combined Class 1 and Class 2 labels.

This profile supports sensitivity analysis concerning the definition
of a ground-truth-positive evaluation unit. Class 2 includes
attack-related activity that is not necessarily inherently malicious.
Thus, extended positive units are not equivalent to independently
verified malicious processes.

### 6.3 Qualified Label Inventory

| Property                      | Strict | Extended |
| ----------------------------- | -----: | -------: |
| Selected target event records |  6,723 |    6,760 |
| Process creation labels       |     84 |      121 |
| File creation labels          |  6,639 |    6,639 |
| Network connection labels     |      0 |        0 |

All selected target label records were matched to the acquired
attack-period telemetry.

The strict target-label set is contained within the extended
target-label set.

Label matching included event identity, canonical record content,
and normalized event representation.

---

## 7. Event Normalization

Selected records were converted into the immutable WETD Sysmon
event representation.

The normalization procedure validates:

- Telemetry provider.
- Event channel.
- Supported event identifier.
- Positive event record identifier.
- Process GUID.
- Process identifier.
- Executable image.
- Endpoint identity.
- UTC event timestamp.
- Required event-specific fields.

Timestamp qualification compared the explicit Sysmon UtcTime value
with the timestamp supplied by the source record.

Normalization does not assign malicious or benign labels.

Ground-truth association is performed separately from event
normalization and detector rule evaluation.

---

## 8. Duplicate Event Investigation

The initial attack-period qualification identified 20,810 additional
records with repeated event identities.

These repeated records represented approximately 10.33 percent of
the scoped attack-period telemetry before deduplication.

Further examination established that the repeated identities
contained equivalent record content and normalized event values.

No conflicting duplicate identities were accepted.

The repeated records were concentrated in one acquired hourly
member.

The underlying cause of their repetition was not independently
established.

### 8.1 Deduplication Policy

The adopted policy is identified as WETD-DEDUP-001.

The identity definition consists of:

- Normalized endpoint identity.
- Normalized event channel.
- Event record identifier.

Canonical JSON fingerprints are used to distinguish equivalent
duplicate records from conflicting records.

The first accepted equivalent record is retained.

Conflicting records sharing the same identity cause qualification
failure rather than silent replacement.

The policy does not use ground-truth labels or detector predictions
when determining duplicate equivalence.

### 8.2 Attack-Period Accounting

| Property                            |   Count |
| ----------------------------------- | ------: |
| Scoped records before deduplication | 201,464 |
| Additional equivalent duplicates    |  20,810 |
| Unique accepted events              | 180,654 |
| Conflicting duplicate identities    |       0 |

The original qualification failure and subsequent deduplication
investigation were retained as historical research evidence.

---

## 9. Evaluation Cohorts

Three non-overlapping cohorts were established.

### 9.1 Pilot Cohort

The pilot cohort was used for initial rule and calibration
verification. It comes from the documented calibration period
(23 December 2024 to 5 January 2025, inclusive).

It contains telemetry from one selected hourly member.

Pilot outcomes were not included in the final held-out
effectiveness metrics.

The predefined research rules and primary correlation window
were retained following pilot evaluation.

### 9.2 Attack-Period Cohort

The attack-period cohort contains selected hourly members
associated with the target ground-truth records.

Seventeen hourly members were acquired.

The selected source hours cover dates from 6 January 2025
through 13 January 2025.

This is a label-informed, enriched evaluation cohort rather
than a random sample of all Windows endpoint activity.

Unlabelled units in the attack-period cohort are classified
as unknown rather than automatically classified as benign.

### 9.3 Temporal Negative-Control Cohort

The negative-control cohort follows a predefined temporal
sampling grid covering 14 January 2025 through 19 January 2025.

The planned UTC source hours were:

- 08:00.
- 11:00.
- 15:00.

Eighteen hourly members were selected.

No replacement of unavailable endpoint-hour observations
was performed.

The selected target telemetry contained no overlap with the
investigated malicious event labels or labelled process identities.

However, absence of such overlap does not independently establish
that every observed unit was benign.

These units are therefore described as assumed-negative temporal
controls.

### 9.4 Negative-Control Coverage

| Property                                              | Count |
| ----------------------------------------------------- | ----: |
| Selected hourly members                               |    18 |
| Planned endpoint-hour observations                    |    36 |
| Endpoint-hours containing target telemetry            |    30 |

Six of the 36 planned endpoint-hours did not contain selected
target telemetry (30/36 observed; 83.33 percent). No replacement
hours were introduced.

The coverage measurements describe the presence of selected
target telemetry.

They do not measure verified endpoint uptime or complete
monitoring availability.

Endpoint-hours without target telemetry were not introduced as
artificial true-negative observations.

---

## 10. Cohort Isolation

The qualification process examined pairwise overlap between
the pilot, attack-period, and negative-control cohorts.

The following identity categories were checked:

- Event identities.
- Endpoint-associated process identities.

No pairwise overlap was identified under the implemented
cohort isolation policy. The final protocol records zero shared
event identities and zero shared endpoint-associated process groups.

The pilot population was excluded from final held-out
evaluation and benchmark workloads.

These controls establish separation under the selected identity
definitions but do not imply statistical independence between
all observed evaluation units.

---

## 11. Evaluation Unit Definition

The final experimental evaluation uses the observed process-hour
unit, abbreviated OPHU.

An OPHU is a nonempty collection of qualified events associated
with a particular:

- Cohort.
- Endpoint.
- Process GUID.
- UTC source hour.

Each source hour is represented as a half-open interval.

Correlation state is initialized independently for every unit.

Events belonging to different endpoint identities, process
identities, or source-hour intervals are not correlated.

An OPHU is not equivalent to a complete process lifetime,
complete attack scenario, or independent attack campaign.

A process represented in more than one hourly interval may
contribute more than one evaluation unit.

---

## 12. Evaluation Unit Ground Truth

Three unit-level label categories are used.

### 12.1 Positive

An attack-period OPHU is positive under a particular
ground-truth profile when at least one of its qualified
events belongs to that profile's target-label set.

### 12.2 Assumed Negative

A nonempty OPHU from the selected temporal negative-control
cohort is classified as assumed negative.

Individual benign status has not been independently verified.

### 12.3 Unknown

An attack-period unit without a matching target label is
classified as unknown.

Pilot units are also classified as unknown for the purposes
of this evaluation framework.

Under the strict profile, units containing only extended
ground-truth labels remain unknown.

Unknown units contribute to alert-volume accounting but are
excluded from binary classification metrics.

---

## 13. Prepared Dataset Accounting

### 13.1 Event Population

| Cohort           | Unique events |
| ---------------- | ------------: |
| Pilot            |        14,087 |
| Attack period    |       180,654 |
| Negative control |       178,945 |
| Total            |       373,686 |

### 13.2 Evaluation Unit Population

| Cohort           | Observed process-hours |
| ---------------- | ---------------------: |
| Pilot            |                    286 |
| Attack period    |                  6,066 |
| Negative control |                  5,689 |
| Total            |                 12,041 |

### 13.3 Held-out Evaluation Population

| Property                    |   Count |
| --------------------------- | ------: |
| Unique qualified events     | 359,599 |
| Observed process-hour units |  11,755 |
| Windows endpoints           |       2 |
| Attack-period units         |   6,066 |
| Negative-control units      |   5,689 |

### 13.4 Ground-Truth Distribution

| Label                        | Strict | Extended |
| ---------------------------- | -----: | -------: |
| Positive                     |     94 |      131 |
| Assumed negative             |  5,689 |    5,689 |
| Unknown                      |  5,972 |    5,935 |
| Binary evaluation population |  5,783 |    5,820 |
| Complete held-out population | 11,755 |   11,755 |

Both detection methods process the same qualified held-out
telemetry.

Ground-truth profile changes affect scoring rather than the
input received by the detection engines.

---

## 14. Prepared Dataset Fingerprints

The prepared dataset files are retained in restricted local
research storage.

### 14.1 Dataset Manifest

File: manifest.json

SHA-256:

52c1b96cb448f787cfc0889342d6241914959d7cd1c5e61c95970c7966650f2c

### 14.2 Pilot Dataset

File: pilot.jsonl

Size: 8,641,175 bytes

SHA-256:

d62acdb6cebca45261bbbc89e87bbb4534f176a25116719b1e04b8e1bf21ee30

### 14.3 Attack-Period Dataset

File: attack_period.jsonl

Size: 112,822,486 bytes

SHA-256:

7c9232c9eae17b038e207704f46aee5992b045c855a00e1c9081796afae155ab

### 14.4 Negative-Control Dataset

File: negative_control.jsonl

Size: 111,783,849 bytes

SHA-256:

9c33246b8300814e80208c57a1371ef0a6f6f20ca5d11d453f675a87cbcffa79

The prepared dataset reader verifies the registered manifest,
file sizes, fingerprints, unit identities, and population
accounting before experimental processing.

---

## 15. Qualification Evidence

The following qualification reports are retained as private
research evidence.

| Qualification activity                    | Successful checks |
| ----------------------------------------- | ----------------: |
| Deduplicated attack-period validation | 42/42 |
| Cohort isolation validation | 14/14 |
| Prepared dataset round-trip validation | 15/15 |

The final protocol also registers the following evidence fingerprints:

| Evidence artifact | SHA-256 |
|---|---|
| Attack-period validation | `03b623e9f31ac21ef2d2d493a6432a2393c571c193bc4de149fc9aecbb338dc7` |
| Negative-control validation | `6f64ebc675aaea1904db54fe1de39b3f0717b67006e846aec989f10dc82224b4` |
| Cohort isolation | `63c2ebebc119c941f1850594f156c46f9e7475a6e802f9590cd30bebc0718494` |

The negative-control validation is retained by its registered fingerprint;
its internal sub-check totals are not restated here.

These checks assess the implemented dataset preparation and
qualification requirements.

They do not constitute independent external replication,
complete dataset certification, or proof of error-free
ground truth.

---

## 16. Dataset-Specific Threats to Validity

The following limitations apply to the selected population:

1. Attack-period hours were selected using available target labels.
2. The negative-control cohort is assumed negative rather than
   individually verified benign.
3. Unlabelled attack-period units are excluded from binary metrics.
4. Only two Windows endpoints are represented.
5. The selected telemetry includes only two Sysmon event families.
6. Source-hour boundaries may divide related process activity.
7. OPHUs are not complete process lifetimes.
8. Endpoint and temporal coverage are incomplete.
9. Cohort membership and calendar date are confounded.
10. The selected class proportions are not representative of
    general enterprise endpoint activity.
11. Repeated units and observations are not assumed independent.
12. The complete source archive was not independently verified.

Consequently, reported precision and false-positive measurements
must be interpreted within the selected evaluation cohorts.

The experimental population must not be presented as a
representative sample of all Windows endpoint environments.

---

## 17. Data Handling and Responsible Disclosure

Raw telemetry, event-level identifiers, process GUIDs, original
command lines, and individual process-hour outcomes remain
excluded from public version control.

Research documentation may include:

- Aggregate population counts.
- Aggregate experimental metrics.
- Dataset references.
- Methodological descriptions.
- Reviewed evidence fingerprints.
- Sanitized or synthetic examples.

The public availability of the source dataset does not remove
the requirement for responsible evidence handling.

Dataset ownership and licensing remain distinct from the
WETD software license.

---

## 18. Qualification Conclusion

The selected DEDALE subset satisfied the implemented
qualification requirements for the defined offline comparison.

The resulting prepared dataset supports controlled and paired
evaluation of single-event detection and lightweight temporal
correlation.

The final held-out population consists of 359,599 qualified
events distributed across 11,755 observed process-hour units.

The accepted population supports the research questions
defined in WETD-EXP-002, subject to the explicitly documented
ground-truth, sampling, coverage, and generalization limitations.

The qualification decision does not establish operational
endpoint protection effectiveness or universal dataset validity.

---

## 19. Related Research Materials

- [Original Research Proposal](../research_proposal.md)
- [Historical Experimental Design](../experimental_design.md)
- [Final DEDALE Evaluation Protocol](../../experiments/dedale_evaluation_protocol_final.json)
- [Negative-Control Sampling Plan](../../experiments/dedale_negative_control_plan.json)
- [Research Rule Rationale](../../experiments/dedale_ruleset_rationale.json)
- [Literature Review](../../experiments/dedale_literature_review.md)


### Cross-platform documentation

[Technical repository](https://github.com/Amirgz-83/windows-endpoint-threat-detection) · [Academic research archive](https://drive.google.com/drive/folders/1vcCu7sao8M2fW5ifkm5WlCWDy2no5Z76?usp=sharing).

The academic counterpart is mapped by document ID and version.
The documentation commit and exact document link will be recorded
in the academic project index after the documentation commit.

---

**WETD — Independent Experimental Cybersecurity Research**

**Document:** WETD-DATA-001
**Milestone:** 3
**Version:** 1.1
