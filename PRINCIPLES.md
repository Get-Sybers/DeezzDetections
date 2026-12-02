# Principles of DeezzDetections

Dec 2, 2026

**Goal.** One repository of DFIR detections that are consolidated, validated, tuned and enriched, held in one normal form, and run by one scanner against any artefact an examiner holds.

**Intent.** To ensure that an examiner can rely on a hit, and on the absence of one, whatever the rule's origin and whatever the evidence it ran on.

**Premise.** Each principle the repository is to rest on is written down here, before the first rule is brought in, so that it can be tested and, if it fails, changed. The repository has three parts, and the principles are grouped by them:

- **the catalogue**, which consolidates, organises, validates, tunes and enriches detections;
- **the normal form**, which lets one rule run against containers (disk images of all kinds, UAC collections, memory images), raw native logs (evtx, syslog, the macOS unified log and others) and the outputs of goDaemonhunter and goWindowlicker;
- **the scanner**, a Go binary that runs the rules against the artefacts.

**How to read a principle.** Each one has:

- **Statement.**
- **Basis:** the theory or practice it comes from.
- **Wrong if:** an observation that would show it to be wrong.
- **Doubt:** given where there is already a reason to think it may be wrong.

Nothing is built yet, so every principle is stated only. A **Held by** field is to be added to each one as the build or the tests come to enforce it.

## The catalogue

**P1. One home for a rule.** Every detection is held once. Where the same detection arrives from two sources, one entry is kept, and it names both.

- *Basis.* The relational model (Codd): a fact held twice can disagree with itself.
- *Wrong if.* Two source rules that detect the same thing can't be shown to be the same, or merging them loses a condition that either one had.
- *Doubt.* Whether two rules are the same is not decidable in general. A working test is needed: the same logic over the same fields, or the same hits on a shared corpus.

**P2. Every rule keeps its origin.** A rule carries its source, its author, its licence, the upstream version it was taken from, and each change made to it here.

- *Basis.* W3C PROV: attribution and derivation. Several upstream licences also require attribution.
- *Wrong if.* A rule's origin or licence can't be told from its record.

**P3. Keys, not names or paths.** A rule is referred to by a stable key. The key survives a rename, a move and a retune.

- *Basis.* Entity integrity. Sigma's rule identifiers.
- *Wrong if.* A reference to a rule breaks when its file is moved or its title is changed.

**P4. Organisation is stated on the rule.** What a rule detects, what kind of artefact it reads and which platform it applies to are fields with closed vocabularies. Any grouping of rules is worked out from those fields, not from where a file sits.

- *Basis.* One home (P1). MITRE ATT&CK for what is detected.
- *Wrong if.* A rule can be placed only by a free-text label or by its folder.
- *Doubt.* Some DFIR detections map to no ATT&CK technique, such as a trace that a tool was run or that a log was cleared. The vocabulary for what is detected may need a second axis.

## The normal form

**P5. One rule form.** Every rule is held in one normal form, whatever it was written in. The source form is kept beside it, unchanged.

- *Basis.* A canonical model: n source forms and m targets need n + m translators, not n × m.
- *Wrong if.* A source rule can't be put into the normal form without losing a condition.
- *Doubt.* A rule over the fields of an event and a rule over the bytes of a file differ in kind, as Sigma and YARA do. There may be two normal forms, not one.

**P6. One record form.** Every artefact is read into records with named fields, so that a rule names a field once and runs wherever that field exists. An evtx file, a syslog file, the unified log, and the outputs of goDaemonhunter and goWindowlicker are all sources of the same records.

- *Basis.* Common event schemas (ECS, OCSF). Sigma's log sources and field mappings.
- *Wrong if.* A rule has to be rewritten for each source of the same fact.
- *Doubt.* Whether to adopt an existing schema or define one has not been chosen. The outputs of goDaemonhunter and goWindowlicker have not yet been mapped to either.

**P7. A container is opened, not matched.** A disk image, a UAC collection and a memory image are containers. Each is opened to the artefacts it holds, and rules run against those artefacts. A rule never names a kind of container.

- *Basis.* Layering: a log is the same evidence whether it is loose or inside an image.
- *Wrong if.* A detection depends on the container itself, such as on unallocated space or on a structure that exists only in memory.
- *Doubt.* Much of what is found in a memory image is neither a file nor a log record: an injected region, a hidden process. Memory may need to be a source of records in its own right, behind an analysis step.

**P8. A mapping is stated, never guessed.** Each mapping from a source's field to a normal field is declared in one place. A rule that needs a field a source lacks does not run on that source, and says so.

- *Basis.* One home (P1). Sigma's processing pipelines.
- *Wrong if.* A rule returns no hits on a source because a field was missing, and nothing reports it.

**P9. Nothing is lost in normalising.** A record names the artefact it came from and its position there, and keeps the raw value beside the normal one.

- *Basis.* Forensic soundness: a finding can be traced to the evidence and reproduced by another examiner.
- *Wrong if.* A hit can't be followed back to the bytes that caused it.

## Validation and tuning

**P10. A rule is valid before it is kept.** A rule enters the catalogue only when it parses, names only known fields, has a mapping for at least one source, and carries its key, origin and organising fields.

- *Basis.* Schema validation: an error is cheapest to catch where it enters.
- *Wrong if.* A rule passes validation and then fails to load in the scanner.

**P11. A rule is tested both ways.** Each rule has at least one sample it must fire on. Each rule is also run over a corpus of clean artefacts, where the upper bound of its fire rate must sit at or under its cap.

- *Basis.* Precision and recall are separate measures. Negative controls in measurement. A bound on the rate, not the observed rate (Clopper and Pearson).
- *Wrong if.* A rule passes both tests and then fires falsely in casework at a rate the tests said it could not.
- *Doubt.* A sample to fire on can't be had for every rule. A rule without one needs a status that says so, not a pass.

**P12. Tuning is kept apart from the rule.** An exclusion or a threshold is its own fact, with a reason and the evidence for it. It is not written over the upstream logic.

- *Basis.* Origin is kept (P2), so an upstream update can be taken without losing the tuning. Sigma's filters work this way.
- *Wrong if.* A needed tuning can be made only by editing the rule's logic.

**P13. Status is earned.** A rule's status is worked out from its latest test results. It is not set by hand.

- *Basis.* A worked-out value is a view, not a stored fact.
- *Wrong if.* A rule's status disagrees with its latest test run.

## Enrichment

**P14. Enrichment adds, never alters.** A technique, a severity, a reference and a note on what to examine next are fields beside a rule's logic. With every enrichment removed, the rule fires on exactly the same records.

- *Basis.* Keeping what a rule detects apart from what is said about it.
- *Wrong if.* An enrichment changes whether a rule fires.

**P15. Every enrichment has a source.** Each enriched value says whether it came from upstream, from the maintainer or from a method, and a method is named.

- *Basis.* W3C PROV: attribution.
- *Wrong if.* It can't be told whether a severity came from upstream or was assigned here.

## The scanner

**P16. The scanner reads only the normal form.** The Go binary runs rules as the catalogue holds them. No detection logic lives in its code.

- *Basis.* Keeping the engine apart from the data it runs.
- *Wrong if.* A new detection needs a change to the scanner's code and not a new rule.
- *Doubt.* Whether the scanner's code lives in this repository or beside it has not been chosen.

**P17. Evidence is never written to.** The scanner opens every container and artefact read-only.

- *Basis.* The integrity of evidence (NIST SP 800-86).
- *Wrong if.* An artefact's hash differs after a scan.

**P18. Same input, same findings.** The same rules run over the same artefacts give the same findings. A finding names the rule and its version, the scanner's version, the artefact, and the position in it.

- *Basis.* Reproducibility: another examiner can repeat the scan and check the result.
- *Wrong if.* Two runs over the same input differ, or a finding can't say which rule version produced it.

**P19. Nothing is skipped in silence.** Every rule that did not run and every artefact that was not read is reported with its reason: an unmapped field, an unsupported container, an unreadable file.

- *Basis.* The absence of a hit is evidence only where the rule ran.
- *Wrong if.* "Nothing found" can't be told apart from "not examined".

**P20. The scanner runs offline.** It needs no network and no service, and its rules travel with it.

- *Basis.* Evidence is examined on isolated machines.
- *Wrong if.* A scan fails, or gives different findings, without a network.
- *Doubt.* This is an assumption about how the binary will be used. It has not been stated as a requirement.

## Sources

- Clopper, C. J. and Pearson, E. S. (1934). The use of confidence or fiducial limits illustrated in the case of the binomial. *Biometrika*.
- Codd, E. F. (1970). A relational model of data for large shared data banks. *Communications of the ACM*.
- Elastic. *Elastic Common Schema (ECS)*.
- Kent, K., Chevalier, S., Grance, T. and Dang, H. (2006). *Guide to Integrating Forensic Techniques into Incident Response*. NIST SP 800-86.
- MITRE. *ATT&CK*.
- OCSF. *Open Cybersecurity Schema Framework*.
- SigmaHQ. *Sigma Rules Specification*.
- VirusTotal. *YARA*.
- W3C (2013). *PROV-DM: The PROV Data Model*.
