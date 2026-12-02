# Resources and where they fit

Generated from [`catalogue/`](../catalogue/) by `go test ./catalogue -run TestResourcesDoc -update`. Edit the data, never this file: a test fails when the two differ.

**The intake.** `issue-3.txt` holds 41 URLs (40 distinct). The register holds them as **38 resources**: a URL sits in one entry only, and a resource reached by two URLs, or listed twice, is one entry that names them all (P1).

**Reading.** 28 resources were read in full and 4 in part; 4 were not read but are described elsewhere, and 2 could not be identified at all (the last three groups are listed in [Not read](#5-not-read)).

**Rules.** 8 held, and 0 tuning facts. See [Rules](#6-rules).

**Principles.** 20, each accounted for: 4 stated, 16 begun, 0 held; 126 assignments of resources to principles.

**Checks the gate runs on this data.** No resource without a principle (none). No principle without a resource or a stated gap (none). Every intake URL held once. The ledger matches PRINCIPLES.md.

Resources are grouped by **role**, a closed vocabulary (P4). Where a resource's page was not read, its role rests on descriptions of it elsewhere, or is `unclassified` when there are none, and every claim made for it starts "Provisional".

## 1. The resources, by role

| Role | What it is | Resources |
|---|---|---|
| `rule-corpus` | Holds detection rules or queries in an open, machine-readable form. | 17 |
| `rule-tooling` | Generates, converts, searches or tests rules, or makes test data; holds no rules to keep. | 3 |
| `detection-engine` | Runs rules, or parses artefacts into records, over an examiner's evidence. | 6 |
| `coverage-map` | Maps rules or tests to ATT&CK or to one another; holds no rule logic of its own. | 1 |
| `finding-catalogue` | A vendor's list of what it detects (finding types, alerts or supported content), with no open rule logic. | 3 |
| `reference-data` | A dataset or lookup that enriches or interprets findings. | 2 |
| `collection-config` | Tells a host what to record, so that rules have data to read. | 1 |
| `guide` | Write-ups, curated links or training: nothing machine-readable to run. | 3 |
| `unclassified` | Could not be read or identified: given no role, because any role would be a guess. | 2 |

### `rule-corpus` (17)

| Resource | Forms | Platforms | Licence | Ingest | Read |
|---|---|---|---|---|---|
| [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)<br>`agentic-attack-detections` | kusto, sigma, suricata, zeek, yara, spl, elastic-query, stix, csv | microsoft-365, network | permissive: MIT | `candidate` | `read` |
| [Bert-JanP/Hunting-Queries-Detection-Rules](https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules)<br>`bertjanp-hunting-queries` | kusto, markdown | windows, azure, microsoft-365 | permissive: BSD-3-Clause | `candidate` | `read` |
| [chronicle/detection-rules](https://github.com/chronicle/detection-rules)<br>`chronicle-detection-rules` | yara-l, yaml, python | any | permissive: Apache-2.0 | `candidate` | `read` |
| [elastic/detection-rules](https://github.com/elastic/detection-rules/tree/main/rules) · [url 2](https://github.com/elastic/detection-rules)<br>`elastic-detection-rules` | elastic-toml, elastic-query, python | windows, linux, macos, aws, azure, gcp, microsoft-365, saas, network | source-available: Elastic License 2.0 | `fetch-only` | `read` |
| [elastic/protections-artifacts (yara/rules)](https://github.com/elastic/protections-artifacts/tree/main/yara/rules)<br>`elastic-protections-yara` | yara | linux | source-available: Elastic License 2.0 | `fetch-only` | `read` |
| [elastic/protections-artifacts (ransomware/artifact.lua)](https://github.com/elastic/protections-artifacts/blob/main/ransomware/artifact.lua)<br>`elastic-ransomware-lua` | lua | windows | conflicting: ELv2 (repository) against a commercial-licence header (file) | `blocked` | `partial` |
| [FalconForceTeam/FalconFriday](https://github.com/FalconForceTeam/FalconFriday)<br>`falconfriday` | kusto, markdown | windows, azure, aws | permissive: BSD-3-Clause | `candidate` | `read` |
| [mdecrevoisier/SIGMA-detection-rules](https://github.com/mdecrevoisier/SIGMA-detection-rules)<br>`mdecrevoisier-sigma` | sigma, markdown | windows, linux, azure | permissive: CC0-1.0 | `candidate` | `read` |
| [ViperHawk/MITRE_Alerts](https://github.com/ViperHawk/MITRE_Alerts)<br>`mitre-alerts` | sigma, markdown | windows, linux, network | none-stated: none stated (README claims MIT) | `blocked` | `partial` |
| [microsoft/Microsoft-365-Defender-Hunting-Queries](https://github.com/microsoft/Microsoft-365-Defender-Hunting-Queries)<br>`ms365-defender-hunting-queries` | kusto | microsoft-365, windows | permissive: MIT | `candidate` | `read` |
| [mthcht/ThreatHunting-Keywords-sigma-rules](https://github.com/mthcht/ThreatHunting-Keywords-sigma-rules)<br>`mthcht-sigma` | sigma, python | any | none-stated | `blocked` | `read` |
| [mthcht/ThreatHunting-Keywords-yara-rules](https://github.com/mthcht/ThreatHunting-Keywords-yara-rules)<br>`mthcht-yara` | yara, python | any | permissive: DRUL 1.0 | `candidate` | `read` |
| [Nebulock-Inc/macos-coresigma (coreSigma)](https://github.com/Nebulock-Inc/macos-coresigma)<br>`nebulock-coresigma` | sigma, python | macos | permissive: MIT | `candidate` | `read` |
| [panther-labs/panther-analysis (rules)](https://github.com/panther-labs/panther-analysis/tree/main/rules)<br>`panther-analysis` | python, yaml | aws, gcp, azure, saas, microsoft-365 | permissive: Apache-2.0 | `candidate` | `read` |
| [ridgelinecyberdefence/Enterprise-Detection-Engineering](https://github.com/ridgelinecyberdefence/Enterprise-Detection-Engineering)<br>`ridgeline-detection-engineering` | kusto, sigma, spl, athena-sql, powershell, velociraptor-vql, yara, suricata, osquery, markdown | windows, linux, aws, azure, microsoft-365, network | permissive: Apache-2.0 | `candidate` | `read` |
| [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base)<br>`signature-base` | yara, csv | any | mixed: DRL 1.1 (a rule's license meta may differ) | `candidate` | `read` |
| [SlimKQL/Hunting-Queries-Detection-Rules](https://github.com/SlimKQL/Hunting-Queries-Detection-Rules)<br>`slimkql-hunting-queries` | kusto, markdown | azure, microsoft-365 | permissive: BSD-3-Clause | `candidate` | `read` |

### `rule-tooling` (3)

| Resource | Forms | Platforms | Licence | Ingest | Read |
|---|---|---|---|---|---|
| [splunk/salo](https://github.com/splunk/salo)<br>`salo` | python, yaml | any | permissive: Apache-2.0 | `none` | `read` |
| [frack113/SigmaForge](https://github.com/frack113/SigmaForge)<br>`sigmaforge` | python, sigma | any | permissive: MIT | `none` | `read` |
| [Neo23x0/yarGen-Go](https://github.com/Neo23x0/yarGen-Go)<br>`yargen-go` | yara | any | copyleft: GPL-3.0 | `none` | `read` |

### `detection-engine` (6)

| Resource | Forms | Platforms | Licence | Ingest | Read |
|---|---|---|---|---|---|
| [WithSecureOpenSource/chainsaw](https://github.com/WithSecureOpenSource/chainsaw)<br>`chainsaw` | sigma, chainsaw-rule, json, csv | windows | copyleft: GPL-3.0 | `none` | `read` |
| [horsicq/Detect-It-Easy](https://github.com/horsicq/detect-it-easy)<br>`detect-it-easy` | die-js, yara | any | permissive: MIT | `none` | `read` |
| [hillu/go-yara](https://github.com/hillu/go-yara)<br>`go-yara` | yara | any | permissive: BSD-2-Clause | `none` | `read` |
| [ydkhatri/mac_apt](https://github.com/ydkhatri/mac_apt)<br>`mac-apt` | python, csv, json | macos, ios | permissive: MIT | `none` | `read` |
| [cisagov/Malcolm](https://github.com/cisagov/Malcolm)<br>`malcolm` | suricata, zeek, yara | network | mixed: Apache-2.0 (JA4+ parts under FoxIO terms) | `none` | `read` |
| [iomoath/yara-scanner](https://github.com/iomoath/yara-scanner)<br>`yara-scanner` | yara, python | any | copyleft: GPL-2.0 | `none` | `read` |

### `coverage-map` (1)

| Resource | Forms | Platforms | Licence | Ingest | Read |
|---|---|---|---|---|---|
| [krdmnbrk/AttackRuleMap (attackrulemap.com)](https://attackrulemap.com/) · [url 2](https://github.com/krdmnbrk/AttackRuleMap)<br>`attackrulemap` | json, sigma, spl | windows | permissive: Apache-2.0 | `reference` | `partial` |

### `finding-catalogue` (3)

| Resource | Forms | Platforms | Licence | Ingest | Read |
|---|---|---|---|---|---|
| [Amazon GuardDuty active finding types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-active.html)<br>`aws-guardduty-finding-types` | none | aws | unverified | `blocked` | `described` |
| [Microsoft Defender for Cloud alerts reference](https://learn.microsoft.com/en-us/azure/defender-for-cloud/alerts-reference)<br>`azure-defender-for-cloud-alerts` | none | azure | unverified | `blocked` | `described` |
| [ExabeamLabs/Content-Library-CIM2 (archived snapshot)](https://web.archive.org/web/20251221192935/https://github.com/ExabeamLabs/Content-Library-CIM2)<br>`exabeam-content-library-cim2` | none | any | unverified | `blocked` | `described` |

### `reference-data` (2)

| Resource | Forms | Platforms | Licence | Ingest | Read |
|---|---|---|---|---|---|
| [wietze/HijackLibs](https://github.com/wietze/HijackLibs)<br>`hijacklibs` | yaml, markdown | windows | copyleft: GPL-3.0 | `fetch-only` | `read` |
| [OAuthSentry/oauthsentry.github.io](https://github.com/OAuthSentry/oauthsentry.github.io)<br>`oauthsentry` | csv, json, python | azure, saas | mixed: MIT (code); mirrored data under its upstream licences | `fetch-only` | `partial` |

### `collection-config` (1)

| Resource | Forms | Platforms | Licence | Ingest | Read |
|---|---|---|---|---|---|
| [Neo23x0/auditd (audit.rules)](https://github.com/Neo23x0/auditd/blob/master/audit.rules)<br>`neo23x0-auditd` | auditd | linux | permissive: Apache-2.0 | `reference` | `read` |

### `guide` (3)

| Resource | Forms | Platforms | Licence | Ingest | Read |
|---|---|---|---|---|---|
| [tomwechsler/Active_Directory_Advanced_Threat_Hunting](https://github.com/tomwechsler/Active_Directory_Advanced_Threat_Hunting)<br>`ad-advanced-threat-hunting` | powershell, markdown | windows | none-stated | `reference` | `read` |
| [silascutler/awesome-docker-malware-analysis](https://github.com/silascutler/awesome-docker-malware-analysis)<br>`awesome-docker-malware-analysis` | python, markdown | container | none-stated | `reference` | `read` |
| [detections-digest.rulecheck.io](https://detections-digest.rulecheck.io/)<br>`rulecheck-detections-digest` | none | any | unverified | `blocked` | `described` |

### `unclassified` (2)

| Resource | Forms | Platforms | Licence | Ingest | Read |
|---|---|---|---|---|---|
| [rulehound.com](https://rulehound.com/)<br>`rulehound` | none | any | unverified | `blocked` | `unread` |
| [SANS-hosted shared file (Egnyte link)](https://sansorg.egnyte.com/dl/KTc16ldiqv)<br>`sans-egnyte-file` | none | any | unverified | `blocked` | `unread` |

## 2. What the categories add up to

The sums the open decisions in PRINCIPLES.md turn on, computed from the register.

### Forms (P5: the n in n + m)

| Form | Kind | Runs over | Resources |
|---|---|---|---|
| `sigma` | rule | records | 9 |
| `yara` | rule | bytes | 10 |
| `yara-l` | rule | records | 1 |
| `kusto` | rule | records | 6 |
| `spl` | rule | records | 3 |
| `elastic-toml` | rule | records | 1 |
| `elastic-query` | rule | records | 2 |
| `suricata` | rule | packets | 3 |
| `zeek` | program | – | 2 |
| `athena-sql` | rule | records | 1 |
| `osquery` | rule | records | 1 |
| `velociraptor-vql` | rule | records | 1 |
| `chainsaw-rule` | rule | records | 1 |
| `auditd` | config | – | 1 |
| `python` | program | – | 12 |
| `lua` | program | – | 1 |
| `die-js` | program | – | 1 |
| `powershell` | program | – | 2 |
| `yaml` | data | – | 4 |
| `json` | data | – | 4 |
| `csv` | data | – | 5 |
| `markdown` | data | – | 9 |
| `stix` | data | – | 1 |
| `none` | data | – | 6 |

Rule forms in use, by what they run over: 10 over records, 1 over bytes, 1 over packets. P5's doubt is whether these kinds share one normal form or each has its own.

### Platforms and artefacts (P4, P6, P7)

| Platform | Resources | | Artefact | Resources |
|---|---|---|---|---|
| `windows` | 12 | | `event-log` | 13 |
| `linux` | 6 | | `endpoint-telemetry` | 9 |
| `macos` | 3 | | `cloud-log` | 9 |
| `ios` | 1 | | `file-content` | 10 |
| `aws` | 5 | | `disk-artefact` | 4 |
| `azure` | 9 | | `network-capture` | 3 |
| `gcp` | 2 | | `container-image` | 1 |
| `microsoft-365` | 7 | | `memory` | 0 |
| `saas` | 3 | | `none` | 5 |
| `network` | 5 | |  |  |
| `container` | 1 | |  |  |
| `any` | 14 | |  |  |

### Licence classes and what may be done with a resource (P2)

| Licence class | Candidate | Fetch only | Reference | None | Blocked |
|---|---|---|---|---|---|
| `permissive` | 11 | 0 | 2 | 5 | 0 |
| `copyleft` | 0 | 1 | 0 | 3 | 0 |
| `source-available` | 0 | 2 | 0 | 0 | 0 |
| `mixed` | 1 | 1 | 0 | 1 | 0 |
| `none-stated` | 0 | 0 | 2 | 0 | 2 |
| `conflicting` | 0 | 0 | 0 | 0 | 1 |
| `site-terms` | 0 | 0 | 0 | 0 | 0 |
| `unverified` | 0 | 0 | 0 | 0 | 6 |

Ingest postures are provisional, pending the maintainer's licence review: `candidate` may be brought in as rules once validated, `fetch-only` is fetched for use and never stored here, `blocked` waits on the blocker named in its entry, `reference` and `none` bring nothing in as rules.

## 3. Where each principle is met

Status: **stated** is written down and nothing enforces it; **begun** means something enforces part of it, none of it yet on rules; **held** means a named test enforces it as written. Relations: *input* the principle acts on the resource; *precedent* someone already does it; *challenge* bears on its wrong-if or doubt; *sample* test material; *aid* a tool or map that helps.

### The catalogue

#### P1. One home for a rule: begun

**Build.** At resource level the register holds each resource once: a URL may sit in one entry only, and three folds were made (Bert-JanP's repository listed twice, elastic/detection-rules reached by two paths, AttackRuleMap's repository and its website). A rule record names every source a rule arrived from, and the validator refuses two rules that share an upstream id from one source. Eight rules are held, each once: its key is made from its source and the id the source gave it, so bringing it in again gives the same record.

**Next.** Choose the working test for 'same detection' (same logic over the same fields, or same hits on a shared corpus) and try it first on mthcht's Sigma and YARA sets and on the Sigma corpora.

10 resources (0 provisional).

| Relation | Resource | Why |
|---|---|---|
| input | ThreatDefence/agentic-attack-detections<br>`agentic-attack-detections` | README: some indicators belong to more than one framework, so duplicates have to be folded inside this source before any across sources. |
| input | Bert-JanP/Hunting-Queries-Detection-Rules<br>`bertjanp-hunting-queries` | Listed twice in issue 3: one entry here, both lines kept in the intake. Its README names SlimKQL's repository as another adopter of the same template. |
| input | mdecrevoisier/SIGMA-detection-rules<br>`mdecrevoisier-sigma` | Rule names overlap with other Sigma content (not yet checked): a first corpus on which to try P1's same-detection test. |
| input | microsoft/Microsoft-365-Defender-Hunting-Queries<br>`ms365-defender-hunting-queries` | The same queries live on in another repository: one home has to hold across an upstream move. |
| input | mthcht/ThreatHunting-Keywords-sigma-rules<br>`mthcht-sigma` | Generated from the same keyword lists as mthcht's YARA set: one detection in two forms (Sigma over events, YARA over bytes), P1's two-sources case across P5's possible two forms. |
| input | mthcht/ThreatHunting-Keywords-yara-rules<br>`mthcht-yara` | Generated from the same keyword lists as mthcht's Sigma set: the same detection in YARA and in Sigma. |
| input | Neo23x0/signature-base<br>`signature-base` | Its rules reach this repository again through DetectRaptor's merge, whose rule metadata lists signature-base among its sources: the same rule arriving from two sources. |
| input | SlimKQL/Hunting-Queries-Detection-Rules<br>`slimkql-hunting-queries` | Not a fork of Bert-JanP's repository (no 'forked from', different folders) yet it adopts the same template: overlap is possible, so identity is tested, not assumed. |
| aid | krdmnbrk/AttackRuleMap (attackrulemap.com)<br>`attackrulemap` | Records which rules fire for each Atomic test, which is P1's working test (same hits on a shared corpus) applied across rule sets. |
| aid | frack113/SigmaForge<br>`sigmaforge` | Retrieval over Sigma rules could propose candidate duplicates for P1's same-detection test; it proposes, the test decides. |

#### P2. Every rule keeps its origin: begun

**Build.** At resource level every entry records the licence as read, its class, what may be done with the source (ingest), and when and how it was checked. The validator refuses a candidate under copyleft, source-available, conflicting, unstated or unverified terms. A rule record carries its origins (source, upstream id, path, version, retrieval date, author, licence) and a change log; the validator checks each origin against the register and refuses a rule from any source that is not a candidate. Eight rules are held, all from one MIT source, each with its upstream path, the pinned commit and its licence; rules/picks/ records what was chosen, and THIRD_PARTY_NOTICES.md carries the notice.

**Next.** Bring in the first rules from the sources the register marks candidate, each with its origin recorded, once the last conditions of P10 can be checked.

19 resources (4 provisional).

| Relation | Resource | Why |
|---|---|---|
| input | tomwechsler/Active_Directory_Advanced_Threat_Hunting<br>`ad-advanced-threat-hunting` | No licence is stated, so nothing is copied and the mapping stays unused until the author states terms. |
| input | Bert-JanP/Hunting-Queries-Detection-Rules<br>`bertjanp-hunting-queries` | BSD-3-Clause, and the README asks for attribution: it travels with each query brought in. |
| input | elastic/detection-rules<br>`elastic-detection-rules` | ELv2 restricts use as a hosted or managed service, and third-party rules keep their own notices (NOTICE.txt): per-rule licence facts P2 has to carry. |
| input | elastic/protections-artifacts (yara/rules)<br>`elastic-protections-yara` | ELv2 on the rules, and a generated repository that takes no pull requests: the upstream commit is the only version there is to record. |
| input | FalconForceTeam/FalconFriday<br>`falconfriday` | BSD-3-Clause, and the README asks for a reference back to FalconForce: attribution has to travel with each rule brought in. |
| input | wietze/HijackLibs<br>`hijacklibs` | GPL-3.0 on data: anything enriched from it must carry that licence in its record, and the maintainer must rule on whether it may be kept here. |
| input | mdecrevoisier/SIGMA-detection-rules<br>`mdecrevoisier-sigma` | CC0-1.0: nothing is owed, yet each rule still records its source, author and upstream version. |
| input | microsoft/Microsoft-365-Defender-Hunting-Queries<br>`ms365-defender-hunting-queries` | The upstream moved to Azure/Azure-Sentinel: the 'upstream version it was taken from' must say where, and this copy is frozen at 2023-11-16. |
| input | OAuthSentry/oauthsentry.github.io<br>`oauthsentry` | Mirrored data keeps its upstream licences: a mixed source, so terms are recorded per item and not per repository. |
| input | rulehound.com<br>`rulehound` | Provisional (not read): its origin and terms are unknown, so nothing of it can be kept until they are recorded. |
| input | SANS-hosted shared file (Egnyte link)<br>`sans-egnyte-file` | Provisional (not read): its origin and terms are unknown, so nothing of it can be kept until they are recorded. |
| input | SlimKQL/Hunting-Queries-Detection-Rules<br>`slimkql-hunting-queries` | The licence credits Alex Verboon (2023) and the README asks for a reference to the author: a different lineage from Bert-JanP's repository. |
| precedent | Neo23x0/signature-base<br>`signature-base` | Each YARA rule carries author and a license field in its meta block, and the DRL's attribution duty depends on them: rule-level origin, as P2 asks. |
| challenge | elastic/protections-artifacts (ransomware/artifact.lua)<br>`elastic-ransomware-lua` | The file header and the repository licence disagree: a rule whose licence cannot be told from its record, which is P2's own wrong-if. |
| challenge | ExabeamLabs/Content-Library-CIM2 (archived snapshot)<br>`exabeam-content-library-cim2` | Provisional (described only): the live repository is reported missing and Exabeam's documentation lists a relocation, so origin and licence may be recordable only from an archive copy or a new home: an upstream that can move or vanish. |
| challenge | ViperHawk/MITRE_Alerts<br>`mitre-alerts` | The README claims MIT while the licence link is a 404 and no file exists: a licence that cannot be told from the record, P2's wrong-if. |
| challenge | mthcht/ThreatHunting-Keywords-sigma-rules<br>`mthcht-sigma` | No licence file and none on the page: a rule whose licence cannot be told from its record is exactly P2's wrong-if, so none of it is kept. |
| challenge | iomoath/yara-scanner<br>`yara-scanner` | A downstream README restates an upstream rule set's licence wrongly (CC BY-NC 4.0 against DRL 1.1): a licence has to be read from the origin, never from a copy. |
| aid | detections-digest.rulecheck.io<br>`rulecheck-detections-digest` | Provisional (described only): a weekly digest of rule changes across 40+ detection repositories is a way to learn that an upstream rule changed, which P2's 'upstream version it was taken from' and each change made here depend on. |

#### P3. Keys, not names or paths: begun

**Build.** At resource level every entry has a stored key, apart from its name and URLs: lowercase and hyphenated, unique, never worked out at read time. A URL can change without the key changing. A rule record has its own stored key, checked the same way, and keeps the upstream id (a Sigma id, a Suricata sid, a YARA rule name) beside it and not as it. Eight keys are minted, once, from the source and the upstream id, and then stored: never recomputed from the record.

**Next.** Decide whether a rule that the upstream renumbers (a Suricata sid reused, a YARA rule renamed) keeps its key or gets a new one; today a new upstream id is a new rule.

4 resources (1 provisional).

| Relation | Resource | Why |
|---|---|---|
| input | elastic/detection-rules<br>`elastic-detection-rules` | rules/ holds a _deprecated folder beside the live ones, so a rule can change path and stay the same rule: the case for P3's stable key. |
| input | FalconForceTeam/FalconFriday<br>`falconfriday` | No machine-readable id or metadata schema is shown on the page, so keys would have to be minted here and tied to the upstream path and commit. |
| input | microsoft/Microsoft-365-Defender-Hunting-Queries<br>`ms365-defender-hunting-queries` | Queries changed repositories when this one was deprecated: a reference by path or URL breaks, which a stable key survives. |
| precedent | Amazon GuardDuty active finding types<br>`aws-guardduty-finding-types` | Provisional (described only): finding types have a structured name (ThreatPurpose:ResourceTypeAffected/ThreatFamilyName.DetectionMechanism!Artifact) and retired types stay on a page of their own: a vendor identifier that outlives the finding. |

#### P4. Organisation is stated on the rule: begun

**Build.** At resource level role, forms, platforms and artefacts are closed vocabularies in vocab.json; the validator rejects any other term, and docs/resources.md groups the sources only by those fields. A rule record states its detection method (signature now, a linguistics model later), what it detects (ATT&CK technique ids, checked by shape, or a trace from a closed list), the artefacts it reads and the platforms it applies to.

**Next.** Check technique ids against a pinned ATT&CK list (one vendor catalogue is described as still tabled on version 9) and grow the traces list from real rules; the two in it now come from P4's own examples.

11 resources (3 provisional).

| Relation | Resource | Why |
|---|---|---|
| input | tomwechsler/Active_Directory_Advanced_Threat_Hunting<br>`ad-advanced-threat-hunting` | Holds a Windows event-ID to ATT&CK technique mapping file (named, not opened): the kind of table the technique vocabulary and field mappings need, if its licence is ever cleared. |
| input | krdmnbrk/AttackRuleMap (attackrulemap.com)<br>`attackrulemap` | Indexes rules by ATT&CK technique through the Atomic tests that exercise them. |
| input | Amazon GuardDuty active finding types<br>`aws-guardduty-finding-types` | Provisional (described only): types are grouped by data source, affected resource and protection plan: a vendor taxonomy of what is detected, to hold against P4's closed vocabulary and its doubt about detections with no ATT&CK technique. |
| input | Microsoft Defender for Cloud alerts reference<br>`azure-defender-for-cloud-alerts` | Provisional (described only): its tactics table rests on version 9 of the ATT&CK matrix, which has been superseded: the vocabulary has to say which ATT&CK version it pins. |
| input | ExabeamLabs/Content-Library-CIM2 (archived snapshot)<br>`exabeam-content-library-cim2` | Provisional (described only): content is organised by data source, use case and product category with a coverage map: a vendor's organisation of what it detects, to compare with P4's fields. |
| input | FalconForceTeam/FalconFriday<br>`falconfriday` | Queries are linked to MITRE ATT&CK (README): the technique tags to carry into the closed vocabulary. |
| input | ViperHawk/MITRE_Alerts<br>`mitre-alerts` | Claims an ATT&CK mapping and a severity per rule; unverified because the rule files were not visible. |
| precedent | ThreatDefence/agentic-attack-detections<br>`agentic-attack-detections` | Every rule names its MITRE ATT&CK techniques (README): the technique tags a closed vocabulary can take over. |
| precedent | Bert-JanP/Hunting-Queries-Detection-Rules<br>`bertjanp-hunting-queries` | DetectionTemplate.md fixes a metadata layout for every query: organisation stated on the rule, as P4 asks. |
| precedent | mdecrevoisier/SIGMA-detection-rules<br>`mdecrevoisier-sigma` | The README maps rules to ATT&CK tactic and technique and to event IDs in a table. |
| precedent | microsoft/Microsoft-365-Defender-Hunting-Queries<br>`ms365-defender-hunting-queries` | Organised in MITRE-style tactic folders: organisation by what is detected, but by where the file sits, which P4 wants as a field. |

### The normal form

#### P5. One rule form: begun

**Build.** Decided, on the maintainer's direction (Sigma, YARA and Suricata are each their own method of signature detection, a linguistics model to follow) and an independent advisor's counsel: one normal form for each kind of thing a rule runs over (records, bytes, packets) under one shared header, which is free of anything specific to patterns so a model can sit under it later. PRINCIPLES.md still says 'one normal form'; its wording is left for the maintainer to amend. Three translators (catalogue/translate) each accept a closed subset and refuse the rest naming the construct, and each checks its own work against its source. The source form is kept unchanged beside the rule, checked by hash, and a test requires that translating it again gives exactly the recorded normal form. Eight rules are held: three Sigma, two YARA, three Suricata.

**Next.** Widen the subsets only as real rules demand, measuring the refusal rate over the candidate corpora (above about a third, widen them or reconsider pySigma as the Sigma front end). Check Sigma conditions by truth table, not by leaves alone. Translate Kusto and SPL into records.

10 resources (0 provisional).

| Relation | Resource | Why |
|---|---|---|
| input | ThreatDefence/agentic-attack-detections<br>`agentic-attack-detections` | One content set held as Sigma, Suricata, Zeek, YARA, Kusto, SPL and Elastic forms, with generated conversions: the spread of source forms a normal form has to take in. |
| input | chronicle/detection-rules<br>`chronicle-detection-rules` | YARA-L is an event-rule form despite its name, a third beside Sigma and Kusto, and must not be mistaken for YARA's byte rules. |
| input | elastic/detection-rules<br>`elastic-detection-rules` | TOML around KQL or EQL queries over Elastic's field names: one more source form, with its own import and export tooling. |
| input | ridgelinecyberdefence/Enterprise-Detection-Engineering<br>`ridgeline-detection-engineering` | Nine platforms in many forms, with Sigma YAML the only vendor-neutral one: the spread a normal form has to take in. |
| challenge | horsicq/Detect-It-Easy<br>`detect-it-easy` | Detections are DiE-JS scripts: detection as code in the engine's own language, which cannot enter a declarative normal form without loss. |
| challenge | elastic/protections-artifacts (yara/rules)<br>`elastic-protections-yara` | YARA matches file bytes, not log records: the clearest case for P5's doubt that there may be two normal forms. |
| challenge | elastic/protections-artifacts (ransomware/artifact.lua)<br>`elastic-ransomware-lua` | Detection as a program over sensor events (per-process file tracking, entropy and header checks): a declarative normal form cannot hold it without losing conditions. |
| challenge | FalconForceTeam/FalconFriday<br>`falconfriday` | Each file is prose and a query together; extracting the rule without losing a condition is a direct test of P5. |
| challenge | mdecrevoisier/SIGMA-detection-rules<br>`mdecrevoisier-sigma` | The README calls them advanced correlation rules and combines event IDs ('1 or 4688'): multi-event logic tests whether the normal form keeps every condition. |
| challenge | panther-labs/panther-analysis (rules)<br>`panther-analysis` | Rules are Python functions plus YAML metadata: logic as code, so some rules may not fit a declarative normal form without losing a condition. |

#### P6. One record form: begun

**Build.** Decided, on an independent advisor's counsel: define the field set and do not adopt ECS or OCSF wholesale, because 'names only known fields' can only be checked against a list that is owned; borrow ECS's spelling where ECS has a leaf of the same meaning, so a hit can be exported under ECS names. Nine fields are defined (catalogue/fields.json) with Sigma's spellings as aliases, and every rule's fields are checked against them. The corpora assume at least six other schemas (UDM, Elastic's fields, Panther's schema, Defender tables, coreSigma's custom fields, and Exabeam's CIM2, which is described only).

**Next.** Map goDaemonhunter's and goWindowlicker's outputs onto the field set, as P6's doubt asks, and add the Windows shapes and fields that the Windows rules in the register need.

7 resources (1 provisional).

| Relation | Resource | Why |
|---|---|---|
| input | elastic/detection-rules<br>`elastic-detection-rules` | Rules are written against Elastic's field names: another record schema P6 must map to or from when it chooses between adopting and defining one. |
| input | ExabeamLabs/Content-Library-CIM2 (archived snapshot)<br>`exabeam-content-library-cim2` | Provisional (described only): built on Exabeam's Common Information Model 2.0, a hierarchical common event schema: one more to weigh in P6's adopt-or-define choice. |
| input | ydkhatri/mac_apt<br>`mac-apt` | Plugins turn macOS artefacts into rows (CSV, JSONL, SQLite, XLSX); its UNIFIEDLOGS plugin is removed, so unified-log records need another source. |
| input | Nebulock-Inc/macos-coresigma (coreSigma)<br>`nebulock-coresigma` | Rules name ESF and Unified Log telemetry through custom fields: a macOS record form to adopt or map. |
| input | panther-labs/panther-analysis (rules)<br>`panther-analysis` | Rules read Panther's own normalised event schema (the README example calls event.get('eventType')): one more record schema to map. |
| precedent | chronicle/detection-rules<br>`chronicle-detection-rules` | Rules name UDM fields once and run on any source normalised to UDM: the P6 pattern at a vendor's scale, and one schema to weigh against ECS and OCSF. |
| aid | WithSecureOpenSource/chainsaw<br>`chainsaw` | Its parsers turn evtx, MFT, Shimcache, Amcache and SRUM into records its rules name fields of: a peer to compare record fields and hits against. |

#### P7. A container is opened, not matched: stated

**Build.** Nothing yet. The survey adds two container kinds P7 does not name, packet captures and Docker images, and lists the macOS ones mac_apt opens.

**Next.** Put the container kinds in a vocabulary, decide how memory enters (P7's doubt), and decide whether PCAP and Docker image layers are in scope.

6 resources (0 provisional).

| Relation | Resource | Why |
|---|---|---|
| input | elastic/protections-artifacts (yara/rules)<br>`elastic-protections-yara` | Rules for files run over the files an image or collection holds, never against the container itself, as P7 has it. |
| precedent | WithSecureOpenSource/chainsaw<br>`chainsaw` | Reads loose evtx, MFT and registry-derived files and lists no disk-image input: opening a container is left to another tool, as P7 has it. |
| precedent | horsicq/Detect-It-Easy<br>`detect-it-easy` | Identifies PE, ELF, Mach-O, APK, IPA, JAR, ZIP and ISO9660 by content: identification by content, as the scan sub-tool does through gomount identify. |
| precedent | ydkhatri/mac_apt<br>`mac-apt` | Opens E01, VMDK, AFF4, DD, DMG, sparse images, APFS (encrypted too), UAC collections and Velociraptor or Axiom exports: the container list P7 has to open for macOS. |
| challenge | silascutler/awesome-docker-malware-analysis<br>`awesome-docker-malware-analysis` | Docker images and exported container tarballs are a container kind P7 does not list: 'opened, not matched' needs a decision for image layers. |
| challenge | cisagov/Malcolm<br>`malcolm` | Opens PCAP files into Zeek logs and Suricata alerts: packet captures are a container P7 does not name (disk images, UAC collections, memory), though the Suricata sub-tool here already takes them. |

#### P8. A mapping is stated, never guessed: begun

**Build.** Mappings are declared as data in one place (catalogue/mappings.json): four shapes of record, each saying which parser's records it covers, which records have the shape, and which native field carries each normal field, with where the declaration was taken from. They were transcribed from sigma_records.py, which still holds its own copy. A rule runs on a shape only if the shape maps every field it names, filters included; the rows for the shapes it cannot run on are defined and tested (rule, version, shape, a reason from a closed list, the fields).

**Next.** Point sigma_records.py at mappings.json once the image build can carry the file, so the declaration is held once. Add the keyword shapes. Have the scanner write the not-run rows.

6 resources (0 provisional).

| Relation | Resource | Why |
|---|---|---|
| input | Bert-JanP/Hunting-Queries-Detection-Rules<br>`bertjanp-hunting-queries` | Most queries target Defender and cloud tables: a declared mapping is needed before any runs on raw logs, otherwise the rule is reported as not run. |
| input | chronicle/detection-rules<br>`chronicle-detection-rules` | Rules depend on UDM field names, so running them elsewhere needs a declared mapping to UDM fields; without it they are not run, and say so. |
| input | FalconForceTeam/FalconFriday<br>`falconfriday` | Queries read Defender advanced-hunting tables, so they run on raw evtx or Sysmon only through a declared mapping; without one the rule must be reported as not run. |
| input | Neo23x0/auditd (audit.rules)<br>`neo23x0-auditd` | What the file audits fixes which auditd record types and fields exist in a Linux examiner's logs, hence which rules can run on them. |
| precedent | WithSecureOpenSource/chainsaw<br>`chainsaw` | Sigma runs through an explicit --mapping file kept apart from the rules: the declared, never guessed, mapping P8 asks for. |
| precedent | Nebulock-Inc/macos-coresigma (coreSigma)<br>`nebulock-coresigma` | A pySigma pipeline plugin maps the rules' fields per backend and scopes them from logsource: the mapping declared apart from the rule. |

#### P9. Nothing is lost in normalising: stated

**Build.** Not under this gate. goyara's hit record already carries the target path and each string's name and offset. The survey gave one resource for this principle: the evidence is thin.

**Next.** Define the record's source fields (artefact, position, the raw value beside the normal one) together with the record form.

1 resources (0 provisional).

| Relation | Resource | Why |
|---|---|---|
| precedent | hillu/go-yara<br>`go-yara` | goyara's hit record, built on it, carries the rule, namespace, target path and each string's name and offset: a finding traceable to the bytes. |

### Validation and tuning

#### P10. A rule is valid before it is kept: begun

**Build.** The validator (catalogue.Problems) runs in the gate through go test. For each rule it checks the record (key, origins against the register, organisation from closed vocabularies, source form by hash), that the normal form is well formed and of the kind its form runs over, that it names only known fields, and that at least one shape of record maps every field it names. That a rule parses is shown by its translation, repeated by a test on every run, and, where yara and suricata are installed, by the engines themselves; CI installs libyara but not those two programs, so there the engine check is skipped and says so. For bytes and packets the 'mapping' is only the kind of artefact read. The survey gave one resource for this principle: the evidence is thin.

**Next.** Install yara and suricata in CI, so every engine check runs there; then P10 can be marked held.

1 resources (0 provisional).

| Relation | Resource | Why |
|---|---|---|
| precedent | elastic/detection-rules<br>`elastic-detection-rules` | Its Python module ships validate-all and test commands: a precedent for refusing a rule that does not validate before it is kept. |

#### P11. A rule is tested both ways: stated

**Build.** Nothing yet. The survey names sources of positive samples (salo, AttackRuleMap's method), a clean-corpus idea (yarGen-Go's goodware database) and a case for the 'no sample' status (coreSigma's 29 unverified rules of 69). The source of the held rules ships a sample capture for its Suricata rules (frameworks/artex/tests/artex-sample.pcap) and a script that replays it: the first candidate positive sample.

**Next.** Choose a clean corpus and the cap per rule, add a 'no sample' status, and compute the Clopper-Pearson upper bound of each rule's fire rate.

7 resources (0 provisional).

| Relation | Resource | Why |
|---|---|---|
| input | mthcht/ThreatHunting-Keywords-yara-rules<br>`mthcht-yara` | A broad set and a strict set from one source: each rule's false-fire bound over clean files is what tells them apart. |
| precedent | Nebulock-Inc/macos-coresigma (coreSigma)<br>`nebulock-coresigma` | README: '40 of 69 rules are verified live'. The other 29 are the rules with no sample that P11's doubt says must carry a status, not a pass. |
| precedent | panther-labs/panther-analysis (rules)<br>`panther-analysis` | Per-rule YAML metadata includes Tests next to LogTypes and Severity: rules that ship with their own samples. |
| precedent | ridgelinecyberdefence/Enterprise-Detection-Engineering<br>`ridgeline-detection-engineering` | Each entry names its validation steps: a precedent for shipping the way to test a rule with the rule. |
| sample | krdmnbrk/AttackRuleMap (attackrulemap.com)<br>`attackrulemap` | Its method (run an Atomic Red Team test, then ask which rules fire inside a time window) is a way to make positive samples with a known technique. |
| sample | splunk/salo<br>`salo` | Makes log events from YAML recipes with no live infrastructure: a way to produce positive samples for rules that have none, so 'no sample' need not be permanent. |
| sample | Neo23x0/yarGen-Go<br>`yargen-go` | Its goodware database is a built-in clean corpus: strings found in benign files are removed, the same idea as P11's run over clean artefacts. |

#### P12. Tuning is kept apart from the rule: begun

**Build.** Tuning has its own record (rule key, kind, value, reason, evidence, date), refused unless it names a rule that exists and gives its reason and its evidence. None exists yet: no held rule has been run over evidence. Two resources hold tuning as prose (ridgeline, mthcht's YARA set); the evidence is thin.

**Next.** Extract the first tuning facts from ridgeline's and mthcht's prose once rules from those sources are held, and settle how a value is written once the normal form exists.

2 resources (0 provisional).

| Relation | Resource | Why |
|---|---|---|
| input | mthcht/ThreatHunting-Keywords-yara-rules<br>`mthcht-yara` | README: rules for greyware tools expect more false positives and need triage: tuning is known to be needed before the first run. |
| input | ridgelinecyberdefence/Enterprise-Detection-Engineering<br>`ridgeline-detection-engineering` | Each entry explains false positives and tuning in prose: raw material for tuning recorded as separate facts, with a reason and evidence. |

#### P13. Status is earned: begun

**Build.** A rule record refuses a stored status, and a rule's version is worked out from its normal form (Rule.Version), never stored. Status itself is not worked out yet: there are no test results to take it from. Three resources carry hand-set cautions or quality claims (agentic-attack-detections, ridgeline, mthcht's Sigma set); coreSigma's 'verified live' count is the shape wanted.

**Next.** Define status as a function of the latest test results, once there are tests to take it from.

4 resources (0 provisional).

| Relation | Resource | Why |
|---|---|---|
| precedent | Nebulock-Inc/macos-coresigma (coreSigma)<br>`nebulock-coresigma` | Verified state is a measured count rather than a label set by hand, the shape P13 wants status to take. |
| challenge | ThreatDefence/agentic-attack-detections<br>`agentic-attack-detections` | README: treat every rule as experimental until run on your own data. A blanket caution set by hand, which P13 replaces with a status worked out per rule from test results. |
| challenge | mthcht/ThreatHunting-Keywords-sigma-rules<br>`mthcht-sigma` | The README calls its own rules low quality: a claim of status that P13 would replace with one worked out from test results. |
| challenge | ridgelinecyberdefence/Enterprise-Detection-Engineering<br>`ridgeline-detection-engineering` | README: treat every query as a draft until validated against your own data. A blanket caution in place of a status worked out from test results. |

### Enrichment

#### P14. Enrichment adds, never alters: begun

**Build.** A rule's enrichment (severity, description, references, false positives, confidence, classification) sits in its own block beside its logic, from a closed list; the eight held rules carry what their sources said. The test that removing it changes no hit waits on a scanner that runs the normal form. The first enrichment sources are named: HijackLibs, OAuthSentry, the coverage maps and the vendors' finding catalogues (the last described only).

**Next.** Add the test that removing every enrichment changes no hit, once rules can be run.

5 resources (2 provisional).

| Relation | Resource | Why |
|---|---|---|
| input | krdmnbrk/AttackRuleMap (attackrulemap.com)<br>`attackrulemap` | The test-to-rule map is enrichment beside a rule (technique coverage), not logic. |
| input | Amazon GuardDuty active finding types<br>`aws-guardduty-finding-types` | Provisional (described only): some severities vary by context, so the same finding type can carry different severities: severity is enrichment about a hit, not a fixed property of the rule. |
| input | Microsoft Defender for Cloud alerts reference<br>`azure-defender-for-cloud-alerts` | Provisional (described only): each alert lists a description, severity and MITRE tactic: enrichment kept beside the detection logic, which this catalogue does not show. |
| input | wietze/HijackLibs<br>`hijacklibs` | A record of known DLL hijack opportunities is enrichment: a note on what to examine next, beside a rule and never part of its logic. |
| input | OAuthSentry/oauthsentry.github.io<br>`oauthsentry` | App-ID reputation buckets are enrichment for consent events: beside rules, never inside them. |

#### P15. Every enrichment has a source: begun

**Build.** Every enrichment value must name its source (upstream, maintainer or method), and a method is named if and only if the source is method. All of the held rules' enrichment is upstream: none was assigned here. The register's checked.by follows the same pattern for each recorded fact; OAuthSentry's sources.json and mthcht's named generator are precedents.

**Next.** Name the methods in use, with their versions, once any enrichment is produced by one.

6 resources (1 provisional).

| Relation | Resource | Why |
|---|---|---|
| input | Microsoft Defender for Cloud alerts reference<br>`azure-defender-for-cloud-alerts` | Provisional (described only): the severity and tactic of each alert are the vendor's own: the 'from upstream' source P15 asks each enrichment to name. |
| input | ViperHawk/MITRE_Alerts<br>`mitre-alerts` | Its severity assessments are maintainer-assigned: the 'from the maintainer' source P15 requires each enrichment to name. |
| input | Neo23x0/yarGen-Go<br>`yargen-go` | A rule it generates has a method to record: the tool and version, and whether LLM string selection was on (--no-llm turns it off). |
| precedent | krdmnbrk/AttackRuleMap (attackrulemap.com)<br>`attackrulemap` | Its mapping comes from a stated method, automated test runs in a time window: what P15 asks an enrichment to say. |
| precedent | mthcht/ThreatHunting-Keywords-sigma-rules<br>`mthcht-sigma` | Rules are generated by a named script (_utils/create_sigma_rules.py) from named lists: a method that is named, as P15 asks. |
| precedent | OAuthSentry/oauthsentry.github.io<br>`oauthsentry` | data/sources.json names each feed's upstream source: enrichment that says where each value came from. |

### The scanner

#### P16. The scanner reads only the normal form: begun

**Build.** Not held. signatures-entry still drives five external engines, each with its own rule form, and does not read the catalogue. What exists is the boundary: the translators that read source forms are a separate package, and a test fails if the scanner's source ever imports them or the YAML library, so all it could read of a rule is the JSON of its normal form.

**Next.** Decide where the scanner's code lives (P16's open doubt); once the normal form exists, make the scanner read only it and keep any rule logic out of its code.

4 resources (0 provisional).

| Relation | Resource | Why |
|---|---|---|
| precedent | WithSecureOpenSource/chainsaw<br>`chainsaw` | Detections are rule files the binary loads, and Sigma rules are not even bundled since v2: engine and rules are separable. |
| precedent | hillu/go-yara<br>`go-yara` | The scanner's YARA path hands compiled rules to libyara as data; no detection logic sits in the Go code. |
| challenge | elastic/protections-artifacts (ransomware/artifact.lua)<br>`elastic-ransomware-lua` | The detection logic is a script the sensor loads: the opposite of a scanner with no detection logic in its code. |
| challenge | panther-labs/panther-analysis (rules)<br>`panther-analysis` | Rule logic runs as Python: a scanner that reads only the normal form cannot execute it, so such rules need translating or leaving out. |

#### P17. Evidence is never written to: stated

**Build.** Not under this gate. contract.yml declares the input trees read-only; no test hashes an artefact before and after a scan. No surveyed tool states a read-only guarantee, so none can be borrowed.

**Next.** Add a hash-before and hash-after test over a fixture image for each container the scanner opens.

3 resources (0 provisional).

| Relation | Resource | Why |
|---|---|---|
| challenge | WithSecureOpenSource/chainsaw<br>`chainsaw` | The page makes no read-only statement for the evidence it parses: P17's guarantee cannot be borrowed from the tool. |
| challenge | ydkhatri/mac_apt<br>`mac-apt` | The page makes no read-only statement for the images it opens: not a guarantee P17 can borrow. |
| challenge | cisagov/Malcolm<br>`malcolm` | The page makes no read-only statement for the captures it ingests: not a guarantee P17 can borrow. |

#### P18. Same input, same findings: begun

**Build.** Not held. A rule's version is worked out from its normal form (Rule.Version) and the not-run row carries it. The scanner's summary line carries its own version and a skipped count, but a finding does not name its rule's version yet.

**Next.** Have each finding name the rule key and version, the scanner version, the artefact and the position, and test that two runs match.

3 resources (1 provisional).

| Relation | Resource | Why |
|---|---|---|
| input | ThreatDefence/agentic-attack-detections<br>`agentic-attack-detections` | Counts differ between releases (2.7.0 against the current one), so a finding has to name the rule-set version it ran. |
| input | detections-digest.rulecheck.io<br>`rulecheck-detections-digest` | Provisional (described only): it reports week by week on changes to rule syntax, logic and metadata, which is why a finding has to name the rule version it ran. |
| challenge | Neo23x0/yarGen-Go<br>`yargen-go` | Optional LLM string selection makes generation unrepeatable: reproducibility begins only once the generated rule is fixed text with its own version. |

#### P19. Nothing is skipped in silence: begun

**Build.** At resource level every source whose page was not read is marked described (known only from what others say of it) or unread (not even that, so unclassified), held to ingest 'blocked' by the validator, its claims marked provisional, and listed in docs/resources.md. The not-run row (rule, version, shape, reason from a closed list, fields) is defined and computed for rules over records. The scanner counts skipped items and warns on stderr, but does not write the rows or report each rule not run.

**Next.** Report every rule not run and artefact not read, each with its reason, in the findings output, and settle how 'never collected' (the auditd case) is told from 'clean'.

11 resources (6 provisional).

| Relation | Resource | Why |
|---|---|---|
| input | silascutler/awesome-docker-malware-analysis<br>`awesome-docker-malware-analysis` | A Docker image handed to the scanner today is an unsupported container: it must be reported as skipped, with the reason. |
| input | Amazon GuardDuty active finding types<br>`aws-guardduty-finding-types` | Provisional (described only): the page was not read, so it is reported as not examined, with the reason. |
| input | Microsoft Defender for Cloud alerts reference<br>`azure-defender-for-cloud-alerts` | Provisional (described only): the page was not read, so it is reported as not examined, with the reason. |
| input | elastic/protections-artifacts (ransomware/artifact.lua)<br>`elastic-ransomware-lua` | Would be reported as 'not run: sensor-bound', with the reason, and not left out without a word. |
| input | ExabeamLabs/Content-Library-CIM2 (archived snapshot)<br>`exabeam-content-library-cim2` | Provisional (described only): the snapshot was not read, so it is reported as not examined, with the reason. |
| input | detections-digest.rulecheck.io<br>`rulecheck-detections-digest` | Provisional (described only): known only from descriptions elsewhere, so reported as not examined, with the reason. |
| input | rulehound.com<br>`rulehound` | Provisional (not read): reported as not examined and not identified, with the reason, until the host can be reached. |
| input | SANS-hosted shared file (Egnyte link)<br>`sans-egnyte-file` | Provisional (not read): until it is read it can only be reported as not examined and not identified, with the reason, never as examined and empty. |
| input | Neo23x0/signature-base<br>`signature-base` | Rules that use external variables fail outside LOKI and THOR ('undefined identifier') and are listed in yara/external-variable-rules.txt: they must be reported as not run, not dropped in silence. |
| precedent | Nebulock-Inc/macos-coresigma (coreSigma)<br>`nebulock-coresigma` | Ships a support matrix and warns where backends differ (case sensitivity, correlation): a report of what does not run where. |
| challenge | Neo23x0/auditd (audit.rules)<br>`neo23x0-auditd` | Even with every rule run, nothing found may mean the host never audited that event: P19 covers rules and artefacts not run or read, not telemetry never collected. |

#### P20. The scanner runs offline: begun

**Build.** The catalogue's data, including the rules and the source forms kept beside them, is embedded in the Go package (go:embed), and a test loads it from an empty directory with no network. The scanner's own rules still come from the image build.

**Next.** Embed the normal-form rules the same way, state offline as a requirement (P20's doubt), and test a scan with the network off.

6 resources (0 provisional).

| Relation | Resource | Why |
|---|---|---|
| precedent | WithSecureOpenSource/chainsaw<br>`chainsaw` | Runs locally with no network, from a release binary or a build. |
| precedent | hillu/go-yara<br>`go-yara` | cgo with libyara 4.3 or later, with static build tags: the engine can travel with the scanner. |
| precedent | cisagov/Malcolm<br>`malcolm` | Ships as container images, Kubernetes manifests or an ISO, so it can be carried to an isolated machine (not verified beyond the page). |
| precedent | frack113/SigmaForge<br>`sigmaforge` | Offers an offline mode only after a priming run that needs network: the prime-online, run-offline pattern a build of the catalogue would follow. |
| challenge | OAuthSentry/oauthsentry.github.io<br>`oauthsentry` | The published feeds need network; only the cloned snapshot works offline. |
| challenge | iomoath/yara-scanner<br>`yara-scanner` | Rules arrive through an --update that needs network and work offline only once they are local: a scanner that needs the fetch at scan time fails P20. |

## 4. Where each resource fits

**I** input, **P** precedent, **C** challenge, **S** sample, **A** aid; lower case marks a provisional claim about a resource whose page was not read. Every row has a mark, so no resource is left behind. Every column has a mark, so no principle is ignored.

| Resource | P1 | P2 | P3 | P4 | P5 | P6 | P7 | P8 | P9 | P10 | P11 | P12 | P13 | P14 | P15 | P16 | P17 | P18 | P19 | P20 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `agentic-attack-detections` | I |  |  | P | I |  |  |  |  |  |  |  | C |  |  |  |  | I |  |  |
| `bertjanp-hunting-queries` | I | I |  | P |  |  |  | I |  |  |  |  |  |  |  |  |  |  |  |  |
| `chronicle-detection-rules` |  |  |  |  | I | P |  | I |  |  |  |  |  |  |  |  |  |  |  |  |
| `elastic-detection-rules` |  | I | I |  | I | I |  |  |  | P |  |  |  |  |  |  |  |  |  |  |
| `elastic-protections-yara` |  | I |  |  | C |  | I |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `elastic-ransomware-lua` |  | C |  |  | C |  |  |  |  |  |  |  |  |  |  | C |  |  | I |  |
| `falconfriday` |  | I | I | I | C |  |  | I |  |  |  |  |  |  |  |  |  |  |  |  |
| `mdecrevoisier-sigma` | I | I |  | P | C |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `mitre-alerts` |  | C |  | I |  |  |  |  |  |  |  |  |  |  | I |  |  |  |  |  |
| `ms365-defender-hunting-queries` | I | I | I | P |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `mthcht-sigma` | I | C |  |  |  |  |  |  |  |  |  |  | C |  | P |  |  |  |  |  |
| `mthcht-yara` | I |  |  |  |  |  |  |  |  |  | I | I |  |  |  |  |  |  |  |  |
| `nebulock-coresigma` |  |  |  |  |  | I |  | P |  |  | P |  | P |  |  |  |  |  | P |  |
| `panther-analysis` |  |  |  |  | C | I |  |  |  |  | P |  |  |  |  | C |  |  |  |  |
| `ridgeline-detection-engineering` |  |  |  |  | I |  |  |  |  |  | P | I | C |  |  |  |  |  |  |  |
| `signature-base` | I | P |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | I |  |
| `slimkql-hunting-queries` | I | I |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `salo` |  |  |  |  |  |  |  |  |  |  | S |  |  |  |  |  |  |  |  |  |
| `sigmaforge` | A |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | P |
| `yargen-go` |  |  |  |  |  |  |  |  |  |  | S |  |  |  | I |  |  | C |  |  |
| `chainsaw` |  |  |  |  |  | A | P | P |  |  |  |  |  |  |  | P | C |  |  | P |
| `detect-it-easy` |  |  |  |  | C |  | P |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `go-yara` |  |  |  |  |  |  |  |  | P |  |  |  |  |  |  | P |  |  |  | P |
| `mac-apt` |  |  |  |  |  | I | P |  |  |  |  |  |  |  |  |  | C |  |  |  |
| `malcolm` |  |  |  |  |  |  | C |  |  |  |  |  |  |  |  |  | C |  |  | P |
| `yara-scanner` |  | C |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | C |
| `attackrulemap` | A |  |  | I |  |  |  |  |  |  | S |  |  | I | P |  |  |  |  |  |
| `aws-guardduty-finding-types` |  |  | p | i |  |  |  |  |  |  |  |  |  | i |  |  |  |  | i |  |
| `azure-defender-for-cloud-alerts` |  |  |  | i |  |  |  |  |  |  |  |  |  | i | i |  |  |  | i |  |
| `exabeam-content-library-cim2` |  | c |  | i |  | i |  |  |  |  |  |  |  |  |  |  |  |  | i |  |
| `hijacklibs` |  | I |  |  |  |  |  |  |  |  |  |  |  | I |  |  |  |  |  |  |
| `oauthsentry` |  | I |  |  |  |  |  |  |  |  |  |  |  | I | P |  |  |  |  | C |
| `neo23x0-auditd` |  |  |  |  |  |  |  | I |  |  |  |  |  |  |  |  |  |  | C |  |
| `ad-advanced-threat-hunting` |  | I |  | I |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `awesome-docker-malware-analysis` |  |  |  |  |  |  | C |  |  |  |  |  |  |  |  |  |  |  | I |  |
| `rulecheck-detections-digest` |  | a |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | i | i |  |
| `rulehound` |  | i |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | i |  |
| `sans-egnyte-file` |  | i |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | i |  |

## 5. Not read

A resource that was not read, or read in part, is kept out of the catalogue and listed here with what was not checked (P19). A described resource is known only from what others say of it, and every claim about it starts "Provisional"; an unclassified one is claimed to be nothing.

| Resource | Read | How it was checked | Not checked |
|---|---|---|---|
| [krdmnbrk/AttackRuleMap (attackrulemap.com)](https://attackrulemap.com/) · [url 2](https://github.com/krdmnbrk/AttackRuleMap)<br>`attackrulemap` | `partial` | repository page read through WebFetch; the website was refused by the network policy and is known only from descriptions elsewhere (a searchable table pairing Atomic Red Team tests, by technique ID and GUID, with Sigma and Splunk rules) | attackrulemap.com itself not read; attack_rule_map.json schema not opened; rule ids for de-duplication not seen |
| [elastic/protections-artifacts (ransomware/artifact.lua)](https://github.com/elastic/protections-artifacts/blob/main/ransomware/artifact.lua)<br>`elastic-ransomware-lua` | `partial` | page read through WebFetch | the page was truncated, so the rest of the file was not read directly; scoring constants and the alert threshold come from the page's own summary, not verbatim |
| [ViperHawk/MITRE_Alerts](https://github.com/ViperHawk/MITRE_Alerts)<br>`mitre-alerts` | `partial` | page read through WebFetch | rule files not visible on the root listing; licence file missing; README claims unverified |
| [OAuthSentry/oauthsentry.github.io](https://github.com/OAuthSentry/oauthsentry.github.io)<br>`oauthsentry` | `partial` | page read through WebFetch | upstream data licences; data/sources.json not read; last commit date |
| [Amazon GuardDuty active finding types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-active.html)<br>`aws-guardduty-finding-types` | `described` | descriptions of the AWS documentation pages in web search results: secondary, not confirmed against the page | number of finding types; which data sources each type reads, as the page states them; whether a machine-readable list exists beyond markdown copies; terms of use |
| [Microsoft Defender for Cloud alerts reference](https://learn.microsoft.com/en-us/azure/defender-for-cloud/alerts-reference)<br>`azure-defender-for-cloud-alerts` | `described` | descriptions of the Microsoft Learn pages in web search results: secondary, not confirmed against the page | the page itself; the exact alert count; whether a machine-readable list exists; terms of use |
| [ExabeamLabs/Content-Library-CIM2 (archived snapshot)](https://web.archive.org/web/20251221192935/https://github.com/ExabeamLabs/Content-Library-CIM2)<br>`exabeam-content-library-cim2` | `described` | descriptions in web search results (Exabeam documentation, ecosyste.ms, relatedrepos.com): secondary, and the snapshot itself was refused | the snapshot's content and licence; whether the live repository was removed, renamed or made private; where the library moved in 2023; whether any rule logic is published or only a list of rules |
| [detections-digest.rulecheck.io](https://detections-digest.rulecheck.io/)<br>`rulecheck-detections-digest` | `described` | descriptions in web search results (reletter.com, substack.com/@rulecheck, cybersectools.com): secondary, not confirmed against the site | the site itself; which repositories it tracks; terms of use; whether issues can be fetched with no network |
| [rulehound.com](https://rulehound.com/)<br>`rulehound` | `unread` | none: host refused by the environment's network policy, and a web search found nothing about the site | what it is; what it indexes and how many rules; terms of use; whether its data can be exported |
| [SANS-hosted shared file (Egnyte link)](https://sansorg.egnyte.com/dl/KTc16ldiqv)<br>`sans-egnyte-file` | `unread` | none: host refused by the environment's network policy, and a web search could not find the link | title, type and content; licence or terms; whether a script can fetch the file |

## 6. Rules

A rule over records runs on a shape of source record only if the shape maps every field the rule names (P8); the shapes it cannot run on are reported as not run, with the reason (P19), and absence of a hit there is not evidence.

| Rule | Method | Form | Origins | Detects | Runs on |
|---|---|---|---|---|---|
| ARTEX_Operator_Binary_Strings<br>`r-2c1fe5a4bcb50d13` | signature | yara | agentic-attack-detections ARTEX_Operator_Binary_Strings | T1588.002 | file contents |
| ARTEX_Backdoored_Console_Binary<br>`r-559d5307dcce2dca` | signature | yara | agentic-attack-detections ARTEX_Backdoored_Console_Binary | T1588.002, T1195.002 | file contents |
| TD ARTEX user agent ARTeX<br>`r-63f8b06da74ce5c7` | signature | suricata | agentic-attack-detections 3800003 | T1595.002 | network captures |
| Ares Minted Machine Account Created With impacket-addcomputer<br>`r-915fa09dcd404c26` | signature | sigma | agentic-attack-detections 3677dece-25bf-5667-92bc-36b7951a6616 | T1136.002 | auditd-exec, linux-command |
| Ares Hashcat or John Session Name<br>`r-9bd7df4862f9f743` | signature | sigma | agentic-attack-detections aaf24266-6bdd-5d9d-9df3-aa25f4747675 | T1110.002 | auditd-exec, linux-command |
| Ares Kerberos Ticket Helpers<br>`r-9d88f84959e2f4b9` | signature | sigma | agentic-attack-detections 7310d24c-036c-5a42-8cca-a94f21e26a69 | T1558.001, T1550.003 | auditd-exec, linux-command |
| TD ARTEX user agent ARTEX-worker<br>`r-a0b000db30eab5ba` | signature | suricata | agentic-attack-detections 3800002 | T1595.002 | network captures |
| TD ARTEX user agent artex-&lt;role>/1.0<br>`r-ac7b1410de44673a` | signature | suricata | agentic-attack-detections 3800001 | T1595.002 | network captures |
