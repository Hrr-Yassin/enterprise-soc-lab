# Engineering progress

The 30 November 2026 continuation verified the release on GitHub Actions and the running lab. The 41-case native result comes from three retained campaigns. The current checks reused the existing guests and left their services running.

| Acceptance | Status | Evidence and scope |
| --- | --- | --- |
| Catalog, compilation and coverage | VERIFIED | 41 detections, zero validation errors or warnings, generated XML matches the catalog, and the saved manager XML matches. All 26 ATT&CK entries agree with metadata and retained verdicts. [Catalog](docs/detection-catalog.md) · [Navigator layer](docs/evidence/attack-layer.json) |
| Retained end-to-end detection | VERIFIED | 41 attributable positives with 41 received, settled controls and zero control or unattributed target alerts. Native evidence also covers L03 and A06, whose FIM records use an agent protocol outside the corpus injector. [Campaign verdicts](docs/evidence/detections-status.json) |
| Isolated replay and CI | VERIFIED | GitHub Actions passed 78 of 78 Wazuh cases across 39 corpus-backed detections. All 39 controls received exactly their expected event count and produced no target alert. The pinned Suricata harness passed seven positives and seven controls. Two file-integrity detections use native campaign evidence. [Validation run](https://github.com/Hrr-Yassin/enterprise-soc-lab/actions/runs/46325348867) |
| Local regression | VERIFIED | Static checks and 36 unit tests passed. Verified cases include missing and duplicate control receipts, exact sequence completeness, scope-bound approval, release verification, probe errors, and expiry after IOC normalization. |
| Endpoint and native telemetry | VERIFIED | Libvirt confirmed the existing Windows workstation and domain controller. The project-owned QEMU guest check verified the dedicated Linux VM in restricted networking mode. All three intended Wazuh agents were active. A recent 6,000-record manager archive sample contained Linux events, Security and Sysmon from both Windows agents, and bridge DNS, flow, and sensor stats. The loaded manager XML matches the reviewed rules. [Windows integration](docs/windows-ad-integration.md) · [Bridge sensor](docs/network-sensor.md) |
| Incident workflows | VERIFIED | Retained cases cover deduplication, classification, assignment, Linux containment, rollback verification, and closure. The running lab denied requester approval and execution before approval, checked a separate approval record for endpoint and target scope, and successfully collected read-only endpoint evidence. The incident status was preserved and the audit chain verified across 122 entries. [Incident response](docs/incident-response.md) |
| Windows response | NOT IMPLEMENTED | Windows endpoint collection is operational in the retained evidence. The Windows containment executor is absent. |
| Threat intelligence | VERIFIED | The live set contained 675 active and 70 expired unique indicators with zero active entries past expiry. The alert index contained 91 match and 91 enrichment records. Retained validation observed zero matches after expiry, and regression tests cover normalization and source deduplication. [TI](docs/threat-intelligence.md) |
| Threat hunting | VERIFIED | Ten retained query results and the runtime dashboard agree. H09 inspected the newest 2,000 of 3,357 matches and H10 returned zero. Hypotheses are marked separately from confirmed operational findings and explained lab activity. [Queries](hunting/hunts.yml) · [Runtime capture](docs/evidence/screenshots/upgrade-hunting-20261129.png) |
| Dashboards and roles | VERIFIED | Retained API tests passed all 55 expected operations across L1, L2, incident responder, admin, and auditor. Visible Chromium completed dashboard reads under L2, responder, and admin, in addition to the retained L1 and auditor checks. Reviewed dashboard captures include aggregate and redacted panels. [Dashboard evidence](docs/evidence/screenshots/) |
| Recovery and retention | PARTIALLY VERIFIED | Encrypted isolated restore passed all 27 checks in 52.7 s. The seven-day policy was active on all three visible alert indices, and the scheduled backup reported success. Full-interval deletion and host-loss recovery remain unobserved. |
| Monitoring and certificates | VERIFIED | All four user timers had triggered successfully. Retained evidence covers backend interruption and recovery. The live dashboard returned HTTPS 200 using the project CA. The manager and dashboard bind on host loopback, the indexer has no published host port, and SELinux reports Enforcing. Five stored certificates last checked valid for at least 30 days. |
| Reproducibility | PARTIALLY VERIFIED | Pinned images, local checks, baseline deployment and isolated recovery are documented. A clean deployment of the complete upgrade has yet to be exercised. [Deployment](docs/deployment.md) |
| GitHub release gate | VERIFIED | Pull request #2 includes the reviewed changes. GitHub Actions passed static validation, the unit suite, the sensor signatures, and the isolated native replay. The first sensor job exposed a Docker capability argument incompatibility, corrected by passing the existing capabilities separately. The release workflow uses the first-party actions' Node.js 24 versions. [Pull request](https://github.com/Hrr-Yassin/enterprise-soc-lab/pull/2) · [Validation run](https://github.com/Hrr-Yassin/enterprise-soc-lab/actions/runs/46325348867) |

## Performance and recovery

| Rate (EPS) | Unique indexed / generated | End-to-end p95 |
| ---: | ---: | ---: |
| 50 | 1,500 / 1,500 | 4.355 s |
| 100 | 3,000 / 3,000 | 8.390 s |
| 200 | 6,000 / 6,000 | 9.373 s |
| 400 | 12,000 / 12,000 | 3.770 s |
| 800 | 23,804 / 24,000 | 4.496 s |

Each stage lasted 30 seconds. The 800 EPS stage reported 196 missing unique events and one duplicate at cutoff. Analysisd counted 24,071 processed events across the manager, including unrelated traffic. The run lacked per-sequence receipts at intermediate hops, so it cannot locate the delivery gap. The exact-sequence regression prevents duplicates from hiding missing events in future index measurements.

A new append-only trial held 200 EPS for 180 seconds on the dedicated Linux guest. All 36,000 generated sequence IDs arrived in the index with zero missing, duplicate, or unexpected documents. End-to-end latency was 3.918 s p95 and 4.404 s p99. The manager and indexer used an average of 0.22 and 0.31 CPU cores during generation. The trial establishes a planning rate for the tested hardware, workload, and duration. Longer-duration capacity remains unmeasured.

After a controlled restart, the manager took 32.6 s to reach readiness with 1,496 of 1,500 events indexed. The indexer took 35.4 s with 1,500 of 1,500 indexed. Neither result establishes availability during whole-host loss. The exercise controls support case-specific false-positive and false-negative counts. A representative benign-workload false-positive rate remains unmeasured. [KPI evidence](docs/evidence/kpis.json)

The earlier portfolio baseline retained seven live guest exercises, three fixtures and six Logtest results. [Baseline](docs/evidence/run-9007ca4b.json) · [Native Logtest](docs/evidence/logtest-9007ca4b.json)
