# Engineering progress

The 29 November 2026 continuation restored the release gate from the worktree. The 41-case native result comes from three retained campaigns. This round checked the saved manager XML, public evidence, local regression suite, certificate files, incident audit chain, and recent scheduler journal without restarting the lab.

| Acceptance | Status | Evidence and scope |
| --- | --- | --- |
| Catalog, compilation and coverage | VERIFIED | 41 detections, zero validation errors or warnings, generated XML matches the catalog, and the saved manager XML matches. All 26 ATT&CK entries agree with metadata and retained verdicts. [Catalog](docs/detection-catalog.md) · [Navigator layer](docs/evidence/attack-layer.json) |
| Retained end-to-end detection | VERIFIED | 41 attributable positives with 41 received, settled controls and zero control or unattributed target alerts. Native evidence also covers L03 and A06, whose FIM records use an agent protocol outside the corpus injector. [Campaign verdicts](docs/evidence/detections-status.json) |
| Isolated replay and CI | PARTIALLY VERIFIED | 39 corpus pairs and compiled-rule parity verified locally. Retained subset runs contain exact archive receipts. The current consolidated replay requires a disposable manager. Local engine and isolated runtime access are blocked, and GitHub Actions cannot run the candidate until it is pushed. [Replay instructions](docs/detection-engineering.md) |
| Local regression | VERIFIED | Static checks and 36 unit tests passed. Verified cases include missing and duplicate control receipts, exact sequence completeness, scope-bound approval, release verification, probe errors, and expiry after IOC normalization. |
| Endpoint and native telemetry | VERIFIED | Recent monitor journal entries observed all three agents active and Filebeat output to the indexer healthy. A fresh bridge EVE sample includes DNS, flow, and sensor stats records. The retained runs provide Windows Security, Sysmon, AD, and Linux channel evidence. The host SELinux kernel flag was enforcing. [Windows integration](docs/windows-ad-integration.md) · [Bridge sensor](docs/network-sensor.md) |
| Fresh guest and service state | BLOCKED | The current session could not access Podman, Docker, libvirt, the dashboard loopback listener, or the user systemd bus. Monitor checks and the journal remain readable. Direct guest, TLS, per-channel receipt, and fresh browser checks remain pending. |
| Incident workflows | PARTIALLY VERIFIED | Retained Linux containment and rollback succeeded, and the local audit chain verified for 117 records. The revised approval scope and release checks passed offline regression. Live endpoint verification of that change remains open. [Incident response](docs/incident-response.md) |
| Windows response | NOT IMPLEMENTED | Windows endpoint collection is operational in the retained evidence. The Windows containment executor is absent. |
| Threat intelligence | PARTIALLY VERIFIED | Retained validation confirmed 22 active match or enrichment alerts, zero after expiry, and zero remaining active test indicators. Offline regression confirmed normalization, source deduplication and expiry. A fresh live check of the current matching rules and scheduled ingestion remains open. [TI](docs/threat-intelligence.md) |
| Threat hunting | VERIFIED | Ten retained query results and the runtime dashboard agree. H09 inspected the newest 2,000 of 3,357 matches and H10 returned zero. Hypotheses are marked separately from confirmed operational findings and explained lab activity. [Queries](hunting/hunts.yml) · [Runtime capture](docs/evidence/screenshots/upgrade-hunting-20261129.png) |
| Dashboards and roles | PARTIALLY VERIFIED | Retained API tests passed 55 of 55 expectations across L1, L2, IR, admin, and auditor. The administrator has full access in that matrix. Retained L1 and auditor browser sessions displayed detection data. Fresh UI checks for the other roles and public captures of the AD, network, incident workflow, and intelligence boards remain open. |
| Recovery and retention | PARTIALLY VERIFIED | Encrypted isolated restore passed 27 of 27 checks in 52.7 s. The seven-day alert policy was installed and verified. Scheduled backup retention was configured. Full-interval expiry and host-loss recovery remain unobserved. |
| Monitoring and certificates | PARTIALLY VERIFIED | Retained monitoring covered backend outage and recovery. Offline checks exercised failed and inactive timer paths. All four calendar expressions parse. Five stored X.509 certificates remain valid for at least 30 days. All four timer units are enabled on disk. A recent 15-minute journal window recorded seven successful monitor jobs and eight successful triage jobs. TI refresh succeeded within its six-hour interval. Scheduled backup had no job result in the inspected 26-hour window. Live TLS presentation and notification for silence from a connected endpoint remain open. |
| Reproducibility | PARTIALLY VERIFIED | Pinned images, local checks, baseline deployment and isolated recovery are documented. A clean deployment of the complete upgrade has yet to be exercised. [Deployment](docs/deployment.md) |
| GitHub publication and rendering | BLOCKED | The GitHub integration returned HTTP 403 for Git data writes and branch creation. The local Git client could not resolve GitHub. Main still points to the previously published baseline. No candidate PR or Actions results are available. |

## Performance and recovery

| Rate (EPS) | Unique indexed / generated | End-to-end p95 |
| ---: | ---: | ---: |
| 50 | 1,500 / 1,500 | 4.355 s |
| 100 | 3,000 / 3,000 | 8.390 s |
| 200 | 6,000 / 6,000 | 9.373 s |
| 400 | 12,000 / 12,000 | 3.770 s |
| 800 | 23,804 / 24,000 | 4.496 s |

Each stage lasted 30 seconds. The 800 EPS stage reported 196 missing unique events and one duplicate at cutoff. Analysisd counted 24,071 processed events across the manager, including unrelated traffic. The run lacked per-sequence receipts at intermediate hops, so it cannot locate the delivery gap. The exact-sequence regression now prevents duplicates from hiding missing events in future index measurements. A provisional 200 EPS ceiling provides headroom below the complete 400 EPS burst. Sustained capacity remains unmeasured.

After a controlled restart, the manager took 32.6 s to reach readiness with 1,496 of 1,500 events indexed. The indexer took 35.4 s with 1,500 of 1,500 indexed. Neither result establishes availability during whole-host loss. The exercise controls support case-specific false-positive and false-negative counts. A representative benign-workload false-positive rate remains unmeasured. [KPI evidence](docs/evidence/kpis.json)

The earlier portfolio baseline retained seven live guest exercises, three fixtures and six Logtest results. [Baseline](docs/evidence/run-9007ca4b.json) · [Native Logtest](docs/evidence/logtest-9007ca4b.json)
