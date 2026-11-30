# Enterprise SOC and Detection Engineering Lab

A Fedora-based SOC lab for Linux, Windows, Active Directory, and inter-VM network telemetry. Wazuh correlates endpoint events and Suricata EVE records. The repository includes detection rules, captured telemetry replay, incident workflows, threat intelligence, and operational dashboards.

[Evidence](#evidence) · [Dashboards](#dashboards) · [Architecture](#architecture) · [Reproduce locally](#reproduce-locally) · [Limits](#limits)

## Evidence

| Capability | Observed result |
| --- | --- |
| Native detections | **41/41** across Linux (9), Windows (10), Active Directory (8), network (8), and application telemetry (6). Three retained campaigns recorded attributable positive alerts and received, settled negative controls. The controls and unattributed activity generated zero target alerts. [Detection catalog](docs/detection-catalog.md) · [Run evidence](docs/evidence/detections-status.json) |
| Detection regression | **78/78** isolated Wazuh replay cases and **14/14** pinned Suricata checks passed. All 39 Wazuh negative controls had exact archive receipts. Two file-integrity detections use native agent evidence. [Replay details](docs/detection-engineering.md) · [GitHub Actions](https://github.com/Hrr-Yassin/enterprise-soc-lab/actions/runs/46325348867) |
| ATT&CK and hunting | **26** techniques and sub-techniques have evidence tied to tested behavior. **10** hunts ran against indexed alerts. [ATT&CK coverage](docs/mitre-coverage.md) · [Hunt definitions](hunting/hunts.yml) |
| Incident response | A live Linux exercise denied unauthorized approval and execution, then accepted a scoped approval for read-only collection. The retained containment exercise documents rollback verification and closure. The audit chain verified across **122** records. [Incident workflow](docs/incident-response.md) |
| Threat intelligence | The live indicator set contained **675 active** and **70 expired** entries. Retained validation observed zero matches after test-indicator expiry. [Intelligence workflow](docs/threat-intelligence.md) |
| Operational controls | **55/55** API authorization checks across five roles and **27/27** isolated restore checks in **52.7 s**. [Acceptance record](PROGRESS.md) |

The accepted native exercises measured p95 source-action to indexed-alert latency of **3.566 s** across 36 measurable cases. [KPI evidence](docs/evidence/kpis.json)

| Ingestion and recovery | Measurement |
| --- | --- |
| **200 EPS for 180 seconds** | **36,000/36,000** unique indexed events, zero missing or duplicates, 3.918 s end-to-end p95. |
| 50–400 EPS, 30 seconds per stage | Reported complete delivery of the synthetic log stream. End-to-end p95 ranged from 3.770 to 9.373 s. |
| 800 EPS, 30 seconds | Estimated 23,804 of 24,000 unique events indexed with one reported duplicate. |
| Manager restart | 32.6 s to readiness, 1,496 of 1,500 test events indexed. |
| Indexer restart | 35.4 s to readiness, 1,500 of 1,500 test events indexed. |

**200 EPS** is the tested planning rate for this hardware and telemetry mix. Performance over longer intervals remains unmeasured. [Performance scope and gaps](PROGRESS.md#performance-and-recovery)

## Dashboards

[![Wazuh dashboard showing native Linux and Windows endpoint activity and Windows event channels](docs/evidence/screenshots/upgrade-endpoints-20261129.png)](docs/evidence/screenshots/upgrade-endpoints-20261129.png)

Visible Chromium captured this 24-hour view from the running lab. It shows endpoint activity through service interruption and recovery.

[SOC Operations](docs/evidence/screenshots/upgrade-operations-20261130.png) · [Native Windows, Sysmon and AD](docs/evidence/screenshots/upgrade-windows-ad-20261130.png) · [Suricata bridge](docs/evidence/screenshots/upgrade-network-20261130.png) · [Incident management](docs/evidence/screenshots/upgrade-incidents-20261130.png) · [Response and audit](docs/evidence/screenshots/upgrade-response-20261130.png) · [Threat intelligence](docs/evidence/screenshots/upgrade-threat-intelligence-20261130.png)

[Detection validation and ATT&CK](docs/evidence/screenshots/upgrade-detections-20261129.png) · [Threat hunting](docs/evidence/screenshots/upgrade-hunting-20261129.png) · [Performance and resources](docs/evidence/screenshots/upgrade-performance-20261129.png) · [Automated validation](docs/evidence/screenshots/upgrade-validation-20261130.png) · [Baseline Operations](docs/evidence/screenshots/operations-9007ca4b.png)

The overview includes a labeled synthetic load test. The AD and response views redact directory labels and private case fields. The validation capture records the passing run of the corrected sensor harness.

## Architecture

![Fedora host with an isolated Debian guest, Windows identity bridge, Wazuh stack, and passive network sensor](assets/architecture-v2.svg)

- Fedora runs the pinned Wazuh manager, Filebeat, indexer, and HTTPS dashboard in rootless Podman. The dashboard listens on host loopback at `https://127.0.0.1:8443`.
- The dedicated Debian `soc-linux` guest collects Auditd, file integrity, syslog, and application telemetry. The existing Windows 11 and Windows Server 2022 endpoints send native EventChannel and Sysmon events. The server also supplies domain-controller audit telemetry.
- A bridge-scoped relay forwards the Windows agent channel. Suricata 8 records traffic on the isolated identity bridge, including EVE alerts, DNS, and flows. The management APIs stay inside the Podman network.
- Scheduled jobs perform health monitoring, triage, intelligence refresh, and encrypted backups. The analyst dashboards read endpoint, case, intelligence, hunt, and performance indices.

[Windows and AD integration](docs/windows-ad-integration.md) · [Bridge sensor](docs/network-sensor.md) · [Incident response](docs/incident-response.md) · [Threat intelligence](docs/threat-intelligence.md)

## Reproduce locally

Run the static checks and isolated Wazuh replay with Python and a local container engine. Replay uses the pinned image and repository fixtures.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -B scripts/validate.py
python -B scripts/detections.py validate
python -B scripts/detections.py build --check
python -B -m unittest discover -s tests
python -B scripts/detections.py replay --isolated
python -B scripts/sensor_test.py
```

For a running lab, follow the deployment guide and reuse the existing Windows guests if you have them. Verify Wazuh readiness and the dedicated Linux agent with `./scripts/soc.sh health --wait 120 --require-agent soc-linux`. The Windows and sensor guides describe the bridge relay, audit sources, and private configuration. [Deployment](docs/deployment.md) · [Troubleshooting](docs/troubleshooting.md)

## Limits

One host and one indexer are single points of failure. Manager restart delivery fell short by four events and the 800 EPS stage showed loss at the measurement cutoff. A full clean-room deployment and multi-hour load have yet to be exercised. The existing lab verifies current guest identities, TLS, native telemetry, and scheduled operations. [Acceptance record](PROGRESS.md)

The repository includes the verified Linux response path. The Windows response executor remains unimplemented. Full-interval automatic retention remains unobserved. Bridge capture covers the identity segment and observes encrypted protocols through metadata. [Incident scope](docs/incident-response.md) · [Network scope](docs/network-sensor.md)

[Earlier investigations](docs/incidents/) · [Five-minute demo](docs/demo.md) · [Interview notes](docs/interview.md) · [Handoff](HANDOFF.md)
