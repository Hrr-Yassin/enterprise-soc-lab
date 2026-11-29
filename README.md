# Enterprise SOC and Detection Engineering Lab

A Fedora-based SOC lab for Linux, Windows, Active Directory, and inter-VM network telemetry. Wazuh correlates endpoint events and Suricata EVE records. The repository includes detection rules, captured telemetry replay, incident workflows, threat intelligence, and operational dashboards.

[Evidence](#evidence) · [Dashboards](#dashboards) · [Architecture](#architecture) · [Reproduce locally](#reproduce-locally) · [Limits](#limits)

## Evidence

| Capability | Observed result |
| --- | --- |
| Native detections | **41/41** across Linux (9), Windows (10), Active Directory (8), network (8), and application telemetry (6). Three retained campaigns recorded attributable positive alerts and received, settled negative controls. The controls and unattributed activity generated zero target alerts. [Detection catalog](docs/detection-catalog.md) · [Run evidence](docs/evidence/detections-status.json) |
| Detection regression | 39 corpus-backed detections have positive and negative cases for disposable, network-disabled Wazuh replay. Two file-integrity detections use native agent evidence. [Replay details](docs/detection-engineering.md) · [GitHub Actions](https://github.com/Hrr-Yassin/enterprise-soc-lab/actions/workflows/validate.yml) |
| ATT&CK and hunting | **26** techniques and sub-techniques have evidence tied to tested behavior. **10** hunts ran against indexed alerts. [ATT&CK coverage](docs/mitre-coverage.md) · [Hunt definitions](hunting/hunts.yml) |
| Incident response | The retained Linux exercise traced assignment, evidence collection, separate approval, containment, rollback verification, and closure. The local audit chain verified across **117** records. [Incident workflow](docs/incident-response.md) |
| Threat intelligence | The retained exercise observed **22** matched or enriched alerts with active lab indicators and zero after expiry. [Intelligence workflow](docs/threat-intelligence.md) |
| Operational controls | **55/55** API authorization checks across five roles and **27/27** isolated restore checks in **52.7 s**. [Acceptance record](PROGRESS.md) |

The accepted native exercises measured p95 source-action to indexed-alert latency of **3.566 s** across 36 measurable cases. [KPI evidence](docs/evidence/kpis.json)

| Ingestion and recovery | Measurement |
| --- | --- |
| 50–400 EPS, 30 seconds per stage | Reported complete delivery of the synthetic log stream. End-to-end p95 ranged from 3.770 to 9.373 s. |
| 800 EPS, 30 seconds | Estimated 23,804 of 24,000 unique events indexed with one reported duplicate. |
| Manager restart | 32.6 s to readiness, 1,496 of 1,500 test events indexed. |
| Indexer restart | 35.4 s to readiness, 1,500 of 1,500 test events indexed. |

Use **200 EPS** as a provisional planning ceiling for this hardware and telemetry mix. The retained bursts do not establish sustained capacity. [Performance scope and gaps](PROGRESS.md#performance-and-recovery)

## Dashboards

[![Wazuh dashboard showing native Linux and Windows endpoint activity and Windows event channels](docs/evidence/screenshots/upgrade-endpoints-20261129.png)](docs/evidence/screenshots/upgrade-endpoints-20261129.png)

Visible Chromium captured this 24-hour view from the running lab. The view includes earlier service interruptions and subsequent endpoint recovery.

[Detection validation and ATT&CK](docs/evidence/screenshots/upgrade-detections-20261129.png) · [Threat hunting](docs/evidence/screenshots/upgrade-hunting-20261129.png) · [Performance and resources](docs/evidence/screenshots/upgrade-performance-20261129.png) · [Baseline Operations](docs/evidence/screenshots/operations-9007ca4b.png)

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
```

For a running lab, follow the deployment guide and reuse the existing Windows guests if you have them. Verify Wazuh readiness and the dedicated Linux agent with `./scripts/soc.sh health --wait 120 --require-agent soc-linux`. The Windows and sensor guides describe the bridge relay, audit sources, and private configuration. [Deployment](docs/deployment.md) · [Troubleshooting](docs/troubleshooting.md)

## Limits

One host and one indexer are single points of failure. Manager restart delivery fell short by four events and the 800 EPS stage showed loss at the measurement cutoff. Complete clean-room deployment and sustained load remain open. The host journal shows recent successful ingestion, agent, and scheduler checks. Direct guest and TLS verification, additional dashboard captures, and full isolated replay require access to their runtime. [Acceptance record](PROGRESS.md)

The repository includes the verified Linux response path. Windows account response and full-interval automatic retention still need acceptance. Bridge capture covers the identity segment and observes encrypted protocols through metadata. [Incident scope](docs/incident-response.md) · [Network scope](docs/network-sensor.md)

[Earlier investigations](docs/incidents/) · [Five-minute demo](docs/demo.md) · [Interview notes](docs/interview.md) · [Handoff](HANDOFF.md)
