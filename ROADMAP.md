# Implementation roadmap

The upgrade uses the single-host design in [ADR 001](docs/adr-001-deployment.md). The original Phase 0 design is retained at `7f82d20`.

| Milestone | Evidence | Remaining acceptance |
| --- | --- | --- |
| P0 native endpoints and sensor | Linux, Windows, Sysmon, AD, and passive bridge evidence from the existing guests. | Recent health and EVE evidence is available. Reconfirm guest identities, NTP, and channel-specific intake directly on the lab host. |
| P1 detections and response | 41 retained accepted detections, 39 replay corpora, Linux containment and rollback, operational KPIs. | Finish the public CI replay gate. Validate the revised approval path live and measure sustained telemetry with exact sequence accounting. |
| P2 intelligence and hunting | Retained IOC match and expiry exercises, 10 indexed hunts, 26 evidence-backed ATT&CK entries. | Recheck live TI matching and scheduled ingest against the release rules, then corroborate outstanding hunt hypotheses. |
| P3 operations and recovery | Retained RBAC, isolated restore, alert retention policy, monitor outage evidence, and reviewed dashboards. | Verify scheduled backup execution, remaining UI roles and capture views, full-interval retention, and clean deployment. |

[Consolidated acceptance](PROGRESS.md) · [Handoff](HANDOFF.md)
