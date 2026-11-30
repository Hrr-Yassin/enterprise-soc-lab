# Implementation roadmap

The upgrade uses the single-host design in [ADR 001](docs/adr-001-deployment.md). The original Phase 0 design is retained at `7f82d20`.

| Milestone | Release evidence | Remaining scope |
| --- | --- | --- |
| P0 native endpoints and sensor | Existing Linux and Windows VM identities and agent connectivity verified. Manager archives contain native Security, Sysmon, AD, Linux and passive bridge data. | The sensor monitors the isolated identity bridge. |
| P1 detections and response | 41 native detections, 78 isolated replay cases, 14 sensor checks, verified scoped approval, a retained containment rollback, and a lossless 180-second run at 200 EPS. | The earlier 800 EPS delivery gap remains unattributed. Multi-hour load remains unmeasured. |
| P2 intelligence and hunting | Live indicator matching and enrichment, tested expiry, ten indexed hunts, and 26 evidence-backed ATT&CK entries. | The hunt evidence identifies hypotheses that need further corroboration. |
| P3 operations and recovery | Five role checks, reviewed dashboards, successful scheduled jobs, verified retention policy, and isolated restore evidence. | Full-interval deletion, clean-room deployment, and host-loss recovery remain unobserved. |

[Consolidated acceptance](PROGRESS.md) · [Handoff](HANDOFF.md)
