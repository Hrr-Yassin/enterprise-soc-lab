# Release handoff

The acceptance record captures the verified release and the single-host limits. [Acceptance](PROGRESS.md)

- [x] Preserve the 41 native detections, 26 ATT&CK mappings, ten hunts and retained recovery results.
- [x] Confirm the existing VM identities, active agents, native channels, bridge EVE, manager rules, and scheduled job results.
- [x] Verify 78 exact-receipt replay cases, 14 Suricata checks, and 36 automated tests.
- [x] Verify live scoped response approval with read-only collection and the retained containment rollback.
- [x] Measure 36,000 of 36,000 unique indexed events during a 180-second run at 200 EPS.
- [x] Capture and review the operational dashboards in visible Chromium.

The public branch contains the reviewed defensive source, sample network values and curated evidence. Raw telemetry, native exercise sources, access materials, and unreviewed screenshots are held in private lab storage. [Release pull request](https://github.com/Hrr-Yassin/enterprise-soc-lab/pull/2)

Start future lab checks with the existing guests. Check the dedicated `soc-linux` guest with `scripts/linux_vm.sh status` and verify `win11` and `idlab-dc01` in libvirt. Use read-only health and intake checks first. Require explicit authorization for disruptive containment and restarts.
