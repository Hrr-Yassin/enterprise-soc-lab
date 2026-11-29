# Release handoff

Use the [acceptance record](PROGRESS.md) for the release scope and remaining live checks.

- [x] Preserve the 41 accepted native scenarios, the 26 ATT&CK mappings, ten executed hunts, and retained recovery, TI, and RBAC verdicts.
- [x] Check strict catalog validation, generated-rule parity, receipt handling, local regressions, and the saved manager rules.
- [x] Review the public Chromium evidence and add the retained hunting dashboard capture.
- [x] Confirm recent monitor and triage success, three active agents, Filebeat output, and fresh DNS, flow and sensor stats from readable host evidence.
- [ ] Restore repository write access, publish the reviewed branch, and confirm the disposable Wazuh replay and Suricata harness in GitHub Actions before merge.
- [ ] Reconfirm guest identity, current intake, the scheduler, and remaining UI views from the authorized lab host when access is restored.

GitHub returned HTTP 403 for writes and the sandbox could not resolve GitHub through Git over HTTPS. Publication, PR checks, merge, and README rendering therefore remain blocked. The owner has already authorized publication after the required checks pass.

The public tree uses example network values and reviewed telemetry fixtures. The native campaign sources, raw records, access materials, and additional dashboard captures are kept in private lab storage. Publication uses the reviewed defensive tree on `feature/soc-operational-upgrade`.

Start any fresh lab checks with the existing guests. Check the dedicated `soc-linux` guest separately with `scripts/linux_vm.sh status`, then verify `win11` and `idlab-dc01` in libvirt. Use read-only health, index, and service-bus checks first. Run containment, restart, or other disruptive exercises only in an authorized window.
