# Native Windows and Active Directory telemetry

The retained deployment reused the Windows 11 workstation and Windows Server 2022 domain controller on the isolated identity bridge. The Debian `soc-linux` guest is the separate Linux endpoint. No Windows installation is needed to replay the published corpora.

| Existing guest | Wazuh agent | Collection |
| --- | --- | --- |
| `win11` | `lab-ws01` | Windows audit channels, Sysmon, and endpoint file and registry monitoring |
| `idlab-dc01` | `lab-dc01` | Windows audit and Sysmon, directory changes, domain authentication, and SYSVOL FIM |

The agent protocol crosses a bridge-scoped relay to the manager's loopback listener. The dashboard and API exposure is described in the deployment guide. The workstation is a Windows Home workgroup endpoint. Domain-controller data comes from the existing server. [Deployment](deployment.md) · [Bridge and relay](network-sensor.md)

## Enroll existing guests

1. Confirm both libvirt domain identities and the isolated bridge. Verify agent egress is limited to the collector and Wazuh agent port. Keep the management API and indexer internal.
2. Use `scripts/agents.py groups` on the private stack and issue each agent's key into a private file with `scripts/agents.py key NAME --out FILE`. Transfer the key through an authorized channel.
3. Use the pinned vendor-signed MSI and Sysmon media with the endpoint installer. Supply `-MediaPath`, `-Role`, `-ManagerAddress`, and `-ClientKeyFile`. Use the existing guest network configuration. `ManagerAddress` is the address of the bridge collector, whose example is defined in `ossec-agent.conf`.
4. Assign `windows` and the appropriate `workstations` or `domain-controllers` group. Verify the agent reports active, then confirm current Security and Sysmon events. Inspect AD Security and SYSVOL collection on the server.

The installer configures collection, audit settings, and the read-only export action. Follow the guest's PowerShell signing policy when deploying the exporter. Review its changes before running it on an existing guest. A controlled restart of WazuhSvc occurs when installing agent configuration. [Endpoint installer](../endpoints/windows/Install-SocEndpoint.ps1) · [Agent groups](../config/agent-groups/) · [Sysmon policy](../endpoints/windows/sysmon.xml)

## Validation scope

The three retained acceptance campaigns include the positive and negative control results for Windows and AD. Seventeen of those detections have isolated EventChannel or mixed-format replay corpora. A06 uses native SYSVOL integrity events. Keep original event XML, rendered messages, and captures private when preparing a corpus. [Detection engineering](detection-engineering.md) · [Campaign evidence](evidence/detections-status.json)
