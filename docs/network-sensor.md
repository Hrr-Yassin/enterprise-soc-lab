# Network sensor on the identity-lab bridge

The original Suricata instance watches loopback inside soc-linux and still backs the legacy D07 and D08 regression rules. Inter-VM visibility comes from a second, passive sensor on the libvirt bridge `virbr-idlab`, which carries all traffic between LAB-DC01, LAB-WS01 and the host.

## Design choice

| Option | Verdict |
| --- | --- |
| Capture on the bridge device in promiscuous mode | Chosen. A Linux bridge in promiscuous mode delivers forwarded frames to its packet taps, so one capture sees VM-to-VM and VM-to-host traffic. No VM or network definition changes. |
| `tc mirred` port mirroring to a sensor VM | Needs per-tap rules that change whenever a VM restarts. More moving parts for the same visibility. |
| Sensor VM attached to the bridge | Sees only its own unicast traffic without mirroring, and needs a new VM. |
| Bridge ageing 0 (hub mode) | Floods every guest with all traffic. Rejected for the AD lab's sake. |

Packet capture needs `CAP_NET_RAW` in the host network namespace, which rootless Podman cannot have. [`scripts/host/privileged-setup.sh`](../scripts/host/privileged-setup.sh) (run once by the owner with sudo; `remove` rolls it back) therefore installs:

- a rootful, SELinux-confined Podman Quadlet `enterprise-soc-sensor` running the digest-pinned `jasonish/suricata:8.0.8` image with `--network host` and only `NET_RAW`, `NET_ADMIN` and `SYS_NICE` added. Suricata drops to the lab user's UID after opening the capture, so logs, rules and the command socket in `restricted/sensor/` belong to that user and rule updates need no sudo. Rule-embedded Lua is disabled.
- one firewalld rich rule in the `libvirt` zone accepting TCP 1514 from the configured isolated subnet to the bridge collector only. A rootless systemd socket ([`scripts/agent_relay.sh`](../scripts/agent_relay.sh)) relays that port to the manager's loopback listener.

The configuration is rendered from the image's own default config ([`sensor/render_config.py`](../sensor/render_config.py)) with checksum validation off (virtio offload), bounded memcaps, and EVE types alert, anomaly, DNS, HTTP, TLS, SMB, Kerberos, LDAP, flow and stats. DNS uses the v2 layout because Wazuh 4.14 rule fields cannot reach into the v3 `queries` array.

## Reproduce on an existing authorized bridge

The public example uses the documentation subnet 192.0.2.0/24. Use the actual isolated subnet, bridge interface, collector IPv4 address, and DC address in private configuration. Render the pinned image's default Suricata configuration with the corresponding `--subnet`, `--interface`, `--collector`, and `--dc` options. Set `SOC_LAB_COLLECTOR` when installing the user relay and use the same value with `SOC_LAB_SUBNET` and `SOC_LAB_BRIDGE` for the approved host integration.

Bring up the existing identity bridge before starting the bridge sensor. The systemd unit retries when the bridge is unavailable. Inspect its journal and confirm new EVE data after recovery.

## Signatures

[`sensor/rules/lab-bridge.rules`](../sensor/rules/lab-bridge.rules) encodes the lab's network policy: an AD service allowlist from workstations to the DC, DNS only to LAB-DC01, WinRM only from the administrative host, no administrative shares from workstations, a SYN-sweep threshold and certutil's download user agent. Each maps to one detection (N01-N08) in [`detections/catalog/network`](../detections/catalog/network).

## Validation

- Offline, in CI: [`scripts/sensor_test.py`](../scripts/sensor_test.py) assigns example addresses to loopback in a disposable network namespace and replays labelled traffic through the pinned build. 14/14 positive and negative cases pass. SMB tree connects need a real Windows client and are validated natively.
- Natively: campaign 582a8b44 generated real traffic from LAB-WS01 to LAB-DC01 and passed N01-N08 with negative controls observed and not alerted. Administrative PowerShell Remoting from the host is visible as HTTP `/wsman` metadata and correctly does not raise N05.
- Informational rules 100720-100725 index DNS queries, client HTTP requests, flows between lab hosts, SMB tree connects, Kerberos transactions and sensor capture statistics for the Network dashboard. Agent-channel and administrative WinRM flows are excluded.

## Limits

The sensor sees only `virbr-idlab`. ARIA, the network security lab and other libvirt networks are deliberately not monitored. Encrypted SMB, LDAPS and Kerberos payloads are visible as metadata only. The sensor is passive and enforces nothing.
