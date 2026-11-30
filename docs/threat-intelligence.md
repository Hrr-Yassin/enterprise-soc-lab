# Threat intelligence

[`scripts/ti.py`](../scripts/ti.py) maintains a local indicator set. Every lookup happens on the manager: lab telemetry is never sent to an intelligence provider, and the feeds are fetched with plain HTTPS GET requests that carry no lab data.

## Pipeline

| Stage | Implementation |
| --- | --- |
| Ingestion | [`config/ti/sources.json`](../config/ti/sources.json): abuse.ch Feodo Tracker (botnet C2 addresses, CC0), the Emerging Threats compromised-host list, and the CIRCL OSINT MISP feed. Conditional requests and a local cache in `restricted/ti/cache` avoid refetching unchanged feeds; a failed source keeps its last good copy and raises rule 100822. |
| TLP | MISP events are ingested only when tagged `tlp:clear` or `tlp:white`. Other events are counted as skipped. |
| Normalization | IPv4 without ports, domains lowercased and IDNA-encoded, URLs with scheme and host normalized, SHA-256 lowercased. Public feeds may not introduce private, loopback or reserved addresses, so a feed cannot make lab traffic match. |
| Deduplication | One indicator per type and value. Sources are merged, with first and last sightings. |
| Attribution | Each indicator keeps its sources, their reliability and the source context (malware family, MISP event). |
| Confidence | The best source's reliability (Feodo 85, CIRCL 75, ET 60) decayed by age with a per-type half-life (IPv4 14 days, domains and URLs 30, hashes 180), plus 10 per corroborating source. |
| Expiry | Per-type TTL from the last sighting (IPv4 30 days, domains and URLs 90, hashes 365). Expired indicators leave the lists at the next rebuild. |
| Distribution | Wazuh CDB lists `soc-ti-ipv4`, `soc-ti-domain` and `soc-ti-sha256` (Sysmon's `SHA256=` key format), plus an enrichment index on the manager. Lists are validated and the ruleset is hot-reloaded; nothing restarts. |
| Schedule | `soc-ti-update.timer`, every six hours. Each rebuild logs rule 100820 and one 100821 per source. |

## Matching and enrichment

| Rule | Telemetry | Field |
| --- | --- | --- |
| 100801 | Bridge sensor DNS | `dns.rrname` |
| 100802, 100803 | Bridge sensor alerts and flows | `src_ip`, `dest_ip` |
| 100804 | Sysmon process creation | `win.eventdata.hashes` |
| 100805 | Sysmon DNS query | `win.eventdata.queryName` |
| 100806 | File integrity monitoring | `syscheck.sha256_after` |
| 100807 | Bridge sensor HTTP | `http.hostname` |

A match triggers the local integration [`custom-soc-ti`](../config/manager/integrations/custom-soc-ti), which looks the indicator up in the enrichment index and returns an enrichment event: 100810 (confidence, sources, expiry) or 100811 when the confidence is 75 or higher. `socctl triage` attaches the enrichment to the case of the alert it enriches.

## Validation (run b7fde325)

The retained validation used three expiring test indicators. The domain and address were observed by the lab sensor, and a file hash was observed via integrity monitoring. The active phase produced 22 match or enrichment alerts. After expiry and list refresh, the repeated activity produced zero matches. The local regression suite checks that normalized source duplicates merge and that expired indicators leave the matching and enrichment data.

| Phase | Result |
| --- | --- |
| Active | 22 alerts across five rules (100801, 100802, 100805, 100806 and enrichment 100811) |
| After expiry | 0 lab indicators active, 0 alerts for the same activity, 70 expired indicators removed in total |

The validation indicators come from the lab, not from a feed, and are labelled `lab-validation` wherever they appear. No public-feed indicator has matched lab traffic, which is expected on an isolated network.

## Limits

URL indicators are kept in the enrichment index but are not matched, because the sensor sees only cleartext HTTP on the bridge. There is no MISP or OpenCTI server; the MISP feed is consumed directly.
